//! The lowering driver: walks a [`CAst`] and emits [`HirNode`]s into a [`HirContext`].

use crate::alloc_prelude::*;
use stratum_arena::Symbol as CSymbol;
use stratum_c_ast::{
    CAst, CNode, CNodeId, DeclSpecifiers, Declarator, Derivation, Designator as CDesignator,
    Enumerator, FieldDecl, InitDeclarator, StorageClass, TypeQualifier, TypeSpecifier,
};
use stratum_diagnostics::{Diagnostic, Label, Span};
use stratum_hir::{
    DeclFlags, EnumVariant, Field, HirContext, HirInit, HirNode, HirNodeId, InitEntry, IntWidth,
    Param, Qualifiers, RecordKind, StorageClass as HirStorage,
};

/// The result of lowering a translation unit into HIR via [`lower`] or
/// [`lower_with_data_model`].
#[derive(Debug)]
pub struct LowerResult {
    /// The populated [`HirContext`]. Its root is the lowered [`HirNode::Module`].
    pub hir: HirContext,
    /// [`Diagnostic`]s emitted during lowering (for example, invalid literals).
    pub diagnostics: Vec<Diagnostic>,
}

impl LowerResult {
    /// Returns `true` if any error-severity diagnostics were produced.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity() == stratum_diagnostics::Severity::Error)
    }
}

/// Lowers `ast` ([`CAst`]) into a fresh [`HirContext`] using [`CDataModel::default`],
/// returning a [`LowerResult`] with the HIR and any diagnostics.
///
/// # Errors
///
/// Returns an [`Error`](crate::Error) if lowering cannot resolve an AST symbol or allocate HIR
/// storage.
pub fn lower(ast: &CAst) -> crate::error::Result<LowerResult> {
    lower_with_data_model(ast, CDataModel::default())
}

/// Lowers `ast` ([`CAst`]) using an explicit [`CDataModel`] for implementation-defined integer
/// layout.
///
/// # Errors
///
/// Returns an [`Error`](crate::Error) if lowering cannot resolve an AST symbol or allocate HIR
/// storage.
pub fn lower_with_data_model(
    ast: &CAst,
    data_model: CDataModel,
) -> crate::error::Result<LowerResult> {
    let mut hir = HirContext::new();
    let lowering = CLowering::with_data_model(ast, data_model);
    let (root, diagnostics) = lowering.run(&mut hir)?;
    hir.set_root(root);
    Ok(LowerResult { hir, diagnostics })
}

/// C implementation choices needed when lowering source types to concrete HIR widths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CDataModel {
    /// Whether plain `char` lowers as signed.
    pub plain_char_signed: bool,
    /// Whether UTF-8 string literals (`u8"..."`) have element type `unsigned char` (`char8_t`,
    /// ISO C23) rather than plain `char` (ISO C11/C17).
    pub utf8_string_unsigned: bool,
    /// Width of `short`.
    pub short_width: IntWidth,
    /// Width of `int`.
    pub int_width: IntWidth,
    /// Width of `long`.
    pub long_width: IntWidth,
    /// Width of `long long`.
    pub long_long_width: IntWidth,
    /// Width of pointers (and `size_t` / `ptrdiff_t`).
    pub ptr_width: IntWidth,
}

impl CDataModel {
    /// LP64 data model used by most Unix-like 64-bit targets.
    #[must_use]
    pub const fn lp64() -> Self {
        Self {
            plain_char_signed: true,
            utf8_string_unsigned: true,
            short_width: IntWidth::W16,
            int_width: IntWidth::W32,
            long_width: IntWidth::W64,
            long_long_width: IntWidth::W64,
            ptr_width: IntWidth::W64,
        }
    }

    /// LLP64 data model used by 64-bit Windows targets.
    #[must_use]
    pub const fn llp64() -> Self {
        Self {
            plain_char_signed: true,
            utf8_string_unsigned: true,
            short_width: IntWidth::W16,
            int_width: IntWidth::W32,
            long_width: IntWidth::W32,
            long_long_width: IntWidth::W64,
            ptr_width: IntWidth::W64,
        }
    }

    /// ILP32 data model used by 32-bit Unix, ARM32, RISC-V 32, and Wasm32 targets.
    #[must_use]
    pub const fn ilp32() -> Self {
        Self {
            plain_char_signed: true,
            utf8_string_unsigned: true,
            short_width: IntWidth::W16,
            int_width: IntWidth::W32,
            long_width: IntWidth::W32,
            long_long_width: IntWidth::W64,
            ptr_width: IntWidth::W32,
        }
    }

    /// Compact 16-bit data model used by AVR and MSP430 targets.
    #[must_use]
    pub const fn avr16() -> Self {
        Self {
            plain_char_signed: true,
            utf8_string_unsigned: true,
            short_width: IntWidth::W16,
            int_width: IntWidth::W16,
            long_width: IntWidth::W32,
            long_long_width: IntWidth::W64,
            ptr_width: IntWidth::W16,
        }
    }

    /// Returns the integer rank of `size_t` and `ptrdiff_t` under this data model.
    pub(crate) const fn size_rank(self) -> IntegerRank {
        if self.ptr_width.bits() == self.int_width.bits() {
            IntegerRank::Int
        } else if self.ptr_width.bits() == self.long_width.bits() {
            IntegerRank::Long
        } else if self.ptr_width.bits() == self.long_long_width.bits() {
            IntegerRank::LongLong
        } else if self.ptr_width.bits() == self.short_width.bits() {
            IntegerRank::Short
        } else {
            IntegerRank::Char
        }
    }

    /// Returns `(signed, width, rank)` for `wchar_t` under this data model.
    pub(crate) const fn wchar_spec(self) -> (bool, IntWidth, IntegerRank) {
        if self.ptr_width.bits() == 64 && self.long_width.bits() == 32 {
            // Windows LLP64 defines `wchar_t` as 16-bit `unsigned short`.
            (false, self.short_width, IntegerRank::Short)
        } else {
            (true, self.int_width, IntegerRank::Int)
        }
    }

    /// Returns the integer rank of `char32_t` (`uint_least32_t`) under this data model.
    pub(crate) const fn char32_rank(self) -> IntegerRank {
        if self.int_width.bits() >= 32 {
            IntegerRank::Int
        } else {
            IntegerRank::Long
        }
    }
}

impl Default for CDataModel {
    fn default() -> Self {
        Self::lp64()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CGenericType {
    Void,
    Bool,
    Nullptr,
    PlainChar,
    SignedInteger(IntegerRank),
    UnsignedInteger(IntegerRank),
    Float(FloatRank),
    Pointer(Box<Self>),
    Array {
        element: Box<Self>,
        length: Option<u64>,
    },
    Qualified {
        inner: Box<Self>,
        qualifiers: Qualifiers,
    },
    Function {
        params: Vec<Self>,
        ret: Box<Self>,
        variadic: bool,
        has_prototype: bool,
    },
    Tag {
        kind: CGenericTag,
        name: Option<CSymbol>,
        tag_id: Option<u32>,
    },
    Named(CSymbol),
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CGenericTag {
    Struct,
    Union,
    Enum,
}

type TagFieldList = Vec<(Option<CSymbol>, CGenericType)>;

#[derive(Debug, Clone)]
struct TagInfo {
    complete: bool,
    fields: TagFieldList,
}

#[derive(Debug, Clone, Copy)]
struct TagScopeEntry {
    tag_id: u32,
    hir_tag: stratum_arena::Symbol,
    kind: stratum_hir::TagKind,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum PreLowerIncompleteTag {
    Existing(u32),
    Undeclared(CSymbol, stratum_hir::TagKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExprTypeMode {
    GenericSelection,
    IncompleteCheck,
}

const fn record_tag_kind(kind: RecordKind) -> stratum_hir::TagKind {
    match kind {
        RecordKind::Struct => stratum_hir::TagKind::Struct,
        RecordKind::Union => stratum_hir::TagKind::Union,
    }
}

#[derive(Debug, Clone, Copy)]
enum RecordHirTag {
    None,
    /// Tag that needs a `ForwardRecord` before nested/hoisted items because it shadows an outer
    /// scope tag without having been declared in the current scope yet.
    Shadowing(stratum_arena::Symbol),
    Plain(stratum_arena::Symbol),
}

impl RecordHirTag {
    const fn symbol(self) -> Option<stratum_arena::Symbol> {
        match self {
            Self::None => None,
            Self::Shadowing(s) | Self::Plain(s) => Some(s),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IntegerRank {
    Char,
    Short,
    Int,
    Long,
    LongLong,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FloatRank {
    Float,
    Double,
    LongDouble,
    Decimal32,
    Decimal64,
    Decimal128,
}

#[derive(Debug, Clone)]
struct FuncTypedefInfo {
    alias_node: HirNodeId,
    func_ty: stratum_hir::HirTypeId,
    params: Vec<stratum_hir::HirTypeId>,
    ret: stratum_hir::HirTypeId,
    variadic: bool,
    has_prototype: bool,
}

#[derive(Debug)]
struct SavedScope {
    scopes: Vec<(CSymbol, CGenericType)>,
    type_aliases: Vec<(CSymbol, CGenericType)>,
    func_typedefs: Vec<(CSymbol, Option<FuncTypedefInfo>)>,
    tag_scopes: Vec<(CSymbol, TagScopeEntry)>,
    value_scopes: Vec<(CSymbol, stratum_arena::Symbol)>,
}

#[derive(Debug)]
struct ScopeStack<T> {
    root: Vec<T>,
    nested: Vec<Vec<T>>,
}

impl<T> ScopeStack<T> {
    const fn new() -> Self {
        Self {
            root: Vec::new(),
            nested: Vec::new(),
        }
    }

    fn push(&mut self, frame: Vec<T>) {
        self.nested.push(frame);
    }

    fn pop(&mut self) -> Vec<T> {
        self.nested.pop().unwrap_or_default()
    }

    fn current(&self) -> &[T] {
        self.nested.last().map_or(&self.root, Vec::as_slice)
    }

    fn current_mut(&mut self) -> &mut Vec<T> {
        self.nested.last_mut().unwrap_or(&mut self.root)
    }

    fn iter_rev(&self) -> impl Iterator<Item = &[T]> {
        self.nested
            .iter()
            .rev()
            .map(Vec::as_slice)
            .chain(core::iter::once(self.root.as_slice()))
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = &mut Vec<T>> {
        core::iter::once(&mut self.root).chain(self.nested.iter_mut())
    }

    fn outer_iter_rev(&self) -> impl Iterator<Item = &[T]> {
        self.nested
            .split_last()
            .map(|(_, init)| init)
            .into_iter()
            .flat_map(|init| {
                init.iter()
                    .rev()
                    .map(Vec::as_slice)
                    .chain(core::iter::once(self.root.as_slice()))
            })
    }

    #[cfg(test)]
    const fn len(&self) -> usize {
        1 + self.nested.len()
    }
}

/// The lowering driver for the C frontend.
///
/// It walks the [`CAst`] and emits HIR nodes into a [`HirContext`], accumulating diagnostics
/// as it goes. The bidirectional seam is [`CBridge`](crate::bridge::CBridge), which delegates
/// its `lower` direction here.
#[derive(Debug)]
pub struct CLowering<'a> {
    pub(crate) ast: &'a CAst,
    pub(crate) diagnostics: Vec<Diagnostic>,
    pub(crate) data_model: CDataModel,
    scopes: ScopeStack<(CSymbol, CGenericType)>,
    type_aliases: ScopeStack<(CSymbol, CGenericType)>,
    func_typedefs: ScopeStack<(CSymbol, Option<FuncTypedefInfo>)>,
    tag_scopes: ScopeStack<(CSymbol, TagScopeEntry)>,
    tags: Vec<TagInfo>,
    last_anon_tag_id: Option<(stratum_hir::TagKind, u32)>,
    value_scopes: ScopeStack<(CSymbol, stratum_arena::Symbol)>,
    anon_tag_counter: u32,
    scoped_tag_counter: u32,
    scoped_enum_counter: u32,
    pub(crate) param_scope_depth: u32,
    pub(crate) inline_decl_epoch: u64,
    hoisted_items: ScopeStack<HirNodeId>,
    hoisted_incomplete_reqs: ScopeStack<(u32, Span, &'static str)>,
    pub(crate) current_span: Span,
}

impl<'a> CLowering<'a> {
    /// Creates a lowering driver over `ast`.
    #[must_use]
    pub fn new(ast: &'a CAst) -> Self {
        Self::with_data_model(ast, CDataModel::default())
    }

    /// Creates a lowering driver over `ast` using an explicit data model.
    #[must_use]
    pub fn with_data_model(ast: &'a CAst, data_model: CDataModel) -> Self {
        let initial_span = ast.root().map_or_else(
            || Span::point(stratum_diagnostics::FileId::from_raw(0), 0),
            |r| ast.span(r),
        );
        Self {
            ast,
            diagnostics: Vec::new(),
            data_model,
            scopes: ScopeStack::new(),
            type_aliases: ScopeStack::new(),
            func_typedefs: ScopeStack::new(),
            tag_scopes: ScopeStack::new(),
            tags: Vec::new(),
            last_anon_tag_id: None,
            value_scopes: ScopeStack::new(),
            anon_tag_counter: 0,
            scoped_tag_counter: 0,
            scoped_enum_counter: 0,
            param_scope_depth: 0,
            inline_decl_epoch: 0,
            hoisted_items: ScopeStack::new(),
            hoisted_incomplete_reqs: ScopeStack::new(),
            current_span: initial_span,
        }
    }

    pub(crate) fn push_hoist_frame(&mut self) {
        self.hoisted_items.push(Vec::new());
        self.hoisted_incomplete_reqs.push(Vec::new());
    }

    pub(crate) fn pop_hoist_frame(&mut self) -> Vec<HirNodeId> {
        let _ = self.hoisted_incomplete_reqs.pop();
        self.hoisted_items.pop()
    }

    pub(crate) fn pop_hoist_frame_preserving_reqs(&mut self) -> Vec<HirNodeId> {
        let reqs = self.hoisted_incomplete_reqs.pop();
        self.hoisted_incomplete_reqs.current_mut().extend(reqs);
        self.hoisted_items.pop()
    }

    pub(crate) fn drain_hoisted_into(&mut self, out: &mut Vec<HirNodeId>) {
        out.append(self.hoisted_items.current_mut());
        self.hoisted_incomplete_reqs.current_mut().clear();
    }

    fn drain_hoisted_items_preserving_reqs(&mut self, out: &mut Vec<HirNodeId>) {
        out.append(self.hoisted_items.current_mut());
    }

    pub(crate) fn push_hoisted(&mut self, items: Vec<HirNodeId>) {
        self.hoisted_items.current_mut().extend(items);
    }

    fn alloc_tag_info(&mut self, complete: bool, fields: TagFieldList) -> u32 {
        let id = u32::try_from(self.tags.len()).unwrap_or(u32::MAX);
        self.tags.push(TagInfo { complete, fields });
        id
    }

    fn is_tag_complete(&self, tag_id: u32) -> bool {
        self.tags
            .get(tag_id as usize)
            .is_some_and(|info| info.complete)
    }

    fn set_tag_fields(&mut self, tag_id: u32, fields: TagFieldList) {
        if let Some(info) = self.tags.get_mut(tag_id as usize) {
            info.fields = fields;
        }
    }

    fn lookup_tag_field_type(
        &self,
        tag_id: u32,
        field: CSymbol,
        depth: usize,
    ) -> Option<CGenericType> {
        if depth > 32 {
            return None;
        }
        let info = self.tags.get(tag_id as usize)?;
        for (name, ty) in &info.fields {
            if *name == Some(field) {
                return Some(ty.clone());
            }
            if name.is_none() {
                let canon = self.canonical_generic_type(ty, 0);
                if let CGenericType::Tag {
                    tag_id: Some(anon_id),
                    ..
                } = Self::unqualified_generic_type(&canon)
                    && let Some(found) = self.lookup_tag_field_type(*anon_id, field, depth + 1)
                {
                    return Some(found);
                }
            }
        }
        None
    }

    pub(crate) fn incomplete_object_tag(&self, ty: &CGenericType) -> Option<u32> {
        let mut current = self.canonical_generic_type(ty, 0);
        loop {
            match current {
                CGenericType::Qualified { inner, .. } => current = *inner,
                CGenericType::Array { element, .. } => current = *element,
                CGenericType::Tag {
                    tag_id: Some(id), ..
                } => return (!self.is_tag_complete(id)).then_some(id),
                _ => return None,
            }
        }
    }

    pub(crate) fn incomplete_pointee_tag(&self, ty: &CGenericType) -> Option<u32> {
        let adjusted = self.adjust_generic_type(ty.clone());
        let canon = self.canonical_generic_type(&adjusted, 0);
        let CGenericType::Pointer(inner) = Self::unqualified_generic_type(&canon) else {
            return None;
        };
        self.incomplete_object_tag(inner)
    }

    pub(crate) fn incomplete_tag_before_type_name(
        &self,
        type_name: &stratum_c_ast::TypeName,
    ) -> Option<PreLowerIncompleteTag> {
        // Only direct tag types (including via typedefs) or arrays of them require the tag to be
        // complete; pointers and functions do not.
        if type_name
            .declarator
            .derivations
            .iter()
            .any(|d| !matches!(d, Derivation::Array { .. }))
        {
            return None;
        }
        for spec in &type_name.specifiers.type_specifiers {
            match spec {
                TypeSpecifier::Struct {
                    tag: Some(t),
                    fields: None,
                } => return self.pre_lower_tag_ref(*t, stratum_hir::TagKind::Struct),
                TypeSpecifier::Union {
                    tag: Some(t),
                    fields: None,
                } => return self.pre_lower_tag_ref(*t, stratum_hir::TagKind::Union),
                TypeSpecifier::Enum {
                    tag: Some(t),
                    enumerators: None,
                } => return self.pre_lower_tag_ref(*t, stratum_hir::TagKind::Enum),
                TypeSpecifier::TypedefName(sym) => {
                    let aliased = self.lookup_alias(*sym)?;
                    return self
                        .incomplete_object_tag(&aliased)
                        .map(PreLowerIncompleteTag::Existing);
                }
                TypeSpecifier::Atomic(inner) => return self.incomplete_tag_before_type_name(inner),
                _ => {}
            }
        }
        None
    }

    fn pre_lower_tag_ref(
        &self,
        tag: CSymbol,
        kind: stratum_hir::TagKind,
    ) -> Option<PreLowerIncompleteTag> {
        match self.lookup_tag_entry(tag) {
            None => Some(PreLowerIncompleteTag::Undeclared(tag, kind)),
            Some(entry) if entry.kind == kind && !self.is_tag_complete(entry.tag_id) => {
                Some(PreLowerIncompleteTag::Existing(entry.tag_id))
            }
            Some(_) => None,
        }
    }

    pub(crate) fn incomplete_hir_object_tag(
        &self,
        cx: &HirContext,
        mut ty: stratum_hir::HirTypeId,
    ) -> Option<u32> {
        let mut depth = 0_usize;
        while depth < 64 {
            depth += 1;
            match *cx.ty(ty) {
                stratum_hir::HirType::Qualified { inner, .. } => ty = inner,
                stratum_hir::HirType::Array { element, .. } => ty = element,
                stratum_hir::HirType::Tag {
                    kind,
                    name: Some(hir_tag),
                } => {
                    return self
                        .lookup_tag_entry_by_hir_tag(hir_tag, kind)
                        .filter(|entry| !self.is_tag_complete(entry.tag_id))
                        .map(|entry| entry.tag_id);
                }
                stratum_hir::HirType::Named(hir_sym) => {
                    let name = cx.interner().resolve(hir_sym).ok()?;
                    let c_sym = self.ast.interner().get(name)?;
                    let aliased = self.lookup_alias(c_sym)?;
                    return self.incomplete_object_tag(&aliased);
                }
                _ => return None,
            }
        }
        None
    }

    pub(crate) fn record_incomplete_hir_array_element_if_needed(
        &mut self,
        cx: &HirContext,
        base: stratum_hir::HirTypeId,
        span: Span,
    ) {
        if let Some(tag_id) = self.incomplete_hir_object_tag(cx, base) {
            self.record_incomplete_tag_requirement(
                tag_id,
                span,
                "array element has incomplete type",
            );
        }
    }

    fn record_incomplete_tag_requirement(
        &mut self,
        tag_id: u32,
        span: Span,
        message: &'static str,
    ) {
        let frame = self.hoisted_incomplete_reqs.current_mut();
        if !frame.iter().any(|&(id, sp, _)| id == tag_id && sp == span) {
            frame.push((tag_id, span, message));
        }
    }

    pub(crate) fn record_incomplete_type_name_after_lower(
        &mut self,
        pre: Option<PreLowerIncompleteTag>,
        span: Span,
        message: &'static str,
    ) {
        let Some(pre) = pre else {
            return;
        };
        let tag_id = match pre {
            PreLowerIncompleteTag::Existing(id) => Some(id),
            PreLowerIncompleteTag::Undeclared(tag, kind) => self
                .lookup_tag_entry(tag)
                .filter(|entry| entry.kind == kind)
                .map(|entry| entry.tag_id),
        };
        if let Some(tag_id) = tag_id {
            if self.is_tag_complete(tag_id) {
                self.error(span, message);
            } else {
                self.record_incomplete_tag_requirement(tag_id, span, message);
            }
        }
    }

    pub(crate) fn record_incomplete_type_if_needed(
        &mut self,
        ty: &CGenericType,
        span: Span,
        message: &'static str,
    ) {
        if let Some(tag_id) = self.incomplete_object_tag(ty) {
            self.record_incomplete_tag_requirement(tag_id, span, message);
        }
    }

    pub(crate) fn record_incomplete_object_expr_if_needed(
        &mut self,
        expr: CNodeId,
        adjusted: bool,
        span: Span,
        message: &'static str,
    ) {
        let ty = if adjusted {
            self.expr_type_for_incomplete_check(expr)
        } else {
            self.expr_type_unadjusted_for_incomplete_check(expr)
        };
        if let Some(tag_id) = ty.and_then(|t| self.incomplete_object_tag(&t)) {
            self.record_incomplete_tag_requirement(tag_id, span, message);
        }
    }

    pub(crate) fn record_incomplete_pointee_type_if_needed(
        &mut self,
        ty: &CGenericType,
        span: Span,
        message: &'static str,
    ) {
        if let Some(tag_id) = self.incomplete_pointee_tag(ty) {
            self.record_incomplete_tag_requirement(tag_id, span, message);
        }
    }

    pub(crate) fn record_incomplete_pointee_expr_if_needed(
        &mut self,
        expr: CNodeId,
        span: Span,
        message: &'static str,
    ) {
        if let Some(ty) = self.expr_type_for_incomplete_check(expr) {
            self.record_incomplete_pointee_type_if_needed(&ty, span, message);
        }
    }

    pub(crate) fn record_incomplete_call_return_type_if_needed(
        &mut self,
        callee_ty: &CGenericType,
        span: Span,
    ) {
        let canon = self.canonical_generic_type(callee_ty, 0);
        let ret_ty = match Self::unqualified_generic_type(&canon) {
            CGenericType::Pointer(inner) => match Self::unqualified_generic_type(inner) {
                CGenericType::Function { ret, .. } => Some(ret.as_ref()),
                _ => None,
            },
            CGenericType::Function { ret, .. } => Some(ret.as_ref()),
            _ => None,
        };
        if let Some(ret_ty) = ret_ty
            && let Some(tag_id) = self.incomplete_object_tag(ret_ty)
        {
            self.record_incomplete_tag_requirement(
                tag_id,
                span,
                "call to function returning incomplete type",
            );
        }
    }

    fn diagnose_hoisted_completion(&mut self, tag_id: u32) {
        let mut matched = Vec::new();
        for frame in self.hoisted_incomplete_reqs.iter_mut() {
            frame.retain(|&(id, sp, msg)| {
                if id == tag_id {
                    matched.push((sp, msg));
                    false
                } else {
                    true
                }
            });
        }
        for (sp, msg) in matched {
            self.error(sp, msg);
        }
    }

    pub(crate) fn hoist_inline_record(
        &mut self,
        cx: &mut HirContext,
        kind: RecordKind,
        tag: Option<CSymbol>,
        fields: &[FieldDecl],
    ) -> crate::error::Result<(stratum_arena::Symbol, HirNodeId)> {
        self.inline_decl_epoch = self.inline_decl_epoch.wrapping_add(1);
        let span = self.current_span;
        let tag_kind = record_tag_kind(kind);
        let hir_tag = match tag {
            Some(t) => self.declare_hoisted_tag(cx, t, tag_kind)?,
            None => self.alloc_anon_tag(cx)?,
        };
        let mut emitted = Vec::new();
        let (rec_id, record_fields) = self.emit_record_with_hir_tag(
            cx,
            kind,
            RecordHirTag::Plain(hir_tag),
            fields,
            span,
            &mut emitted,
        )?;
        if let Some(t) = tag {
            if let Some(tag_id) = self.mark_tag_complete(t, tag_kind) {
                self.set_tag_fields(tag_id, record_fields);
                self.diagnose_hoisted_completion(tag_id);
            }
        } else {
            let anon_id = self.alloc_tag_info(true, record_fields);
            self.last_anon_tag_id = Some((tag_kind, anon_id));
        }
        self.push_hoisted(emitted);
        Ok((hir_tag, rec_id))
    }

    pub(crate) fn hoist_inline_enum(
        &mut self,
        cx: &mut HirContext,
        tag: Option<CSymbol>,
        enumerators: &[Enumerator],
    ) -> crate::error::Result<(stratum_arena::Symbol, HirNodeId)> {
        self.inline_decl_epoch = self.inline_decl_epoch.wrapping_add(1);
        let span = self.current_span;
        let hir_tag = match tag {
            Some(t) => self.declare_hoisted_tag(cx, t, stratum_hir::TagKind::Enum)?,
            None => self.alloc_anon_tag(cx)?,
        };
        let mut emitted = Vec::new();
        // Always mangle hoisted inline enumerators (including inside function/prototype parameter
        // lists) because HIR semantic resolution evaluates `func_param_hoisted` /
        // `func_type_param_hoisted` before the parameter's type and earlier expressions; mangling
        // prevents premature shadowing of outer values/typedefs while `declare_hoisted_enumerator`
        // and `declare_in_place_value` share `value_scopes` to keep same-scope redeclaration
        // diagnostics intact.
        let enum_id =
            self.emit_enum_with_hir_tag(cx, Some(hir_tag), enumerators, span, true, &mut emitted)?;
        if let Some(t) = tag
            && let Some(tag_id) = self.mark_tag_complete(t, stratum_hir::TagKind::Enum)
        {
            self.diagnose_hoisted_completion(tag_id);
        }
        self.push_hoisted(emitted);
        Ok((hir_tag, enum_id))
    }

    const fn hir_int_rank(rank: IntegerRank) -> stratum_hir::IntRank {
        match rank {
            IntegerRank::Char => stratum_hir::IntRank::Char,
            IntegerRank::Short => stratum_hir::IntRank::Short,
            IntegerRank::Int => stratum_hir::IntRank::Int,
            IntegerRank::Long => stratum_hir::IntRank::Long,
            IntegerRank::LongLong => stratum_hir::IntRank::LongLong,
        }
    }

    /// Lowers the whole translation unit, returning the module node id and diagnostics.
    pub(crate) fn run(
        mut self,
        cx: &mut HirContext,
    ) -> crate::error::Result<(HirNodeId, Vec<Diagnostic>)> {
        cx.set_size_type_rank(Self::hir_int_rank(self.data_model.size_rank()));
        cx.set_int_width(self.data_model.int_width);
        cx.set_pointer_width(self.data_model.ptr_width);
        cx.set_plain_char_signed(self.data_model.plain_char_signed);
        cx.set_utf8_string_unsigned(self.data_model.utf8_string_unsigned);
        let (wchar_signed, wchar_width, wchar_rank) = self.data_model.wchar_spec();
        cx.set_wchar_type(wchar_signed, wchar_width, Self::hir_int_rank(wchar_rank));
        let root = self.lower_module(cx)?;
        Ok((root, self.diagnostics))
    }

    pub(crate) fn error(&mut self, span: Span, message: &str) {
        self.diagnostics
            .push(Diagnostic::error(message.to_string()).with_label(Label::new(span, "here")));
    }

    pub(crate) fn generic_expr_type(&self, id: CNodeId) -> Option<CGenericType> {
        self.expr_type_inner(id, ExprTypeMode::GenericSelection)
    }

    pub(crate) fn expr_type_for_incomplete_check(&self, id: CNodeId) -> Option<CGenericType> {
        self.expr_type_inner(id, ExprTypeMode::IncompleteCheck)
    }

    pub(crate) fn expr_type_unadjusted_for_incomplete_check(
        &self,
        id: CNodeId,
    ) -> Option<CGenericType> {
        self.expr_type_unadjusted_inner(id, ExprTypeMode::IncompleteCheck)
    }

    fn expr_type_inner(&self, id: CNodeId, mode: ExprTypeMode) -> Option<CGenericType> {
        match self.ast.node(id) {
            CNode::Binary { op, lhs, rhs } => self.generic_binary_type_inner(*op, *lhs, *rhs, mode),
            CNode::Unary { op, operand } => match op {
                stratum_c_ast::UnaryOp::AddressOf => self
                    .expr_type_unadjusted_inner(*operand, mode)
                    .map(|ty| CGenericType::Pointer(Box::new(ty))),
                stratum_c_ast::UnaryOp::Deref => match self.expr_type_inner(*operand, mode)? {
                    CGenericType::Pointer(inner) => Some(self.adjust_generic_type(*inner)),
                    _ => None,
                },
                stratum_c_ast::UnaryOp::Not => Some(CGenericType::SignedInteger(IntegerRank::Int)),
                stratum_c_ast::UnaryOp::Plus
                | stratum_c_ast::UnaryOp::Neg
                | stratum_c_ast::UnaryOp::BitNot => {
                    let ty = self.expr_type_inner(*operand, mode)?;
                    if Self::is_integer_type(&ty) {
                        self.integer_promote(&ty)
                    } else {
                        Some(ty)
                    }
                }
                _ => self.expr_type_inner(*operand, mode),
            },
            CNode::Conditional {
                then_expr,
                else_expr,
                ..
            } => self.conditional_expr_type(*then_expr, *else_expr, mode),
            CNode::Comma { rhs, .. } => self.expr_type_inner(*rhs, mode),
            _ => self
                .expr_type_unadjusted_inner(id, mode)
                .map(|ty| self.adjust_generic_type(ty)),
        }
    }

    fn conditional_expr_type(
        &self,
        then_expr: CNodeId,
        else_expr: CNodeId,
        mode: ExprTypeMode,
    ) -> Option<CGenericType> {
        let then_raw = self.expr_type_inner(then_expr, mode);
        let else_raw = self.expr_type_inner(else_expr, mode);
        let (then_ty, else_ty) = match (then_raw, else_raw) {
            (Some(t), Some(e)) => (
                self.canonical_generic_type(&t, 0),
                self.canonical_generic_type(&e, 0),
            ),
            (Some(t), None) if mode == ExprTypeMode::IncompleteCheck => {
                return Some(self.canonical_generic_type(&t, 0));
            }
            (None, Some(e)) if mode == ExprTypeMode::IncompleteCheck => {
                return Some(self.canonical_generic_type(&e, 0));
            }
            _ => return None,
        };
        if then_ty == CGenericType::Nullptr || else_ty == CGenericType::Nullptr {
            if then_ty == CGenericType::Nullptr && else_ty == CGenericType::Nullptr {
                return Some(CGenericType::Nullptr);
            }
            let (other_expr, other_ty) = if then_ty == CGenericType::Nullptr {
                (else_expr, else_ty)
            } else {
                (then_expr, then_ty)
            };
            return if matches!(
                Self::unqualified_generic_type(&other_ty),
                CGenericType::Pointer(_)
            ) {
                Some(other_ty)
            } else if self.is_zero_int_const_literal(other_expr) {
                Some(CGenericType::Nullptr)
            } else {
                None
            };
        }
        if mode == ExprTypeMode::IncompleteCheck {
            if matches!(
                Self::unqualified_generic_type(&then_ty),
                CGenericType::Pointer(_)
            ) && self.is_zero_int_const_literal(else_expr)
            {
                return Some(then_ty);
            }
            if matches!(
                Self::unqualified_generic_type(&else_ty),
                CGenericType::Pointer(_)
            ) && self.is_zero_int_const_literal(then_expr)
            {
                return Some(else_ty);
            }
        }
        if Self::is_arithmetic_type(&then_ty) && Self::is_arithmetic_type(&else_ty) {
            self.usual_arithmetic_type(&then_ty, &else_ty)
        } else if self.generic_types_compatible(&then_ty, &else_ty) {
            Some(self.composite_generic_type(&then_ty, &else_ty))
        } else {
            None
        }
    }

    fn expr_type_unadjusted_inner(&self, id: CNodeId, mode: ExprTypeMode) -> Option<CGenericType> {
        match self.ast.node(id) {
            CNode::Ident(sym) => self.lookup_type(*sym),
            CNode::IntLiteral(sym) => self.integer_literal_type(*sym),
            CNode::CharLiteral { encoding, .. } => Some(match encoding {
                stratum_c_ast::CharEncoding::Narrow => {
                    CGenericType::SignedInteger(IntegerRank::Int)
                }
                stratum_c_ast::CharEncoding::Utf8 => {
                    CGenericType::UnsignedInteger(IntegerRank::Char)
                }
                stratum_c_ast::CharEncoding::Utf16 => {
                    CGenericType::UnsignedInteger(IntegerRank::Short)
                }
                stratum_c_ast::CharEncoding::Utf32 => {
                    CGenericType::UnsignedInteger(self.data_model.char32_rank())
                }
                stratum_c_ast::CharEncoding::Wide => {
                    let (signed, _, rank) = self.data_model.wchar_spec();
                    if signed {
                        CGenericType::SignedInteger(rank)
                    } else {
                        CGenericType::UnsignedInteger(rank)
                    }
                }
            }),
            CNode::BoolLiteral(_) => Some(CGenericType::Bool),
            CNode::FloatLiteral(sym) => self.float_literal_type(*sym),
            CNode::StringLiteral(_) => {
                let elem = match self.ast.string_literal_encoding(id) {
                    stratum_c_ast::StringEncoding::Narrow => CGenericType::PlainChar,
                    stratum_c_ast::StringEncoding::Utf8 => {
                        if self.data_model.utf8_string_unsigned {
                            CGenericType::UnsignedInteger(IntegerRank::Char)
                        } else {
                            CGenericType::PlainChar
                        }
                    }
                    stratum_c_ast::StringEncoding::Wide => {
                        let (signed, _, rank) = self.data_model.wchar_spec();
                        if signed {
                            CGenericType::SignedInteger(rank)
                        } else {
                            CGenericType::UnsignedInteger(rank)
                        }
                    }
                    stratum_c_ast::StringEncoding::Utf16 => {
                        CGenericType::UnsignedInteger(IntegerRank::Short)
                    }
                    stratum_c_ast::StringEncoding::Utf32 => {
                        CGenericType::UnsignedInteger(self.data_model.char32_rank())
                    }
                };
                Some(CGenericType::Array {
                    element: Box::new(elem),
                    length: None,
                })
            }
            CNode::Nullptr => Some(CGenericType::Nullptr),
            CNode::Cast { type_name, .. } => {
                Some(self.generic_type_from_decl(
                    &type_name.specifiers,
                    &type_name.declarator.derivations,
                ))
            }
            CNode::SizeofExpr(_)
            | CNode::SizeofType(_)
            | CNode::AlignofExpr(_)
            | CNode::AlignofType(_) => {
                Some(CGenericType::UnsignedInteger(self.data_model.size_rank()))
            }
            CNode::Unary {
                op: stratum_c_ast::UnaryOp::Deref,
                operand,
            } => match self.expr_type_inner(*operand, mode)? {
                CGenericType::Pointer(inner) => Some(*inner),
                _ => None,
            },
            CNode::Binary { .. }
            | CNode::Unary { .. }
            | CNode::Conditional { .. }
            | CNode::Comma { .. } => self.expr_type_inner(id, mode),
            _ if mode == ExprTypeMode::IncompleteCheck => self.incomplete_check_extra_expr_type(id),
            _ => None,
        }
    }

    fn incomplete_check_extra_expr_type(&self, id: CNodeId) -> Option<CGenericType> {
        let mode = ExprTypeMode::IncompleteCheck;
        match self.ast.node(id) {
            CNode::CompoundLiteral { type_name, .. } => {
                Some(self.generic_type_from_decl(
                    &type_name.specifiers,
                    &type_name.declarator.derivations,
                ))
            }
            CNode::Postfix { operand, .. } => self.expr_type_inner(*operand, mode),
            CNode::Assign { target, .. } => self.expr_type_inner(*target, mode),
            CNode::Index { base, index } => {
                if let Some(CGenericType::Pointer(inner)) = self.expr_type_inner(*base, mode) {
                    return Some(*inner);
                }
                if let Some(CGenericType::Pointer(inner)) = self.expr_type_inner(*index, mode) {
                    return Some(*inner);
                }
                None
            }
            CNode::Member { base, field, arrow } => {
                let base_ty = if *arrow {
                    let adjusted = self.expr_type_inner(*base, mode)?;
                    let canon = self.canonical_generic_type(&adjusted, 0);
                    match Self::unqualified_generic_type(&canon) {
                        CGenericType::Pointer(inner) => inner.as_ref().clone(),
                        _ => return None,
                    }
                } else {
                    self.expr_type_unadjusted_inner(*base, mode)?
                };
                let canon = self.canonical_generic_type(&base_ty, 0);
                let CGenericType::Tag {
                    tag_id: Some(tid), ..
                } = Self::unqualified_generic_type(&canon)
                else {
                    return None;
                };
                self.lookup_tag_field_type(*tid, *field, 0)
            }
            CNode::Call { callee, .. } => {
                let callee_ty = self.expr_type_inner(*callee, mode)?;
                let canon = self.canonical_generic_type(&callee_ty, 0);
                let CGenericType::Pointer(inner) = Self::unqualified_generic_type(&canon) else {
                    return None;
                };
                match Self::unqualified_generic_type(inner) {
                    CGenericType::Function { ret, .. } => Some((**ret).clone()),
                    _ => None,
                }
            }
            CNode::GenericSelection {
                controlling,
                associations,
            } => {
                let (selected, _, _) =
                    self.resolve_generic_association_index(*controlling, associations);
                let assoc = associations.get(selected?)?;
                self.expr_type_unadjusted_inner(assoc.expr, mode)
            }
            _ => None,
        }
    }

    fn is_zero_int_const_literal(&self, id: CNodeId) -> bool {
        match self.ast.node(id) {
            CNode::IntLiteral(sym) => self
                .ast
                .resolve(*sym)
                .ok()
                .and_then(stratum_c_ast::parse_integer)
                .is_some_and(|(v, _)| v == 0),
            CNode::BoolLiteral(b) => !*b,
            CNode::CharLiteral { value, .. } => self
                .ast
                .resolve(*value)
                .ok()
                .and_then(stratum_c_ast::decode_char_literal)
                .is_some_and(|v| v == 0),
            _ => false,
        }
    }

    pub(crate) fn generic_type_from_decl(
        &self,
        specifiers: &DeclSpecifiers,
        derivations: &[Derivation],
    ) -> CGenericType {
        let base = Self::generic_base_type(Some(self), specifiers);
        self.generic_type_from_base(base, derivations)
    }

    fn generic_type_from_base(
        &self,
        mut ty: CGenericType,
        derivations: &[Derivation],
    ) -> CGenericType {
        for derivation in derivations.iter().rev() {
            ty = Self::apply_generic_derivation(Some(self), ty, derivation);
        }
        self.canonical_generic_type(&ty, 0)
    }

    #[cfg(test)]
    pub(crate) fn generic_type_from_declaration(
        specifiers: &DeclSpecifiers,
        derivations: &[Derivation],
    ) -> CGenericType {
        Self::generic_type_from_declaration_inner(None, specifiers, derivations)
    }

    fn generic_type_from_declaration_inner(
        lowering: Option<&Self>,
        specifiers: &DeclSpecifiers,
        derivations: &[Derivation],
    ) -> CGenericType {
        let mut ty = Self::generic_base_type(lowering, specifiers);
        for derivation in derivations.iter().rev() {
            ty = Self::apply_generic_derivation(lowering, ty, derivation);
        }
        ty
    }

    fn apply_generic_derivation(
        lowering: Option<&Self>,
        inner: CGenericType,
        derivation: &Derivation,
    ) -> CGenericType {
        match derivation {
            Derivation::Pointer { qualifiers } => Self::wrap_generic_qualifiers(
                CGenericType::Pointer(Box::new(inner)),
                generic_qualifiers(qualifiers),
            ),
            Derivation::Array { size } => {
                let length = match (size, lowering) {
                    (None, _) | (Some(_), None) => None,
                    (Some(expr), Some(lowering)) => {
                        crate::lit::const_array_len_opt(lowering.ast, *expr)
                    }
                };
                CGenericType::Array {
                    element: Box::new(inner),
                    length,
                }
            }
            Derivation::Function {
                params,
                variadic,
                has_prototype,
            } => CGenericType::Function {
                params: params
                    .iter()
                    .map(|param| {
                        Self::generic_type_from_declaration_inner(
                            lowering,
                            &param.specifiers,
                            &param.declarator.derivations,
                        )
                    })
                    .collect(),
                ret: Box::new(inner),
                variadic: *variadic,
                has_prototype: *has_prototype,
            },
        }
    }

    fn wrap_generic_qualifiers(ty: CGenericType, extra: Qualifiers) -> CGenericType {
        if extra.is_empty() {
            return ty;
        }
        match ty {
            CGenericType::Array { element, length } => CGenericType::Array {
                element: Box::new(Self::wrap_generic_qualifiers(*element, extra)),
                length,
            },
            CGenericType::Qualified { inner, qualifiers } => CGenericType::Qualified {
                inner,
                qualifiers: merge_generic_qualifiers(qualifiers, extra),
            },
            other => CGenericType::Qualified {
                inner: Box::new(other),
                qualifiers: extra,
            },
        }
    }

    fn unqualified_generic_type(mut ty: &CGenericType) -> &CGenericType {
        while let CGenericType::Qualified { inner, .. } = ty {
            ty = inner;
        }
        ty
    }

    fn adjust_generic_type(&self, ty: CGenericType) -> CGenericType {
        let mut outer_quals = Qualifiers::default();
        let mut current = ty;
        let mut depth = 0_usize;
        loop {
            match current {
                CGenericType::Qualified { inner, qualifiers } => {
                    outer_quals = merge_generic_qualifiers(outer_quals, qualifiers);
                    current = *inner;
                }
                CGenericType::Named(sym) if depth < 32 => {
                    let Some(aliased) = self.lookup_alias(sym) else {
                        break;
                    };
                    depth += 1;
                    current = aliased;
                }
                _ => break,
            }
        }
        match current {
            CGenericType::Array { element, .. } => CGenericType::Pointer(Box::new(
                Self::wrap_generic_qualifiers(*element, outer_quals),
            )),
            CGenericType::Function {
                params,
                ret,
                variadic,
                has_prototype,
            } => CGenericType::Pointer(Box::new(CGenericType::Function {
                params,
                ret,
                variadic,
                has_prototype,
            })),
            other => other,
        }
    }

    fn adjust_param_generic_type(&self, ty: CGenericType) -> CGenericType {
        let mut outer_quals = Qualifiers::default();
        let mut current = ty.clone();
        let mut depth = 0_usize;
        loop {
            match current {
                CGenericType::Qualified { inner, qualifiers } => {
                    outer_quals = merge_generic_qualifiers(outer_quals, qualifiers);
                    current = *inner;
                }
                CGenericType::Named(sym) if depth < 32 => {
                    let Some(aliased) = self.lookup_alias(sym) else {
                        break;
                    };
                    depth += 1;
                    current = aliased;
                }
                _ => break,
            }
        }
        match current {
            CGenericType::Array { element, .. } => CGenericType::Pointer(Box::new(
                Self::wrap_generic_qualifiers(*element, outer_quals),
            )),
            CGenericType::Function {
                params,
                ret,
                variadic,
                has_prototype,
            } => CGenericType::Pointer(Box::new(CGenericType::Function {
                params,
                ret,
                variadic,
                has_prototype,
            })),
            _ => ty,
        }
    }

    pub(crate) fn generic_types_compatible(&self, lhs: &CGenericType, rhs: &CGenericType) -> bool {
        self.canonical_generic_type(lhs, 0) == self.canonical_generic_type(rhs, 0)
    }

    pub(crate) fn generic_type_is_uncertain(&self, ty: &CGenericType) -> bool {
        fn is_uncertain(ty: &CGenericType) -> bool {
            match ty {
                CGenericType::Other
                | CGenericType::Named(_)
                | CGenericType::Tag { .. }
                | CGenericType::Array { length: None, .. }
                | CGenericType::Function {
                    has_prototype: false,
                    ..
                } => true,
                CGenericType::Pointer(inner)
                | CGenericType::Array { element: inner, .. }
                | CGenericType::Qualified { inner, .. } => is_uncertain(inner),
                CGenericType::Function {
                    params,
                    ret,
                    has_prototype: true,
                    ..
                } => is_uncertain(ret) || params.iter().any(is_uncertain),
                _ => false,
            }
        }
        is_uncertain(&self.canonical_generic_type(ty, 0))
    }

    fn composite_generic_type(&self, lhs: &CGenericType, rhs: &CGenericType) -> CGenericType {
        let lhs = self.canonical_generic_type(lhs, 0);
        let rhs = self.canonical_generic_type(rhs, 0);
        if lhs == rhs { lhs } else { CGenericType::Other }
    }

    fn canonical_generic_type(&self, ty: &CGenericType, depth: usize) -> CGenericType {
        if depth > 32 {
            return CGenericType::Other;
        }
        match ty {
            CGenericType::Pointer(inner) => {
                CGenericType::Pointer(Box::new(self.canonical_generic_type(inner, depth + 1)))
            }
            CGenericType::Array { element, length } => CGenericType::Array {
                element: Box::new(self.canonical_generic_type(element, depth + 1)),
                length: *length,
            },
            CGenericType::Qualified { inner, qualifiers } => Self::wrap_generic_qualifiers(
                self.canonical_generic_type(inner, depth + 1),
                *qualifiers,
            ),
            CGenericType::Function {
                params,
                ret,
                variadic,
                has_prototype,
            } => {
                let is_single_unqualified_void = *has_prototype
                    && !variadic
                    && params.len() == 1
                    && params.first().is_some_and(|p| {
                        self.canonical_generic_type(p, depth + 1) == CGenericType::Void
                    });
                let canon_params = if is_single_unqualified_void {
                    Vec::new()
                } else {
                    params
                        .iter()
                        .map(|param| {
                            let adjusted = self.adjust_generic_type(param.clone());
                            self.canonical_generic_type(&adjusted, depth + 1)
                        })
                        .collect()
                };
                CGenericType::Function {
                    params: canon_params,
                    ret: Box::new(self.canonical_generic_type(ret, depth + 1)),
                    variadic: *variadic,
                    has_prototype: *has_prototype,
                }
            }
            CGenericType::Named(sym) => self.lookup_alias(*sym).map_or_else(
                || ty.clone(),
                |aliased| self.canonical_generic_type(&aliased, depth + 1),
            ),
            other => other.clone(),
        }
    }

    fn generic_binary_type_inner(
        &self,
        op: stratum_c_ast::BinaryOp,
        lhs: CNodeId,
        rhs: CNodeId,
        mode: ExprTypeMode,
    ) -> Option<CGenericType> {
        use stratum_c_ast::BinaryOp;
        let lhs_opt = self.expr_type_inner(lhs, mode);
        let rhs_opt = self.expr_type_inner(rhs, mode);
        if mode == ExprTypeMode::IncompleteCheck {
            let is_ptr = |opt: &Option<CGenericType>| {
                opt.as_ref().is_some_and(|ty| {
                    matches!(Self::unqualified_generic_type(ty), CGenericType::Pointer(_))
                })
            };
            match op {
                BinaryOp::Add => {
                    if is_ptr(&lhs_opt) {
                        return lhs_opt;
                    }
                    if is_ptr(&rhs_opt) {
                        return rhs_opt;
                    }
                }
                BinaryOp::Sub if is_ptr(&lhs_opt) && !is_ptr(&rhs_opt) => {
                    return lhs_opt;
                }
                _ => {}
            }
        }
        let lhs_ty = lhs_opt?;
        let rhs_ty = rhs_opt?;
        match op {
            BinaryOp::Lt
            | BinaryOp::Gt
            | BinaryOp::Le
            | BinaryOp::Ge
            | BinaryOp::Eq
            | BinaryOp::Ne
            | BinaryOp::LogicalAnd
            | BinaryOp::LogicalOr => Some(CGenericType::SignedInteger(IntegerRank::Int)),
            BinaryOp::Add => match (&lhs_ty, &rhs_ty) {
                (CGenericType::Pointer(_), ty) if Self::is_integer_type(ty) => Some(lhs_ty),
                (ty, CGenericType::Pointer(_)) if Self::is_integer_type(ty) => Some(rhs_ty),
                _ => self.usual_arithmetic_type(&lhs_ty, &rhs_ty),
            },
            BinaryOp::Sub => match (&lhs_ty, &rhs_ty) {
                (CGenericType::Pointer(_), ty) if Self::is_integer_type(ty) => Some(lhs_ty),
                (CGenericType::Pointer(_), CGenericType::Pointer(_)) => {
                    Some(CGenericType::SignedInteger(self.data_model.size_rank()))
                }
                _ => self.usual_arithmetic_type(&lhs_ty, &rhs_ty),
            },
            BinaryOp::Shl | BinaryOp::Shr => self.integer_promote(&lhs_ty),
            BinaryOp::BitAnd | BinaryOp::BitXor | BinaryOp::BitOr | BinaryOp::Rem => {
                self.usual_integer_type(&lhs_ty, &rhs_ty)
            }
            BinaryOp::Mul | BinaryOp::Div => self.usual_arithmetic_type(&lhs_ty, &rhs_ty),
        }
    }

    fn usual_arithmetic_type(
        &self,
        lhs: &CGenericType,
        rhs: &CGenericType,
    ) -> Option<CGenericType> {
        let lhs = Self::unqualified_generic_type(lhs);
        let rhs = Self::unqualified_generic_type(rhs);
        match (lhs, rhs) {
            (CGenericType::Float(lhs), CGenericType::Float(rhs)) => {
                Self::max_float_rank(*lhs, *rhs).map(CGenericType::Float)
            }
            (CGenericType::Float(rank), ty) | (ty, CGenericType::Float(rank))
                if Self::is_integer_type(ty) =>
            {
                Some(CGenericType::Float(*rank))
            }
            (lhs, rhs) => self.usual_integer_type(lhs, rhs),
        }
    }

    fn usual_integer_type(&self, lhs: &CGenericType, rhs: &CGenericType) -> Option<CGenericType> {
        let (lhs_signed, lhs_rank) = self.integer_promote_rank(lhs)?;
        let (rhs_signed, rhs_rank) = self.integer_promote_rank(rhs)?;
        if lhs_signed == rhs_signed {
            let rank = Self::max_integer_rank(lhs_rank, rhs_rank);
            return Some(if lhs_signed {
                CGenericType::SignedInteger(rank)
            } else {
                CGenericType::UnsignedInteger(rank)
            });
        }
        let (s_rank, u_rank) = if lhs_signed {
            (lhs_rank, rhs_rank)
        } else {
            (rhs_rank, lhs_rank)
        };
        if Self::integer_rank_ord(u_rank) >= Self::integer_rank_ord(s_rank) {
            Some(CGenericType::UnsignedInteger(u_rank))
        } else if self.rank_width(s_rank).bits() > self.rank_width(u_rank).bits() {
            Some(CGenericType::SignedInteger(s_rank))
        } else {
            Some(CGenericType::UnsignedInteger(s_rank))
        }
    }

    fn integer_promote(&self, ty: &CGenericType) -> Option<CGenericType> {
        let (signed, rank) = self.integer_promote_rank(ty)?;
        if signed {
            Some(CGenericType::SignedInteger(rank))
        } else {
            Some(CGenericType::UnsignedInteger(rank))
        }
    }

    fn integer_promote_rank(&self, ty: &CGenericType) -> Option<(bool, IntegerRank)> {
        match Self::unqualified_generic_type(ty) {
            CGenericType::Bool
            | CGenericType::PlainChar
            | CGenericType::SignedInteger(IntegerRank::Char | IntegerRank::Short)
            | CGenericType::UnsignedInteger(IntegerRank::Char) => Some((true, IntegerRank::Int)),
            CGenericType::UnsignedInteger(IntegerRank::Short) => Some((
                self.data_model.short_width.bits() < self.data_model.int_width.bits(),
                IntegerRank::Int,
            )),
            CGenericType::SignedInteger(rank) => Some((true, *rank)),
            CGenericType::UnsignedInteger(rank) => Some((false, *rank)),
            _ => None,
        }
    }

    const fn rank_width(&self, rank: IntegerRank) -> IntWidth {
        match rank {
            IntegerRank::Char => IntWidth::W8,
            IntegerRank::Short => self.data_model.short_width,
            IntegerRank::Int => self.data_model.int_width,
            IntegerRank::Long => self.data_model.long_width,
            IntegerRank::LongLong => self.data_model.long_long_width,
        }
    }

    const fn integer_rank_ord(rank: IntegerRank) -> u8 {
        match rank {
            IntegerRank::Char => 0,
            IntegerRank::Short => 1,
            IntegerRank::Int => 2,
            IntegerRank::Long => 3,
            IntegerRank::LongLong => 4,
        }
    }

    fn is_arithmetic_type(ty: &CGenericType) -> bool {
        matches!(Self::unqualified_generic_type(ty), CGenericType::Float(_))
            || Self::is_integer_type(ty)
    }

    fn is_integer_type(ty: &CGenericType) -> bool {
        matches!(
            Self::unqualified_generic_type(ty),
            CGenericType::Bool
                | CGenericType::PlainChar
                | CGenericType::SignedInteger(_)
                | CGenericType::UnsignedInteger(_)
                | CGenericType::Tag {
                    kind: CGenericTag::Enum,
                    ..
                }
        )
    }

    fn max_integer_rank(lhs: IntegerRank, rhs: IntegerRank) -> IntegerRank {
        use IntegerRank::{Char, Int, Long, LongLong, Short};
        match (lhs, rhs) {
            (LongLong, _) | (_, LongLong) => LongLong,
            (Long, _) | (_, Long) => Long,
            (Int, _) | (_, Int) => Int,
            (Short, _) | (_, Short) => Short,
            (Char, Char) => Char,
        }
    }

    const fn is_decimal_float_rank(rank: FloatRank) -> bool {
        matches!(
            rank,
            FloatRank::Decimal32 | FloatRank::Decimal64 | FloatRank::Decimal128
        )
    }

    fn max_float_rank(lhs: FloatRank, rhs: FloatRank) -> Option<FloatRank> {
        use FloatRank::{Decimal32, Decimal64, Decimal128, Double, Float, LongDouble};
        if Self::is_decimal_float_rank(lhs) != Self::is_decimal_float_rank(rhs) {
            return None;
        }
        Some(match (lhs, rhs) {
            (Decimal128, _) | (_, Decimal128) => Decimal128,
            (Decimal64, _) | (_, Decimal64) => Decimal64,
            (Decimal32, _) | (_, Decimal32) => Decimal32,
            (LongDouble, _) | (_, LongDouble) => LongDouble,
            (Double, _) | (_, Double) => Double,
            (Float, Float) => Float,
        })
    }

    fn generic_base_type(lowering: Option<&Self>, specifiers: &DeclSpecifiers) -> CGenericType {
        let mut outer_quals = generic_qualifiers(&specifiers.qualifiers);
        let specs = &specifiers.type_specifiers;
        for spec in specs {
            if let TypeSpecifier::Atomic(type_name) = spec {
                outer_quals.is_atomic = true;
                let inner = Self::generic_type_from_declaration_inner(
                    lowering,
                    &type_name.specifiers,
                    &type_name.declarator.derivations,
                );
                return Self::wrap_generic_qualifiers(inner, outer_quals);
            }
        }
        let base = if specs.iter().any(|spec| {
            matches!(
                spec,
                TypeSpecifier::Complex
                    | TypeSpecifier::Imaginary
                    | TypeSpecifier::BitInt(_)
                    | TypeSpecifier::Typeof { .. }
            )
        }) {
            CGenericType::Other
        } else if specs.contains(&TypeSpecifier::Void) {
            CGenericType::Void
        } else if specs.contains(&TypeSpecifier::Bool) {
            CGenericType::Bool
        } else if specs.contains(&TypeSpecifier::Decimal128) {
            CGenericType::Float(FloatRank::Decimal128)
        } else if specs.contains(&TypeSpecifier::Decimal64) {
            CGenericType::Float(FloatRank::Decimal64)
        } else if specs.contains(&TypeSpecifier::Decimal32) {
            CGenericType::Float(FloatRank::Decimal32)
        } else if specs.contains(&TypeSpecifier::Double) {
            CGenericType::Float(if specs.contains(&TypeSpecifier::Long) {
                FloatRank::LongDouble
            } else {
                FloatRank::Double
            })
        } else if specs.contains(&TypeSpecifier::Float) {
            CGenericType::Float(FloatRank::Float)
        } else if specs.contains(&TypeSpecifier::Char) {
            if specs.contains(&TypeSpecifier::Signed) {
                CGenericType::SignedInteger(IntegerRank::Char)
            } else if specs.contains(&TypeSpecifier::Unsigned) {
                CGenericType::UnsignedInteger(IntegerRank::Char)
            } else {
                CGenericType::PlainChar
            }
        } else if let Some(named) = specs.iter().find_map(|spec| match spec {
            TypeSpecifier::TypedefName(sym) => Some(*sym),
            _ => None,
        }) {
            CGenericType::Named(named)
        } else if let Some(tag) = Self::generic_tag_type(lowering, specs) {
            tag
        } else {
            let rank = integer_rank(specs);
            if specs.contains(&TypeSpecifier::Unsigned) {
                CGenericType::UnsignedInteger(rank)
            } else {
                CGenericType::SignedInteger(rank)
            }
        };
        Self::wrap_generic_qualifiers(base, outer_quals)
    }

    fn generic_tag_type(lowering: Option<&Self>, specs: &[TypeSpecifier]) -> Option<CGenericType> {
        specs.iter().find_map(|spec| match spec {
            TypeSpecifier::Struct { tag, fields } => Some(CGenericType::Tag {
                kind: CGenericTag::Struct,
                name: *tag,
                tag_id: Self::resolve_generic_tag_id(
                    lowering,
                    stratum_hir::TagKind::Struct,
                    *tag,
                    fields.is_some(),
                ),
            }),
            TypeSpecifier::Union { tag, fields } => Some(CGenericType::Tag {
                kind: CGenericTag::Union,
                name: *tag,
                tag_id: Self::resolve_generic_tag_id(
                    lowering,
                    stratum_hir::TagKind::Union,
                    *tag,
                    fields.is_some(),
                ),
            }),
            TypeSpecifier::Enum { tag, .. } => Some(CGenericType::Tag {
                kind: CGenericTag::Enum,
                name: *tag,
                tag_id: Self::resolve_generic_tag_id(
                    lowering,
                    stratum_hir::TagKind::Enum,
                    *tag,
                    false,
                ),
            }),
            _ => None,
        })
    }

    fn resolve_generic_tag_id(
        lowering: Option<&Self>,
        kind: stratum_hir::TagKind,
        tag: Option<CSymbol>,
        has_body: bool,
    ) -> Option<u32> {
        let lowering = lowering?;
        match tag {
            Some(sym) => lowering
                .lookup_tag_entry(sym)
                .filter(|entry| entry.kind == kind)
                .map(|entry| entry.tag_id),
            None if has_body => lowering
                .last_anon_tag_id
                .filter(|&(k, _)| k == kind)
                .map(|(_, id)| id),
            None => None,
        }
    }

    pub(crate) fn push_scope(&mut self) {
        self.scopes.push(Vec::new());
        self.type_aliases.push(Vec::new());
        self.func_typedefs.push(Vec::new());
        self.tag_scopes.push(Vec::new());
        self.value_scopes.push(Vec::new());
    }

    pub(crate) fn pop_scope(&mut self) {
        let _ = self.scopes.pop();
        let _ = self.type_aliases.pop();
        let _ = self.func_typedefs.pop();
        let _ = self.tag_scopes.pop();
        let _ = self.value_scopes.pop();
    }

    fn pop_scope_saved(&mut self) -> SavedScope {
        SavedScope {
            scopes: self.scopes.pop(),
            type_aliases: self.type_aliases.pop(),
            func_typedefs: self.func_typedefs.pop(),
            tag_scopes: self.tag_scopes.pop(),
            value_scopes: self.value_scopes.pop(),
        }
    }

    fn restore_scope(&mut self, saved: SavedScope) {
        self.scopes.push(saved.scopes);
        self.type_aliases.push(saved.type_aliases);
        self.func_typedefs.push(saved.func_typedefs);
        self.tag_scopes.push(saved.tag_scopes);
        self.value_scopes.push(saved.value_scopes);
    }

    fn alloc_scoped_tag(
        &mut self,
        cx: &mut HirContext,
        orig: CSymbol,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        let orig_name = self.ast.resolve(orig)?;
        loop {
            let idx = self.scoped_tag_counter;
            self.scoped_tag_counter = idx.wrapping_add(1);
            let name = format!("__c_tag_{idx}_{orig_name}");
            if self.ast.interner().get(&name).is_none() && cx.interner().get(&name).is_none() {
                return Ok(cx.intern(&name)?);
            }
        }
    }

    fn lookup_tag_entry(&self, tag: CSymbol) -> Option<TagScopeEntry> {
        self.tag_scopes
            .iter_rev()
            .find_map(|scope| scope.iter().rev().find(|(sym, _)| *sym == tag))
            .map(|(_, entry)| *entry)
    }

    fn lookup_tag_entry_by_hir_tag(
        &self,
        hir_tag: stratum_arena::Symbol,
        kind: stratum_hir::TagKind,
    ) -> Option<TagScopeEntry> {
        self.tag_scopes
            .iter_rev()
            .find_map(|scope| {
                scope
                    .iter()
                    .rev()
                    .find(|(_, entry)| entry.hir_tag == hir_tag && entry.kind == kind)
            })
            .map(|(_, entry)| *entry)
    }

    fn lookup_tag(&self, tag: CSymbol) -> Option<stratum_arena::Symbol> {
        self.lookup_tag_entry(tag).map(|entry| entry.hir_tag)
    }

    fn lookup_tag_current_scope_entry(&self, tag: CSymbol) -> Option<TagScopeEntry> {
        self.tag_scopes
            .current()
            .iter()
            .rev()
            .find(|(sym, _)| *sym == tag)
            .map(|(_, entry)| *entry)
    }

    fn lookup_tag_current_scope(&self, tag: CSymbol) -> Option<stratum_arena::Symbol> {
        self.lookup_tag_current_scope_entry(tag)
            .map(|entry| entry.hir_tag)
    }

    fn lookup_tag_outer_scope_entry(&self, tag: CSymbol) -> Option<TagScopeEntry> {
        self.tag_scopes
            .outer_iter_rev()
            .find_map(|scope| scope.iter().rev().find(|(sym, _)| *sym == tag))
            .map(|(_, entry)| *entry)
    }

    fn lookup_tag_outer_scope(&self, tag: CSymbol) -> Option<stratum_arena::Symbol> {
        self.lookup_tag_outer_scope_entry(tag)
            .map(|entry| entry.hir_tag)
    }

    fn define_tag_in_current_scope(
        &mut self,
        tag: CSymbol,
        hir_tag: stratum_arena::Symbol,
        kind: stratum_hir::TagKind,
    ) {
        self.inline_decl_epoch = self.inline_decl_epoch.wrapping_add(1);
        let tag_id = self.alloc_tag_info(false, Vec::new());
        self.tag_scopes.current_mut().push((
            tag,
            TagScopeEntry {
                tag_id,
                hir_tag,
                kind,
            },
        ));
    }

    fn mark_tag_complete(&mut self, tag: CSymbol, kind: stratum_hir::TagKind) -> Option<u32> {
        let entry = self.lookup_tag_current_scope_entry(tag)?;
        if entry.kind != kind {
            return None;
        }
        self.tags.get_mut(entry.tag_id as usize)?.complete = true;
        Some(entry.tag_id)
    }

    fn validate_declaratorless_enum_tag(&mut self, tag: CSymbol, span: Span) {
        let name = self.ast.resolve(tag).unwrap_or("<unknown>");
        if let Some(entry) = self.lookup_tag_current_scope_entry(tag) {
            if entry.kind != stratum_hir::TagKind::Enum {
                self.error(
                    span,
                    &format!(
                        "tag `{name}` redeclared with different kind (previously `{}`)",
                        entry.kind.spelling()
                    ),
                );
            } else if !self.is_tag_complete(entry.tag_id) {
                self.error(
                    span,
                    &format!("ISO C forbids forward declaration of incomplete `enum {name}`"),
                );
            }
            return;
        }
        if let Some(entry) = self.lookup_tag_outer_scope_entry(tag)
            && entry.kind != stratum_hir::TagKind::Enum
        {
            self.error(
                span,
                &format!(
                    "tag `{name}` refers to a `{}`, not an `enum`",
                    entry.kind.spelling()
                ),
            );
            return;
        }
        self.error(
            span,
            &format!("ISO C forbids forward declaration of `enum {name}`"),
        );
    }

    pub(crate) fn resolve_tag_ref(
        &mut self,
        cx: &mut HirContext,
        tag: CSymbol,
        kind: stratum_hir::TagKind,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        if let Some(hir_tag) = self.lookup_tag(tag) {
            return Ok(hir_tag);
        }
        if self.param_scope_depth > 0 {
            let hir_tag = self.alloc_scoped_tag(cx, tag)?;
            self.define_tag_in_current_scope(tag, hir_tag, kind);
            return Ok(hir_tag);
        }
        let hir_tag = self.lower_symbol(cx, tag)?;
        self.define_tag_in_current_scope(tag, hir_tag, kind);
        Ok(hir_tag)
    }

    fn alloc_scoped_enumerator(
        &mut self,
        cx: &mut HirContext,
        orig: CSymbol,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        let orig_name = self.ast.resolve(orig)?;
        loop {
            let idx = self.scoped_enum_counter;
            self.scoped_enum_counter = idx.wrapping_add(1);
            let name = format!("__c_enum_{idx}_{orig_name}");
            if self.ast.interner().get(&name).is_none() && cx.interner().get(&name).is_none() {
                return Ok(cx.intern(&name)?);
            }
        }
    }

    fn lookup_value_name(&self, name: CSymbol) -> Option<stratum_arena::Symbol> {
        self.value_scopes
            .iter_rev()
            .find_map(|scope| scope.iter().rev().find(|(sym, _)| *sym == name))
            .map(|(_, hir_name)| *hir_name)
    }

    fn lookup_value_name_current_scope(&self, name: CSymbol) -> Option<stratum_arena::Symbol> {
        self.value_scopes
            .current()
            .iter()
            .rev()
            .find(|(sym, _)| *sym == name)
            .map(|(_, hir_name)| *hir_name)
    }

    fn define_value_name_in_current_scope(
        &mut self,
        name: CSymbol,
        hir_name: stratum_arena::Symbol,
    ) {
        self.inline_decl_epoch = self.inline_decl_epoch.wrapping_add(1);
        self.value_scopes.current_mut().push((name, hir_name));
    }

    pub(crate) fn resolve_value_ref(
        &self,
        cx: &mut HirContext,
        name: CSymbol,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        if let Some(hir_name) = self.lookup_value_name(name) {
            return Ok(hir_name);
        }
        self.lower_symbol(cx, name)
    }

    pub(crate) fn declare_in_place_value(
        &mut self,
        cx: &mut HirContext,
        name: CSymbol,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        if let Some(existing) = self.lookup_value_name_current_scope(name) {
            return Ok(existing);
        }
        let hir_name = self.lower_symbol(cx, name)?;
        self.value_scopes.current_mut().push((name, hir_name));
        Ok(hir_name)
    }

    fn declare_hoisted_enumerator(
        &mut self,
        cx: &mut HirContext,
        name: CSymbol,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        if let Some(existing) = self.lookup_value_name_current_scope(name) {
            return Ok(existing);
        }
        let hir_name = self.alloc_scoped_enumerator(cx, name)?;
        self.define_value_name_in_current_scope(name, hir_name);
        Ok(hir_name)
    }

    fn declare_in_place_tag(
        &mut self,
        cx: &mut HirContext,
        tag: CSymbol,
        kind: stratum_hir::TagKind,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        if let Some(existing) = self.lookup_tag_current_scope(tag) {
            return Ok(existing);
        }
        let hir_tag = self.lower_symbol(cx, tag)?;
        self.define_tag_in_current_scope(tag, hir_tag, kind);
        Ok(hir_tag)
    }

    fn declare_hoisted_tag(
        &mut self,
        cx: &mut HirContext,
        tag: CSymbol,
        kind: stratum_hir::TagKind,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        if let Some(existing) = self.lookup_tag_current_scope(tag) {
            return Ok(existing);
        }
        let hir_tag = self.alloc_scoped_tag(cx, tag)?;
        self.define_tag_in_current_scope(tag, hir_tag, kind);
        Ok(hir_tag)
    }

    fn define_type(&mut self, name: CSymbol, ty: CGenericType) {
        self.inline_decl_epoch = self.inline_decl_epoch.wrapping_add(1);
        let scope = self.scopes.current_mut();
        if let Some((_, existing)) = scope.iter_mut().find(|(symbol, _)| *symbol == name) {
            *existing = ty;
        } else {
            scope.push((name, ty));
        }
    }

    fn lookup_type(&self, name: CSymbol) -> Option<CGenericType> {
        self.scopes
            .iter_rev()
            .find_map(|scope| scope.iter().rev().find(|(symbol, _)| *symbol == name))
            .map(|(_, ty)| ty.clone())
    }

    fn define_alias(&mut self, name: CSymbol, ty: CGenericType) {
        let scope = self.type_aliases.current_mut();
        if let Some((_, existing)) = scope.iter_mut().find(|(symbol, _)| *symbol == name) {
            *existing = ty;
        } else {
            scope.push((name, ty));
        }
    }

    fn lookup_alias(&self, name: CSymbol) -> Option<CGenericType> {
        self.type_aliases
            .iter_rev()
            .find_map(|scope| scope.iter().rev().find(|(symbol, _)| *symbol == name))
            .map(|(_, ty)| ty.clone())
    }

    fn define_func_typedef(&mut self, name: CSymbol, info: Option<FuncTypedefInfo>) {
        let scope = self.func_typedefs.current_mut();
        if let Some((_, existing)) = scope.iter_mut().find(|(symbol, _)| *symbol == name) {
            *existing = info;
        } else {
            scope.push((name, info));
        }
    }

    fn lookup_func_typedef(&self, name: CSymbol) -> Option<FuncTypedefInfo> {
        self.func_typedefs
            .iter_rev()
            .find_map(|scope| scope.iter().rev().find(|(symbol, _)| *symbol == name))
            .and_then(|(_, info)| info.clone())
    }

    fn lookup_specifier_func_typedef(
        &self,
        specifiers: &DeclSpecifiers,
    ) -> Option<FuncTypedefInfo> {
        specifiers.type_specifiers.iter().find_map(|spec| {
            let TypeSpecifier::TypedefName(sym) = spec else {
                return None;
            };
            self.lookup_func_typedef(*sym)
        })
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "helper retained for declarator-type unit tests")
    )]
    fn define_declarator_type(&mut self, specifiers: &DeclSpecifiers, declarator: &Declarator) {
        let Some(name) = declarator.name else {
            return;
        };
        let ty = self.generic_type_from_decl(specifiers, &declarator.derivations);
        self.define_type(name, ty);
    }

    fn define_declarator_type_with_base(&mut self, base: &CGenericType, declarator: &Declarator) {
        let Some(name) = declarator.name else {
            return;
        };
        let ty = self.generic_type_from_base(base.clone(), &declarator.derivations);
        self.define_type(name, ty);
    }

    pub(crate) fn define_param_generic_type(&mut self, param: &stratum_c_ast::ParamDecl) {
        let Some(name) = param.declarator.name else {
            return;
        };
        let ty = self.generic_type_from_decl(&param.specifiers, &param.declarator.derivations);
        let adjusted = self.adjust_param_generic_type(ty);
        self.define_type(name, adjusted);
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "helper retained for parameter-scope unit tests")
    )]
    fn define_function_parameters(&mut self, declarator: &Declarator) {
        for derivation in &declarator.derivations {
            let Derivation::Function { params, .. } = derivation else {
                continue;
            };
            for param in params {
                self.define_param_generic_type(param);
            }
            break;
        }
    }

    fn integer_literal_type(&self, sym: CSymbol) -> Option<CGenericType> {
        let raw = self.ast.resolve(sym).ok()?;
        let (value, _) = stratum_c_ast::parse_integer(raw)?;
        let (signed, rank) = crate::lit::select_int_literal_rank(raw, value, self.data_model)?;
        Some(if signed {
            CGenericType::SignedInteger(rank)
        } else {
            CGenericType::UnsignedInteger(rank)
        })
    }

    fn float_literal_type(&self, sym: CSymbol) -> Option<CGenericType> {
        let raw = self.ast.resolve(sym).ok()?;
        let info = stratum_c_ast::parse_float_literal(raw)?;
        let rank = match info.suffix {
            stratum_c_ast::FloatSuffix::Decimal32 => FloatRank::Decimal32,
            stratum_c_ast::FloatSuffix::Decimal64 => FloatRank::Decimal64,
            stratum_c_ast::FloatSuffix::Decimal128 => FloatRank::Decimal128,
            stratum_c_ast::FloatSuffix::Float => FloatRank::Float,
            stratum_c_ast::FloatSuffix::LongDouble => FloatRank::LongDouble,
            stratum_c_ast::FloatSuffix::None => FloatRank::Double,
        };
        Some(CGenericType::Float(rank))
    }

    fn lower_module(&mut self, cx: &mut HirContext) -> crate::error::Result<HirNodeId> {
        let mut items = Vec::new();
        if let Some(root) = self.ast.root()
            && let CNode::TranslationUnit(decls) = self.ast.node(root)
        {
            let decls = decls.clone();
            for decl in decls {
                self.lower_top_level(cx, decl, &mut items)?;
            }
        }
        let span = self.root_span();
        cx.alloc(HirNode::Module(items), span)
            .map_err(crate::error::Error::from)
    }

    fn lower_top_level(
        &mut self,
        cx: &mut HirContext,
        id: CNodeId,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<()> {
        self.current_span = self.ast.span(id);
        match self.ast.node(id) {
            CNode::FunctionDef {
                specifiers,
                declarator,
                body,
            } => {
                let specifiers = specifiers.clone();
                let declarator = declarator.clone();
                let body = *body;
                let span = self.ast.span(id);
                self.validate_storage_classes(&specifiers, span);
                if specifiers.storage.contains(&StorageClass::Typedef) {
                    self.error(span, "function definition cannot be declared `typedef`");
                }
                self.lower_aggregate_defs(cx, &specifiers, id, out)?;
                let base_ty = self.lower_base_type_after_aggregate_defs(cx, &specifiers)?;
                self.drain_hoisted_into(out);
                let spec_generic_base = self
                    .canonical_generic_type(&Self::generic_base_type(Some(self), &specifiers), 0);
                let node = self.lower_function(
                    cx,
                    &specifiers,
                    Some(base_ty),
                    &spec_generic_base,
                    &declarator,
                    Some(body),
                    id,
                )?;
                self.drain_hoisted_into(out);
                out.push(node);
            }
            CNode::Declaration {
                specifiers,
                declarators,
            } => {
                let specifiers = specifiers.clone();
                let declarators = declarators.clone();
                self.lower_declaration(cx, &specifiers, &declarators, id, out)?;
            }
            CNode::StaticAssert { cond, message } => {
                let (cond, message) = (*cond, *message);
                let span = self.ast.span(id);
                let _ = self.lower_static_assert(cx, cond, message, span, out)?;
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn lower_static_assert(
        &mut self,
        cx: &mut HirContext,
        cond: CNodeId,
        message: Option<CSymbol>,
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<HirNodeId> {
        let hir_cond = self.lower_expr(cx, cond)?;
        self.drain_hoisted_into(out);
        let hir_msg = match message {
            Some(sym) => Some(self.lower_symbol(cx, sym)?),
            None => None,
        };
        let node = cx
            .alloc(
                HirNode::StaticAssert {
                    cond: hir_cond,
                    message: hir_msg,
                },
                span,
            )
            .map_err(crate::error::Error::from)?;
        out.push(node);
        Ok(node)
    }

    /// Lowers a declaration (at module or block scope) into HIR items: any inline aggregate
    /// definitions first, then a `typedef`, function, or variable per declarator.
    #[expect(
        clippy::too_many_lines,
        reason = "handles inline aggregates, tag-only forward declarations, typedefs, functions, and variables in one declaration dispatch"
    )]
    pub(crate) fn lower_declaration(
        &mut self,
        cx: &mut HirContext,
        specifiers: &DeclSpecifiers,
        declarators: &[InitDeclarator],
        node: CNodeId,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<()> {
        let decl_span = self.ast.span(node);
        self.current_span = decl_span;
        self.validate_storage_classes(specifiers, decl_span);
        self.lower_aggregate_defs(cx, specifiers, node, out)?;
        if declarators.is_empty() {
            let span = self.ast.span(node);
            let specs_valid = self.validate_type_specifiers(specifiers, span);
            if specs_valid {
                self.check_unsupported_type_specifiers(specifiers, span);
            }
            if specifiers.inline || specifiers.noreturn {
                self.error(
                    span,
                    "function specifier is not allowed in declaration without a declarator",
                );
            }
            if !specifiers.storage.is_empty() {
                self.error(
                    span,
                    "storage-class specifier is not allowed in declaration without a declarator",
                );
            }
            if !crate::ty::allows_declaratorless_declaration(specifiers) {
                self.error(
                    span,
                    "declaration does not declare anything (expected a declarator, tag, or enumerator)",
                );
            }
            for spec in &specifiers.type_specifiers {
                match spec {
                    TypeSpecifier::Struct {
                        tag: Some(t),
                        fields: None,
                    } => {
                        let hir_tag = if self.lookup_tag_outer_scope(*t).is_some() {
                            self.declare_hoisted_tag(cx, *t, stratum_hir::TagKind::Struct)?
                        } else {
                            self.declare_in_place_tag(cx, *t, stratum_hir::TagKind::Struct)?
                        };
                        let fwd = cx
                            .alloc(
                                HirNode::ForwardRecord {
                                    kind: RecordKind::Struct,
                                    tag: hir_tag,
                                },
                                span,
                            )
                            .map_err(crate::error::Error::from)?;
                        out.push(fwd);
                    }
                    TypeSpecifier::Union {
                        tag: Some(t),
                        fields: None,
                    } => {
                        let hir_tag = if self.lookup_tag_outer_scope(*t).is_some() {
                            self.declare_hoisted_tag(cx, *t, stratum_hir::TagKind::Union)?
                        } else {
                            self.declare_in_place_tag(cx, *t, stratum_hir::TagKind::Union)?
                        };
                        let fwd = cx
                            .alloc(
                                HirNode::ForwardRecord {
                                    kind: RecordKind::Union,
                                    tag: hir_tag,
                                },
                                span,
                            )
                            .map_err(crate::error::Error::from)?;
                        out.push(fwd);
                    }
                    TypeSpecifier::Enum {
                        tag: Some(t),
                        enumerators: None,
                    } => {
                        self.validate_declaratorless_enum_tag(*t, span);
                    }
                    TypeSpecifier::Atomic(type_name) => {
                        self.validate_specifier_qualifier_list(
                            &type_name.specifiers,
                            span,
                            "type name",
                        );
                        // Only lower and hoist when the inner type-name actually defines a
                        // tag/enumerator; otherwise `allows_declaratorless_declaration` has
                        // already diagnosed the useless declaration and skipping lowering
                        // avoids inserting unemitted forward tags into `tag_scopes`.
                        if crate::ty::specifiers_define_tag_or_enumerator(&type_name.specifiers) {
                            let inner = self.lower_type(
                                cx,
                                &type_name.specifiers,
                                &type_name.declarator.derivations,
                            )?;
                            self.validate_atomic_type_name(cx, inner, span);
                            self.drain_hoisted_into(out);
                        } else {
                            let _ = self.validate_type_specifiers(&type_name.specifiers, span);
                        }
                    }
                    _ => {}
                }
            }
            return Ok(());
        }
        let base_ty = self.lower_base_type_after_aggregate_defs(cx, specifiers)?;
        self.drain_hoisted_into(out);
        if declarators.len() > 1 {
            cx.mark_decl_specifier_type(base_ty);
        }
        let is_typedef = specifiers.storage.contains(&StorageClass::Typedef);
        if is_typedef && (specifiers.inline || specifiers.noreturn) {
            self.error(
                decl_span,
                "function specifier is not allowed in `typedef` declaration",
            );
        }
        let spec_func_typedef = self.lookup_specifier_func_typedef(specifiers);
        let spec_generic_base =
            self.canonical_generic_type(&Self::generic_base_type(Some(self), specifiers), 0);
        let attach_decl_hoisted = declarators.len() > 1;
        let span = self.ast.span(node);
        for init in declarators {
            if is_typedef {
                self.lower_typedef(
                    cx,
                    base_ty,
                    &spec_generic_base,
                    spec_func_typedef.as_ref(),
                    init,
                    attach_decl_hoisted,
                    span,
                    out,
                )?;
            } else if is_function_declarator(&init.declarator) {
                if init.init.is_some() {
                    self.error(span, "function declaration cannot have an initializer");
                }
                if attach_decl_hoisted {
                    self.push_hoist_frame();
                }
                let fn_res = self.lower_function(
                    cx,
                    specifiers,
                    Some(base_ty),
                    &spec_generic_base,
                    &init.declarator,
                    None,
                    node,
                );
                let decl_hoisted = if attach_decl_hoisted {
                    self.pop_hoist_frame()
                } else {
                    Vec::new()
                };
                let fn_node = fn_res?;
                if attach_decl_hoisted {
                    if !decl_hoisted.is_empty() {
                        cx.set_decl_hoisted(fn_node, decl_hoisted);
                    }
                } else {
                    self.drain_hoisted_into(out);
                }
                out.push(fn_node);
            } else if init.declarator.derivations.is_empty()
                && let Some(ft_info) = &spec_func_typedef
            {
                if init.init.is_some() {
                    self.error(span, "function declaration cannot have an initializer");
                }
                self.define_declarator_type_with_base(&spec_generic_base, &init.declarator);
                let fn_node = self.lower_typedef_function(
                    cx,
                    specifiers,
                    base_ty,
                    &init.declarator,
                    ft_info,
                    node,
                )?;
                if !attach_decl_hoisted {
                    self.drain_hoisted_into(out);
                }
                out.push(fn_node);
            } else {
                self.lower_variable(
                    cx,
                    specifiers,
                    base_ty,
                    &spec_generic_base,
                    init,
                    attach_decl_hoisted,
                    span,
                    out,
                )?;
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "carries shared declaration-specifier base types across comma-separated typedef declarators"
    )]
    fn lower_typedef(
        &mut self,
        cx: &mut HirContext,
        base_ty: stratum_hir::HirTypeId,
        spec_generic_base: &CGenericType,
        spec_func_typedef: Option<&FuncTypedefInfo>,
        init: &InitDeclarator,
        attach_decl_hoisted: bool,
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<()> {
        let Some(name) = init.declarator.name else {
            return Ok(());
        };
        if init.init.is_some() {
            self.error(span, "`typedef` declaration cannot have an initializer");
        }
        if attach_decl_hoisted {
            self.push_hoist_frame();
        }
        let ty_res = self.apply_derivations(cx, base_ty, &init.declarator.derivations);
        let decl_hoisted = if attach_decl_hoisted {
            self.pop_hoist_frame()
        } else {
            Vec::new()
        };
        let ty = ty_res?;
        let alias_ty =
            self.generic_type_from_base(spec_generic_base.clone(), &init.declarator.derivations);
        self.define_alias(name, alias_ty);
        let mut unqual_ty = ty;
        while let stratum_hir::HirType::Qualified { inner, .. } = cx.ty(unqual_ty) {
            unqual_ty = *inner;
        }
        let hir_name = self.declare_in_place_value(cx, name)?;
        if !attach_decl_hoisted {
            self.drain_hoisted_into(out);
        }
        let alias = cx
            .alloc(HirNode::TypeAlias { name: hir_name, ty }, span)
            .map_err(crate::error::Error::from)?;
        if attach_decl_hoisted && !decl_hoisted.is_empty() {
            cx.set_decl_hoisted(alias, decl_hoisted);
        }
        out.push(alias);
        let func_info = match cx.ty(unqual_ty) {
            stratum_hir::HirType::Function {
                params,
                ret,
                variadic,
            } => Some(FuncTypedefInfo {
                alias_node: alias,
                func_ty: unqual_ty,
                params: params.clone(),
                ret: *ret,
                variadic: *variadic,
                has_prototype: !cx.is_unprototyped_func_type(unqual_ty),
            }),
            _ if init.declarator.derivations.is_empty() => {
                spec_func_typedef.cloned().map(|mut info| {
                    info.alias_node = alias;
                    info
                })
            }
            _ => None,
        };
        self.define_func_typedef(name, func_info);
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "carries shared declaration-specifier base types across comma-separated variable declarators"
    )]
    fn lower_variable(
        &mut self,
        cx: &mut HirContext,
        specifiers: &DeclSpecifiers,
        base_ty: stratum_hir::HirTypeId,
        spec_generic_base: &CGenericType,
        init: &InitDeclarator,
        attach_decl_hoisted: bool,
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<()> {
        let Some(name) = init.declarator.name else {
            return Ok(());
        };
        let pre_generic_ty =
            self.generic_type_from_base(spec_generic_base.clone(), &init.declarator.derivations);
        let pre_incomplete_tag = self.incomplete_object_tag(&pre_generic_ty);
        if attach_decl_hoisted {
            self.push_hoist_frame();
        }
        let ty_res = self.apply_derivations(cx, base_ty, &init.declarator.derivations);
        let decl_hoisted = if attach_decl_hoisted {
            self.pop_hoist_frame()
        } else {
            Vec::new()
        };
        let ty = ty_res?;
        if let Some(tag_id) = pre_incomplete_tag
            && self.is_tag_complete(tag_id)
        {
            self.error(span, "variable has incomplete type");
        }
        let mut generic_ty = pre_generic_ty;
        if specifiers.storage.contains(&StorageClass::Constexpr) {
            generic_ty = Self::wrap_generic_qualifiers(
                generic_ty,
                Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            );
        }
        self.define_type(name, generic_ty.clone());
        self.define_func_typedef(name, None);
        let name = self.declare_in_place_value(cx, name)?;
        // Drain any inline definitions from the variable's declarator before declaring `var`
        // (the variable is not yet in scope during its declarator per ISO C11 §6.2.1p7).
        // For multi-declarator declarations, attach them via `decl_hoisted` instead so sibling
        // declarators stay contiguous for raising while HIR sema still resolves them first.
        if !attach_decl_hoisted {
            self.drain_hoisted_into(out);
        }
        let flags = Self::decl_flags(specifiers);
        // Capture inline definitions from the initializer separately and attach them to `var` so
        // semantic resolution evaluates them after `var` is in scope (ISO C11 §6.2.1p7).
        self.push_hoist_frame();
        if init.init.is_some() {
            self.record_incomplete_type_if_needed(
                &generic_ty,
                span,
                "variable has incomplete type",
            );
        }
        let init_res = match init.init {
            Some(e) => self.lower_init(cx, e).map(Some),
            None => Ok(None),
        };
        let init_hoisted = self.pop_hoist_frame();
        let init = init_res?;
        let var = cx
            .alloc(
                HirNode::Var {
                    name,
                    ty,
                    flags,
                    init,
                },
                span,
            )
            .map_err(crate::error::Error::from)?;
        if attach_decl_hoisted && !decl_hoisted.is_empty() {
            cx.set_decl_hoisted(var, decl_hoisted);
        }
        if !init_hoisted.is_empty() {
            cx.set_var_init_hoisted(var, init_hoisted);
        }
        out.push(var);
        Ok(())
    }

    /// Emits [`Record`](HirNode::Record)/[`Enumeration`](HirNode::Enumeration) items for any
    /// `struct`/`union`/`enum` *definitions* present in the specifiers.
    fn lower_aggregate_defs(
        &mut self,
        cx: &mut HirContext,
        specifiers: &DeclSpecifiers,
        node: CNodeId,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<()> {
        self.last_anon_tag_id = None;
        let span = self.ast.span(node);
        let specs = specifiers.type_specifiers.clone();
        for spec in &specs {
            match spec {
                TypeSpecifier::Struct {
                    tag,
                    fields: Some(fields),
                } => self.emit_record(cx, RecordKind::Struct, *tag, fields, span, out)?,
                TypeSpecifier::Union {
                    tag,
                    fields: Some(fields),
                } => self.emit_record(cx, RecordKind::Union, *tag, fields, span, out)?,
                TypeSpecifier::Enum {
                    tag,
                    enumerators: Some(enumerators),
                } => self.emit_enum(cx, *tag, enumerators, span, out)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn alloc_anon_tag(
        &mut self,
        cx: &mut HirContext,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        loop {
            let idx = self.anon_tag_counter;
            self.anon_tag_counter = idx.wrapping_add(1);
            let name = format!("__c_anon_{idx}");
            if self.ast.interner().get(&name).is_none() && cx.interner().get(&name).is_none() {
                return Ok(cx.intern(&name)?);
            }
        }
    }

    fn emit_record(
        &mut self,
        cx: &mut HirContext,
        kind: RecordKind,
        tag: Option<CSymbol>,
        fields: &[FieldDecl],
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<()> {
        let tag_kind = record_tag_kind(kind);
        let hir_tag = match tag {
            Some(t) => {
                let already_declared = self.lookup_tag_current_scope(t).is_some();
                let shadows_outer = self.lookup_tag_outer_scope(t).is_some();
                let sym = self.declare_in_place_tag(cx, t, tag_kind)?;
                if !already_declared && shadows_outer {
                    RecordHirTag::Shadowing(sym)
                } else {
                    RecordHirTag::Plain(sym)
                }
            }
            None => RecordHirTag::None,
        };
        let (_, record_fields) =
            self.emit_record_with_hir_tag(cx, kind, hir_tag, fields, span, out)?;
        if let Some(t) = tag {
            if let Some(tag_id) = self.mark_tag_complete(t, tag_kind) {
                self.set_tag_fields(tag_id, record_fields);
            }
        } else {
            let anon_id = self.alloc_tag_info(true, record_fields);
            self.last_anon_tag_id = Some((tag_kind, anon_id));
        }
        Ok(())
    }

    fn resolve_nested_tag(
        &mut self,
        cx: &mut HirContext,
        kind: stratum_hir::TagKind,
        inner_tag: Option<CSymbol>,
        synth_tag: &mut Option<(stratum_hir::TagKind, stratum_arena::Symbol)>,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        if let Some(t) = inner_tag {
            if self.param_scope_depth > 0 || self.lookup_tag_outer_scope(t).is_some() {
                self.declare_hoisted_tag(cx, t, kind)
            } else {
                self.declare_in_place_tag(cx, t, kind)
            }
        } else {
            let s = self.alloc_anon_tag(cx)?;
            *synth_tag = Some((kind, s));
            Ok(s)
        }
    }

    fn emit_nested_forward_tag(
        &mut self,
        cx: &mut HirContext,
        kind: RecordKind,
        tag: CSymbol,
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<HirNodeId> {
        let tag_kind = record_tag_kind(kind);
        let hir_tag = if self.param_scope_depth > 0 || self.lookup_tag_outer_scope(tag).is_some() {
            self.declare_hoisted_tag(cx, tag, tag_kind)?
        } else {
            self.declare_in_place_tag(cx, tag, tag_kind)?
        };
        let fwd = cx
            .alloc(HirNode::ForwardRecord { kind, tag: hir_tag }, span)
            .map_err(crate::error::Error::from)?;
        out.push(fwd);
        Ok(fwd)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "emits nested aggregates, deduplicates comma-separated declarators, and handles non-member tag declarations"
    )]
    fn emit_record_with_hir_tag(
        &mut self,
        cx: &mut HirContext,
        kind: RecordKind,
        tag: RecordHirTag,
        fields: &[FieldDecl],
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<(HirNodeId, TagFieldList)> {
        let insert_pos = out.len();
        self.push_hoist_frame();
        let lowered = (|| -> crate::error::Result<_> {
            let mut lowered_fields = Vec::with_capacity(fields.len());
            let mut generic_fields: TagFieldList = Vec::with_capacity(fields.len());
            let mut non_member_decls: Vec<(usize, HirNodeId)> = Vec::new();
            let mut group_base_ty: Option<stratum_hir::HirTypeId> = None;
            let mut group_generic_base: Option<CGenericType> = None;
            let mut group_defined_tags: Vec<HirNodeId> = Vec::new();
            for field in fields {
                if let Some(sa_id) = field.static_assert {
                    let sa_span = self.ast.span(sa_id);
                    if let CNode::StaticAssert { cond, message } = *self.ast.node(sa_id) {
                        self.push_hoist_frame();
                        let sa_res = self.lower_static_assert(cx, cond, message, sa_span, out);
                        let sa_hoisted = self.pop_hoist_frame();
                        out.extend(sa_hoisted);
                        let sa_node = sa_res?;
                        non_member_decls.push((lowered_fields.len(), sa_node));
                    }
                    continue;
                }
                if !field.continues_declaration {
                    self.validate_specifier_qualifier_list(
                        &field.specifiers,
                        span,
                        "struct or union member declaration",
                    );
                    group_defined_tags.clear();
                    let is_forward_tag_decl = field.declarator.name.is_none()
                        && field.bit_width.is_none()
                        && field.declarator.derivations.is_empty()
                        && field.specifiers.type_specifiers.iter().any(|spec| {
                            matches!(
                                spec,
                                TypeSpecifier::Struct {
                                    tag: Some(_),
                                    fields: None
                                } | TypeSpecifier::Union {
                                    tag: Some(_),
                                    fields: None
                                } | TypeSpecifier::Enum {
                                    tag: Some(_),
                                    enumerators: None
                                }
                            )
                        });
                    if is_forward_tag_decl {
                        let _ = self.validate_type_specifiers(&field.specifiers, span);
                        for spec in &field.specifiers.type_specifiers {
                            match spec {
                                TypeSpecifier::Struct {
                                    tag: Some(t),
                                    fields: None,
                                } => {
                                    let fwd = self.emit_nested_forward_tag(
                                        cx,
                                        RecordKind::Struct,
                                        *t,
                                        span,
                                        out,
                                    )?;
                                    non_member_decls.push((lowered_fields.len(), fwd));
                                }
                                TypeSpecifier::Union {
                                    tag: Some(t),
                                    fields: None,
                                } => {
                                    let fwd = self.emit_nested_forward_tag(
                                        cx,
                                        RecordKind::Union,
                                        *t,
                                        span,
                                        out,
                                    )?;
                                    non_member_decls.push((lowered_fields.len(), fwd));
                                }
                                TypeSpecifier::Enum {
                                    tag: Some(t),
                                    enumerators: None,
                                } => {
                                    self.validate_declaratorless_enum_tag(*t, span);
                                }
                                _ => {}
                            }
                        }
                        continue;
                    }
                    let mut group_synth_tag: Option<(stratum_hir::TagKind, stratum_arena::Symbol)> =
                        None;
                    self.last_anon_tag_id = None;
                    for spec in &field.specifiers.type_specifiers {
                        match spec {
                            TypeSpecifier::Struct {
                                tag: inner_tag,
                                fields: Some(inner_fields),
                            } => {
                                let hir_inner = self.resolve_nested_tag(
                                    cx,
                                    stratum_hir::TagKind::Struct,
                                    *inner_tag,
                                    &mut group_synth_tag,
                                )?;
                                let (rec, nested_fields) = self.emit_record_with_hir_tag(
                                    cx,
                                    RecordKind::Struct,
                                    RecordHirTag::Plain(hir_inner),
                                    inner_fields,
                                    span,
                                    out,
                                )?;
                                if let Some(t) = *inner_tag {
                                    if let Some(tag_id) =
                                        self.mark_tag_complete(t, stratum_hir::TagKind::Struct)
                                    {
                                        self.set_tag_fields(tag_id, nested_fields);
                                        self.diagnose_hoisted_completion(tag_id);
                                    }
                                } else {
                                    let anon_id = self.alloc_tag_info(true, nested_fields);
                                    self.last_anon_tag_id =
                                        Some((stratum_hir::TagKind::Struct, anon_id));
                                }
                                group_defined_tags.push(rec);
                            }
                            TypeSpecifier::Union {
                                tag: inner_tag,
                                fields: Some(inner_fields),
                            } => {
                                let hir_inner = self.resolve_nested_tag(
                                    cx,
                                    stratum_hir::TagKind::Union,
                                    *inner_tag,
                                    &mut group_synth_tag,
                                )?;
                                let (rec, nested_fields) = self.emit_record_with_hir_tag(
                                    cx,
                                    RecordKind::Union,
                                    RecordHirTag::Plain(hir_inner),
                                    inner_fields,
                                    span,
                                    out,
                                )?;
                                if let Some(t) = *inner_tag {
                                    if let Some(tag_id) =
                                        self.mark_tag_complete(t, stratum_hir::TagKind::Union)
                                    {
                                        self.set_tag_fields(tag_id, nested_fields);
                                        self.diagnose_hoisted_completion(tag_id);
                                    }
                                } else {
                                    let anon_id = self.alloc_tag_info(true, nested_fields);
                                    self.last_anon_tag_id =
                                        Some((stratum_hir::TagKind::Union, anon_id));
                                }
                                group_defined_tags.push(rec);
                            }
                            TypeSpecifier::Enum {
                                tag: inner_tag,
                                enumerators: Some(enumerators),
                            } => {
                                let hir_inner = self.resolve_nested_tag(
                                    cx,
                                    stratum_hir::TagKind::Enum,
                                    *inner_tag,
                                    &mut group_synth_tag,
                                )?;
                                let en = self.emit_enum_with_hir_tag(
                                    cx,
                                    Some(hir_inner),
                                    enumerators,
                                    span,
                                    true,
                                    out,
                                )?;
                                if let Some(t) = *inner_tag
                                    && let Some(tag_id) =
                                        self.mark_tag_complete(t, stratum_hir::TagKind::Enum)
                                {
                                    self.diagnose_hoisted_completion(tag_id);
                                }
                                group_defined_tags.push(en);
                            }
                            _ => {}
                        }
                    }
                    let base = if let Some((tkind, tname)) = group_synth_tag {
                        let _ = self.validate_type_specifiers(&field.specifiers, span);
                        Self::lower_tag_base_type(cx, tkind, tname, &field.specifiers.qualifiers)?
                    } else {
                        self.lower_base_type_after_aggregate_defs(cx, &field.specifiers)?
                    };
                    if let [def_id] = group_defined_tags.as_slice() {
                        let mut base_unqual = base;
                        while let stratum_hir::HirType::Qualified { inner, .. } =
                            *cx.ty(base_unqual)
                        {
                            base_unqual = inner;
                        }
                        if matches!(cx.ty(base_unqual), stratum_hir::HirType::Tag { .. }) {
                            cx.set_inline_type_def(base_unqual, *def_id);
                        }
                    }
                    self.drain_hoisted_items_preserving_reqs(out);
                    group_base_ty = Some(base);
                    group_generic_base = Some(self.canonical_generic_type(
                        &Self::generic_base_type(Some(self), &field.specifiers),
                        0,
                    ));
                }
                let is_non_member_tag_decl = field.declarator.name.is_none()
                    && field.bit_width.is_none()
                    && field.declarator.derivations.is_empty()
                    && field.specifiers.type_specifiers.iter().any(|spec| {
                        matches!(
                            spec,
                            TypeSpecifier::Struct { tag: Some(_), .. }
                                | TypeSpecifier::Union { tag: Some(_), .. }
                                | TypeSpecifier::Enum { .. }
                        )
                    });
                if is_non_member_tag_decl {
                    for &def_id in &group_defined_tags {
                        non_member_decls.push((lowered_fields.len(), def_id));
                    }
                    continue;
                }
                let name = match field.declarator.name {
                    Some(n) => Some(self.lower_symbol(cx, n)?),
                    None => None,
                };
                let base_ty = if let Some(b) = group_base_ty {
                    b
                } else {
                    let base = self.lower_base_type_after_aggregate_defs(cx, &field.specifiers)?;
                    self.drain_hoisted_items_preserving_reqs(out);
                    base
                };
                let field_generic_ty = match &group_generic_base {
                    Some(base) => {
                        self.generic_type_from_base(base.clone(), &field.declarator.derivations)
                    }
                    None => self
                        .generic_type_from_decl(&field.specifiers, &field.declarator.derivations),
                };
                let pre_incomplete_tag = self.incomplete_object_tag(&field_generic_ty);
                self.record_incomplete_type_if_needed(
                    &field_generic_ty,
                    span,
                    "field has incomplete type",
                );
                let ty = self.apply_derivations(cx, base_ty, &field.declarator.derivations)?;
                self.drain_hoisted_items_preserving_reqs(out);
                let bit_width = match field.bit_width {
                    Some(w) => {
                        let lowered_w = self.lower_expr(cx, w)?;
                        self.drain_hoisted_items_preserving_reqs(out);
                        Some(lowered_w)
                    }
                    None => None,
                };
                if let Some(tag_id) = pre_incomplete_tag
                    && self.is_tag_complete(tag_id)
                {
                    self.diagnose_hoisted_completion(tag_id);
                }
                generic_fields.push((field.declarator.name, field_generic_ty));
                lowered_fields.push(Field {
                    name,
                    ty,
                    bit_width,
                });
            }
            Ok((lowered_fields, generic_fields, non_member_decls))
        })();
        let hoisted = self.pop_hoist_frame();
        let (lowered_fields, generic_fields, non_member_decls) = lowered?;
        out.extend(hoisted);
        if let RecordHirTag::Shadowing(hir_tag) = tag
            && out.len() > insert_pos
        {
            let fwd = cx
                .alloc(HirNode::ForwardRecord { kind, tag: hir_tag }, span)
                .map_err(crate::error::Error::from)?;
            out.insert(insert_pos, fwd);
        }
        let record = cx
            .alloc(
                HirNode::Record {
                    kind,
                    tag: tag.symbol(),
                    fields: lowered_fields,
                },
                span,
            )
            .map_err(crate::error::Error::from)?;
        if !non_member_decls.is_empty() {
            cx.set_record_non_member_decls(record, non_member_decls);
        }
        out.push(record);
        Ok((record, generic_fields))
    }

    fn emit_enum(
        &mut self,
        cx: &mut HirContext,
        tag: Option<CSymbol>,
        enumerators: &[Enumerator],
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<()> {
        let hir_tag = match tag {
            Some(t) => Some(self.declare_in_place_tag(cx, t, stratum_hir::TagKind::Enum)?),
            None => None,
        };
        let _ = self.emit_enum_with_hir_tag(cx, hir_tag, enumerators, span, false, out)?;
        if let Some(t) = tag {
            let _ = self.mark_tag_complete(t, stratum_hir::TagKind::Enum);
        }
        Ok(())
    }

    fn emit_enum_with_hir_tag(
        &mut self,
        cx: &mut HirContext,
        tag: Option<stratum_arena::Symbol>,
        enumerators: &[Enumerator],
        span: Span,
        hoist_enumerators: bool,
        out: &mut Vec<HirNodeId>,
    ) -> crate::error::Result<HirNodeId> {
        self.push_hoist_frame();
        let lowered: crate::error::Result<Vec<EnumVariant>> = (|| {
            let mut variants = Vec::with_capacity(enumerators.len());
            for enumerator in enumerators {
                let value = match enumerator.value {
                    Some(v) => {
                        let lowered_v = self.lower_expr(cx, v)?;
                        self.drain_hoisted_items_preserving_reqs(out);
                        Some(lowered_v)
                    }
                    None => None,
                };
                let name = if hoist_enumerators {
                    self.declare_hoisted_enumerator(cx, enumerator.name)?
                } else {
                    self.declare_in_place_value(cx, enumerator.name)?
                };
                // Record the enumerator in the active value scope as uncertain so it shadows any
                // outer binding during frontend `_Generic` selection and defers exact matching to
                // HIR semantic resolution (C11 §6.2.1p7).
                self.define_type(enumerator.name, CGenericType::Other);
                self.define_func_typedef(enumerator.name, None);
                variants.push(EnumVariant { name, value });
            }
            Ok(variants)
        })();
        let hoisted = self.pop_hoist_frame();
        let variants = lowered?;
        out.extend(hoisted);
        let enumeration = cx
            .alloc(HirNode::Enumeration { tag, variants }, span)
            .map_err(crate::error::Error::from)?;
        out.push(enumeration);
        Ok(enumeration)
    }

    fn lower_typedef_function(
        &mut self,
        cx: &mut HirContext,
        specifiers: &DeclSpecifiers,
        base_ty: stratum_hir::HirTypeId,
        declarator: &Declarator,
        info: &FuncTypedefInfo,
        node: CNodeId,
    ) -> crate::error::Result<HirNodeId> {
        let span = self.ast.span(node);
        if specifiers.qualifiers.contains(&TypeQualifier::Atomic) {
            self.error(span, "`_Atomic` cannot be applied to a function type");
        }
        let name = match declarator.name {
            Some(n) => {
                self.define_func_typedef(n, None);
                self.declare_in_place_value(cx, n)?
            }
            None => cx.intern("<anonymous>")?,
        };
        let params = info
            .params
            .iter()
            .enumerate()
            .map(|(idx, &ty)| Param {
                name: cx.func_type_param_name(info.func_ty, idx),
                ty,
            })
            .collect();
        let flags = Self::decl_flags(specifiers);
        let fn_id = cx
            .alloc(
                HirNode::Function {
                    name,
                    params,
                    ret: info.ret,
                    variadic: info.variadic,
                    flags,
                    body: None,
                },
                span,
            )
            .map_err(crate::error::Error::from)?;
        cx.set_func_typedef_alias(fn_id, info.alias_node);
        if cx.is_decl_specifier_type(base_ty) {
            cx.set_func_decl_specifier_type(fn_id, base_ty);
        }
        if !info.has_prototype {
            cx.mark_unprototyped_function(fn_id);
        }
        Ok(fn_id)
    }

    fn register_function_name_in_scope(
        &mut self,
        cx: &mut HirContext,
        name_and_ty: Option<(CSymbol, CGenericType)>,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        match name_and_ty {
            Some((n, ty)) => {
                self.define_type(n, ty);
                self.define_func_typedef(n, None);
                self.declare_in_place_value(cx, n)
            }
            None => Ok(cx.intern("<anonymous>")?),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "carries shared declaration-specifier base types and optional function body"
    )]
    fn lower_function(
        &mut self,
        cx: &mut HirContext,
        specifiers: &DeclSpecifiers,
        base_ty: Option<stratum_hir::HirTypeId>,
        spec_generic_base: &CGenericType,
        declarator: &Declarator,
        body: Option<CNodeId>,
        node: CNodeId,
    ) -> crate::error::Result<HirNodeId> {
        let span = self.ast.span(node);
        let Some(Derivation::Function {
            params: c_params,
            variadic,
            has_prototype,
        }) = declarator.derivations.first()
        else {
            return Err(crate::error::Error::UnexpectedAstNode(
                "function definition without function declarator",
            ));
        };
        let fn_derivation = (c_params.as_slice(), *variadic, *has_prototype);
        // Compute the function's generic type from the enclosing scope's aliases before pushing
        // parameter scope, but defer binding the function identifier until its declarator
        // completes (ISO C11 §6.2.1p7).
        let fn_name_and_ty = declarator.name.map(|n| {
            (
                n,
                self.generic_type_from_base(spec_generic_base.clone(), &declarator.derivations),
            )
        });
        let base = match base_ty {
            Some(base) => base,
            None => self.lower_base_type_after_aggregate_defs(cx, specifiers)?,
        };
        // Per ISO C11 §6.2.1p7, the parameter list precedes trailing return-type derivations in
        // lexical order, while tags/enumerators declared in return-type derivations belong to the
        // enclosing scope (§6.2.1p4). Lower parameters inside prototype scope first, save and pop
        // that scope while lowering return-type derivations in the enclosing scope, then restore
        // the saved parameter scope for `body` when present.
        self.push_scope();
        self.param_scope_depth += 1;
        let params_res = self.lower_function_params(cx, fn_derivation, body.is_some());
        self.param_scope_depth -= 1;
        let LoweredFuncParams {
            params,
            param_hoisted,
            param_register,
            variadic,
            has_prototype,
        } = match params_res {
            Ok(sig) => sig,
            Err(err) => {
                self.pop_scope();
                return Err(err);
            }
        };
        let saved_param_scope = self.pop_scope_saved();
        let ret_derivations = declarator.derivations.get(1..).unwrap_or_default();
        let ret = self.apply_derivations(cx, base, ret_derivations)?;
        let flags = Self::decl_flags(specifiers);
        // Register the function name in the enclosing scope after its declarator completes so a
        // function body can call itself while same-named parameters still shadow it (§6.2.1p4,p7).
        let name = self.register_function_name_in_scope(cx, fn_name_and_ty)?;
        let body = if let Some(b) = body {
            self.restore_scope(saved_param_scope);
            let lowered = self.lower_block_in_current_scope(cx, b);
            self.pop_scope();
            Some(lowered?)
        } else {
            None
        };
        let fn_id = cx
            .alloc(
                HirNode::Function {
                    name,
                    params,
                    ret,
                    variadic,
                    flags,
                    body,
                },
                span,
            )
            .map_err(crate::error::Error::from)?;
        for (param_idx, items) in param_hoisted {
            cx.set_func_param_hoisted(fn_id, param_idx, items);
        }
        for param_idx in param_register {
            cx.mark_register_param(fn_id, param_idx);
        }
        if !has_prototype {
            cx.mark_unprototyped_function(fn_id);
        }
        Ok(fn_id)
    }

    fn lower_function_params(
        &mut self,
        cx: &mut HirContext,
        fn_derivation: (&[stratum_c_ast::ParamDecl], bool, bool),
        is_definition: bool,
    ) -> crate::error::Result<LoweredFuncParams> {
        let (c_params, variadic, has_prototype) = fn_derivation;
        let mut params = Vec::new();
        let mut param_hoisted = Vec::new();
        let mut param_register = Vec::new();
        for (idx, p) in c_params.iter().enumerate() {
            self.validate_param_specifiers(&p.specifiers, self.current_span);
            if p.specifiers.storage.contains(&StorageClass::Register) {
                param_register.push(idx);
            }
            self.push_hoist_frame();
            let ty_res = self.lower_type(cx, &p.specifiers, &p.declarator.derivations);
            let hoisted = self.pop_hoist_frame_preserving_reqs();
            let ty = ty_res?;
            if !hoisted.is_empty() {
                param_hoisted.push((idx, hoisted));
            }
            let param_generic_ty =
                self.generic_type_from_decl(&p.specifiers, &p.declarator.derivations);
            let adjusted = self.adjust_param_generic_type(param_generic_ty);
            if is_definition {
                self.record_incomplete_type_if_needed(
                    &adjusted,
                    self.current_span,
                    "parameter has incomplete type in function definition",
                );
            }
            let name = match p.declarator.name {
                Some(n) => {
                    self.define_func_typedef(n, None);
                    Some(self.declare_in_place_value(cx, n)?)
                }
                None => None,
            };
            if let Some(n) = p.declarator.name {
                self.define_type(n, adjusted);
            }
            params.push(Param { name, ty });
        }
        Ok(LoweredFuncParams {
            params,
            param_hoisted,
            param_register,
            variadic,
            has_prototype,
        })
    }

    /// Lowers a C initializer (a scalar expression or a braced list) into a [`HirInit`].
    ///
    /// Intentional bottom-up AST / Clang-matching invariant (see `expr.rs` module doc): braced
    /// initializer list elements (e.g. `int a[2] = { *p, (int)sizeof(enum E { A = 1 }) };`) are
    /// lowered before the enclosing initializer list checks element conversions, matching
    /// Clang 20/21's `InitListExpr` checking, while any inner subexpression that internally
    /// requires completeness (e.g. `{ (*p) + 0, (int)sizeof(enum E { A = 1 }) }`) already records
    /// its requirement when lowered. By contrast, an array designator index `[expr] = init`
    /// completes before its designated initializer value `init`, so `lower_designator` records
    /// incomplete-object requirements on `expr` immediately.
    pub(crate) fn lower_init(
        &mut self,
        cx: &mut HirContext,
        id: CNodeId,
    ) -> crate::error::Result<HirInit> {
        if let CNode::InitList(items) = self.ast.node(id) {
            let items = items.clone();
            let mut entries = Vec::with_capacity(items.len());
            for item in items {
                let mut designators = Vec::with_capacity(item.designators.len());
                for designator in item.designators {
                    designators.push(self.lower_designator(cx, designator)?);
                }
                entries.push(InitEntry {
                    designators,
                    value: self.lower_init(cx, item.value)?,
                });
            }
            Ok(HirInit::List(entries))
        } else {
            Ok(HirInit::Expr(self.lower_expr(cx, id)?))
        }
    }

    fn lower_designator(
        &mut self,
        cx: &mut HirContext,
        designator: CDesignator,
    ) -> crate::error::Result<stratum_hir::Designator> {
        match designator {
            CDesignator::Field(name) => {
                Ok(stratum_hir::Designator::Field(self.lower_symbol(cx, name)?))
            }
            CDesignator::Index(expr) => {
                let lowered = self.lower_expr(cx, expr)?;
                self.record_incomplete_object_expr_if_needed(
                    expr,
                    true,
                    self.ast.span(expr),
                    "array designator index has incomplete type",
                );
                Ok(stratum_hir::Designator::Index(lowered))
            }
        }
    }

    /// Validates ISO C11/C23 §6.7.1p2 storage-class specifier combinations and diagnoses
    /// duplicate or conflicting specifiers before collapsing them into [`DeclFlags`].
    pub(crate) fn validate_storage_classes(&mut self, specifiers: &DeclSpecifiers, span: Span) {
        let storage = &specifiers.storage;
        if storage.len() <= 1 {
            return;
        }
        for i in 0..storage.len() {
            for j in (i + 1)..storage.len() {
                if storage.get(i) == storage.get(j) {
                    self.error(span, "duplicate storage-class specifier in declaration");
                    return;
                }
            }
        }
        let valid_pair = matches!(
            storage.as_slice(),
            [
                StorageClass::ThreadLocal,
                StorageClass::Static | StorageClass::Extern
            ] | [
                StorageClass::Static | StorageClass::Extern,
                StorageClass::ThreadLocal
            ] | [
                StorageClass::Constexpr,
                StorageClass::Auto | StorageClass::Register | StorageClass::Static
            ] | [
                StorageClass::Auto | StorageClass::Register | StorageClass::Static,
                StorageClass::Constexpr
            ]
        );
        if !valid_pair {
            self.error(span, "conflicting storage-class specifiers in declaration");
        }
    }

    /// Validates parameter declaration specifiers per ISO C11 §6.7.6.3p2 and §6.7.4p2: only a
    /// single `register` storage-class specifier is permitted, and function specifiers
    /// (`inline`/`_Noreturn`) are forbidden.
    pub(crate) fn validate_param_specifiers(&mut self, specifiers: &DeclSpecifiers, span: Span) {
        if specifiers
            .storage
            .iter()
            .any(|s| *s != StorageClass::Register)
        {
            self.error(
                span,
                "invalid storage-class specifier in parameter declaration",
            );
        } else if specifiers.storage.len() > 1 {
            self.error(
                span,
                "duplicate storage-class specifier in parameter declaration",
            );
        }
        if specifiers.inline || specifiers.noreturn {
            self.error(
                span,
                "function specifier is not allowed in parameter declaration",
            );
        }
    }

    /// Validates `specifier-qualifier-list` positions (struct/union fields and `type-name`s),
    /// rejecting storage-class and function specifiers per ISO C11 §6.7.2.1 and §6.7.7.
    pub(crate) fn validate_specifier_qualifier_list(
        &mut self,
        specifiers: &DeclSpecifiers,
        span: Span,
        context: &str,
    ) {
        if !specifiers.storage.is_empty() {
            let msg = format!("storage-class specifier is not allowed in {context}");
            self.error(span, &msg);
        }
        if specifiers.inline || specifiers.noreturn {
            let msg = format!("function specifier is not allowed in {context}");
            self.error(span, &msg);
        }
    }

    /// Builds the HIR declaration flags (storage class plus `inline`) from C specifiers,
    /// ignoring `typedef`, which is handled by a dedicated lowering path.
    fn decl_flags(specifiers: &DeclSpecifiers) -> DeclFlags {
        let mut storage = None;
        let mut thread_local = false;
        let mut constexpr = false;
        for class in &specifiers.storage {
            match class {
                StorageClass::ThreadLocal => thread_local = true,
                StorageClass::Constexpr => constexpr = true,
                StorageClass::Typedef => {}
                StorageClass::Extern => {
                    let _ = storage.get_or_insert(HirStorage::Extern);
                }
                StorageClass::Static => {
                    let _ = storage.get_or_insert(HirStorage::Static);
                }
                StorageClass::Auto => {
                    let _ = storage.get_or_insert(HirStorage::Auto);
                }
                StorageClass::Register => {
                    let _ = storage.get_or_insert(HirStorage::Register);
                }
            }
        }
        if storage.is_none() {
            if thread_local {
                storage = Some(HirStorage::ThreadLocal);
            } else if constexpr {
                storage = Some(HirStorage::Constexpr);
            }
        }
        DeclFlags {
            storage,
            thread_local,
            constexpr,
            inline: specifiers.inline,
            noreturn: specifiers.noreturn,
        }
    }

    /// Resolves a C-interner symbol and re-interns it into the HIR context's interner.
    ///
    /// C and HIR each own a separate interner, so symbols are never shared directly.
    pub(crate) fn lower_symbol(
        &self,
        cx: &mut HirContext,
        sym: CSymbol,
    ) -> crate::error::Result<stratum_arena::Symbol> {
        let text = self.ast.resolve(sym)?;
        Ok(cx.intern(text)?)
    }

    pub(crate) fn root_span(&self) -> Span {
        self.ast.root().map_or_else(
            || Span::point(stratum_diagnostics::FileId::from_raw(0), 0),
            |r| self.ast.span(r),
        )
    }
}

/// Returns `true` if the declarator's outermost derivation is a function.
pub(crate) fn is_function_declarator(declarator: &Declarator) -> bool {
    matches!(
        declarator.derivations.first(),
        Some(Derivation::Function { .. })
    )
}

fn generic_qualifiers(quals: &[TypeQualifier]) -> Qualifiers {
    let mut out = Qualifiers::default();
    for q in quals {
        match q {
            TypeQualifier::Const => out.is_const = true,
            TypeQualifier::Volatile => out.is_volatile = true,
            TypeQualifier::Restrict => out.is_restrict = true,
            TypeQualifier::Atomic => out.is_atomic = true,
        }
    }
    out
}

struct LoweredFuncParams {
    params: Vec<Param>,
    param_hoisted: Vec<(usize, Vec<HirNodeId>)>,
    param_register: Vec<usize>,
    variadic: bool,
    has_prototype: bool,
}

const fn merge_generic_qualifiers(a: Qualifiers, b: Qualifiers) -> Qualifiers {
    Qualifiers {
        is_const: a.is_const || b.is_const,
        is_volatile: a.is_volatile || b.is_volatile,
        is_restrict: a.is_restrict || b.is_restrict,
        is_atomic: a.is_atomic || b.is_atomic,
    }
}

fn integer_rank(specs: &[TypeSpecifier]) -> IntegerRank {
    let longs = specs
        .iter()
        .filter(|spec| matches!(spec, TypeSpecifier::Long))
        .count();
    if longs >= 2 {
        IntegerRank::LongLong
    } else if longs == 1 {
        IntegerRank::Long
    } else if specs.contains(&TypeSpecifier::Short) {
        IntegerRank::Short
    } else {
        IntegerRank::Int
    }
}

#[cfg(test)]
pub(crate) fn integer_suffix_rank(raw: &str) -> IntegerRank {
    let digits = raw.trim_end_matches(['u', 'U', 'l', 'L']);
    let suffix = raw.get(digits.len()..).unwrap_or("");
    match stratum_c_ast::parse_integer_suffix(suffix) {
        Some((_, 2)) => IntegerRank::LongLong,
        Some((_, 1)) => IntegerRank::Long,
        _ => IntegerRank::Int,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CGenericTag, CGenericType, CLowering, FloatRank, IntegerRank, LowerResult,
        integer_suffix_rank, lower,
    };
    use crate::alloc_prelude::*;
    use crate::bridge::CBridge;
    use crate::test_utils::{build, dump};
    use stratum_c_ast::{
        BinaryOp, CAst, CNode, DeclSpecifiers, Declarator, Derivation, InitDeclarator, ParamDecl,
        StorageClass, TypeName, TypeSpecifier, TypeofOperand, UnaryOp,
    };
    use stratum_diagnostics::{Diagnostic, FileId, Span};
    use stratum_hir::{HirBridge, HirContext, StorageClass as HirStorage};

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    fn int_specs() -> DeclSpecifiers {
        DeclSpecifiers {
            type_specifiers: vec![TypeSpecifier::Int],
            ..DeclSpecifiers::default()
        }
    }

    fn specs(type_specifiers: Vec<TypeSpecifier>) -> DeclSpecifiers {
        DeclSpecifiers {
            type_specifiers,
            ..DeclSpecifiers::default()
        }
    }

    fn ptr(ty: CGenericType) -> CGenericType {
        CGenericType::Pointer(Box::new(ty))
    }

    #[test]
    fn empty_unit_lowers_to_empty_module() {
        assert_eq!(dump(""), "module\n");
    }

    #[test]
    fn function_with_return() {
        let out = dump("int main(void) { return 0; }");
        assert!(out.contains("function main"));
        assert!(out.contains("return"));
        assert!(out.contains("int 0"));
    }

    #[test]
    fn function_prototype_has_no_body() {
        let out = dump("int f(int a);");
        assert!(out.contains("function f(a: i32) -> i32"), "got: {out}");
    }

    #[test]
    fn variadic_prototype_is_preserved() {
        let out = dump("int printf(char *fmt, ...);");
        assert!(out.contains("function printf("), "got: {out}");
        assert!(out.contains(", ...) -> i32"), "got: {out}");
    }

    #[test]
    fn unnamed_parameter_lowers_without_a_name() {
        let out = dump("int f(int);");
        assert!(out.contains("function f("), "got: {out}");
        assert!(out.contains("i32) -> i32"), "got: {out}");
    }

    #[test]
    fn storage_class_and_inline_flags_are_preserved() {
        let out = dump(
            "static inline _Noreturn int f(void) { return 0; } \
             thread_local int tls; constexpr int c = 1;",
        );
        assert!(
            out.contains("static inline _Noreturn function f"),
            "got: {out}"
        );
        assert!(out.contains("_Thread_local var tls"), "got: {out}");
        assert!(out.contains("constexpr var c"), "got: {out}");
    }

    #[test]
    fn auto_and_register_storage_flags_are_preserved() {
        let out = dump("void f(void) { auto int a; register int r; }");
        assert!(out.contains("auto var a"), "got: {out}");
        assert!(out.contains("register var r"), "got: {out}");
    }

    #[test]
    fn lower_result_and_decl_flags_cover_all_storage_arms() {
        let result = LowerResult {
            hir: HirContext::new(),
            diagnostics: vec![Diagnostic::error("bad")],
        };
        assert!(result.has_errors());
        let result = LowerResult {
            hir: HirContext::new(),
            diagnostics: Vec::new(),
        };
        assert!(!result.has_errors());

        for (storage, expected) in [
            (StorageClass::Extern, Some(HirStorage::Extern)),
            (StorageClass::Static, Some(HirStorage::Static)),
            (StorageClass::Auto, Some(HirStorage::Auto)),
            (StorageClass::Register, Some(HirStorage::Register)),
            (StorageClass::ThreadLocal, Some(HirStorage::ThreadLocal)),
            (StorageClass::Constexpr, Some(HirStorage::Constexpr)),
            (StorageClass::Typedef, None),
        ] {
            let flags = CLowering::decl_flags(&DeclSpecifiers {
                storage: vec![storage],
                inline: true,
                noreturn: true,
                ..DeclSpecifiers::default()
            });
            assert_eq!(flags.storage, expected);
            assert!(flags.inline);
            assert!(flags.noreturn);
        }
    }

    #[test]
    fn integer_suffix_rank_tracks_long_suffixes() {
        assert_eq!(integer_suffix_rank("1"), IntegerRank::Int);
        assert_eq!(integer_suffix_rank("1L"), IntegerRank::Long);
        assert_eq!(integer_suffix_rank("1ull"), IntegerRank::LongLong);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively covers generic C type classification paths"
    )]
    fn generic_type_helpers_cover_expression_and_specifier_paths() {
        let mut ast = CAst::new();
        let alias = ast.intern("Alias").unwrap();
        let declared = ast.intern("declared").unwrap();
        let param = ast.intern("param").unwrap();
        let one = ast.intern("1ull").unwrap();
        let float = ast.intern("1.0f").unwrap();
        let double = ast.intern("1.0").unwrap();
        let long_double = ast.intern("1.0l").unwrap();
        let text = ast.intern("text").unwrap();
        let ident = ast.alloc(CNode::Ident(alias), span()).unwrap();
        let declared_ident = ast.alloc(CNode::Ident(declared), span()).unwrap();
        let param_ident = ast.alloc(CNode::Ident(param), span()).unwrap();
        let int_lit = ast.alloc(CNode::IntLiteral(one), span()).unwrap();
        let char_lit = ast
            .alloc(
                CNode::CharLiteral {
                    value: one,
                    encoding: stratum_c_ast::CharEncoding::Narrow,
                },
                span(),
            )
            .unwrap();
        let binary = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Add,
                    lhs: int_lit,
                    rhs: int_lit,
                },
                span(),
            )
            .unwrap();
        let bool_lit = ast.alloc(CNode::BoolLiteral(true), span()).unwrap();
        let float_lit = ast.alloc(CNode::FloatLiteral(float), span()).unwrap();
        let double_lit = ast.alloc(CNode::FloatLiteral(double), span()).unwrap();
        let long_double_lit = ast.alloc(CNode::FloatLiteral(long_double), span()).unwrap();
        let string_lit = ast.alloc(CNode::StringLiteral(text), span()).unwrap();
        let nullptr = ast.alloc(CNode::Nullptr, span()).unwrap();
        let cast = ast
            .alloc(
                CNode::Cast {
                    type_name: TypeName {
                        specifiers: specs(vec![TypeSpecifier::Decimal32]),
                        declarator: Declarator::default(),
                    },
                    expr: int_lit,
                },
                span(),
            )
            .unwrap();
        let address = ast
            .alloc(
                CNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: int_lit,
                },
                span(),
            )
            .unwrap();
        let plus = ast
            .alloc(
                CNode::Unary {
                    op: UnaryOp::Plus,
                    operand: int_lit,
                },
                span(),
            )
            .unwrap();
        let same_conditional = ast
            .alloc(
                CNode::Conditional {
                    cond: bool_lit,
                    then_expr: int_lit,
                    else_expr: int_lit,
                },
                span(),
            )
            .unwrap();
        let mismatched_conditional = ast
            .alloc(
                CNode::Conditional {
                    cond: bool_lit,
                    then_expr: int_lit,
                    else_expr: string_lit,
                },
                span(),
            )
            .unwrap();
        let comma = ast
            .alloc(
                CNode::Comma {
                    lhs: int_lit,
                    rhs: string_lit,
                },
                span(),
            )
            .unwrap();
        let unknown = ast
            .alloc(CNode::TranslationUnit(Vec::new()), span())
            .unwrap();

        let mut lowering = CLowering::new(&ast);
        lowering.error(span(), "forced");
        assert_eq!(lowering.diagnostics.len(), 1);
        lowering.define_type(alias, CGenericType::Bool);
        lowering.define_type(alias, ptr(CGenericType::Bool));
        assert_eq!(
            lowering.generic_expr_type(ident),
            Some(ptr(CGenericType::Bool))
        );
        assert_eq!(
            lowering.generic_expr_type(int_lit),
            Some(CGenericType::UnsignedInteger(IntegerRank::LongLong))
        );
        assert_eq!(
            lowering.generic_expr_type(char_lit),
            Some(CGenericType::SignedInteger(IntegerRank::Int))
        );
        assert_eq!(
            lowering.generic_expr_type(binary),
            Some(CGenericType::UnsignedInteger(IntegerRank::LongLong))
        );
        assert_eq!(
            lowering.generic_expr_type(bool_lit),
            Some(CGenericType::Bool)
        );
        assert_eq!(
            lowering.generic_expr_type(float_lit),
            Some(CGenericType::Float(FloatRank::Float))
        );
        assert_eq!(
            lowering.generic_expr_type(double_lit),
            Some(CGenericType::Float(FloatRank::Double))
        );
        assert_eq!(
            lowering.generic_expr_type(long_double_lit),
            Some(CGenericType::Float(FloatRank::LongDouble))
        );
        assert_eq!(
            lowering.generic_expr_type(string_lit),
            Some(ptr(CGenericType::PlainChar))
        );
        assert_eq!(
            lowering.generic_expr_type(nullptr),
            Some(CGenericType::Nullptr)
        );
        assert_eq!(
            lowering.generic_expr_type(cast),
            Some(CGenericType::Float(FloatRank::Decimal32))
        );
        assert_eq!(
            lowering.generic_expr_type(address),
            Some(ptr(CGenericType::UnsignedInteger(IntegerRank::LongLong)))
        );
        assert_eq!(
            lowering.generic_expr_type(plus),
            Some(CGenericType::UnsignedInteger(IntegerRank::LongLong))
        );
        assert_eq!(
            lowering.generic_expr_type(same_conditional),
            Some(CGenericType::UnsignedInteger(IntegerRank::LongLong))
        );
        assert_eq!(lowering.generic_expr_type(mismatched_conditional), None);
        assert_eq!(
            lowering.generic_expr_type(comma),
            Some(ptr(CGenericType::PlainChar))
        );
        assert_eq!(lowering.generic_expr_type(unknown), None);

        let pointer_decl = [Derivation::Pointer {
            qualifiers: Vec::new(),
        }];
        let array_decl = [Derivation::Array { size: None }];
        let function_decl = [Derivation::Function {
            params: Vec::new(),
            variadic: false,
            has_prototype: true,
        }];
        assert_eq!(
            CLowering::generic_type_from_declaration(&int_specs(), &pointer_decl),
            ptr(CGenericType::SignedInteger(IntegerRank::Int))
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(&int_specs(), &array_decl),
            CGenericType::Array {
                element: Box::new(CGenericType::SignedInteger(IntegerRank::Int)),
                length: None,
            }
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(&int_specs(), &function_decl),
            CGenericType::Function {
                params: Vec::new(),
                ret: Box::new(CGenericType::SignedInteger(IntegerRank::Int)),
                variadic: false,
                has_prototype: true,
            }
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(&specs(vec![TypeSpecifier::Void]), &[]),
            CGenericType::Void
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(&specs(vec![TypeSpecifier::Bool]), &[]),
            CGenericType::Bool
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(&specs(vec![TypeSpecifier::Decimal128]), &[]),
            CGenericType::Float(FloatRank::Decimal128)
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(&specs(vec![TypeSpecifier::Decimal64]), &[]),
            CGenericType::Float(FloatRank::Decimal64)
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(
                &specs(vec![TypeSpecifier::Double, TypeSpecifier::Long]),
                &[],
            ),
            CGenericType::Float(FloatRank::LongDouble)
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(&specs(vec![TypeSpecifier::Double]), &[]),
            CGenericType::Float(FloatRank::Double)
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(&specs(vec![TypeSpecifier::Float]), &[]),
            CGenericType::Float(FloatRank::Float)
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(
                &specs(vec![TypeSpecifier::Char, TypeSpecifier::Signed]),
                &[],
            ),
            CGenericType::SignedInteger(IntegerRank::Char)
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(
                &specs(vec![TypeSpecifier::Char, TypeSpecifier::Unsigned]),
                &[],
            ),
            CGenericType::UnsignedInteger(IntegerRank::Char)
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(&specs(vec![TypeSpecifier::Char]), &[]),
            CGenericType::PlainChar
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(
                &specs(vec![TypeSpecifier::TypedefName(alias)]),
                &[],
            ),
            CGenericType::Named(alias)
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(
                &specs(vec![TypeSpecifier::Struct {
                    tag: None,
                    fields: None,
                }]),
                &[],
            ),
            CGenericType::Tag {
                kind: CGenericTag::Struct,
                name: None,
                tag_id: None,
            }
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(
                &specs(vec![TypeSpecifier::Union {
                    tag: None,
                    fields: None,
                }]),
                &[],
            ),
            CGenericType::Tag {
                kind: CGenericTag::Union,
                name: None,
                tag_id: None,
            }
        );
        assert_eq!(
            CLowering::generic_type_from_declaration(
                &specs(vec![TypeSpecifier::Enum {
                    tag: None,
                    enumerators: None,
                }]),
                &[],
            ),
            CGenericType::Tag {
                kind: CGenericTag::Enum,
                name: None,
                tag_id: None,
            }
        );

        lowering.define_declarator_type(&int_specs(), &Declarator::default());
        lowering.define_declarator_type(
            &specs(vec![TypeSpecifier::Unsigned]),
            &Declarator {
                name: Some(declared),
                derivations: Vec::new(),
            },
        );
        assert_eq!(
            lowering.generic_expr_type(declared_ident),
            Some(CGenericType::UnsignedInteger(IntegerRank::Int))
        );
        lowering.define_function_parameters(&Declarator {
            name: None,
            derivations: vec![Derivation::Function {
                params: vec![ParamDecl {
                    specifiers: specs(vec![TypeSpecifier::Float]),
                    declarator: Declarator {
                        name: Some(param),
                        derivations: Vec::new(),
                    },
                }],
                variadic: false,
                has_prototype: true,
            }],
        });
        assert_eq!(
            lowering.generic_expr_type(param_ident),
            Some(CGenericType::Float(FloatRank::Float))
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "directly covers the generic type inference conversion table"
    )]
    fn generic_type_inference_covers_remaining_edges() {
        let mut ast = CAst::new();
        let one = ast.intern("1").unwrap();
        let unsigned = ast.intern("1u").unwrap();
        let float = ast.intern("1.0f").unwrap();
        let function_name = ast.intern("function_like").unwrap();
        let alias = ast.intern("Alias").unwrap();
        let recursive = ast.intern("Recursive").unwrap();
        let missing_alias = ast.intern("MissingAlias").unwrap();

        let one_lit = ast.alloc(CNode::IntLiteral(one), span()).unwrap();
        let unsigned_lit = ast.alloc(CNode::IntLiteral(unsigned), span()).unwrap();
        let float_lit = ast.alloc(CNode::FloatLiteral(float), span()).unwrap();
        let function_ident = ast.alloc(CNode::Ident(function_name), span()).unwrap();
        let add_ints = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Add,
                    lhs: one_lit,
                    rhs: one_lit,
                },
                span(),
            )
            .unwrap();
        let address_of_int = ast
            .alloc(
                CNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: one_lit,
                },
                span(),
            )
            .unwrap();
        let deref_int = ast
            .alloc(
                CNode::Unary {
                    op: UnaryOp::Deref,
                    operand: address_of_int,
                },
                span(),
            )
            .unwrap();
        let deref_non_pointer = ast
            .alloc(
                CNode::Unary {
                    op: UnaryOp::Deref,
                    operand: one_lit,
                },
                span(),
            )
            .unwrap();
        let address_of_binary = ast
            .alloc(
                CNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: add_ints,
                },
                span(),
            )
            .unwrap();
        let add_ptr_int = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Add,
                    lhs: address_of_int,
                    rhs: one_lit,
                },
                span(),
            )
            .unwrap();
        let add_int_ptr = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Add,
                    lhs: one_lit,
                    rhs: address_of_int,
                },
                span(),
            )
            .unwrap();
        let sub_ptr_int = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Sub,
                    lhs: address_of_int,
                    rhs: one_lit,
                },
                span(),
            )
            .unwrap();
        let sub_ptr_ptr = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Sub,
                    lhs: address_of_int,
                    rhs: address_of_int,
                },
                span(),
            )
            .unwrap();
        let sub_ints = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Sub,
                    lhs: one_lit,
                    rhs: one_lit,
                },
                span(),
            )
            .unwrap();
        let compare = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Lt,
                    lhs: one_lit,
                    rhs: one_lit,
                },
                span(),
            )
            .unwrap();
        let shift = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Shl,
                    lhs: one_lit,
                    rhs: one_lit,
                },
                span(),
            )
            .unwrap();
        let rem = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Rem,
                    lhs: one_lit,
                    rhs: unsigned_lit,
                },
                span(),
            )
            .unwrap();
        let mul_float = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Mul,
                    lhs: one_lit,
                    rhs: float_lit,
                },
                span(),
            )
            .unwrap();

        let mut lowering = CLowering::new(&ast);
        lowering.define_type(
            function_name,
            CGenericType::Function {
                params: vec![CGenericType::SignedInteger(IntegerRank::Int)],
                ret: Box::new(CGenericType::Bool),
                variadic: true,
                has_prototype: true,
            },
        );
        assert_eq!(
            lowering.generic_expr_type(function_ident),
            Some(ptr(CGenericType::Function {
                params: vec![CGenericType::SignedInteger(IntegerRank::Int)],
                ret: Box::new(CGenericType::Bool),
                variadic: true,
                has_prototype: true,
            }))
        );
        assert_eq!(
            lowering.generic_expr_type(deref_int),
            Some(CGenericType::SignedInteger(IntegerRank::Int))
        );
        assert_eq!(lowering.generic_expr_type(deref_non_pointer), None);
        assert_eq!(
            lowering.generic_expr_type(address_of_binary),
            Some(ptr(CGenericType::SignedInteger(IntegerRank::Int)))
        );
        assert_eq!(
            lowering.generic_expr_type(add_ptr_int),
            Some(ptr(CGenericType::SignedInteger(IntegerRank::Int)))
        );
        assert_eq!(
            lowering.generic_expr_type(add_int_ptr),
            Some(ptr(CGenericType::SignedInteger(IntegerRank::Int)))
        );
        assert_eq!(
            lowering.generic_expr_type(sub_ptr_int),
            Some(ptr(CGenericType::SignedInteger(IntegerRank::Int)))
        );
        assert_eq!(
            lowering.generic_expr_type(sub_ptr_ptr),
            Some(CGenericType::SignedInteger(IntegerRank::Long))
        );
        assert_eq!(
            lowering.generic_expr_type(sub_ints),
            Some(CGenericType::SignedInteger(IntegerRank::Int))
        );
        assert_eq!(
            lowering.generic_expr_type(compare),
            Some(CGenericType::SignedInteger(IntegerRank::Int))
        );
        assert_eq!(
            lowering.generic_expr_type(shift),
            Some(CGenericType::SignedInteger(IntegerRank::Int))
        );
        assert_eq!(
            lowering.generic_expr_type(rem),
            Some(CGenericType::UnsignedInteger(IntegerRank::Int))
        );
        assert_eq!(
            lowering.generic_expr_type(mul_float),
            Some(CGenericType::Float(FloatRank::Float))
        );

        let function_decl = [Derivation::Function {
            params: vec![ParamDecl {
                specifiers: specs(vec![TypeSpecifier::Unsigned, TypeSpecifier::Long]),
                declarator: Declarator::default(),
            }],
            variadic: true,
            has_prototype: true,
        }];
        assert_eq!(
            CLowering::generic_type_from_declaration(&int_specs(), &function_decl),
            CGenericType::Function {
                params: vec![CGenericType::UnsignedInteger(IntegerRank::Long)],
                ret: Box::new(CGenericType::SignedInteger(IntegerRank::Int)),
                variadic: true,
                has_prototype: true,
            }
        );

        lowering.define_alias(alias, CGenericType::SignedInteger(IntegerRank::Int));
        assert!(lowering.generic_types_compatible(
            &CGenericType::Named(alias),
            &CGenericType::SignedInteger(IntegerRank::Int),
        ));
        lowering.define_alias(alias, CGenericType::SignedInteger(IntegerRank::Long));
        assert!(lowering.generic_types_compatible(
            &CGenericType::Named(alias),
            &CGenericType::SignedInteger(IntegerRank::Long),
        ));
        lowering.define_alias(recursive, CGenericType::Named(recursive));
        assert!(!lowering.generic_types_compatible(
            &CGenericType::Named(recursive),
            &CGenericType::SignedInteger(IntegerRank::Int),
        ));
        assert_eq!(
            lowering.canonical_generic_type(&CGenericType::Named(missing_alias), 0),
            CGenericType::Named(missing_alias)
        );
        assert_eq!(
            lowering.composite_generic_type(&CGenericType::Bool, &CGenericType::PlainChar),
            CGenericType::Other
        );
        assert_eq!(
            lowering.canonical_generic_type(
                &CGenericType::Function {
                    params: vec![CGenericType::Named(alias)],
                    ret: Box::new(CGenericType::Named(alias)),
                    variadic: false,
                    has_prototype: true,
                },
                0,
            ),
            CGenericType::Function {
                params: vec![CGenericType::SignedInteger(IntegerRank::Long)],
                ret: Box::new(CGenericType::SignedInteger(IntegerRank::Long)),
                variadic: false,
                has_prototype: true,
            }
        );

        assert_eq!(
            lowering.usual_integer_type(
                &CGenericType::SignedInteger(IntegerRank::Short),
                &CGenericType::SignedInteger(IntegerRank::LongLong),
            ),
            Some(CGenericType::SignedInteger(IntegerRank::LongLong))
        );
        assert_eq!(
            lowering.usual_integer_type(
                &CGenericType::UnsignedInteger(IntegerRank::Short),
                &CGenericType::UnsignedInteger(IntegerRank::Long),
            ),
            Some(CGenericType::UnsignedInteger(IntegerRank::Long))
        );
        assert_eq!(
            lowering.usual_integer_type(
                &CGenericType::SignedInteger(IntegerRank::Int),
                &CGenericType::UnsignedInteger(IntegerRank::Long),
            ),
            Some(CGenericType::UnsignedInteger(IntegerRank::Long))
        );
        assert_eq!(
            lowering.usual_integer_type(&CGenericType::Other, &CGenericType::Bool),
            None
        );
        assert_eq!(
            lowering.usual_arithmetic_type(
                &CGenericType::Bool,
                &CGenericType::Float(FloatRank::Float),
            ),
            Some(CGenericType::Float(FloatRank::Float))
        );

        for ty in [
            CGenericType::Bool,
            CGenericType::PlainChar,
            CGenericType::SignedInteger(IntegerRank::Char),
            CGenericType::UnsignedInteger(IntegerRank::Short),
        ] {
            assert_eq!(
                lowering.integer_promote(&ty),
                Some(CGenericType::SignedInteger(IntegerRank::Int))
            );
            assert!(CLowering::is_integer_type(&ty));
        }
        assert_eq!(
            lowering.integer_promote(&CGenericType::SignedInteger(IntegerRank::Long)),
            Some(CGenericType::SignedInteger(IntegerRank::Long))
        );
        assert_eq!(
            lowering.integer_promote(&CGenericType::UnsignedInteger(IntegerRank::Long)),
            Some(CGenericType::UnsignedInteger(IntegerRank::Long))
        );
        assert_eq!(
            lowering.integer_promote(&CGenericType::Float(FloatRank::Float)),
            None
        );
        assert!(!CLowering::is_integer_type(&CGenericType::Float(
            FloatRank::Float
        )));

        assert_eq!(
            CLowering::max_integer_rank(IntegerRank::Char, IntegerRank::Char),
            IntegerRank::Char
        );
        assert_eq!(
            CLowering::max_integer_rank(IntegerRank::Short, IntegerRank::Char),
            IntegerRank::Short
        );
        assert_eq!(
            CLowering::max_integer_rank(IntegerRank::Int, IntegerRank::Short),
            IntegerRank::Int
        );
        assert_eq!(
            CLowering::max_float_rank(FloatRank::Float, FloatRank::Float),
            Some(FloatRank::Float)
        );
        assert_eq!(
            CLowering::max_float_rank(FloatRank::Double, FloatRank::Float),
            Some(FloatRank::Double)
        );
        assert_eq!(
            CLowering::max_float_rank(FloatRank::LongDouble, FloatRank::Double),
            Some(FloatRank::LongDouble)
        );
        assert_eq!(
            CLowering::max_float_rank(FloatRank::Decimal32, FloatRank::LongDouble),
            None
        );
        assert_eq!(
            CLowering::max_float_rank(FloatRank::Decimal64, FloatRank::Decimal32),
            Some(FloatRank::Decimal64)
        );
        assert_eq!(
            CLowering::max_float_rank(FloatRank::Decimal128, FloatRank::Decimal64),
            Some(FloatRank::Decimal128)
        );

        let atomic = TypeSpecifier::Atomic(Box::new(TypeName {
            specifiers: specs(vec![TypeSpecifier::Unsigned]),
            declarator: Declarator::default(),
        }));
        let atomic_ty = CLowering::generic_type_from_declaration(&specs(vec![atomic]), &[]);
        assert_eq!(
            atomic_ty,
            CGenericType::Qualified {
                inner: Box::new(CGenericType::UnsignedInteger(IntegerRank::Int)),
                qualifiers: stratum_hir::Qualifiers {
                    is_atomic: true,
                    ..stratum_hir::Qualifiers::default()
                },
            }
        );
        assert_eq!(
            lowering.adjust_generic_type(atomic_ty),
            CGenericType::UnsignedInteger(IntegerRank::Int)
        );
        for specifier in [
            TypeSpecifier::Complex,
            TypeSpecifier::Imaginary,
            TypeSpecifier::BitInt(one_lit),
            TypeSpecifier::Typeof {
                operand: TypeofOperand::Expr(one_lit),
                unqualified: false,
            },
        ] {
            assert_eq!(
                CLowering::generic_type_from_declaration(&specs(vec![specifier]), &[]),
                CGenericType::Other
            );
        }

        lowering.define_type(alias, CGenericType::Bool);
        assert_eq!(lowering.lookup_type(alias), Some(CGenericType::Bool));
        lowering.define_alias(alias, CGenericType::PlainChar);
        assert!(
            lowering
                .generic_types_compatible(&CGenericType::Named(alias), &CGenericType::PlainChar,)
        );
    }

    #[test]
    fn typedef_lowers_to_type_alias() {
        let out = dump("typedef int myint; myint x;");
        assert!(out.contains("typedef myint = i32"), "got: {out}");
        assert!(out.contains("var x: myint"), "got: {out}");
    }

    #[test]
    fn struct_definition_lowers_to_record() {
        let out = dump("struct Point { int x; int y; };");
        assert!(out.contains("struct Point"), "got: {out}");
        assert!(out.contains("field x: i32"), "got: {out}");
        assert!(out.contains("field y: i32"), "got: {out}");
    }

    #[test]
    fn union_definition_lowers_to_record() {
        let out = dump("union U { int i; float f; };");
        assert!(out.contains("union U"), "got: {out}");
        assert!(out.contains("field i: i32"), "got: {out}");
        assert!(out.contains("field f: f32"), "got: {out}");
    }

    #[test]
    fn anonymous_aggregates_and_unnamed_bitfields_lower() {
        let out = dump("union { struct { int x; }; unsigned : 3; } u; enum { A };");
        assert!(out.contains("union <anonymous>"), "got: {out}");
        assert!(out.contains("field <unnamed>: u32 :"), "got: {out}");
        assert!(out.contains("enum <anonymous>"), "got: {out}");
    }

    #[test]
    fn bitfields_are_preserved() {
        let out = dump("struct Flags { unsigned a : 1; unsigned b : 3; };");
        assert!(out.contains("field a: u32 : "), "got: {out}");
        assert!(out.contains("int 1"), "got: {out}");
    }

    #[test]
    fn enum_definition_lowers_to_enumeration() {
        let out = dump("enum Color { Red, Green = 5, Blue };");
        assert!(out.contains("enum Color"), "got: {out}");
        assert!(out.contains("variant Red"), "got: {out}");
        assert!(out.contains("variant Green"), "got: {out}");
        assert!(out.contains("int 5"), "got: {out}");
    }

    #[test]
    fn struct_with_variable_emits_record_and_var() {
        let out = dump("struct P { int x; } p;");
        assert!(out.contains("struct P"), "got: {out}");
        assert!(out.contains("var p: struct P"), "got: {out}");
    }

    #[test]
    fn aggregate_initializer_lowers_to_init_list() {
        let out = dump("int a[3] = { 1, 2, 3 };");
        assert!(out.contains("init-list"), "got: {out}");
        assert!(out.contains("int 1"), "got: {out}");
        assert!(out.contains("int 3"), "got: {out}");
    }

    #[test]
    fn nested_aggregate_initializer() {
        let out = dump("int m[2][2] = { { 1, 2 }, { 3, 4 } };");
        let lists = out.matches("init-list").count();
        assert!(lists >= 3, "expected nested init lists, got: {out}");
    }

    #[test]
    fn lowering_is_total_no_errors_on_rich_input() {
        let src = "
            typedef unsigned long size_t;
            struct Node { int value; struct Node *next; };
            enum E { A, B = 2, C };
            static int counter = 0;
            int sum(int *xs, int n, ...) {
                int total = 0;
                for (int i = 0; i < n; i++) {
                    switch (xs[i]) {
                        case 0: continue;
                        default: total += xs[i] ? xs[i] : -1;
                    }
                }
                return total;
            }
        ";
        let ast = build(src);
        let result = lower(&ast).unwrap();
        assert!(!result.has_errors(), "got: {:?}", result.diagnostics);
    }

    #[test]
    fn designated_initializers_lower_with_designators() {
        let out = dump("struct P { int x; int y; }; struct P p = { .y = 2, .x = 1 };");
        assert!(out.contains("init-list"), "got: {out}");
        assert!(out.contains("designator .y"), "got: {out}");
        assert!(out.contains("designator .x"), "got: {out}");
    }

    #[test]
    fn array_index_designators_lower() {
        let out = dump("int a[4] = { [2] = 9, [0] = 1 };");
        assert!(out.contains("init-list"), "got: {out}");
        assert!(out.contains("designator []"), "got: {out}");
    }

    #[test]
    fn separate_interners_resolve_names() {
        let out = dump("int g; void f(void) { g = 1; }");
        assert!(out.contains("name `g`"), "got: {out}");
    }

    #[test]
    fn lowering_empty_ast_uses_synthetic_root_span() {
        let ast = CAst::new();
        let lowered = lower(&ast).unwrap();
        assert_eq!(lowered.hir.dump_root(), "module\n");

        let mut hir = HirContext::new();
        let root = CBridge.lower(&ast, &mut hir).unwrap();
        assert_eq!(hir.dump(root), "module\n");
        assert_eq!(hir.root(), Some(root));
    }

    #[test]
    fn hir_bridge_reports_lowering_diagnostics() {
        let mut ast = CAst::new();
        let name = ast.intern("x").unwrap();
        let bad = ast.intern("09").unwrap();
        let expr = ast.alloc(CNode::IntLiteral(bad), span()).unwrap();
        let decl = ast
            .alloc(
                CNode::Declaration {
                    specifiers: int_specs(),
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(name),
                            derivations: Vec::new(),
                        },
                        init: Some(expr),
                    }],
                },
                span(),
            )
            .unwrap();
        let root = ast
            .alloc(CNode::TranslationUnit(vec![decl]), span())
            .unwrap();
        ast.set_root(root);
        let mut hir = HirContext::new();

        let error = CBridge
            .lower(&ast, &mut hir)
            .err()
            .map(|err| err.to_string());
        assert_eq!(
            error.as_deref(),
            Some("lowering produced diagnostics that cannot cross HirBridge")
        );
        assert_eq!(hir.root(), None);
    }

    #[test]
    fn non_declaration_top_level_items_are_ignored() {
        let mut ast = CAst::new();
        let sym = ast.intern("1").unwrap();
        let literal = ast.alloc(CNode::IntLiteral(sym), span()).unwrap();
        let root = ast
            .alloc(CNode::TranslationUnit(vec![literal]), span())
            .unwrap();
        ast.set_root(root);

        let lowered = lower(&ast).unwrap();
        assert_eq!(lowered.hir.dump_root(), "module\n");
    }

    #[test]
    fn nameless_declarators_do_not_emit_typedefs_or_variables() {
        let mut ast = CAst::new();
        let node = ast
            .alloc(
                CNode::Declaration {
                    specifiers: int_specs(),
                    declarators: Vec::new(),
                },
                span(),
            )
            .unwrap();
        let init = InitDeclarator {
            declarator: Declarator::default(),
            init: None,
        };
        let mut typedef_specs = int_specs();
        typedef_specs.storage.push(StorageClass::Typedef);
        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();
        let mut out = Vec::new();

        lowering
            .lower_declaration(
                &mut hir,
                &typedef_specs,
                core::slice::from_ref(&init),
                node,
                &mut out,
            )
            .unwrap();
        lowering
            .lower_declaration(&mut hir, &int_specs(), &[init], node, &mut out)
            .unwrap();
        assert_eq!(out, [] as [stratum_arena::Id<stratum_hir::HirNode>; 0]);
    }

    #[test]
    fn anonymous_function_and_non_function_declarator_handling() {
        let mut ast = CAst::new();
        let node = ast
            .alloc(
                CNode::Declaration {
                    specifiers: int_specs(),
                    declarators: Vec::new(),
                },
                span(),
            )
            .unwrap();
        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();

        let int_base = CGenericType::SignedInteger(IntegerRank::Int);
        let anon_fn_decl = Declarator {
            name: None,
            derivations: vec![Derivation::Function {
                params: Vec::new(),
                variadic: false,
                has_prototype: true,
            }],
        };
        let function = lowering
            .lower_function(
                &mut hir,
                &int_specs(),
                None,
                &int_base,
                &anon_fn_decl,
                None,
                node,
            )
            .unwrap();
        assert!(hir.dump(function).contains("function <anonymous>() -> i32"));
        assert!(matches!(
            lowering.lower_function(
                &mut hir,
                &int_specs(),
                None,
                &int_base,
                &Declarator::default(),
                None,
                node,
            ),
            Err(crate::Error::UnexpectedAstNode(_))
        ));
        let ptr_only = Declarator {
            name: None,
            derivations: vec![Derivation::Pointer {
                qualifiers: Vec::new(),
            }],
        };
        assert!(matches!(
            lowering.lower_function(
                &mut hir,
                &int_specs(),
                None,
                &int_base,
                &ptr_only,
                None,
                node
            ),
            Err(crate::Error::UnexpectedAstNode(_))
        ));
        let ptr_to_fn = Declarator {
            name: None,
            derivations: vec![
                Derivation::Pointer {
                    qualifiers: Vec::new(),
                },
                Derivation::Function {
                    params: Vec::new(),
                    variadic: false,
                    has_prototype: true,
                },
            ],
        };
        assert!(matches!(
            lowering.lower_function(
                &mut hir,
                &int_specs(),
                None,
                &int_base,
                &ptr_to_fn,
                None,
                node,
            ),
            Err(crate::Error::UnexpectedAstNode(_))
        ));
    }

    #[test]
    fn typedef_storage_is_ignored_by_decl_flags() {
        let mut specs = int_specs();
        specs.storage.push(StorageClass::Typedef);
        let flags = CLowering::decl_flags(&specs);
        assert_eq!(flags.storage, None);
    }

    #[test]
    fn float_literal_type_enforces_exact_case_and_syntax() {
        let mut ast = CAst::new();
        let valid_cases = [
            ("1.0", FloatRank::Double),
            ("1.0f", FloatRank::Float),
            ("1.0F", FloatRank::Float),
            ("1.0l", FloatRank::LongDouble),
            ("1.0L", FloatRank::LongDouble),
            ("1.0df", FloatRank::Decimal32),
            ("1.0DF", FloatRank::Decimal32),
            ("1.0dd", FloatRank::Decimal64),
            ("1.0DD", FloatRank::Decimal64),
            ("1.0dl", FloatRank::Decimal128),
            ("1.0DL", FloatRank::Decimal128),
            ("0x1p0", FloatRank::Double),
            ("0x1.fp-2f", FloatRank::Float),
            ("0x1p0L", FloatRank::LongDouble),
        ];
        let invalid_cases = [
            "1.0dF", "1.0Df", "1.0Dd", "1.0dD", "1.0Dl", "1.0dL", "0x1p0df", "0x1p0dl", "0x1.0",
            "1.2.3", "1.0xyz", "inff", "nanl",
        ];
        let valid_syms: Vec<_> = valid_cases
            .iter()
            .map(|&(s, r)| (ast.intern(s).unwrap(), s, r))
            .collect();
        let invalid_syms: Vec<_> = invalid_cases
            .iter()
            .map(|&s| (ast.intern(s).unwrap(), s))
            .collect();
        let lowering = CLowering::new(&ast);
        for (sym, text, expected) in valid_syms {
            assert_eq!(
                lowering.float_literal_type(sym),
                Some(CGenericType::Float(expected)),
                "expected valid float rank for `{text}`"
            );
        }
        for (sym, text) in invalid_syms {
            assert_eq!(
                lowering.float_literal_type(sym),
                None,
                "expected invalid float literal `{text}` to return None"
            );
        }
    }

    #[test]
    fn pop_scope_at_root_keeps_root_scope_intact() {
        let ast = CAst::new();
        let mut lowering = CLowering::new(&ast);
        lowering.pop_scope();
        assert_eq!(lowering.scopes.len(), 1);
        assert_eq!(lowering.type_aliases.len(), 1);
    }

    #[test]
    fn non_translation_unit_root_lowers_to_empty_module() {
        let mut ast = CAst::new();
        let sym = ast.intern("0").unwrap();
        let root = ast.alloc(CNode::IntLiteral(sym), span()).unwrap();
        ast.set_root(root);

        let lowered = lower(&ast).unwrap();
        assert_eq!(lowered.hir.dump_root(), "module\n");
    }

    #[test]
    fn generic_binary_add_with_pointer_and_float_has_no_type() {
        let mut ast = CAst::new();
        let ptr_sym = ast.intern("p").unwrap();
        let float_sym = ast.intern("1.0").unwrap();
        let ptr_expr = ast.alloc(CNode::Ident(ptr_sym), span()).unwrap();
        let float_expr = ast.alloc(CNode::FloatLiteral(float_sym), span()).unwrap();
        let ptr_plus_float = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Add,
                    lhs: ptr_expr,
                    rhs: float_expr,
                },
                span(),
            )
            .unwrap();
        let float_plus_ptr = ast
            .alloc(
                CNode::Binary {
                    op: BinaryOp::Add,
                    lhs: float_expr,
                    rhs: ptr_expr,
                },
                span(),
            )
            .unwrap();

        let mut lowering = CLowering::new(&ast);
        lowering.define_type(ptr_sym, ptr(CGenericType::SignedInteger(IntegerRank::Int)));
        assert_eq!(lowering.generic_expr_type(ptr_plus_float), None);
        assert_eq!(lowering.generic_expr_type(float_plus_ptr), None);
    }

    #[test]
    fn nested_named_and_anonymous_records_and_enums_inside_struct_fields_lower() {
        let out = dump(
            "struct Outer { \
                 struct Inner { int a; } s; \
                 union { int x; float y; }; \
                 union NamedU { int u; } nu; \
                 enum { E0 = 1 } e1; \
                 enum NamedE { E1 = 2 } e2; \
             };",
        );
        assert!(out.contains("struct Inner"), "got: {out}");
        assert!(out.contains("union __c_anon_0"), "got: {out}");
        assert!(out.contains("union NamedU"), "got: {out}");
        assert!(out.contains("enum __c_anon_1"), "got: {out}");
        assert!(out.contains("enum NamedE"), "got: {out}");
        assert!(out.contains("struct Outer"), "got: {out}");
    }

    #[test]
    fn anon_tag_allocation_avoids_existing_c_anon_collisions_on_roundtrip() {
        let src = "\
            struct Outer { struct { int a; } x; struct { int b; }; };
            int f(struct Outer o) { return o.x.a + o.b; }
        ";
        let hir1 = lower(&build(src)).unwrap().hir;
        let res1 = stratum_hir::resolve(&hir1).unwrap();
        assert!(
            !res1.has_errors(),
            "pass 1 errors: {:?}",
            res1.diagnostics()
        );

        let raised_c = crate::raise::raise(&hir1).unwrap();
        let hir2 = lower(&build(&raised_c)).unwrap().hir;
        let res2 = stratum_hir::resolve(&hir2).unwrap();
        assert!(
            !res2.has_errors(),
            "pass 2 errors on raised C:\n{raised_c}\nerrors: {:?}",
            res2.diagnostics()
        );
    }

    #[test]
    fn programmatic_declaratorless_atomic_tag_ref_is_rejected_without_polluting_scopes() {
        let sp = Span::point(FileId::from_raw(0), 0);
        for mk_spec in [
            |tag| TypeSpecifier::Enum {
                tag: Some(tag),
                enumerators: None,
            },
            |tag| TypeSpecifier::Struct {
                tag: Some(tag),
                fields: None,
            },
            |tag| TypeSpecifier::Union {
                tag: Some(tag),
                fields: None,
            },
        ] {
            let mut ast = CAst::new();
            let tag = ast.intern("Fwd").unwrap();
            let inner_tn = TypeName {
                specifiers: DeclSpecifiers {
                    type_specifiers: vec![mk_spec(tag)],
                    ..DeclSpecifiers::default()
                },
                declarator: Declarator::default(),
            };
            let decl = ast
                .alloc(
                    CNode::Declaration {
                        specifiers: DeclSpecifiers {
                            type_specifiers: vec![TypeSpecifier::Atomic(Box::new(inner_tn))],
                            ..DeclSpecifiers::default()
                        },
                        declarators: Vec::new(),
                    },
                    sp,
                )
                .unwrap();
            let tu = ast.alloc(CNode::TranslationUnit(vec![decl]), sp).unwrap();
            ast.set_root(tu);
            let lowered = lower(&ast).unwrap();
            assert!(
                lowered.has_errors(),
                "programmatic declaratorless `_Atomic(tag);` must be diagnosed"
            );
        }
    }

    #[test]
    fn review_batch8_round3_r3_r4_hoisted_incomplete_array_and_param_regressions() {
        // R-3: Arrays (including pointer-to-array, typedef, struct member, type-name, function
        // return, and function parameter declarators) whose element type is an incomplete tag
        // completed by a hoisted inline definition must be diagnosed during lowering.
        for bad in [
            "typedef struct S A[sizeof(struct S { int x; })];",
            "typedef struct S (*PA)[sizeof(struct S { int x; })];",
            "typedef struct S S; typedef S A[sizeof(struct S { int x; })];",
            "struct S (*p)[sizeof(struct S { int x; })] = 0;",
            "struct S (*p)[2][sizeof(struct S { int x; })] = 0;",
            "struct S (*p)[sizeof(struct S { int x; })][2] = 0;",
            "struct Outer { struct S (*p)[1]; struct S { int x; } s; };",
            "struct Outer { struct S (*p)[sizeof(struct S { int x; })]; };",
            "int f(void) { return (int)sizeof(struct S (*)[1]) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { return (int)sizeof(struct S (*)[sizeof(struct S { int x; })]); }",
            "void f(struct S a[sizeof(struct S { int x; })]) { (void)a; }",
            "void f(struct S (*p)[sizeof(struct S { int x; })]) { (void)p; }",
            "void f(struct S a[1], struct S { int x; } *b) { (void)a; (void)b; }",
            "void f(struct S (*p)[1], struct S { int x; } *b);",
            "struct S (*f(void))[sizeof(struct S { int x; })];",
            "int f(void) { return ((enum E (*)[sizeof(enum E { A = 1 })])0) != 0; }",
            "void f(void (*fp)(struct S a[sizeof(struct S { int x; })]));",
        ] {
            let lowered = lower(&build(bad)).unwrap();
            assert!(
                lowered.has_errors(),
                "R-3 expected lowering error for `{bad}`, got ok"
            );
        }

        // R-3 positive controls: intervening pointer/function derivations make the array element
        // complete, and already-complete outer tags shadowed inside array bounds remain valid.
        let lp64 = stratum_hir::ResolveLayout {
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 16,
            int_width: stratum_hir::IntWidth::W32,
        };
        for ok in [
            "struct S *a[sizeof(struct S { int x; })];",
            "typedef struct S *PA[sizeof(struct S { int x; })];",
            "void f(struct S *a[sizeof(struct S { int x; })]) { (void)a; }",
            "struct S *(*p)[sizeof(struct S { int x; })] = 0;",
            "struct Outer { struct S *(*p)[1]; struct S { int x; } s; };",
            "int f(void) { return (int)sizeof(struct S *(*)[1]) + (int)sizeof(struct S { int x; }); }",
            "struct S (*a[sizeof(struct S { int x; })])(void);",
            "struct S { int a; }; void f(void) { struct S (*p)[sizeof(struct S { int x; })] = 0; (void)p; }",
            "typedef struct S *SP; SP a[sizeof(struct S { int x; })];",
        ] {
            let lowered = lower(&build(ok)).unwrap();
            assert!(
                !lowered.has_errors(),
                "R-3 expected lowering success for `{ok}`, got diagnostics: {:?}",
                lowered.diagnostics
            );
            let res = stratum_hir::resolve_with_layout(&lowered.hir, Some(lp64)).unwrap();
            assert!(
                !res.has_errors(),
                "R-3 expected HIR sema success for `{ok}`, got diagnostics: {:?}",
                res.diagnostics()
            );
        }

        // R-4: In function definitions, an incomplete object-type parameter completed by a later
        // parameter must be diagnosed by both C lowering and HIR semantic resolution.
        for bad in [
            "int f(struct S a, struct S { int x; } *b) { return a.x + b->x; }",
            "int f(struct S a, int b[sizeof(struct S { int x; })]) { return a.x + b[0]; }",
            "int f(union U a, union U { int x; } *b) { return a.x + b->x; }",
            "int f(enum E a, enum E { A = 1 } b) { return a + b; }",
            "int f(const struct S a, struct S { int x; } *b) { return a.x + b->x; }",
        ] {
            let lowered = lower(&build(bad)).unwrap();
            assert!(
                lowered.has_errors(),
                "R-4 expected lowering error for `{bad}`, got ok"
            );
            let res = stratum_hir::resolve(&lowered.hir).unwrap();
            assert!(
                res.has_errors(),
                "R-4 expected HIR sema error for `{bad}`, got ok"
            );
        }

        // R-4 positive controls: non-definition prototypes, pointer parameters, earlier-completed
        // parameters, and single unnamed unqualified `void` remain valid.
        for ok in [
            "int f(struct S a, struct S { int x; } *b);",
            "int f(struct S *a, struct S { int x; } *b) { return a->x + b->x; }",
            "int f(struct S *a, int b[sizeof(struct S { int x; })]) { return a->x + b[0]; }",
            "int f(struct S { int x; } a, struct S b) { return a.x + b.x; }",
            "int f(void) { return 0; }",
        ] {
            let lowered = lower(&build(ok)).unwrap();
            assert!(
                !lowered.has_errors(),
                "R-4 expected lowering success for `{ok}`, got diagnostics: {:?}",
                lowered.diagnostics
            );
            let res = stratum_hir::resolve(&lowered.hir).unwrap();
            assert!(
                !res.has_errors(),
                "R-4 expected HIR sema success for `{ok}`, got diagnostics: {:?}",
                res.diagnostics()
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers data-model ranks, _Generic types, and incomplete-check expr type edges"
    )]
    fn data_model_generic_and_expression_type_edge_cases() {
        use super::{CDataModel, lower_with_data_model};
        use stratum_hir::{IntRank, IntWidth};

        // Custom data models for `size_rank` Short/Char and `char32_rank` Int/Long.
        let short_ptr_dm = CDataModel {
            ptr_width: IntWidth::W16,
            short_width: IntWidth::W16,
            int_width: IntWidth::W32,
            long_width: IntWidth::W32,
            long_long_width: IntWidth::W64,
            ..CDataModel::lp64()
        };
        let char_ptr_dm = CDataModel {
            ptr_width: IntWidth::W8,
            ..short_ptr_dm
        };
        assert_eq!(short_ptr_dm.size_rank(), IntegerRank::Short);
        assert_eq!(char_ptr_dm.size_rank(), IntegerRank::Char);
        assert_eq!(CDataModel::lp64().char32_rank(), IntegerRank::Int);
        assert_eq!(CDataModel::avr16().char32_rank(), IntegerRank::Long);

        let empty_ast = build("int x;");
        let r_short = lower_with_data_model(&empty_ast, short_ptr_dm).unwrap();
        assert_eq!(r_short.hir.size_type_rank(), Some(IntRank::Short));
        let r_char = lower_with_data_model(&empty_ast, char_ptr_dm).unwrap();
        assert_eq!(r_char.hir.size_type_rank(), Some(IntRank::Char));

        // `_Generic` over char/string encodings, floats, decimal32, promotions, pre-inc,
        // conditional unknown arms, void typedef param, uncertain return, and fn-typedef param.
        let gen_src = "
            typedef void VoidT;
            typedef int FnT(int);
            struct Tag { int x; };
            struct Tag ret_tag(int);
            int take_void(VoidT);
            int f(double d, int a, _Decimal32 d32, FnT fn_param) {
                return _Generic(-d, double: 1, default: 2)
                    + _Generic(++a, int: 1, default: 2)
                    + _Generic(1 ? 1 : undecl, default: 1)
                    + _Generic(1 ? undecl : 1, default: 1)
                    + _Generic(u8'a', unsigned char: 1, default: 2)
                    + _Generic(u'a', unsigned short: 1, default: 2)
                    + _Generic(U'a', unsigned int: 1, unsigned long: 2, default: 3)
                    + _Generic(L'a', int: 1, unsigned short: 2, default: 3)
                    + _Generic(L\"a\", int *: 1, unsigned short *: 2, default: 3)
                    + _Generic(u\"a\", unsigned short *: 1, default: 2)
                    + _Generic(U\"a\", unsigned int *: 1, unsigned long *: 2, default: 3)
                    + _Generic(1.0 + 1, double: 1, default: 2)
                    + _Generic(1LL + 1UL, unsigned long long: 1, default: 2)
                    + _Generic(1L + 1U, unsigned long: 1, long: 2, default: 3)
                    + _Generic(d32 + d32, _Decimal32: 1, default: 2)
                    + _Generic(&ret_tag, int *: 1, default: 2)
                    + _Generic(&take_void, int (*)(void): 1, default: 2)
                    + _Generic(fn_param, int (*)(int): 1, default: 2);
            }
        ";
        let gen_ast = build(gen_src);
        for dm in [
            CDataModel::lp64(),
            CDataModel::llp64(),
            CDataModel::ilp32(),
            CDataModel::avr16(),
        ] {
            let res = lower_with_data_model(&gen_ast, dm).unwrap();
            assert!(!res.has_errors(), "{dm:?}: {:?}", res.diagnostics);
        }

        // `IncompleteCheck` expression-type paths: pointer/zero ternary, pointer +/- unknown,
        // non-pointer member/call, undeclared postfix.
        let inc_expr_src = "
            void f(int *p, int *q, int x) {
                (void)(1 ? p : 0);
                (void)(1 ? p : 1);
                (void)(1 ? 0 : p);
                (void)(1 ? 1 : p);
                (void)(1 ? p : false);
                (void)(1 ? p : '\\0');
                (void)(1 ? p : q);
                (void)(p + undecl);
                (void)(undecl + p);
                (void)(p - undecl);
                (void)(p - q);
                (void)(undecl - p);
                (void)x->a;
                (void)x.a;
                (void)(p() + 1);
                (void)(x() + 1);
                undecl++;
            }
        ";
        let res_inc = lower(&build(inc_expr_src)).unwrap();
        assert!(!res_inc.has_errors(), "{:?}", res_inc.diagnostics);

        // Direct unit checks on internal generic-type helpers.
        let mut ast = CAst::new();
        let unk = ast.intern("Unk").unwrap();
        let cyc = ast.intern("Cyc").unwrap();
        let brk = ast.alloc(CNode::Break, span()).unwrap();
        let mut lowering = CLowering::new(&ast);
        lowering.define_alias(cyc, CGenericType::Named(cyc));

        assert_eq!(lowering.expr_type_for_incomplete_check(brk), None);
        assert_eq!(
            lowering.adjust_generic_type(CGenericType::Named(unk)),
            CGenericType::Named(unk)
        );
        assert_eq!(
            lowering.adjust_generic_type(CGenericType::Named(cyc)),
            CGenericType::Named(cyc)
        );
        assert_eq!(
            lowering.adjust_param_generic_type(CGenericType::Named(unk)),
            CGenericType::Named(unk)
        );
        assert_eq!(
            lowering.adjust_param_generic_type(CGenericType::Named(cyc)),
            CGenericType::Named(cyc)
        );
        assert_eq!(lowering.rank_width(IntegerRank::Char), IntWidth::W8);
        assert_eq!(lowering.rank_width(IntegerRank::Short), IntWidth::W16);
        assert_eq!(lowering.rank_width(IntegerRank::Int), IntWidth::W32);
        assert_eq!(lowering.rank_width(IntegerRank::Long), IntWidth::W64);
        assert_eq!(lowering.rank_width(IntegerRank::LongLong), IntWidth::W64);
        assert_eq!(CLowering::integer_rank_ord(IntegerRank::Char), 0);
        assert_eq!(CLowering::integer_rank_ord(IntegerRank::Short), 1);
        assert_eq!(CLowering::integer_rank_ord(IntegerRank::Int), 2);
        assert_eq!(CLowering::integer_rank_ord(IntegerRank::Long), 3);
        assert_eq!(CLowering::integer_rank_ord(IntegerRank::LongLong), 4);

        lowering.define_declarator_type_with_base(&CGenericType::Void, &Declarator::default());
        lowering.define_function_parameters(&Declarator {
            name: None,
            derivations: vec![
                Derivation::Pointer {
                    qualifiers: Vec::new(),
                },
                Derivation::Function {
                    params: vec![ParamDecl {
                        specifiers: int_specs(),
                        declarator: Declarator {
                            name: Some(unk),
                            derivations: Vec::new(),
                        },
                    }],
                    variadic: false,
                    has_prototype: true,
                },
            ],
        });
        assert!(lowering.lookup_type(unk).is_some());
    }

    #[test]
    fn incomplete_tag_tracking_and_completion_edge_cases() {
        use stratum_hir::{HirType, IntWidth, TagKind};

        // 1. Unnamed non-tag field (bitfield) before member access.
        let bf = lower(&build(
            "struct S { int : 3; int x; }; void f(struct S s) { (void)s.x; }",
        ))
        .unwrap();
        assert!(!bf.has_errors(), "{:?}", bf.diagnostics);

        // 2. Incomplete type-name checks (union, enum, kind mismatch, undeclared, self-completing).
        for src in [
            "union U; int f(void) { return (int)sizeof(union U); }",
            "enum E *p; int f(void) { return (int)sizeof(enum E); }",
            "union U; int f(void) { return (int)sizeof(struct U); }",
            "int f(void) { return (int)sizeof(struct Unseen); }",
            "struct Inc; int f(void) { return (int)sizeof(struct Inc[sizeof(struct Inc { int x; })]); }",
            "int f(void) { return (int)sizeof(struct Unseen2[sizeof(struct Unseen2 { int x; })]); }",
            "int f(void) { return (int)sizeof(struct Mismatch[sizeof(union Mismatch { int x; })]); }",
            "struct S; void f(struct S *p) { (void)((*p) + (*p)); }",
            "struct S; void f(struct S *p) { (void)((*p) + ((*p) + (int)sizeof(struct S { int x; }))); }",
            "struct S1; struct S2; void f(struct S1 *p, struct S2 *q) { (void)((*p) + (*q) + (int)sizeof(struct S1 { int x; })); }",
            "struct S; void f(struct S *p) { (void)sizeof(*p); (void)+(*p); (void)(p + 1); }",
            "struct S; struct S g(void); void f(void) { (void)g(); }",
            "struct S; union S { int a; };",
            "struct S; int x = (int)sizeof(union S { int a; });",
            "struct S; int x = (int)sizeof(enum S { A });",
            "union S; struct Outer { struct S { int a; } s; };",
            "struct S; struct Outer { union S { int a; } u; };",
            "struct S; struct Outer { enum S { A } e; };",
            "void f(void) { struct S; struct S a[sizeof(struct S { int x; })]; }",
            "struct S; struct Outer { struct S f[sizeof(struct S { int x; })]; };",
            "struct S; struct Outer { struct S f; };",
        ] {
            let _ = lower(&build(src)).unwrap();
        }

        // 3. Direct unit tests for depth caps, invalid tag_id, HirType::Array unwrapping,
        //    `lookup_tag_entry_by_hir_tag` kind mismatch, `record_incomplete_call_return_type_if_needed`,
        //    and mangling collisions in both `ast` and `cx` interners.
        let mut ast = CAst::new();
        let s_sym = ast.intern("S").unwrap();
        let a_sym = ast.intern("A").unwrap();
        let _ast_tag_col = ast.intern("__c_tag_0_S").unwrap();
        let _ast_enum_col = ast.intern("__c_enum_0_A").unwrap();
        let _ast_anon_col = ast.intern("__c_anon_0").unwrap();
        let mut lowering = CLowering::new(&ast);
        let mut hir = HirContext::new();
        let _cx_tag_col = hir.intern("__c_tag_1_S").unwrap();
        let _cx_enum_col = hir.intern("__c_enum_1_A").unwrap();
        let _cx_anon_col = hir.intern("__c_anon_1").unwrap();

        let scoped_tag = lowering.alloc_scoped_tag(&mut hir, s_sym).unwrap();
        assert_eq!(hir.resolve(scoped_tag).unwrap(), "__c_tag_2_S");
        let scoped_enum = lowering.alloc_scoped_enumerator(&mut hir, a_sym).unwrap();
        assert_eq!(hir.resolve(scoped_enum).unwrap(), "__c_enum_2_A");
        let anon_tag = lowering.alloc_anon_tag(&mut hir).unwrap();
        assert_eq!(hir.resolve(anon_tag).unwrap(), "__c_anon_2");

        lowering.define_tag_in_current_scope(s_sym, scoped_tag, TagKind::Struct);
        lowering.record_incomplete_type_name_after_lower(
            Some(super::PreLowerIncompleteTag::Undeclared(
                s_sym,
                TagKind::Union,
            )),
            span(),
            "incomplete",
        );
        assert!(
            lowering
                .lookup_tag_entry_by_hir_tag(scoped_tag, TagKind::Union)
                .is_none()
        );
        lowering.set_tag_fields(u32::MAX, Vec::new());
        assert_eq!(lowering.lookup_tag_field_type(0, s_sym, 33), None);

        let mut deep_ty = hir
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        for _ in 0..65 {
            deep_ty = hir
                .alloc_type(HirType::Array {
                    element: deep_ty,
                    length: Some(1),
                })
                .unwrap();
        }
        assert_eq!(lowering.incomplete_hir_object_tag(&hir, deep_ty), None);

        let int_g = CGenericType::SignedInteger(IntegerRank::Int);
        lowering.record_incomplete_call_return_type_if_needed(
            &CGenericType::Function {
                params: Vec::new(),
                ret: Box::new(int_g.clone()),
                variadic: false,
                has_prototype: true,
            },
            span(),
        );
        lowering.record_incomplete_call_return_type_if_needed(
            &CGenericType::Pointer(Box::new(int_g.clone())),
            span(),
        );
        lowering.record_incomplete_call_return_type_if_needed(&int_g, span());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers declaratorless enums/unions, nested records, typedef-fn, and specifier validation"
    )]
    fn declarations_records_enums_and_specifier_validation_edge_cases() {
        use stratum_arena::Symbol;
        use stratum_c_ast::{FieldDecl, TypeQualifier};

        // 1. Declaratorless `enum` validation (all 6 paths + inside struct), declaratorless
        //    `struct`/`union`/`_Atomic`, typedef errors, nested records, and storage validation.
        for src in [
            "struct E1; enum E1;",
            "enum E2 *p; enum E2;",
            "enum E3 { A3 }; enum E3;",
            "struct E4 { int x; }; void f4(void) { enum E4; }",
            "enum E5 { A5 }; void f5(void) { enum E5; }",
            "enum E6;",
            "struct OuterEnum { enum E7; int x; };",
            "inline struct S1 { int x; };",
            "_Noreturn struct S2 { int x; };",
            "static struct S3 { int x; };",
            "struct S4 { int x; }; void f_s4(void) { struct S4; }",
            "union U1;",
            "union U2 { int x; }; void f_u2(void) { union U2; }",
            "_Atomic(struct S5 { int x; });",
            "typedef inline int T1;",
            "typedef _Noreturn int T2;",
            "typedef int T3 = 1;",
            "typedef int FnT(void); _Atomic FnT fn_atomic;",
            "struct Inner { int x; }; void f_in(void) { struct Outer { struct Inner { int y; } a; }; }",
            "struct Fwd { int x; }; void f_fwd(void) { struct Outer { struct Fwd; union U; int y; }; }",
            "struct SA { _Static_assert(1, \"ok\"); int x; };",
            "typedef int T; struct BadField { T struct Inner { int x; } y; };",
            "struct S { int a; }; void f_shad(void) { struct S { struct Inner { int b; } x; }; }",
            "static static int d1;",
            "static extern int d2;",
            "static extern auto int d3;",
            "void p1(static int x);",
            "void p2(register register int x);",
            "void p3(inline int x);",
            "void p4(_Noreturn int x);",
        ] {
            let _ = lower(&build(src)).unwrap();
        }

        // 2. Hand-constructed AST edge cases:
        //    - StaticAssert with `message: None`
        //    - Record with: `FieldDecl { static_assert: Some(non_sa) }`,
        //      first field having `continues_declaration: true`,
        //      and unnamed field with pointer derivation to `struct S`
        //    - Unprototyped and unnamed `lower_typedef_function`
        //    - `lower_function` propagating error from `lower_function_params`
        //    - `validate_specifier_qualifier_list` rejecting storage / inline / noreturn
        let mut ast = CAst::new();
        let s_sym = ast.intern("S").unwrap();
        let f_sym = ast.intern("F").unwrap();
        let decl_fn_sym = ast.intern("fn_u").unwrap();
        let one_sym = ast.intern("1").unwrap();
        let one = ast.alloc(CNode::IntLiteral(one_sym), span()).unwrap();
        let brk = ast.alloc(CNode::Break, span()).unwrap();
        let sa_none = ast
            .alloc(
                CNode::StaticAssert {
                    cond: one,
                    message: None,
                },
                span(),
            )
            .unwrap();

        let weird_struct_decl = ast
            .alloc(
                CNode::Declaration {
                    specifiers: specs(vec![TypeSpecifier::Struct {
                        tag: Some(s_sym),
                        fields: Some(vec![
                            FieldDecl {
                                specifiers: DeclSpecifiers::default(),
                                declarator: Declarator::default(),
                                bit_width: None,
                                static_assert: Some(brk),
                                continues_declaration: false,
                            },
                            FieldDecl {
                                specifiers: int_specs(),
                                declarator: Declarator {
                                    name: Some(decl_fn_sym),
                                    derivations: Vec::new(),
                                },
                                bit_width: None,
                                static_assert: None,
                                continues_declaration: true,
                            },
                            FieldDecl {
                                specifiers: specs(vec![TypeSpecifier::Struct {
                                    tag: Some(s_sym),
                                    fields: None,
                                }]),
                                declarator: Declarator {
                                    name: None,
                                    derivations: vec![Derivation::Pointer {
                                        qualifiers: Vec::new(),
                                    }],
                                },
                                bit_width: None,
                                static_assert: None,
                                continues_declaration: false,
                            },
                        ]),
                    }]),
                    declarators: Vec::new(),
                },
                span(),
            )
            .unwrap();

        // Unprototyped `typedef int F(); F fn_u; F;` (unnamed + named typedef-function).
        let unproto_typedef = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        storage: vec![StorageClass::Typedef],
                        type_specifiers: vec![TypeSpecifier::Int],
                        ..DeclSpecifiers::default()
                    },
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(f_sym),
                            derivations: vec![Derivation::Function {
                                params: Vec::new(),
                                variadic: false,
                                has_prototype: false,
                            }],
                        },
                        init: None,
                    }],
                },
                span(),
            )
            .unwrap();
        let unproto_use = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        qualifiers: vec![TypeQualifier::Atomic],
                        type_specifiers: vec![TypeSpecifier::TypedefName(f_sym)],
                        ..DeclSpecifiers::default()
                    },
                    declarators: vec![
                        InitDeclarator {
                            declarator: Declarator {
                                name: Some(decl_fn_sym),
                                derivations: Vec::new(),
                            },
                            init: None,
                        },
                        InitDeclarator {
                            declarator: Declarator {
                                name: None,
                                derivations: Vec::new(),
                            },
                            init: None,
                        },
                    ],
                },
                span(),
            )
            .unwrap();

        let root = ast
            .alloc(
                CNode::TranslationUnit(vec![
                    sa_none,
                    weird_struct_decl,
                    unproto_typedef,
                    unproto_use,
                ]),
                span(),
            )
            .unwrap();
        ast.set_root(root);
        let lowered = lower(&ast).unwrap();
        assert!(lowered.has_errors());

        // `lower_function` parameter error propagation + `validate_specifier_qualifier_list`.
        let mut empty_ast = CAst::new();
        let empty_brk = empty_ast.alloc(CNode::Break, span()).unwrap();
        let bad_param_fn = empty_ast
            .alloc(
                CNode::FunctionDef {
                    specifiers: int_specs(),
                    declarator: Declarator {
                        name: None,
                        derivations: vec![Derivation::Function {
                            params: vec![ParamDecl {
                                specifiers: specs(vec![TypeSpecifier::TypedefName(
                                    Symbol::default(),
                                )]),
                                declarator: Declarator::default(),
                            }],
                            variadic: false,
                            has_prototype: true,
                        }],
                    },
                    body: empty_brk,
                },
                span(),
            )
            .unwrap();
        let mut lowering = CLowering::new(&empty_ast);
        let mut hir = HirContext::new();
        assert!(
            lowering
                .lower_function(
                    &mut hir,
                    &int_specs(),
                    None,
                    &CGenericType::SignedInteger(IntegerRank::Int),
                    &Declarator {
                        name: None,
                        derivations: vec![Derivation::Function {
                            params: vec![ParamDecl {
                                specifiers: specs(vec![TypeSpecifier::TypedefName(
                                    Symbol::default(),
                                )]),
                                declarator: Declarator::default(),
                            }],
                            variadic: false,
                            has_prototype: true,
                        }],
                    },
                    None,
                    bad_param_fn,
                )
                .is_err()
        );

        lowering.validate_specifier_qualifier_list(
            &DeclSpecifiers {
                storage: vec![StorageClass::Static],
                inline: true,
                ..int_specs()
            },
            span(),
            "type name",
        );
        lowering.validate_specifier_qualifier_list(
            &DeclSpecifiers {
                noreturn: true,
                ..int_specs()
            },
            span(),
            "type name",
        );
        assert_eq!(lowering.diagnostics.len(), 3);
    }
}

//! Reusable HIR symbol and type resolution pass.
//!
//! [`HirContext`] deliberately preserves unresolved names
//! ([`HirNode::Name`](crate::HirNode::Name)), `typedef` references
//! ([`HirType::Named`](crate::HirType::Named)), and `struct`/`union`/`enum` tags
//! ([`HirType::Tag`](crate::HirType::Tag)). Calling [`resolve`] produces a [`ResolvedHir`]
//! side-table over `&HirContext` containing canonical types, scoped symbol bindings, resolved
//! member field indices, evaluated constant expressions, and semantic diagnostics.

use crate::alloc_prelude::*;
use crate::context::{HirContext, HirNodeId, HirTypeId};
use crate::node::{DeclFlags, RecordKind};
use crate::types::{IntWidth, Qualifiers};
use core::ops::Index;
use stratum_arena::{Arena, Id, Symbol};
use stratum_diagnostics::{Diagnostic, Severity, Span};
use stratum_utils::{HashMap, HashSet};

/// Identifies a canonical [`ResolvedType`] inside a [`ResolvedHir`].
pub type ResolvedTypeId = Id<ResolvedType>;

/// Identifies a resolved [`HirSymbol`] inside a [`ResolvedHir`].
pub type HirSymbolId = Id<HirSymbol>;

/// Identifies a resolved `struct` or `union` definition inside a [`ResolvedHir`].
pub type RecordDefId = Id<RecordDef>;

/// Identifies a resolved `enum` definition inside a [`ResolvedHir`].
pub type EnumDefId = Id<EnumDef>;

/// A canonical, resolved HIR type with all `typedef` aliases and tag references resolved.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResolvedType {
    /// `void`
    Void,
    /// Boolean (`bool`).
    Bool,
    /// Fixed-width integer with explicit signedness.
    Int {
        /// Whether the integer is signed.
        signed: bool,
        /// Bit width.
        width: IntWidth,
    },
    /// Floating-point number of the given bit width (`32`, `64`, or `128`).
    Float {
        /// Bit width.
        bits: u32,
    },
    /// Pointer to `ResolvedTypeId`.
    Pointer(ResolvedTypeId),
    /// Array with optional compile-time element count.
    Array {
        /// Element type.
        element: ResolvedTypeId,
        /// Number of elements, if statically known.
        length: Option<u64>,
    },
    /// Function signature type.
    Function {
        /// Parameter types in declaration order.
        params: Vec<ResolvedTypeId>,
        /// Return type.
        ret: ResolvedTypeId,
        /// Whether the parameter list ends with `...`.
        variadic: bool,
        /// Whether the function type has a prototype (`false` for pre-C23 `()`).
        has_prototype: bool,
    },
    /// Reference to a resolved `struct` or `union` definition.
    Record(RecordDefId),
    /// Reference to a resolved `enum` definition.
    Enum(EnumDefId),
    /// Qualified wrapper around another resolved type.
    Qualified {
        /// Inner type.
        inner: ResolvedTypeId,
        /// Applied type qualifiers.
        qualifiers: Qualifiers,
    },
    /// Error recovery sentinel for ill-typed expressions or unresolved type names.
    Error,
}

/// One resolved field inside a [`RecordDef`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedField {
    /// Field name, or `None` for an unnamed bit-field.
    pub name: Option<Symbol>,
    /// Resolved field type.
    pub ty: ResolvedTypeId,
    /// Evaluated bit-field width in bits, if this field is a bit-field.
    pub bit_width: Option<u32>,
}

/// A resolved `struct` or `union` definition (or incomplete forward declaration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordDef {
    /// `struct` or `union`.
    pub kind: RecordKind,
    /// Tag name, if named.
    pub tag: Option<Symbol>,
    /// Resolved fields in declaration order.
    pub fields: Vec<ResolvedField>,
    /// `true` once the body has been defined; `false` for forward-declared incomplete tags.
    pub complete: bool,
    /// `true` if the struct's final member is a valid flexible array member (C11 §6.7.2.1p18),
    /// or if the union (possibly recursively) contains such a struct (C11 §6.7.2.1p3).
    pub has_flexible_array: bool,
    /// Defining [`HirNode::Record`](crate::HirNode::Record) node, if defined.
    pub node: Option<HirNodeId>,
}

/// One resolved enumerator inside an [`EnumDef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedEnumVariant {
    /// Enumerator name.
    pub name: Symbol,
    /// Evaluated integer constant value.
    pub value: i128,
}

/// A resolved `enum` definition (or incomplete forward declaration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumDef {
    /// Tag name, if named.
    pub tag: Option<Symbol>,
    /// Enumerators in declaration order.
    pub variants: Vec<ResolvedEnumVariant>,
    /// `true` once the enumerator list has been defined.
    pub complete: bool,
    /// Defining [`HirNode::Enumeration`](crate::HirNode::Enumeration) node, if defined.
    pub node: Option<HirNodeId>,
    /// Whether the underlying integer type chosen to represent all enumerators is signed.
    pub underlying_signed: bool,
    /// Bit width of the underlying integer type chosen to represent all enumerators.
    pub underlying_width: IntWidth,
}

/// Classification of a resolved [`HirSymbol`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HirSymbolKind {
    /// Function declaration or definition.
    Function {
        /// Canonical defining (or prototype) [`HirNode::Function`](crate::HirNode::Function) node.
        node: HirNodeId,
        /// Whether a body has been seen.
        defined: bool,
        /// Declaration flags.
        flags: DeclFlags,
    },
    /// Module-scope variable.
    GlobalVar {
        /// Defining [`HirNode::Var`](crate::HirNode::Var) node.
        node: HirNodeId,
        /// Declaration flags.
        flags: DeclFlags,
    },
    /// Function- or block-scope variable.
    LocalVar {
        /// Defining [`HirNode::Var`](crate::HirNode::Var) node.
        node: HirNodeId,
        /// Declaration flags.
        flags: DeclFlags,
    },
    /// Function parameter.
    Param {
        /// Owning [`HirNode::Function`](crate::HirNode::Function) node.
        func: HirNodeId,
        /// Zero-based parameter index.
        index: usize,
    },
    /// Named parameter in a [`HirType::Function`](crate::HirType::Function) prototype (e.g.
    /// `int (*fp)(int n, int a[n])`).
    PrototypeParam {
        /// Owning [`HirType::Function`](crate::HirType::Function) type node.
        func_type: HirTypeId,
        /// Zero-based parameter index.
        index: usize,
    },
    /// Enumerator constant in the ordinary value namespace.
    EnumConst {
        /// Owning [`EnumDefId`].
        enum_def: EnumDefId,
        /// Evaluated constant value.
        value: i128,
    },
    /// `typedef` type alias.
    TypeAlias {
        /// Defining [`HirNode::TypeAlias`](crate::HirNode::TypeAlias) node.
        node: HirNodeId,
    },
}

/// A resolved named entity in the ordinary identifier namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HirSymbol {
    /// Interned identifier name (from the owning [`HirContext`]).
    pub name: Symbol,
    /// Canonical resolved type of the symbol.
    pub ty: ResolvedTypeId,
    /// Symbol classification and defining node reference.
    pub kind: HirSymbolKind,
    /// Declaration source span.
    pub span: Span,
}

/// Side-table produced by [`resolve`] containing semantic resolution results over a [`HirContext`].
#[derive(Debug)]
pub struct ResolvedHir {
    pub(crate) types: Arena<ResolvedType>,
    pub(crate) type_intern: HashMap<ResolvedType, ResolvedTypeId>,
    pub(crate) symbols: Arena<HirSymbol>,
    pub(crate) records: Arena<RecordDef>,
    pub(crate) enums: Arena<EnumDef>,
    pub(crate) node_types: HashMap<HirNodeId, ResolvedTypeId>,
    pub(crate) name_resolutions: HashMap<HirNodeId, HirSymbolId>,
    pub(crate) param_symbols: HashMap<(HirNodeId, usize), HirSymbolId>,
    pub(crate) record_nodes: HashMap<HirNodeId, RecordDefId>,
    pub(crate) enum_nodes: HashMap<HirNodeId, EnumDefId>,
    pub(crate) hir_type_map: HashMap<HirTypeId, ResolvedTypeId>,
    pub(crate) type_alias_resolutions: HashMap<HirTypeId, HirSymbolId>,
    pub(crate) node_type_alias_resolutions: HashMap<HirNodeId, HirSymbolId>,
    pub(crate) node_pointee_type_alias_resolutions: HashMap<HirNodeId, HirSymbolId>,
    pub(crate) node_nested_type_alias_resolutions: HashMap<(HirNodeId, HirTypeId), HirSymbolId>,
    pub(crate) node_target_types: HashMap<HirNodeId, ResolvedTypeId>,
    pub(crate) member_fields: HashMap<HirNodeId, (RecordDefId, usize)>,
    pub(crate) member_field_paths: HashMap<HirNodeId, Vec<(RecordDefId, usize)>>,
    pub(crate) const_values: HashMap<HirNodeId, i128>,
    pub(crate) constexpr_values: HashMap<HirSymbolId, i128>,
    pub(crate) generic_selections: HashMap<HirNodeId, usize>,
    pub(crate) unresolved_bound_symbols: HashSet<HirSymbolId>,
    pub(crate) unresolved_bound_fields: HashSet<(RecordDefId, usize)>,
    pub(crate) diagnostics: Vec<Diagnostic>,
    pub(crate) layout: Option<ResolveLayout>,
    pub(crate) int_width: IntWidth,
    pub(crate) wchar_width: IntWidth,
    pub(crate) plain_char_signed: bool,
    pub(crate) utf8_string_unsigned: bool,
}

impl ResolvedHir {
    /// Returns the optional target [`ResolveLayout`] used during semantic resolution.
    #[must_use]
    pub const fn layout(&self) -> Option<ResolveLayout> {
        self.layout
    }

    /// Returns the target C `int` width used during semantic resolution (`W16` or `W32`).
    #[must_use]
    pub const fn int_width(&self) -> IntWidth {
        self.int_width
    }

    /// Returns the target C `wchar_t` width used during semantic resolution.
    #[must_use]
    pub const fn wchar_width(&self) -> IntWidth {
        self.wchar_width
    }

    /// Returns `true` if plain `char` is signed for this resolved HIR unit.
    #[must_use]
    pub const fn plain_char_signed(&self) -> bool {
        self.plain_char_signed
    }

    /// Returns `true` if UTF-8 string literals (`u8"..."`) are typed as `unsigned char[N]`
    /// (ISO C23) rather than `char[N]` (ISO C11/C17) for this resolved HIR unit.
    #[must_use]
    pub const fn utf8_string_unsigned(&self) -> bool {
        self.utf8_string_unsigned
    }

    /// Returns `true` if variable symbol `id` declared an explicit array bound expression that
    /// could not be statically evaluated (as opposed to an omitted `[]` bound).
    #[must_use]
    pub fn symbol_has_unresolved_array_bound(&self, id: HirSymbolId) -> bool {
        self.unresolved_bound_symbols.contains(&id)
    }

    /// Returns `true` if record field `(rec, field_index)` declared an explicit array bound
    /// expression that could not be statically evaluated (and is therefore not a flexible array
    /// member).
    #[must_use]
    pub fn field_has_unresolved_array_bound(&self, rec: RecordDefId, field_index: usize) -> bool {
        self.unresolved_bound_fields.contains(&(rec, field_index))
    }

    /// Returns the effective bit-field width if `expr` denotes a bit-field member access (or
    /// assignment / increment / decrement / comma / `_Generic` selection resolving to one).
    #[must_use]
    pub fn expr_bit_width(&self, cx: &HirContext, mut expr: HirNodeId) -> Option<u32> {
        let mut visited: HashSet<HirNodeId> = HashSet::default();
        while visited.insert(expr) {
            match cx.node(expr) {
                crate::HirNode::Member { .. } => {
                    let (rec_id, field_idx) = self.member_field(expr)?;
                    return self.record(rec_id).fields.get(field_idx)?.bit_width;
                }
                crate::HirNode::Assign { target, .. } => expr = *target,
                crate::HirNode::Comma { rhs, .. } => expr = *rhs,
                crate::HirNode::Postfix { operand, .. }
                | crate::HirNode::Unary {
                    op: crate::UnaryOp::PreInc | crate::UnaryOp::PreDec,
                    operand,
                } => expr = *operand,
                crate::HirNode::GenericSelection { associations, .. } => {
                    let idx = self.generic_selection(expr)?;
                    expr = associations.get(idx)?.expr;
                }
                _ => return None,
            }
        }
        None
    }

    /// Returns `true` if `expr` directly designates a bit-field member (unwrapping only
    /// `_Generic` selections, not assignments or increment/decrement expressions which yield
    /// non-lvalues).
    #[must_use]
    pub fn is_bit_field_designator(&self, cx: &HirContext, mut expr: HirNodeId) -> bool {
        let mut visited: HashSet<HirNodeId> = HashSet::default();
        while visited.insert(expr) {
            match cx.node(expr) {
                crate::HirNode::Member { .. } => {
                    return self
                        .member_field(expr)
                        .and_then(|(rec_id, field_idx)| self.record(rec_id).fields.get(field_idx))
                        .is_some_and(|field| field.bit_width.is_some());
                }
                crate::HirNode::GenericSelection { associations, .. } => {
                    let Some(next) = self
                        .generic_selection(expr)
                        .and_then(|idx| associations.get(idx))
                        .map(|assoc| assoc.expr)
                    else {
                        return false;
                    };
                    expr = next;
                }
                _ => return false,
            }
        }
        false
    }

    /// Returns all diagnostics collected during HIR resolution.
    #[must_use]
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Returns `true` if any error-severity diagnostic was reported.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|diag| diag.severity() == Severity::Error)
    }

    /// Returns the resolved type for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this [`ResolvedHir`].
    #[must_use]
    pub fn ty(&self, id: ResolvedTypeId) -> &ResolvedType {
        self.types.index(id)
    }

    /// Returns the resolved symbol for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this [`ResolvedHir`].
    #[must_use]
    pub fn symbol(&self, id: HirSymbolId) -> &HirSymbol {
        self.symbols.index(id)
    }

    /// Returns an iterator over all resolved symbols.
    pub fn symbols(&self) -> impl Iterator<Item = (HirSymbolId, &HirSymbol)> {
        self.symbols.iter()
    }

    /// Returns the resolved record definition for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this [`ResolvedHir`].
    #[must_use]
    pub fn record(&self, id: RecordDefId) -> &RecordDef {
        self.records.index(id)
    }

    /// Returns an iterator over all resolved `struct`/`union` definitions.
    pub fn records(&self) -> impl Iterator<Item = (RecordDefId, &RecordDef)> {
        self.records.iter()
    }

    /// Returns the resolved `enum` definition for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this [`ResolvedHir`].
    #[must_use]
    pub fn enum_def(&self, id: EnumDefId) -> &EnumDef {
        self.enums.index(id)
    }

    /// Returns an iterator over all resolved `enum` definitions.
    pub fn enums(&self) -> impl Iterator<Item = (EnumDefId, &EnumDef)> {
        self.enums.iter()
    }

    /// Returns the resolved type inferred for a HIR expression or declaration node.
    #[must_use]
    pub fn node_type(&self, id: HirNodeId) -> Option<ResolvedTypeId> {
        self.node_types.get(&id).copied()
    }

    /// Returns the [`HirSymbolId`] resolved for a `Name`, `Var`, `Function`, or `TypeAlias` node.
    #[must_use]
    pub fn resolution(&self, id: HirNodeId) -> Option<HirSymbolId> {
        self.name_resolutions.get(&id).copied()
    }

    /// Returns the [`HirSymbolId`] created for parameter `index` of function node `func`.
    #[must_use]
    pub fn param_symbol(&self, func: HirNodeId, index: usize) -> Option<HirSymbolId> {
        self.param_symbols.get(&(func, index)).copied()
    }

    /// Returns the [`RecordDefId`] produced by a [`HirNode::Record`](crate::HirNode::Record) node.
    #[must_use]
    pub fn record_for_node(&self, id: HirNodeId) -> Option<RecordDefId> {
        self.record_nodes.get(&id).copied()
    }

    /// Returns the [`EnumDefId`] produced by a
    /// [`HirNode::Enumeration`](crate::HirNode::Enumeration) node.
    #[must_use]
    pub fn enum_for_node(&self, id: HirNodeId) -> Option<EnumDefId> {
        self.enum_nodes.get(&id).copied()
    }

    /// Returns the canonical [`ResolvedTypeId`] corresponding to a raw [`HirTypeId`].
    #[must_use]
    pub fn resolved_hir_type(&self, id: HirTypeId) -> Option<ResolvedTypeId> {
        self.hir_type_map.get(&id).copied()
    }

    /// Returns the [`HirSymbolId`] of the `typedef` resolved for a
    /// [`HirType::Named`](crate::HirType::Named) type id, if any.
    #[must_use]
    pub fn type_alias_resolution(&self, id: HirTypeId) -> Option<HirSymbolId> {
        self.type_alias_resolutions.get(&id).copied()
    }

    /// Returns the scope-specific [`HirSymbolId`] of the top-level `typedef` name referenced by
    /// `id` (for `SizeofType`, `AlignofType`, `Cast`, `CompoundLiteral`, `Var`, or `TypeAlias`),
    /// immune to `HirTypeId` interning across shadowing scopes.
    #[must_use]
    pub fn node_type_alias_resolution(&self, id: HirNodeId) -> Option<HirSymbolId> {
        self.node_type_alias_resolutions.get(&id).copied()
    }

    /// Returns the scope-specific [`HirSymbolId`] of the pointee `typedef` name referenced by a
    /// pointer-to-typedef node `id` (e.g. `A *p` or `(A *)q`), if any.
    #[must_use]
    pub fn node_pointee_type_alias_resolution(&self, id: HirNodeId) -> Option<HirSymbolId> {
        self.node_pointee_type_alias_resolutions.get(&id).copied()
    }

    /// Returns the scope-specific [`HirSymbolId`] of the `typedef` resolved for a
    /// [`HirType::Named`](crate::HirType::Named) `ty` occurring anywhere inside `node`'s type
    /// tree (immune to `HirTypeId` reuse across shadowing scopes).
    #[must_use]
    pub fn node_type_alias_resolution_for(
        &self,
        node: HirNodeId,
        ty: HirTypeId,
    ) -> Option<HirSymbolId> {
        self.node_nested_type_alias_resolutions
            .get(&(node, ty))
            .copied()
    }

    /// Returns the scope-specific target [`ResolvedTypeId`] resolved for a
    /// [`HirNode::SizeofType`](crate::HirNode::SizeofType),
    /// [`HirNode::AlignofType`](crate::HirNode::AlignofType), or
    /// [`HirNode::Cast`](crate::HirNode::Cast) node.
    #[must_use]
    pub fn target_type(&self, id: HirNodeId) -> Option<ResolvedTypeId> {
        self.node_target_types.get(&id).copied()
    }

    /// Returns the resolved `(RecordDefId, field_index)` for a
    /// [`HirNode::Member`](crate::HirNode::Member) node.
    #[must_use]
    pub fn member_field(&self, id: HirNodeId) -> Option<(RecordDefId, usize)> {
        self.member_fields.get(&id).copied()
    }

    /// Returns the full chain of `(RecordDefId, field_index)` steps from the outer record down to
    /// the leaf field when a [`HirNode::Member`](crate::HirNode::Member) accesses a promoted field
    /// inside an anonymous `struct`/`union` member.
    #[must_use]
    pub fn member_field_path(&self, id: HirNodeId) -> Option<&[(RecordDefId, usize)]> {
        self.member_field_paths.get(&id).map(Vec::as_slice)
    }

    /// Returns the compile-time constant integer value evaluated for `id`, if any.
    #[must_use]
    pub fn const_value(&self, id: HirNodeId) -> Option<i128> {
        self.const_values.get(&id).copied()
    }

    /// Returns the compile-time integer value of a `constexpr` variable symbol, if any.
    #[must_use]
    pub fn constexpr_value(&self, id: HirSymbolId) -> Option<i128> {
        self.constexpr_values.get(&id).copied()
    }

    /// Returns the selected association index for a
    /// [`HirNode::GenericSelection`](crate::HirNode::GenericSelection) node.
    #[must_use]
    pub fn generic_selection(&self, id: HirNodeId) -> Option<usize> {
        self.generic_selections.get(&id).copied()
    }

    /// Strips any outer [`ResolvedType::Qualified`] wrappers from `ty`.
    #[must_use]
    pub fn unqualified(&self, mut ty: ResolvedTypeId) -> ResolvedTypeId {
        while let ResolvedType::Qualified { inner, .. } = self.ty(ty) {
            ty = *inner;
        }
        ty
    }

    /// Collects the merged [`Qualifiers`] from any outer [`ResolvedType::Qualified`] wrappers.
    #[must_use]
    pub fn qualifiers(&self, mut ty: ResolvedTypeId) -> Qualifiers {
        let mut out = Qualifiers::default();
        while let ResolvedType::Qualified { inner, qualifiers } = self.ty(ty) {
            out.is_const |= qualifiers.is_const;
            out.is_volatile |= qualifiers.is_volatile;
            out.is_restrict |= qualifiers.is_restrict;
            out.is_atomic |= qualifiers.is_atomic;
            ty = *inner;
        }
        out
    }

    /// Collects the merged [`Qualifiers`] across outer [`ResolvedType::Qualified`] wrappers and
    /// nested [`ResolvedType::Array`] element layers (per C11 §6.7.3p9, qualifiers on an array
    /// type reside on its element type).
    #[must_use]
    pub fn effective_qualifiers(&self, mut ty: ResolvedTypeId) -> Qualifiers {
        let mut out = Qualifiers::default();
        loop {
            match self.ty(ty) {
                ResolvedType::Qualified { inner, qualifiers } => {
                    out.is_const |= qualifiers.is_const;
                    out.is_volatile |= qualifiers.is_volatile;
                    out.is_restrict |= qualifiers.is_restrict;
                    out.is_atomic |= qualifiers.is_atomic;
                    ty = *inner;
                }
                ResolvedType::Array { element, .. } => {
                    ty = *element;
                }
                _ => break,
            }
        }
        out
    }

    /// Returns `true` if `ty` (ignoring qualifiers) is an integer, boolean, or complete enum type.
    #[must_use]
    pub fn is_integer(&self, ty: ResolvedTypeId) -> bool {
        match *self.ty(self.unqualified(ty)) {
            ResolvedType::Bool | ResolvedType::Int { .. } => true,
            ResolvedType::Enum(eid) => self.enums.index(eid).complete,
            _ => false,
        }
    }

    /// Returns `true` if `ty` (ignoring qualifiers) is a floating-point type.
    #[must_use]
    pub fn is_float(&self, ty: ResolvedTypeId) -> bool {
        matches!(self.ty(self.unqualified(ty)), ResolvedType::Float { .. })
    }

    /// Returns `true` if `ty` (ignoring qualifiers) is an integer or floating-point type.
    #[must_use]
    pub fn is_arithmetic(&self, ty: ResolvedTypeId) -> bool {
        self.is_integer(ty) || self.is_float(ty)
    }

    /// Returns `true` if `ty` (ignoring qualifiers) is a pointer type.
    #[must_use]
    pub fn is_pointer(&self, ty: ResolvedTypeId) -> bool {
        matches!(self.ty(self.unqualified(ty)), ResolvedType::Pointer(_))
    }

    /// Returns `true` if `ty` (ignoring qualifiers) is a scalar (arithmetic or pointer) type.
    #[must_use]
    pub fn is_scalar(&self, ty: ResolvedTypeId) -> bool {
        self.is_arithmetic(ty) || self.is_pointer(ty)
    }

    /// Returns `true` if `ty` (ignoring qualifiers) is `void`.
    #[must_use]
    pub fn is_void(&self, ty: ResolvedTypeId) -> bool {
        matches!(self.ty(self.unqualified(ty)), ResolvedType::Void)
    }

    /// Returns the underlying integer `(signed, width)` chosen for `enum` definition `id`.
    #[must_use]
    pub fn enum_underlying(&self, id: EnumDefId) -> (bool, IntWidth) {
        let edef = self.enums.index(id);
        (edef.underlying_signed, edef.underlying_width)
    }

    /// Returns `true` if `a` and `b` are structurally compatible (ignoring top-level qualifiers,
    /// preserving pointee/element qualifiers, and treating `enum` as compatible with its
    /// underlying integer type).
    #[must_use]
    pub fn types_compatible(&self, a: ResolvedTypeId, b: ResolvedTypeId) -> bool {
        self.types_compatible_inner(a, b, false)
    }

    /// Returns `true` if `a` and `b` denote the exact same type per C11 §6.7p3 `typedef`
    /// redeclaration rules (matching qualifiers, exact array bounds, distinct `enum` vs integer
    /// types, and exact function prototypes while ignoring top-level parameter qualifiers).
    #[must_use]
    pub(crate) fn types_identical_for_typedef(&self, a: ResolvedTypeId, b: ResolvedTypeId) -> bool {
        if self.qualifiers(a) != self.qualifiers(b) {
            return false;
        }
        let ua0 = self.unqualified(a);
        let ub0 = self.unqualified(b);
        if ua0 == ub0 {
            return true;
        }
        let mut stack = vec![(a, b, true)];
        let mut visited: HashSet<(ResolvedTypeId, ResolvedTypeId)> = HashSet::default();
        while let Some((cur_a, cur_b, cq)) = stack.pop() {
            if cq && self.qualifiers(cur_a) != self.qualifiers(cur_b) {
                return false;
            }
            let ua = self.unqualified(cur_a);
            let ub = self.unqualified(cur_b);
            if ua == ub || !visited.insert((ua, ub)) {
                continue;
            }
            match (self.ty(ua), self.ty(ub)) {
                (ResolvedType::Pointer(pa), ResolvedType::Pointer(pb)) => {
                    stack.push((*pa, *pb, true));
                }
                (
                    ResolvedType::Array {
                        element: ea,
                        length: la,
                    },
                    ResolvedType::Array {
                        element: eb,
                        length: lb,
                    },
                ) => {
                    if la != lb {
                        return false;
                    }
                    stack.push((*ea, *eb, true));
                }
                (
                    ResolvedType::Function {
                        params: pa,
                        ret: ra,
                        variadic: va,
                        has_prototype: ha,
                    },
                    ResolvedType::Function {
                        params: pb,
                        ret: rb,
                        variadic: vb,
                        has_prototype: hb,
                    },
                ) => {
                    if ha != hb || va != vb || pa.len() != pb.len() {
                        return false;
                    }
                    stack.push((*ra, *rb, true));
                    for (&xa, &xb) in pa.iter().zip(pb.iter()) {
                        stack.push((xa, xb, false));
                    }
                }
                _ => return false,
            }
        }
        true
    }

    /// Returns `true` if `a` and `b` represent the same object layout ignoring qualifiers, without
    /// treating unsized arrays (`T[]`) as matching sized arrays (`T[N]`). Used to decide whether
    /// layout-free static address bounds (`LayoutFreeBounds::InObject`) survive a pointer cast or
    /// conversion.
    #[must_use]
    pub(crate) fn types_same_layout_pointee(
        &self,
        mut a: ResolvedTypeId,
        mut b: ResolvedTypeId,
    ) -> bool {
        loop {
            a = self.unqualified(a);
            b = self.unqualified(b);
            if a == b {
                return true;
            }
            match (self.ty(a), self.ty(b)) {
                (
                    ResolvedType::Array {
                        element: ea,
                        length: Some(la),
                    },
                    ResolvedType::Array {
                        element: eb,
                        length: Some(lb),
                    },
                ) if la == lb => {
                    a = *ea;
                    b = *eb;
                }
                _ => return false,
            }
        }
    }

    /// Returns `true` if `a` and `b` are structurally compatible including matching top-level
    /// qualifiers (used for C11 `_Generic` association matching, where top-level qualifiers on the
    /// association type name are significant).
    #[must_use]
    pub fn types_compatible_qualified(&self, a: ResolvedTypeId, b: ResolvedTypeId) -> bool {
        self.types_compatible_inner(a, b, true)
    }

    fn is_default_arg_promoted_param(&self, ty: ResolvedTypeId) -> bool {
        match *self.ty(self.unqualified(ty)) {
            ResolvedType::Bool | ResolvedType::Float { bits: 32 } => false,
            ResolvedType::Int { width, .. } if width.bits() < self.int_width.bits() => false,
            _ => true,
        }
    }

    fn types_compatible_inner(
        &self,
        a: ResolvedTypeId,
        b: ResolvedTypeId,
        check_quals: bool,
    ) -> bool {
        if check_quals && self.qualifiers(a) != self.qualifiers(b) {
            return false;
        }
        let ua0 = self.unqualified(a);
        let ub0 = self.unqualified(b);
        if ua0 == ub0 {
            return true;
        }
        let mut stack = vec![(a, b, check_quals)];
        let mut visited: HashSet<(ResolvedTypeId, ResolvedTypeId)> = HashSet::default();
        while let Some((cur_a, cur_b, cq)) = stack.pop() {
            if cq && self.qualifiers(cur_a) != self.qualifiers(cur_b) {
                return false;
            }
            let ua = self.unqualified(cur_a);
            let ub = self.unqualified(cur_b);
            if ua == ub || !visited.insert((ua, ub)) {
                continue;
            }
            match (self.ty(ua), self.ty(ub)) {
                (ResolvedType::Enum(eid), ResolvedType::Int { signed, width })
                | (ResolvedType::Int { signed, width }, ResolvedType::Enum(eid)) => {
                    if !self.enums.index(*eid).complete {
                        return false;
                    }
                    let (es, ew) = self.enum_underlying(*eid);
                    if *signed != es || *width != ew {
                        return false;
                    }
                }
                (ResolvedType::Pointer(pa), ResolvedType::Pointer(pb)) => {
                    stack.push((*pa, *pb, true));
                }
                (
                    ResolvedType::Array {
                        element: ea,
                        length: la,
                    },
                    ResolvedType::Array {
                        element: eb,
                        length: lb,
                    },
                ) => {
                    if !(la.is_none() || lb.is_none() || la == lb) {
                        return false;
                    }
                    stack.push((*ea, *eb, true));
                }
                (
                    ResolvedType::Function {
                        params: pa,
                        ret: ra,
                        variadic: va,
                        has_prototype: ha,
                    },
                    ResolvedType::Function {
                        params: pb,
                        ret: rb,
                        variadic: vb,
                        has_prototype: hb,
                    },
                ) => {
                    stack.push((*ra, *rb, true));
                    match (*ha, *hb) {
                        (true, true) => {
                            if va != vb || pa.len() != pb.len() {
                                return false;
                            }
                            for (&xa, &xb) in pa.iter().zip(pb.iter()) {
                                stack.push((xa, xb, false));
                            }
                        }
                        (true, false) => {
                            if *va || !pa.iter().all(|&p| self.is_default_arg_promoted_param(p)) {
                                return false;
                            }
                        }
                        (false, true) => {
                            if *vb || !pb.iter().all(|&p| self.is_default_arg_promoted_param(p)) {
                                return false;
                            }
                        }
                        (false, false) => {}
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

/// Target ABI layout parameters used during HIR semantic resolution.
///
/// When supplied to [`resolve_with_layout`], `sizeof` and `_Alignof` expressions use the target's
/// `size_t` integer width (matching [`pointer_bytes`](Self::pointer_bytes)), pointer differences
/// use the corresponding signed `ptrdiff_t` width, and compile-time `sizeof`/`_Alignof`
/// expressions in enumerators, `case` labels, and array bounds are evaluated using this layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolveLayout {
    /// Width of a pointer (and `size_t` / `ptrdiff_t`) in bytes (`1`, `2`, `4`, or `8`).
    pub pointer_bytes: u8,
    /// Pointer alignment in bytes.
    pub pointer_align: u8,
    /// Maximum natural alignment for scalar integer types in bytes.
    pub max_int_align: u8,
    /// Alignment for 128-bit floating-point values in bytes.
    pub f128_align: u8,
    /// Width of the C `int` (and `unsigned int` / `enum`) type for integer promotions.
    pub int_width: IntWidth,
}

/// Runs symbol, tag, `typedef`, type, and constant-expression resolution over `cx` without a
/// target layout.
///
/// The input [`HirContext`] is never mutated; all semantic resolution facts and any
/// [`Diagnostic`]s are returned in a [`ResolvedHir`] side-table.
///
/// # Errors
///
/// Returns [`Error::Arena`](crate::Error::Arena) if any internal semantic arena exceeds `u32::MAX`
/// elements.
pub fn resolve(cx: &HirContext) -> crate::Result<ResolvedHir> {
    resolve_with_layout(cx, None)
}

/// Runs symbol, tag, `typedef`, type, and constant-expression resolution over `cx` using an
/// optional target [`ResolveLayout`].
///
/// The input [`HirContext`] is never mutated; all semantic resolution facts and any
/// [`Diagnostic`]s are returned in a [`ResolvedHir`] side-table.
///
/// # Errors
///
/// Returns [`Error::Arena`](crate::Error::Arena) if any internal semantic arena exceeds `u32::MAX`
/// elements.
pub fn resolve_with_layout(
    cx: &HirContext,
    layout: Option<ResolveLayout>,
) -> crate::Result<ResolvedHir> {
    crate::sema_analyzer::analyze(cx, layout)
}

#[cfg(test)]
mod unit_tests {
    use super::{ResolvedType, resolve};
    use crate::alloc_prelude::*;
    use crate::context::{HirContext, HirNodeId};
    use crate::node::{GenericAssociation, HirNode, UnaryOp};
    use crate::types::{IntWidth, Qualifiers};
    use stratum_diagnostics::{SourceMap, Span};

    fn span() -> Span {
        let mut map = SourceMap::new();
        let file = map.add_root("sema_unit.c", "int x;").unwrap();
        Span::new(file, 0, 1)
    }

    #[test]
    fn bit_field_queries_terminate_on_cyclic_nodes() {
        let s = span();
        let mut cx = HirContext::new();
        let root = cx.alloc(HirNode::Module(Vec::new()), s).unwrap();
        cx.set_root(root);
        let mut resolved = resolve(&cx).unwrap();

        let cyc_unary_raw = u32::try_from(cx.node_count()).unwrap();
        let cyc_unary = cx
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::PreInc,
                    operand: HirNodeId::from_raw(cyc_unary_raw),
                },
                s,
            )
            .unwrap();
        assert_eq!(resolved.expr_bit_width(&cx, cyc_unary), None);

        let lit = cx.alloc(HirNode::IntLiteral(0), s).unwrap();
        let cyc_generic_raw = u32::try_from(cx.node_count()).unwrap();
        let cyc_generic = cx
            .alloc(
                HirNode::GenericSelection {
                    controlling: lit,
                    associations: vec![GenericAssociation {
                        ty: None,
                        expr: HirNodeId::from_raw(cyc_generic_raw),
                    }],
                    selected: Some(0),
                },
                s,
            )
            .unwrap();
        resolved.generic_selections.insert(cyc_generic, 0);
        assert!(!resolved.is_bit_field_designator(&cx, cyc_generic));
    }

    #[test]
    fn types_same_layout_pointee_covers_array_lengths() {
        let s = span();
        let mut cx = HirContext::new();
        let root = cx.alloc(HirNode::Module(Vec::new()), s).unwrap();
        cx.set_root(root);
        let mut resolved = resolve(&cx).unwrap();

        let i32_ty = resolved
            .types
            .alloc(ResolvedType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let const_i32 = resolved
            .types
            .alloc(ResolvedType::Qualified {
                inner: i32_ty,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let arr_4 = resolved
            .types
            .alloc(ResolvedType::Array {
                element: i32_ty,
                length: Some(4),
            })
            .unwrap();
        let const_arr_4 = resolved
            .types
            .alloc(ResolvedType::Array {
                element: const_i32,
                length: Some(4),
            })
            .unwrap();
        let arr_5 = resolved
            .types
            .alloc(ResolvedType::Array {
                element: i32_ty,
                length: Some(5),
            })
            .unwrap();

        assert!(resolved.types_same_layout_pointee(arr_4, const_arr_4));
        assert!(!resolved.types_same_layout_pointee(arr_4, arr_5));
    }

    #[test]
    fn types_identical_for_typedef_covers_edge_cases() {
        let s = span();
        let mut cx = HirContext::new();
        let root = cx.alloc(HirNode::Module(Vec::new()), s).unwrap();
        cx.set_root(root);
        let mut resolved = resolve(&cx).unwrap();

        let i32_ty = resolved
            .types
            .alloc(ResolvedType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let const_i32 = resolved
            .types
            .alloc(ResolvedType::Qualified {
                inner: i32_ty,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        let ptr_i32 = resolved.types.alloc(ResolvedType::Pointer(i32_ty)).unwrap();
        let ptr_const_i32 = resolved
            .types
            .alloc(ResolvedType::Pointer(const_i32))
            .unwrap();

        assert!(!resolved.types_identical_for_typedef(const_i32, i32_ty));
        assert!(!resolved.types_identical_for_typedef(ptr_const_i32, ptr_i32));

        let fn_proto = resolved
            .types
            .alloc(ResolvedType::Function {
                params: vec![i32_ty],
                ret: i32_ty,
                variadic: false,
                has_prototype: true,
            })
            .unwrap();
        let fn_unproto = resolved
            .types
            .alloc(ResolvedType::Function {
                params: vec![i32_ty],
                ret: i32_ty,
                variadic: false,
                has_prototype: false,
            })
            .unwrap();
        let fn_variadic = resolved
            .types
            .alloc(ResolvedType::Function {
                params: vec![i32_ty],
                ret: i32_ty,
                variadic: true,
                has_prototype: true,
            })
            .unwrap();
        let fn_two_params = resolved
            .types
            .alloc(ResolvedType::Function {
                params: vec![i32_ty, i32_ty],
                ret: i32_ty,
                variadic: false,
                has_prototype: true,
            })
            .unwrap();
        let fn_const_param = resolved
            .types
            .alloc(ResolvedType::Function {
                params: vec![const_i32],
                ret: i32_ty,
                variadic: false,
                has_prototype: true,
            })
            .unwrap();

        assert!(!resolved.types_identical_for_typedef(fn_proto, fn_unproto));
        assert!(!resolved.types_identical_for_typedef(fn_proto, fn_variadic));
        assert!(!resolved.types_identical_for_typedef(fn_proto, fn_two_params));
        assert!(resolved.types_identical_for_typedef(fn_proto, fn_const_param));
    }
}

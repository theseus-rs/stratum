//! Scoped semantic analyzer over [`HirContext`].

use crate::alloc_prelude::*;
use crate::context::{CharEncoding, HirContext, HirNodeId, HirTypeId, StringEncoding};
use crate::node::{
    BinaryOp, DeclFlags, Designator, Field, GenericAssociation, HirInit, HirNode, Param,
    RecordKind, StorageClass, UnaryOp,
};
use crate::sema::{
    EnumDef, EnumDefId, HirSymbol, HirSymbolId, HirSymbolKind, RecordDef, RecordDefId,
    ResolveLayout, ResolvedEnumVariant, ResolvedField, ResolvedHir, ResolvedType, ResolvedTypeId,
};
use crate::types::{FloatRank, HirType, IntRank, IntWidth, Qualifiers, TagKind};
use core::ops::{Index, IndexMut};
use stratum_arena::{Arena, Id, Symbol};
use stratum_diagnostics::{Diagnostic, Label, Span};
use stratum_utils::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TagEntry {
    Record(RecordDefId),
    Enum(EnumDefId),
}

#[derive(Debug, Default)]
struct Scope {
    values: HashMap<Symbol, HirSymbolId>,
    /// Block-local composite type/rank overrides for `extern` and block-scope function
    /// redeclarations (C11 §6.2.7p4), keeping shared linkage identity without mutating outer scopes.
    value_types: HashMap<Symbol, (ResolvedTypeId, RankShapeId)>,
    tags: HashMap<Symbol, TagEntry>,
    last_anon_struct: Option<RecordDefId>,
    last_anon_union: Option<RecordDefId>,
    last_anon_enum: Option<EnumDefId>,
    /// Unique IDs for variably-modified declarations introduced in this block scope.
    vla_decls: Vec<u32>,
}

#[derive(Debug)]
struct SwitchFrame {
    scrutinee_ty: ResolvedTypeId,
    cases: HashSet<i128>,
    has_default: bool,
    active_vlas: Vec<u32>,
}

#[derive(Debug, Default)]
struct FunctionState {
    ret_ty: Option<ResolvedTypeId>,
    labels: HashSet<Symbol>,
    label_vlas: HashMap<Symbol, Vec<u32>>,
    gotos: Vec<(Symbol, Span, Vec<u32>)>,
    loop_depth: usize,
    switches: Vec<SwitchFrame>,
    next_vla_id: u32,
    active_vlas: Vec<u32>,
}

struct BuiltinTypes {
    void: ResolvedTypeId,
    bool_ty: ResolvedTypeId,
    plain_char_ty: ResolvedTypeId,
    u8_ty: ResolvedTypeId,
    u16_ty: ResolvedTypeId,
    u32_ty: ResolvedTypeId,
    wchar_ty: ResolvedTypeId,
    wchar_signed: bool,
    wchar_width: IntWidth,
    wchar_rank: IntRank,
    char32_rank: IntRank,
    int_width: IntWidth,
    int_ty: ResolvedTypeId,
    uint_ty: ResolvedTypeId,
    i32_ty: ResolvedTypeId,
    i64_ty: ResolvedTypeId,
    u64_ty: ResolvedTypeId,
    size_width: IntWidth,
    size_rank: IntRank,
    size_ty: ResolvedTypeId,
    ptrdiff_ty: ResolvedTypeId,
    f32_ty: ResolvedTypeId,
    f64_ty: ResolvedTypeId,
    f128_ty: ResolvedTypeId,
    ptr_void: ResolvedTypeId,
    error: ResolvedTypeId,
}

#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "tracks four orthogonal C11 file-scope declaration attributes (initializer, tentative def, internal linkage, thread_local)"
)]
struct GlobalVarState {
    has_initializer: bool,
    has_tentative_def: bool,
    is_internal: bool,
    is_thread_local: bool,
    decl_nodes: Vec<HirNodeId>,
    span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ArrayBound {
    /// Incomplete array type without a bound expression (`int a[]`).
    Unsized,
    /// Constant array bound with a concrete evaluated length.
    Known(u64),
    /// Layout-dependent integer constant expression (`int a[sizeof(int)]`) when resolving without
    /// a target layout. Not a VLA/variably-modified type, though concrete bounds need a layout.
    NeedsLayout,
    /// Runtime variable-length array bound (`int a[n]`) or invalid non-ICE bound.
    Vla,
}

impl ArrayBound {
    const fn length(self) -> Option<u64> {
        match self {
            Self::Known(n) => Some(n),
            Self::Unsized | Self::NeedsLayout | Self::Vla => None,
        }
    }

    const fn is_explicit(self) -> bool {
        !matches!(self, Self::Unsized)
    }

    const fn is_unresolved(self) -> bool {
        matches!(self, Self::NeedsLayout | Self::Vla)
    }

    const fn is_vla(self) -> bool {
        matches!(self, Self::Vla)
    }
}

type RankShapeId = Id<RankShape>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RankShape {
    Int {
        signed: bool,
        width: IntWidth,
        rank: Option<IntRank>,
    },
    Float {
        bits: u32,
        rank: Option<FloatRank>,
    },
    Pointer(RankShapeId),
    Array {
        element: RankShapeId,
        bound: ArrayBound,
    },
    Function {
        params: Vec<RankShapeId>,
        ret: RankShapeId,
        variadic: bool,
        has_prototype: bool,
    },
    Other(ResolvedTypeId),
}

#[derive(Debug, Clone, Copy)]
struct ExternalSymbolInfo {
    sym_id: HirSymbolId,
    /// Cumulative composite type across all external-linkage declarations for cross-block
    /// compatibility checks without leaking non-visible bounds/prototypes to unrelated scopes.
    compat_ty: ResolvedTypeId,
    compat_shape: Option<RankShapeId>,
}

enum LinkedLookup {
    /// Found in the current/enclosing block scope or file scope (`scopes[0]`).
    Visible {
        sym_id: HirSymbolId,
        ty: ResolvedTypeId,
        shape: Option<RankShapeId>,
    },
    /// Not visible in any enclosing scope, but previously declared with external linkage.
    HiddenExternal(ExternalSymbolInfo),
}

#[derive(Clone)]
struct PinnedSpecifier {
    ty: ResolvedTypeId,
    shape: RankShapeId,
    aliases: Vec<(HirTypeId, HirSymbolId)>,
}

const MAX_SEMA_DEPTH: usize = 256;
const MAX_CONST_EVAL_STEPS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ExprCacheContext {
    env_epoch: u64,
    unevaluated: bool,
    in_constexpr_init: bool,
    initializing_constexpr: Option<HirSymbolId>,
    in_func: bool,
}

struct Analyzer<'a> {
    cx: &'a HirContext,
    layout: Option<ResolveLayout>,
    out: ResolvedHir,
    builtins: BuiltinTypes,
    scopes: Vec<Scope>,
    /// External-linkage symbol table kept separate from file-scope lexical bindings (`scopes[0]`)
    /// so block-scope `extern` variables and function declarations do not leak into file scope.
    external_symbols: HashMap<Symbol, HirSymbolId>,
    /// Cumulative composite `(ty, shape)` across all linked declarations (both external and
    /// internal linkage) for cross-scope compatibility checks (C11 §6.2.7p2) without leaking
    /// non-visible bounds/prototypes to unrelated scopes (C11 §6.2.7p4).
    linked_compat: HashMap<HirSymbolId, (ResolvedTypeId, RankShapeId)>,
    func: Option<FunctionState>,
    rank_shapes: Arena<RankShape>,
    rank_shape_intern: HashMap<RankShape, RankShapeId>,
    resolved_rank_shapes: HashMap<ResolvedTypeId, RankShapeId>,
    hir_type_ranks: HashMap<HirTypeId, RankShapeId>,
    pinned_specifier_resolutions: HashMap<HirTypeId, PinnedSpecifier>,
    type_resolve_cache: HashMap<HirTypeId, (ExprCacheContext, ResolvedTypeId, RankShapeId)>,
    expr_resolve_cache: HashMap<HirNodeId, (ExprCacheContext, ResolvedTypeId, Option<RankShapeId>)>,
    env_epoch: u64,
    cutoff_events: usize,
    sema_visits: usize,
    max_sema_visits: usize,
    visit_limit_reported: bool,
    node_target_ranks: HashMap<HirNodeId, RankShapeId>,
    symbol_ranks: HashMap<HirSymbolId, RankShapeId>,
    field_ranks: HashMap<(RecordDefId, usize), RankShapeId>,
    node_ranks: HashMap<HirNodeId, RankShapeId>,
    global_var_states: HashMap<HirSymbolId, GlobalVarState>,
    global_var_order: Vec<HirSymbolId>,
    invalid_array_bounds: HashSet<HirTypeId>,
    resolving_types: HashSet<HirTypeId>,
    resolving_exprs: HashSet<HirNodeId>,
    resolving_stmts: HashSet<HirNodeId>,
    resolving_items: HashSet<HirNodeId>,
    recursion_depth: usize,
    depth_limit_reported: bool,
    unevaluated_depth: usize,
    reported_register_decays: HashSet<HirNodeId>,
    initializing_constexpr: Option<HirSymbolId>,
    in_constexpr_init: bool,
    constexpr_float_values: HashMap<HirSymbolId, ImmediateFloat>,
    constexpr_ptr_nonnull: HashMap<HirSymbolId, bool>,
    constexpr_ptr_base: HashMap<HirSymbolId, StaticBase>,
    constexpr_ptr_addr: HashMap<HirSymbolId, StaticAddr>,
    constexpr_ptr_carry: HashMap<HirSymbolId, AddrCarry>,
    constexpr_ptr_int_null: HashSet<HirSymbolId>,
    reported_nonconst_compound_lits: HashSet<HirNodeId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayoutFreeIce {
    Value(i128),
    NeedsLayout,
    Invalid,
}

pub(crate) fn analyze(
    cx: &HirContext,
    layout: Option<ResolveLayout>,
) -> crate::Result<ResolvedHir> {
    let mut analyzer = Analyzer::new(cx, layout)?;
    if let Some(root) = cx.root() {
        analyzer.resolve_node(root)?;
        analyzer.complete_tentative_arrays()?;
    }
    Ok(analyzer.out)
}

impl BuiltinTypes {
    fn resolve_size_rank(cx: &HirContext, size_width: IntWidth, int_width: IntWidth) -> IntRank {
        let default_rank = match size_width {
            IntWidth::W8 => IntRank::Char,
            IntWidth::W16 => {
                if int_width == IntWidth::W16 {
                    IntRank::Int
                } else {
                    IntRank::Short
                }
            }
            IntWidth::W32 => IntRank::Int,
            IntWidth::W64 => IntRank::Long,
        };
        cx.size_type_rank()
            .filter(|rank| {
                matches!(
                    (size_width, rank),
                    (IntWidth::W8, IntRank::Char | IntRank::PlainChar)
                        | (IntWidth::W16, IntRank::Short | IntRank::Int)
                        | (IntWidth::W32, IntRank::Int | IntRank::Long)
                        | (IntWidth::W64, IntRank::Long | IntRank::LongLong)
                )
            })
            .unwrap_or(default_rank)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "interns all target-dependent primitive builtin types once"
    )]
    fn new(
        cx: &HirContext,
        out: &mut ResolvedHir,
        layout: Option<ResolveLayout>,
    ) -> crate::Result<Self> {
        let void = intern_type(out, ResolvedType::Void)?;
        let bool_ty = intern_type(out, ResolvedType::Bool)?;
        let plain_char_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: cx.plain_char_signed(),
                width: IntWidth::W8,
            },
        )?;
        let u8_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: false,
                width: IntWidth::W8,
            },
        )?;
        let u16_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: false,
                width: IntWidth::W16,
            },
        )?;
        let u32_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: false,
                width: IntWidth::W32,
            },
        )?;
        let int_width =
            layout.map_or_else(|| cx.int_width().unwrap_or(IntWidth::W32), |l| l.int_width);
        let (wchar_signed, wchar_width, wchar_rank) =
            cx.wchar_type().unwrap_or((true, int_width, IntRank::Int));
        let wchar_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: wchar_signed,
                width: wchar_width,
            },
        )?;
        let char32_rank = if int_width.bits() >= 32 {
            IntRank::Int
        } else {
            IntRank::Long
        };
        let int_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: true,
                width: int_width,
            },
        )?;
        let uint_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: false,
                width: int_width,
            },
        )?;
        let i32_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: true,
                width: IntWidth::W32,
            },
        )?;
        let i64_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: true,
                width: IntWidth::W64,
            },
        )?;
        let u64_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: false,
                width: IntWidth::W64,
            },
        )?;
        let size_width = match layout.map(|l| l.pointer_bytes) {
            Some(1) => IntWidth::W8,
            Some(2) => IntWidth::W16,
            Some(4) => IntWidth::W32,
            Some(_) => IntWidth::W64,
            None => cx.pointer_width().unwrap_or(IntWidth::W64),
        };
        let size_rank = Self::resolve_size_rank(cx, size_width, int_width);
        let size_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: false,
                width: size_width,
            },
        )?;
        let ptrdiff_ty = intern_type(
            out,
            ResolvedType::Int {
                signed: true,
                width: size_width,
            },
        )?;
        let f32_ty = intern_type(out, ResolvedType::Float { bits: 32 })?;
        let f64_ty = intern_type(out, ResolvedType::Float { bits: 64 })?;
        let f128_ty = intern_type(out, ResolvedType::Float { bits: 128 })?;
        let ptr_void = intern_type(out, ResolvedType::Pointer(void))?;
        let error = intern_type(out, ResolvedType::Error)?;
        Ok(Self {
            void,
            bool_ty,
            plain_char_ty,
            u8_ty,
            u16_ty,
            u32_ty,
            wchar_ty,
            wchar_signed,
            wchar_width,
            wchar_rank,
            char32_rank,
            int_width,
            int_ty,
            uint_ty,
            i32_ty,
            i64_ty,
            u64_ty,
            size_width,
            size_rank,
            size_ty,
            ptrdiff_ty,
            f32_ty,
            f64_ty,
            f128_ty,
            ptr_void,
            error,
        })
    }
}

impl<'a> Analyzer<'a> {
    fn new(cx: &'a HirContext, layout: Option<ResolveLayout>) -> crate::Result<Self> {
        let int_width =
            layout.map_or_else(|| cx.int_width().unwrap_or(IntWidth::W32), |l| l.int_width);
        let mut out = ResolvedHir {
            types: Arena::new(),
            type_intern: HashMap::default(),
            symbols: Arena::new(),
            records: Arena::new(),
            enums: Arena::new(),
            node_types: HashMap::default(),
            name_resolutions: HashMap::default(),
            param_symbols: HashMap::default(),
            record_nodes: HashMap::default(),
            enum_nodes: HashMap::default(),
            hir_type_map: HashMap::default(),
            type_alias_resolutions: HashMap::default(),
            node_type_alias_resolutions: HashMap::default(),
            node_pointee_type_alias_resolutions: HashMap::default(),
            node_nested_type_alias_resolutions: HashMap::default(),
            node_target_types: HashMap::default(),
            member_fields: HashMap::default(),
            member_field_paths: HashMap::default(),
            const_values: HashMap::default(),
            constexpr_values: HashMap::default(),
            generic_selections: HashMap::default(),
            unresolved_bound_symbols: HashSet::default(),
            unresolved_bound_fields: HashSet::default(),
            diagnostics: Vec::new(),
            layout,
            int_width,
            wchar_width: cx.wchar_type().map_or(int_width, |(_, w, _)| w),
            plain_char_signed: cx.plain_char_signed(),
            utf8_string_unsigned: cx.utf8_string_unsigned(),
        };
        let builtins = BuiltinTypes::new(cx, &mut out, layout)?;
        let graph_size = cx.node_count().saturating_add(cx.type_count()).max(1);
        let max_sema_visits = graph_size.saturating_mul(64).max(16_384);
        Ok(Self {
            cx,
            layout,
            out,
            builtins,
            scopes: vec![Scope::default()],
            external_symbols: HashMap::default(),
            linked_compat: HashMap::default(),
            func: None,
            rank_shapes: Arena::new(),
            rank_shape_intern: HashMap::default(),
            resolved_rank_shapes: HashMap::default(),
            hir_type_ranks: HashMap::default(),
            pinned_specifier_resolutions: HashMap::default(),
            type_resolve_cache: HashMap::default(),
            expr_resolve_cache: HashMap::default(),
            env_epoch: 0,
            cutoff_events: 0,
            sema_visits: 0,
            max_sema_visits,
            visit_limit_reported: false,
            node_target_ranks: HashMap::default(),
            symbol_ranks: HashMap::default(),
            field_ranks: HashMap::default(),
            node_ranks: HashMap::default(),
            global_var_states: HashMap::default(),
            global_var_order: Vec::new(),
            invalid_array_bounds: HashSet::default(),
            resolving_types: HashSet::default(),
            resolving_exprs: HashSet::default(),
            resolving_stmts: HashSet::default(),
            resolving_items: HashSet::default(),
            recursion_depth: 0,
            depth_limit_reported: false,
            unevaluated_depth: 0,
            reported_register_decays: HashSet::default(),
            initializing_constexpr: None,
            in_constexpr_init: false,
            constexpr_float_values: HashMap::default(),
            constexpr_ptr_nonnull: HashMap::default(),
            constexpr_ptr_base: HashMap::default(),
            constexpr_ptr_addr: HashMap::default(),
            constexpr_ptr_carry: HashMap::default(),
            constexpr_ptr_int_null: HashSet::default(),
            reported_nonconst_compound_lits: HashSet::default(),
        })
    }

    fn intern_ty(&mut self, ty: ResolvedType) -> crate::Result<ResolvedTypeId> {
        intern_type(&mut self.out, ty)
    }

    fn rank_shape(&self, id: RankShapeId) -> &RankShape {
        self.rank_shapes.index(id)
    }

    fn intern_rank_shape(&mut self, shape: RankShape) -> crate::Result<RankShapeId> {
        if let Some(&id) = self.rank_shape_intern.get(&shape) {
            return Ok(id);
        }
        let id = self.rank_shapes.alloc(shape.clone())?;
        self.rank_shape_intern.insert(shape, id);
        Ok(id)
    }

    fn error(&mut self, span: Span, message: impl Into<String>) {
        self.out
            .diagnostics
            .push(Diagnostic::error(message.into()).with_label(Label::new(span, "here")));
    }

    fn warning(&mut self, span: Span, message: impl Into<String>) {
        self.out
            .diagnostics
            .push(Diagnostic::warning(message.into()).with_label(Label::new(span, "here")));
    }

    fn report_depth_limit(&mut self, span: Span) {
        self.cutoff_events = self.cutoff_events.wrapping_add(1);
        if !self.depth_limit_reported {
            self.depth_limit_reported = true;
            self.error(span, "semantic analysis nesting depth limit exceeded");
        }
    }

    fn consume_sema_visit(&mut self, span: Span) -> bool {
        if self.sema_visits >= self.max_sema_visits {
            self.cutoff_events = self.cutoff_events.wrapping_add(1);
            if !self.visit_limit_reported {
                self.visit_limit_reported = true;
                self.error(span, "semantic analysis visit budget exceeded");
            }
            return false;
        }
        self.sema_visits += 1;
        true
    }

    fn bump_env_epoch(&mut self) {
        self.env_epoch = self.env_epoch.wrapping_add(1);
    }

    const fn current_cache_ctx(&self) -> ExprCacheContext {
        ExprCacheContext {
            env_epoch: self.env_epoch,
            unevaluated: self.unevaluated_depth > 0,
            in_constexpr_init: self.in_constexpr_init,
            initializing_constexpr: self.initializing_constexpr,
            in_func: self.func.is_some(),
        }
    }

    fn symbol_name(&self, sym: Symbol) -> &str {
        self.cx.resolve(sym).unwrap_or("<invalid>")
    }

    fn push_scope(&mut self) {
        self.scopes.push(Scope::default());
    }

    fn pop_scope(&mut self) {
        if let Some(popped) = self.scopes.pop() {
            if !popped.values.is_empty()
                || !popped.value_types.is_empty()
                || !popped.tags.is_empty()
                || popped.last_anon_struct.is_some()
                || popped.last_anon_union.is_some()
                || popped.last_anon_enum.is_some()
            {
                self.bump_env_epoch();
            }
            if !popped.vla_decls.is_empty()
                && let Some(func) = self.func.as_mut()
            {
                func.active_vlas.retain(|id| !popped.vla_decls.contains(id));
            }
        }
    }

    fn record_vla_decl(&mut self) {
        if let Some(func) = self.func.as_mut() {
            let vla_id = func.next_vla_id;
            func.next_vla_id = func.next_vla_id.wrapping_add(1);
            func.active_vlas.push(vla_id);
            self.current_scope_mut().vla_decls.push(vla_id);
        }
    }

    fn lookup_hidden_external(&self, name: Symbol) -> Option<LinkedLookup> {
        let &sym_id = self.external_symbols.get(&name)?;
        let (compat_ty, compat_shape) = match self.linked_compat.get(&sym_id).copied() {
            Some((ty, shape)) => (ty, Some(shape)),
            None => (
                self.out.symbols.index(sym_id).ty,
                self.symbol_ranks.get(&sym_id).copied(),
            ),
        };
        Some(LinkedLookup::HiddenExternal(ExternalSymbolInfo {
            sym_id,
            compat_ty,
            compat_shape,
        }))
    }

    fn lookup_enclosing_linked_value(&self, name: Symbol) -> Option<LinkedLookup> {
        // Walk block scopes (innermost enclosing down to function root) first. A visible
        // no-linkage declaration (local var, param, typedef, enum const) shadows any file-scope
        // `static` per C11 §6.2.2p4, so block-scope `extern`/function declarations fall back to
        // external linkage instead of inheriting file-scope internal linkage.
        for scope in self.scopes.iter().skip(1).rev().skip(1) {
            if let Some(&sym_id) = scope.values.get(&name) {
                let kind = self.out.symbols.index(sym_id).kind;
                if matches!(
                    kind,
                    HirSymbolKind::GlobalVar { .. } | HirSymbolKind::Function { .. }
                ) {
                    let (ty, shape) = match scope.value_types.get(&name).copied() {
                        Some((t, s)) => (t, Some(s)),
                        None => (
                            self.out.symbols.index(sym_id).ty,
                            self.symbol_ranks.get(&sym_id).copied(),
                        ),
                    };
                    return Some(LinkedLookup::Visible { sym_id, ty, shape });
                }
                return self.lookup_hidden_external(name);
            }
        }
        // Only match file-scope declarations that actually have linkage (GlobalVar / Function);
        // file-scope typedefs and enumerators have no linkage and must not conflict with
        // block-scope `extern` or function declarations.
        if let Some(&sym_id) = self.scopes.index(0).values.get(&name)
            && matches!(
                self.out.symbols.index(sym_id).kind,
                HirSymbolKind::GlobalVar { .. } | HirSymbolKind::Function { .. }
            )
        {
            return Some(LinkedLookup::Visible {
                sym_id,
                ty: self.out.symbols.index(sym_id).ty,
                shape: self.symbol_ranks.get(&sym_id).copied(),
            });
        }
        self.lookup_hidden_external(name)
    }

    fn current_scope(&self) -> &Scope {
        let last = self.scopes.len() - 1;
        self.scopes.index(last)
    }

    fn current_scope_mut(&mut self) -> &mut Scope {
        self.bump_env_epoch();
        let last = self.scopes.len() - 1;
        self.scopes.index_mut(last)
    }

    fn lookup_value(&self, name: Symbol) -> Option<HirSymbolId> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.values.get(&name).copied())
    }

    fn lookup_value_with_type(
        &self,
        name: Symbol,
    ) -> Option<(HirSymbolId, Option<(ResolvedTypeId, RankShapeId)>)> {
        self.scopes.iter().rev().find_map(|scope| {
            scope
                .values
                .get(&name)
                .copied()
                .map(|sym_id| (sym_id, scope.value_types.get(&name).copied()))
        })
    }

    fn lookup_tag(&self, name: Symbol) -> Option<TagEntry> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.tags.get(&name).copied())
    }

    fn lookup_tag_in_current_scope(&self, name: Symbol) -> Option<TagEntry> {
        let last = self.scopes.len() - 1;
        self.scopes.index(last).tags.get(&name).copied()
    }

    fn lookup_anon_record(&self, kind: RecordKind) -> Option<RecordDefId> {
        let last = self.scopes.len() - 1;
        let scope = self.scopes.index(last);
        match kind {
            RecordKind::Struct => scope.last_anon_struct,
            RecordKind::Union => scope.last_anon_union,
        }
    }

    fn lookup_anon_enum(&self) -> Option<EnumDefId> {
        let last = self.scopes.len() - 1;
        self.scopes.index(last).last_anon_enum
    }

    fn resolve_node(&mut self, id: HirNodeId) -> crate::Result<()> {
        match self.cx.node(id) {
            HirNode::Module(items) => {
                for &item in items {
                    self.resolve_item(item)?;
                }
            }
            HirNode::Function { .. }
            | HirNode::Var { .. }
            | HirNode::TypeAlias { .. }
            | HirNode::Record { .. }
            | HirNode::ForwardRecord { .. }
            | HirNode::Enumeration { .. }
            | HirNode::StaticAssert { .. } => self.resolve_item(id)?,
            HirNode::Block(_)
            | HirNode::Conditional { .. }
            | HirNode::While { .. }
            | HirNode::DoWhile { .. }
            | HirNode::For { .. }
            | HirNode::Switch { .. }
            | HirNode::Case { .. }
            | HirNode::Default { .. }
            | HirNode::Label { .. }
            | HirNode::Goto(_)
            | HirNode::Break
            | HirNode::Continue
            | HirNode::Return(_)
            | HirNode::ExprStmt(_) => self.resolve_stmt(id)?,
            _ => {
                let _ = self.resolve_expr(id)?;
            }
        }
        Ok(())
    }

    fn resolve_item(&mut self, id: HirNodeId) -> crate::Result<()> {
        if !self.consume_sema_visit(self.cx.span(id)) {
            return Ok(());
        }
        if self.recursion_depth >= MAX_SEMA_DEPTH {
            self.report_depth_limit(self.cx.span(id));
            return Ok(());
        }
        if !self.resolving_items.insert(id) {
            self.cutoff_events = self.cutoff_events.wrapping_add(1);
            self.error(self.cx.span(id), "cyclic declaration");
            return Ok(());
        }
        self.recursion_depth += 1;
        let res = self.resolve_item_inner(id);
        self.bump_env_epoch();
        self.recursion_depth -= 1;
        let _ = self.resolving_items.remove(&id);
        res
    }

    fn resolve_item_inner(&mut self, id: HirNodeId) -> crate::Result<()> {
        let span = self.cx.span(id);
        match self.cx.node(id) {
            HirNode::Function {
                name,
                params,
                ret,
                variadic,
                flags,
                body,
            } => self.resolve_function(id, *name, params, *ret, *variadic, *flags, *body, span),
            HirNode::Var {
                name,
                ty,
                flags,
                init,
            } => self.resolve_var(id, *name, *ty, *flags, init.as_ref(), span),
            HirNode::TypeAlias { name, ty } => self.resolve_type_alias(id, *name, *ty, span),
            HirNode::Record { kind, tag, fields } => {
                self.resolve_record(id, *kind, *tag, fields, span)
            }
            HirNode::ForwardRecord { kind, tag } => {
                self.resolve_forward_record(id, *kind, *tag, span)
            }
            HirNode::Enumeration { tag, variants } => self.resolve_enum(id, *tag, variants, span),
            HirNode::StaticAssert { cond, message } => {
                self.resolve_static_assert(*cond, *message, span)
            }
            _ => self.resolve_stmt(id),
        }
    }

    fn resolve_static_assert(
        &mut self,
        cond: HirNodeId,
        message: Option<Symbol>,
        span: Span,
    ) -> crate::Result<()> {
        let cond_ty = self.resolve_expr(cond)?;
        let cond_u = self.out.unqualified(cond_ty);
        if matches!(self.out.ty(cond_u), ResolvedType::Error) {
            return Ok(());
        }
        if !self.out.is_integer(cond_u) && !matches!(self.out.ty(cond_u), ResolvedType::Bool) {
            self.error(
                self.cx.span(cond),
                "static assertion expression is not an integer constant expression",
            );
            return Ok(());
        }
        if let Some(val) = self.eval_const_int(cond) {
            if val == 0 {
                let diag_msg = match message {
                    Some(msg) => format!("static assertion failed: {}", self.symbol_name(msg)),
                    None => "static assertion failed".to_string(),
                };
                self.error(span, diag_msg);
            }
        } else if self.layout.is_some() {
            self.error(
                self.cx.span(cond),
                "static assertion expression is not an integer constant expression",
            );
        } else {
            match self.eval_layout_free_ice(cond, &mut ConstEvalCtx::default()) {
                LayoutFreeIce::NeedsLayout => {}
                LayoutFreeIce::Value(val) => {
                    if val == 0 {
                        let diag_msg = match message {
                            Some(msg) => {
                                format!("static assertion failed: {}", self.symbol_name(msg))
                            }
                            None => "static assertion failed".to_string(),
                        };
                        self.error(span, diag_msg);
                    }
                }
                LayoutFreeIce::Invalid => {
                    self.error(
                        self.cx.span(cond),
                        "static assertion expression is not an integer constant expression",
                    );
                }
            }
        }
        Ok(())
    }

    fn check_function_sig_completeness(
        &mut self,
        ret_ty: ResolvedTypeId,
        ret_shape: RankShapeId,
        has_body: bool,
        span: Span,
    ) {
        let ret_u = self.out.unqualified(ret_ty);
        if matches!(
            self.out.ty(ret_u),
            ResolvedType::Array { .. } | ResolvedType::Function { .. }
        ) {
            self.error(span, "function cannot return array or function type");
        }
        if !has_body {
            return;
        }
        if !matches!(
            self.out.ty(ret_u),
            ResolvedType::Void
                | ResolvedType::Error
                | ResolvedType::Array { .. }
                | ResolvedType::Function { .. }
        ) && !self.is_complete_object_type_with_shape(ret_u, Some(ret_shape))
        {
            self.error(span, "function definition has incomplete return type");
        }
    }

    fn try_resolve_typedef_function(
        &mut self,
        id: HirNodeId,
        name: Symbol,
        flags: DeclFlags,
        has_body: bool,
        span: Span,
    ) -> crate::Result<bool> {
        let Some(alias_node) = self.cx.func_typedef_alias(id) else {
            return Ok(false);
        };
        if has_body {
            self.error(
                span,
                format!(
                    "function `{}` cannot be defined using a function `typedef`",
                    self.symbol_name(name)
                ),
            );
        }
        if let Some(spec_ty) = self.cx.func_decl_specifier_type(id) {
            let _ = self.resolve_type(spec_ty, span)?;
        }
        let Some(&alias_sym) = self.out.name_resolutions.get(&alias_node) else {
            return Ok(false);
        };
        let alias_ty = self.out.unqualified(self.out.symbols.index(alias_sym).ty);
        let ResolvedType::Function {
            params: param_types,
            ret: ret_ty,
            variadic: fn_variadic,
            has_prototype,
        } = self.out.ty(alias_ty).clone()
        else {
            return Ok(false);
        };
        let (param_shapes, ret_shape) = match self
            .symbol_ranks
            .get(&alias_sym)
            .copied()
            .map(|sid| self.rank_shape(sid))
        {
            Some(RankShape::Function { params, ret, .. }) if params.len() == param_types.len() => {
                (params.clone(), *ret)
            }
            _ => {
                let mut pshapes = Vec::with_capacity(param_types.len());
                for &t in &param_types {
                    pshapes.push(self.rank_shape_from_resolved(t)?);
                }
                let rshape = self.rank_shape_from_resolved(ret_ty)?;
                (pshapes, rshape)
            }
        };
        self.check_function_sig_completeness(ret_ty, ret_shape, false, span);
        let fn_shape = self.intern_rank_shape(RankShape::Function {
            params: param_shapes,
            ret: ret_shape,
            variadic: fn_variadic,
            has_prototype,
        })?;
        self.out.node_types.insert(id, alias_ty);
        let sym_id = self.declare_function(id, name, alias_ty, fn_shape, flags, false, span)?;
        self.out.name_resolutions.insert(id, sym_id);
        Ok(true)
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "mirrors the fields of HirNode::Function directly and handles nested-def checks, prototype scope, signature completeness, and body resolution"
    )]
    fn resolve_function(
        &mut self,
        id: HirNodeId,
        name: Symbol,
        params: &[Param],
        ret: HirTypeId,
        variadic: bool,
        flags: DeclFlags,
        body: Option<HirNodeId>,
        span: Span,
    ) -> crate::Result<()> {
        let is_nested_def = (self.func.is_some() || self.scopes.len() > 1) && body.is_some();
        if is_nested_def {
            self.error(
                span,
                format!(
                    "function `{}` cannot be defined inside another function or block scope",
                    self.symbol_name(name)
                ),
            );
        }
        let effective_has_body = body.is_some() && !is_nested_def;
        for &hoisted in self.cx.decl_hoisted(id) {
            self.resolve_item(hoisted)?;
        }
        if self.try_resolve_typedef_function(id, name, flags, effective_has_body, span)? {
            return Ok(());
        }
        // Resolve the return type in the enclosing scope before opening prototype scope so
        // tags introduced in the return type (e.g. `struct Foo *f(struct Foo *p);`) are
        // visible to the parameter list and enclosing scope (ISO C11 §6.2.1p7).
        let ret_ty = self.resolve_type(ret, span)?;
        self.record_node_type_alias(id, ret);
        let ret_shape = self.rank_shape_for_hir_type(ret, ret_ty)?;

        // Resolve parameter types inside prototype scope so later VLA parameter bounds
        // (e.g., `int f(int n, int a[n])`) resolve earlier parameters cleanly.
        self.push_scope();
        let mut param_types = Vec::with_capacity(params.len());
        let mut param_shapes = Vec::with_capacity(params.len());
        for (index, param) in params.iter().enumerate() {
            for &hoisted in self.cx.func_param_hoisted(id, index) {
                self.resolve_item(hoisted)?;
            }
            let ty = self.resolve_type(param.ty, span)?;
            self.record_node_nested_type_aliases(id, param.ty);
            let decayed = self.decay_param_type(ty)?;
            let raw_pshape = self.rank_shape_for_hir_type(param.ty, ty)?;
            let pshape = self.decay_rank_shape(raw_pshape)?;
            let is_single_unnamed_unqualified_void = self.out.is_void(decayed)
                && params.len() == 1
                && !variadic
                && param.name.is_none()
                && self.out.qualifiers(ty).is_empty();
            if self.out.is_void(decayed) && !is_single_unnamed_unqualified_void {
                self.error(span, "invalid `void` parameter in function declaration");
            }
            if effective_has_body && !is_single_unnamed_unqualified_void {
                let pu = self.out.unqualified(decayed);
                if !matches!(self.out.ty(pu), ResolvedType::Void | ResolvedType::Error)
                    && !self.is_complete_object_type_with_shape(pu, Some(pshape))
                {
                    self.error(span, "parameter has incomplete type in function definition");
                }
            }
            param_types.push(decayed);
            param_shapes.push(pshape);
            if let Some(pname) = param.name {
                if self.current_scope().values.contains_key(&pname) {
                    self.error(
                        span,
                        format!("redefinition of parameter `{}`", self.symbol_name(pname)),
                    );
                }
                let psym = self.out.symbols.alloc(HirSymbol {
                    name: pname,
                    ty: decayed,
                    kind: HirSymbolKind::Param { func: id, index },
                    span,
                })?;
                self.current_scope_mut().values.insert(pname, psym);
                self.out.param_symbols.insert((id, index), psym);
                self.symbol_ranks.insert(psym, pshape);
            }
        }
        let param_scope = self.scopes.pop().unwrap_or_default();
        self.bump_env_epoch();

        if params.len() == 1
            && !variadic
            && params.index(0).name.is_none()
            && self.out.is_void(*param_types.index(0))
            && self.out.qualifiers(*param_types.index(0)).is_empty()
        {
            param_types.clear();
            param_shapes.clear();
        }
        let has_prototype = !self.cx.is_unprototyped_function(id);
        self.check_function_sig_completeness(ret_ty, ret_shape, effective_has_body, span);
        let fn_ty = self.intern_ty(ResolvedType::Function {
            params: param_types,
            ret: ret_ty,
            variadic,
            has_prototype,
        })?;
        let fn_shape = self.intern_rank_shape(RankShape::Function {
            params: param_shapes,
            ret: ret_shape,
            variadic,
            has_prototype,
        })?;
        self.out.node_types.insert(id, fn_ty);

        let sym_id =
            self.declare_function(id, name, fn_ty, fn_shape, flags, effective_has_body, span)?;
        self.out.name_resolutions.insert(id, sym_id);

        if let Some(body_id) = body
            && !is_nested_def
        {
            let prev_func = self.func.replace(FunctionState {
                ret_ty: Some(ret_ty),
                ..FunctionState::default()
            });
            self.scopes.push(param_scope);
            self.bump_env_epoch();
            self.resolve_block_items(body_id)?;
            self.pop_scope();
            let finished = self.func.take().unwrap_or_default();
            self.check_function_gotos(finished);
            self.func = prev_func;
        }
        Ok(())
    }

    fn check_function_gotos(&mut self, finished: FunctionState) {
        for (target, goto_span, goto_vlas) in finished.gotos {
            if let Some(label_vlas) = finished.label_vlas.get(&target) {
                if label_vlas.iter().any(|v| !goto_vlas.contains(v)) {
                    self.error(
                        goto_span,
                        format!(
                            "cannot jump into scope of variably modified declaration via `goto {}`",
                            self.symbol_name(target)
                        ),
                    );
                }
            } else {
                self.error(
                    goto_span,
                    format!("undefined label `{}`", self.symbol_name(target)),
                );
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "handles file-scope and block-scope function declarations, external linkage, compatibility checks, and composite type merging"
    )]
    fn declare_function(
        &mut self,
        node: HirNodeId,
        name: Symbol,
        ty: ResolvedTypeId,
        fn_shape: RankShapeId,
        flags: DeclFlags,
        has_body: bool,
        span: Span,
    ) -> crate::Result<HirSymbolId> {
        let is_block_scope = self.func.is_some() || self.scopes.len() > 1;
        if is_block_scope && flags.storage == Some(StorageClass::Static) {
            self.error(
                span,
                format!(
                    "function `{}` declared in block scope cannot have `static` storage class",
                    self.symbol_name(name)
                ),
            );
        }
        if flags.is_thread_local()
            || flags.is_constexpr()
            || matches!(
                flags.storage,
                Some(StorageClass::Register | StorageClass::Auto)
            )
        {
            self.error(
                span,
                format!(
                    "function `{}` has invalid storage-class specifier",
                    self.symbol_name(name)
                ),
            );
        }
        let lookup = if is_block_scope {
            let last = self.scopes.len() - 1;
            if let Some(same_id) = self.scopes.index(last).values.get(&name).copied() {
                let (pty, pshape) = match self.scopes.index(last).value_types.get(&name).copied() {
                    Some((t, s)) => (t, Some(s)),
                    None => (
                        self.out.symbols.index(same_id).ty,
                        self.symbol_ranks.get(&same_id).copied(),
                    ),
                };
                Some(LinkedLookup::Visible {
                    sym_id: same_id,
                    ty: pty,
                    shape: pshape,
                })
            } else {
                self.lookup_enclosing_linked_value(name)
            }
        } else if let Some(file_id) = self.scopes.index(0).values.get(&name).copied() {
            Some(LinkedLookup::Visible {
                sym_id: file_id,
                ty: self.out.symbols.index(file_id).ty,
                shape: self.symbol_ranks.get(&file_id).copied(),
            })
        } else {
            self.lookup_hidden_external(name)
        };
        if let Some(lookup) = lookup {
            let (existing_id, is_visible, prev_ty, prev_shape) = match lookup {
                LinkedLookup::Visible { sym_id, ty, shape } => (sym_id, true, ty, shape),
                LinkedLookup::HiddenExternal(info) => {
                    (info.sym_id, false, info.compat_ty, info.compat_shape)
                }
            };
            let existing_sym = *self.out.symbols.index(existing_id);
            match existing_sym.kind {
                HirSymbolKind::Function {
                    node: prev_node,
                    defined,
                    flags: prev_flags,
                } => {
                    let prev_static = prev_flags.storage == Some(StorageClass::Static);
                    let new_static = flags.storage == Some(StorageClass::Static);
                    if !is_block_scope && new_static && !prev_static {
                        self.error(
                            span,
                            format!(
                                "static declaration of `{}` follows non-static declaration",
                                self.symbol_name(name)
                            ),
                        );
                    }
                    let mut types_ok = self.function_types_compatible(
                        prev_ty, prev_shape, defined, ty, fn_shape, has_body,
                    );
                    let compat_info = self.linked_compat.get(&existing_id).copied();
                    if is_visible
                        && let Some((compat_ty, compat_shape)) = compat_info
                        && !self.function_types_compatible(
                            compat_ty,
                            Some(compat_shape),
                            defined,
                            ty,
                            fn_shape,
                            has_body,
                        )
                    {
                        types_ok = false;
                    }
                    if defined && has_body {
                        self.error(
                            span,
                            format!("redefinition of function `{}`", self.symbol_name(name)),
                        );
                    } else if !types_ok {
                        self.error(
                            span,
                            format!("conflicting types for `{}`", self.symbol_name(name)),
                        );
                    }
                    if types_ok && let Some((compat_ty, compat_shape)) = compat_info {
                        let (ct, cs) = self.composite_type_and_rank(
                            compat_ty,
                            Some(compat_shape),
                            ty,
                            fn_shape,
                        )?;
                        self.linked_compat.insert(existing_id, (ct, cs));
                    }
                    // C11 §6.2.7p4: composite type forms only with visible prior declarations;
                    // non-visible sibling block declarations do not leak prototypes across scopes.
                    let (visible_ty, visible_shape) = if is_visible {
                        if types_ok {
                            self.composite_type_and_rank(prev_ty, prev_shape, ty, fn_shape)?
                        } else {
                            (prev_ty, prev_shape.unwrap_or(fn_shape))
                        }
                    } else {
                        (ty, fn_shape)
                    };
                    if is_block_scope {
                        let scope = self.current_scope_mut();
                        scope.values.insert(name, existing_id);
                        scope.value_types.insert(name, (visible_ty, visible_shape));
                    } else {
                        if types_ok || !is_visible {
                            self.out.symbols.index_mut(existing_id).ty = visible_ty;
                            self.symbol_ranks.insert(existing_id, visible_shape);
                        }
                        let merged_flags = DeclFlags {
                            storage: if prev_static {
                                Some(StorageClass::Static)
                            } else {
                                prev_flags.storage.or(flags.storage)
                            },
                            thread_local: prev_flags.thread_local || flags.thread_local,
                            constexpr: prev_flags.constexpr || flags.constexpr,
                            inline: prev_flags.inline || flags.inline,
                            noreturn: prev_flags.noreturn || flags.noreturn,
                        };
                        let next_node = if has_body && !defined {
                            node
                        } else {
                            prev_node
                        };
                        self.out.symbols.index_mut(existing_id).kind = HirSymbolKind::Function {
                            node: next_node,
                            defined: defined || has_body,
                            flags: merged_flags,
                        };
                        self.scopes.index_mut(0).values.insert(name, existing_id);
                    }
                    self.bump_env_epoch();
                    return Ok(existing_id);
                }
                _ => {
                    self.error(
                        span,
                        format!(
                            "`{}` redeclared as a different kind of symbol",
                            self.symbol_name(name)
                        ),
                    );
                }
            }
        }
        let sym_id = self.out.symbols.alloc(HirSymbol {
            name,
            ty,
            kind: HirSymbolKind::Function {
                node,
                defined: has_body,
                flags,
            },
            span,
        })?;
        self.symbol_ranks.insert(sym_id, fn_shape);
        self.linked_compat.insert(sym_id, (ty, fn_shape));
        if flags.storage != Some(StorageClass::Static) {
            self.external_symbols.insert(name, sym_id);
        }
        if is_block_scope {
            let scope = self.current_scope_mut();
            scope.values.insert(name, sym_id);
            scope.value_types.insert(name, (ty, fn_shape));
        } else {
            self.scopes.index_mut(0).values.insert(name, sym_id);
        }
        self.bump_env_epoch();
        Ok(sym_id)
    }

    fn function_types_compatible(
        &self,
        prev_ty: ResolvedTypeId,
        prev_shape: Option<RankShapeId>,
        prev_defined: bool,
        new_ty: ResolvedTypeId,
        new_shape: RankShapeId,
        new_has_body: bool,
    ) -> bool {
        if !self.out.types_compatible(prev_ty, new_ty)
            || !prev_shape.is_none_or(|ps| self.rank_shapes_compatible(ps, new_shape))
        {
            return false;
        }
        // C11 §6.7.6.3p14: an empty `()` parameter list in a function *definition* specifies zero
        // parameters, which conflicts with a prototype taking one or more parameters.
        if let (
            ResolvedType::Function {
                params: prev_params,
                has_prototype: prev_proto,
                ..
            },
            ResolvedType::Function {
                params: new_params,
                has_prototype: new_proto,
                ..
            },
        ) = (
            self.out.ty(self.out.unqualified(prev_ty)),
            self.out.ty(self.out.unqualified(new_ty)),
        ) {
            if new_has_body && !*new_proto && *prev_proto && !prev_params.is_empty() {
                return false;
            }
            if prev_defined && !*prev_proto && *new_proto && !new_params.is_empty() {
                return false;
            }
        }
        true
    }

    #[expect(
        clippy::too_many_lines,
        reason = "handles global/local/extern variable resolution, redeclaration merging, and initializer length inference"
    )]
    fn resolve_var(
        &mut self,
        id: HirNodeId,
        name: Symbol,
        ty: HirTypeId,
        flags: DeclFlags,
        init: Option<&HirInit>,
        span: Span,
    ) -> crate::Result<()> {
        for &hoisted in self.cx.decl_hoisted(id) {
            self.resolve_item(hoisted)?;
        }
        let mut resolved_ty = self.resolve_type(ty, span)?;
        self.record_node_type_alias(id, ty);
        if flags.is_constexpr() {
            resolved_ty = self.apply_qualifiers(
                resolved_ty,
                Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            )?;
        }
        let mut var_shape = self.rank_shape_for_hir_type(ty, resolved_ty)?;
        let is_global = self.func.is_none();
        let has_invalid_bound = self.hir_type_has_invalid_bound(ty);
        let incoming_unresolved_bound = self.rank_shape_has_unresolved_array_bound(var_shape);

        if is_global
            && matches!(
                flags.storage,
                Some(StorageClass::Register | StorageClass::Auto)
            )
        {
            self.error(
                span,
                format!(
                    "file-scope variable `{}` cannot have `register` or `auto` storage class",
                    self.symbol_name(name)
                ),
            );
        }

        if flags.inline || flags.noreturn {
            self.error(
                span,
                format!(
                    "variable `{}` cannot have function specifier `inline` or `_Noreturn`",
                    self.symbol_name(name)
                ),
            );
        }

        if flags.is_constexpr() && flags.storage == Some(StorageClass::Extern) {
            self.error(
                span,
                format!(
                    "`constexpr` variable `{}` cannot be declared `extern`",
                    self.symbol_name(name)
                ),
            );
        }

        if flags.is_constexpr() && flags.is_thread_local() {
            self.error(
                span,
                format!(
                    "`constexpr` variable `{}` cannot be declared `_Thread_local`",
                    self.symbol_name(name)
                ),
            );
        }

        if !is_global
            && flags.is_thread_local()
            && !matches!(
                flags.storage,
                Some(StorageClass::Static | StorageClass::Extern)
            )
        {
            self.error(
                span,
                format!(
                    "block-scope `_Thread_local` variable `{}` must also be `static` or `extern`",
                    self.symbol_name(name)
                ),
            );
        }

        if !is_global && flags.storage == Some(StorageClass::Extern) {
            if init.is_some() {
                self.error(
                    span,
                    format!(
                        "`extern` variable `{}` cannot have an initializer in block scope",
                        self.symbol_name(name)
                    ),
                );
            }
            let last = self.scopes.len() - 1;
            let lookup = if let Some(same_id) = self.scopes.index(last).values.get(&name).copied() {
                let (pty, pshape) = match self.scopes.index(last).value_types.get(&name).copied() {
                    Some((t, s)) => (t, Some(s)),
                    None => (
                        self.out.symbols.index(same_id).ty,
                        self.symbol_ranks.get(&same_id).copied(),
                    ),
                };
                Some(LinkedLookup::Visible {
                    sym_id: same_id,
                    ty: pty,
                    shape: pshape,
                })
            } else {
                self.lookup_enclosing_linked_value(name)
            };
            let (sym_id, local_ty, local_shape) = if let Some(lookup) = lookup {
                let (prev_id, is_visible, prev_ty, prev_shape) = match lookup {
                    LinkedLookup::Visible { sym_id, ty, shape } => (sym_id, true, ty, shape),
                    LinkedLookup::HiddenExternal(info) => {
                        (info.sym_id, false, info.compat_ty, info.compat_shape)
                    }
                };
                let prev = *self.out.symbols.index(prev_id);
                if matches!(prev.kind, HirSymbolKind::GlobalVar { .. }) {
                    if let Some(prev_state) = self.global_var_states.get(&prev_id)
                        && prev_state.is_thread_local != flags.is_thread_local()
                    {
                        self.error(
                            span,
                            format!(
                                "conflicting `_Thread_local` declaration of `{}`",
                                self.symbol_name(name)
                            ),
                        );
                    }
                    let mut types_ok = self.out.types_compatible(prev_ty, resolved_ty)
                        && self.out.qualifiers(prev_ty) == self.out.qualifiers(resolved_ty)
                        && prev_shape.is_none_or(|ps| self.rank_shapes_compatible(ps, var_shape));
                    let compat_info = self.linked_compat.get(&prev_id).copied();
                    if is_visible
                        && let Some((compat_ty, compat_shape)) = compat_info
                        && !(self.out.types_compatible(compat_ty, resolved_ty)
                            && self.out.qualifiers(compat_ty) == self.out.qualifiers(resolved_ty)
                            && self.rank_shapes_compatible(compat_shape, var_shape))
                    {
                        types_ok = false;
                    }
                    if types_ok {
                        if let Some((compat_ty, compat_shape)) = compat_info {
                            let (ct, cs) = self.composite_type_and_rank(
                                compat_ty,
                                Some(compat_shape),
                                resolved_ty,
                                var_shape,
                            )?;
                            self.linked_compat.insert(prev_id, (ct, cs));
                        }
                        if is_visible {
                            let (comp_ty, comp_shape) = self.composite_type_and_rank(
                                prev_ty,
                                prev_shape,
                                resolved_ty,
                                var_shape,
                            )?;
                            (prev_id, comp_ty, comp_shape)
                        } else {
                            // Non-visible sibling block declaration: share linkage identity but do
                            // not leak array bounds into this block's visible type (C11 §6.2.7p4).
                            (prev_id, resolved_ty, var_shape)
                        }
                    } else {
                        self.error(
                            span,
                            format!("conflicting types for `{}`", self.symbol_name(name)),
                        );
                        if is_visible {
                            (prev_id, prev_ty, prev_shape.unwrap_or(var_shape))
                        } else {
                            (prev_id, resolved_ty, var_shape)
                        }
                    }
                } else {
                    self.error(
                        span,
                        format!(
                            "`{}` redeclared as a different kind of symbol",
                            self.symbol_name(name)
                        ),
                    );
                    (prev_id, resolved_ty, var_shape)
                }
            } else {
                let sym_id = self.out.symbols.alloc(HirSymbol {
                    name,
                    ty: resolved_ty,
                    kind: HirSymbolKind::GlobalVar { node: id, flags },
                    span,
                })?;
                self.external_symbols.insert(name, sym_id);
                self.linked_compat.insert(sym_id, (resolved_ty, var_shape));
                self.symbol_ranks.insert(sym_id, var_shape);
                self.global_var_order.push(sym_id);
                self.global_var_states.insert(
                    sym_id,
                    GlobalVarState {
                        has_initializer: false,
                        has_tentative_def: false,
                        is_internal: false,
                        is_thread_local: flags.is_thread_local(),
                        decl_nodes: Vec::new(),
                        span,
                    },
                );
                (sym_id, resolved_ty, var_shape)
            };
            if incoming_unresolved_bound && !has_invalid_bound {
                self.error(
                    span,
                    "array size is not an integer constant expression (or requires a target layout)",
                );
                self.out.unresolved_bound_symbols.insert(sym_id);
            }
            let scope = self.current_scope_mut();
            scope.values.insert(name, sym_id);
            scope.value_types.insert(name, (local_ty, local_shape));
            self.out.name_resolutions.insert(id, sym_id);
            self.out.node_types.insert(id, local_ty);
            self.bump_env_epoch();
            for &hoisted in self.cx.var_init_hoisted(id) {
                self.resolve_item(hoisted)?;
            }
            if let Some(init) = init {
                self.resolve_init(init, local_ty, span)?;
            }
            return Ok(());
        }

        let kind = if is_global {
            HirSymbolKind::GlobalVar { node: id, flags }
        } else {
            HirSymbolKind::LocalVar { node: id, flags }
        };

        let (existing, existing_visible) = if is_global {
            if let Some(file_id) = self.scopes.index(0).values.get(&name).copied() {
                (Some(file_id), true)
            } else {
                (self.external_symbols.get(&name).copied(), false)
            }
        } else {
            (self.current_scope().values.get(&name).copied(), true)
        };
        let sym_id = if let Some(prev_id) = existing {
            let prev = *self.out.symbols.index(prev_id);
            let same_global = is_global && matches!(prev.kind, HirSymbolKind::GlobalVar { .. });
            if same_global {
                let compat_info = self.linked_compat.get(&prev_id).copied();
                let (check_ty, check_shape) = if existing_visible {
                    (prev.ty, self.symbol_ranks.get(&prev_id).copied())
                } else if let Some((compat_ty, compat_shape)) = compat_info {
                    (compat_ty, Some(compat_shape))
                } else {
                    (prev.ty, self.symbol_ranks.get(&prev_id).copied())
                };
                let visible_ok = self.out.types_compatible(check_ty, resolved_ty)
                    && self.out.qualifiers(check_ty) == self.out.qualifiers(resolved_ty)
                    && check_shape.is_none_or(|ps| self.rank_shapes_compatible(ps, var_shape));
                let hidden_compat_ok = !existing_visible
                    || compat_info.is_none_or(|(compat_ty, compat_shape)| {
                        self.out.types_compatible(compat_ty, resolved_ty)
                            && self.out.qualifiers(compat_ty) == self.out.qualifiers(resolved_ty)
                            && self.rank_shapes_compatible(compat_shape, var_shape)
                    });
                let types_ok = visible_ok && hidden_compat_ok;
                if !types_ok {
                    self.error(
                        span,
                        format!("conflicting types for `{}`", self.symbol_name(name)),
                    );
                }
                let prev_state = self.global_var_states.get(&prev_id);
                let already_init = prev_state.is_some_and(|s| s.has_initializer);
                let already_tentative = prev_state.is_some_and(|s| s.has_tentative_def);
                let prev_internal = prev_state.is_some_and(|s| s.is_internal);
                let prev_tls = prev_state.is_some_and(|s| s.is_thread_local);
                if prev_tls != flags.is_thread_local() {
                    self.error(
                        span,
                        format!(
                            "conflicting `_Thread_local` declaration of `{}`",
                            self.symbol_name(name)
                        ),
                    );
                }
                let new_internal =
                    flags.storage == Some(StorageClass::Static) || flags.is_constexpr();
                if new_internal && !prev_internal {
                    self.error(
                        span,
                        format!(
                            "static declaration of `{}` follows non-static declaration",
                            self.symbol_name(name)
                        ),
                    );
                } else if !new_internal
                    && flags.storage != Some(StorageClass::Extern)
                    && prev_internal
                {
                    self.error(
                        span,
                        format!(
                            "non-static declaration of `{}` follows static declaration",
                            self.symbol_name(name)
                        ),
                    );
                }
                if init.is_some() && already_init {
                    self.error(
                        span,
                        format!("redefinition of `{}`", self.symbol_name(name)),
                    );
                }
                let becomes_def = (init.is_some() && !already_init)
                    || (init.is_none()
                        && flags.storage != Some(StorageClass::Extern)
                        && !already_init
                        && !already_tentative);
                if types_ok {
                    if let Some((compat_ty, compat_shape)) = compat_info {
                        let (ct, cs) = self.composite_type_and_rank(
                            compat_ty,
                            Some(compat_shape),
                            resolved_ty,
                            var_shape,
                        )?;
                        self.linked_compat.insert(prev_id, (ct, cs));
                    }
                    if existing_visible {
                        let prev_shape_owned = self.symbol_ranks.get(&prev_id).copied();
                        let (comp_ty, comp_shape) = self.composite_type_and_rank(
                            prev.ty,
                            prev_shape_owned,
                            resolved_ty,
                            var_shape,
                        )?;
                        resolved_ty = comp_ty;
                        var_shape = comp_shape;
                        let refined = resolved_ty != prev.ty || prev_shape_owned != Some(var_shape);
                        if becomes_def || refined {
                            let sym = self.out.symbols.index_mut(prev_id);
                            sym.ty = resolved_ty;
                            if becomes_def {
                                let merged_flags = DeclFlags {
                                    storage: if prev_internal {
                                        Some(StorageClass::Static)
                                    } else {
                                        flags.storage
                                    },
                                    thread_local: flags.is_thread_local() || prev_tls,
                                    constexpr: flags.is_constexpr(),
                                    inline: flags.inline,
                                    noreturn: flags.noreturn,
                                };
                                sym.kind = HirSymbolKind::GlobalVar {
                                    node: id,
                                    flags: merged_flags,
                                };
                            }
                            self.symbol_ranks.insert(prev_id, var_shape);
                        }
                    } else {
                        // First file-scope declaration of a symbol previously declared only inside
                        // a block scope: keep file-scope's own visible type without leaking block
                        // bounds (C11 §6.2.7p4).
                        let sym = self.out.symbols.index_mut(prev_id);
                        sym.ty = resolved_ty;
                        if becomes_def {
                            let merged_flags = DeclFlags {
                                storage: if prev_internal {
                                    Some(StorageClass::Static)
                                } else {
                                    flags.storage
                                },
                                thread_local: flags.is_thread_local() || prev_tls,
                                constexpr: flags.is_constexpr(),
                                inline: flags.inline,
                                noreturn: flags.noreturn,
                            };
                            sym.kind = HirSymbolKind::GlobalVar {
                                node: id,
                                flags: merged_flags,
                            };
                        }
                        self.symbol_ranks.insert(prev_id, var_shape);
                    }
                } else if existing_visible {
                    resolved_ty = prev.ty;
                }
                if let Some(state) = self.global_var_states.get_mut(&prev_id) {
                    state.has_initializer |= init.is_some();
                    if init.is_none() && flags.storage != Some(StorageClass::Extern) {
                        state.has_tentative_def = true;
                    }
                    state.decl_nodes.push(id);
                }
                if (incoming_unresolved_bound
                    || self.rank_shape_has_unresolved_array_bound(var_shape))
                    && !has_invalid_bound
                {
                    self.error(
                        span,
                        "array size is not an integer constant expression (or requires a target layout)",
                    );
                    self.out.unresolved_bound_symbols.insert(prev_id);
                } else {
                    let _ = self.out.unresolved_bound_symbols.remove(&prev_id);
                }
                self.scopes.index_mut(0).values.insert(name, prev_id);
                self.out.name_resolutions.insert(id, prev_id);
                prev_id
            } else {
                self.error(
                    span,
                    format!("redeclaration of `{}`", self.symbol_name(name)),
                );
                let sym_id = self.out.symbols.alloc(HirSymbol {
                    name,
                    ty: resolved_ty,
                    kind,
                    span,
                })?;
                let scope = self.current_scope_mut();
                scope.values.insert(name, sym_id);
                let _ = scope.value_types.remove(&name);
                self.out.name_resolutions.insert(id, sym_id);
                self.symbol_ranks.insert(sym_id, var_shape);
                sym_id
            }
        } else {
            let sym_id = self.out.symbols.alloc(HirSymbol {
                name,
                ty: resolved_ty,
                kind,
                span,
            })?;
            self.current_scope_mut().values.insert(name, sym_id);
            self.out.name_resolutions.insert(id, sym_id);
            self.symbol_ranks.insert(sym_id, var_shape);
            let has_unresolved_bound = self.rank_shape_has_unresolved_array_bound(var_shape);
            if is_global {
                let is_internal =
                    flags.storage == Some(StorageClass::Static) || flags.is_constexpr();
                self.linked_compat.insert(sym_id, (resolved_ty, var_shape));
                if !is_internal {
                    self.external_symbols.insert(name, sym_id);
                }
                self.global_var_order.push(sym_id);
                self.global_var_states.insert(
                    sym_id,
                    GlobalVarState {
                        has_initializer: init.is_some(),
                        has_tentative_def: init.is_none()
                            && flags.storage != Some(StorageClass::Extern),
                        is_internal,
                        is_thread_local: flags.is_thread_local(),
                        decl_nodes: vec![id],
                        span,
                    },
                );
            } else if self.rank_shape_is_variably_modified(var_shape) && !has_invalid_bound {
                // C11 §6.8.6.1p1: jumping into the scope of any variably modified type (including
                // block-scope `int (*p)[n]` and `static int (*p)[n]`) is forbidden.
                self.record_vla_decl();
            }
            // C11 §6.7.6.2p2 & §6.2.2p6: identifiers with linkage (file-scope or block-scope
            // `extern`) cannot have any variably modified type (`is_global && has_unresolved_bound`),
            // whereas block-scope `static` / `static _Thread_local` identifiers have no linkage and
            // are only forbidden from having a variable length array type (or an unresolved array
            // storage bound when resolving without a layout); block-scope `static int (*p)[n]` is
            // valid ISO C11 (fixed pointer storage, VM pointee).
            let invalid_static_array = !is_global
                && (flags.storage == Some(StorageClass::Static) || flags.is_thread_local())
                && self.rank_shape_has_unresolved_array_len(var_shape);
            if !has_invalid_bound && ((is_global && has_unresolved_bound) || invalid_static_array) {
                self.error(
                    span,
                    "array size is not an integer constant expression (or requires a target layout)",
                );
                self.out.unresolved_bound_symbols.insert(sym_id);
            }
            sym_id
        };
        self.bump_env_epoch();

        let mut constexpr_type_invalid = false;
        if flags.is_constexpr() {
            if flags.storage == Some(StorageClass::Extern) || flags.is_thread_local() {
                constexpr_type_invalid = true;
            }
            let vm = self.rank_shape_is_variably_modified(var_shape);
            let unresolved = self.rank_shape_has_unresolved_array_bound(var_shape);
            if vm {
                if !is_global && !has_invalid_bound {
                    self.error(
                        span,
                        format!(
                            "`constexpr` variable `{}` cannot have a variably modified type",
                            self.symbol_name(name)
                        ),
                    );
                }
                constexpr_type_invalid = true;
            } else if !has_invalid_bound && !is_global && unresolved {
                if !self.out.unresolved_bound_symbols.contains(&sym_id) {
                    self.error(
                        span,
                        "array size is not an integer constant expression (or requires a target layout)",
                    );
                    self.out.unresolved_bound_symbols.insert(sym_id);
                }
                constexpr_type_invalid = true;
            } else if is_global && unresolved {
                constexpr_type_invalid = true;
            }
            if self.type_has_forbidden_constexpr_qualifier(resolved_ty) {
                self.error(
                    span,
                    format!(
                        "`constexpr` variable `{}` cannot have `volatile`, `restrict`, or `_Atomic` qualification",
                        self.symbol_name(name)
                    ),
                );
                constexpr_type_invalid = true;
            }
        }

        for &hoisted in self.cx.var_init_hoisted(id) {
            self.resolve_item(hoisted)?;
        }

        if let Some(init) = init {
            if !is_global
                && !flags.is_constexpr()
                && flags.storage != Some(StorageClass::Static)
                && !flags.is_thread_local()
                && self.rank_shape_is_vla(var_shape)
                && !has_invalid_bound
            {
                self.error(
                    span,
                    format!(
                        "variable-length array `{}` cannot be initialized",
                        self.symbol_name(name)
                    ),
                );
            }
            let prev_ce = self.in_constexpr_init;
            self.in_constexpr_init = flags.is_constexpr();
            let init_res = self.resolve_init(init, resolved_ty, span);
            self.in_constexpr_init = prev_ce;
            init_res?;
            if !self.rank_shape_top_explicit_array_bound(var_shape)
                && let ResolvedType::Array {
                    element,
                    length: None,
                } = *self.out.ty(self.out.unqualified(resolved_ty))
            {
                let inferred = self.infer_array_length(init, element);
                if let Some(len) = inferred {
                    let quals = self.out.qualifiers(resolved_ty);
                    let arr_ty = self.intern_ty(ResolvedType::Array {
                        element,
                        length: Some(len),
                    })?;
                    resolved_ty = self.apply_qualifiers(arr_ty, quals)?;
                    self.out.symbols.index_mut(sym_id).ty = resolved_ty;
                    if let RankShape::Array {
                        element: elem_s, ..
                    } = *self.rank_shape(var_shape)
                    {
                        var_shape = self.intern_rank_shape(RankShape::Array {
                            element: elem_s,
                            bound: ArrayBound::Known(len),
                        })?;
                    }
                    self.symbol_ranks.insert(sym_id, var_shape);
                    if is_global
                        && let Some((compat_ty, compat_shape)) =
                            self.linked_compat.get(&sym_id).copied()
                    {
                        let compat_ok = self.out.types_compatible(compat_ty, resolved_ty)
                            && self.out.qualifiers(compat_ty) == self.out.qualifiers(resolved_ty)
                            && self.rank_shapes_compatible(compat_shape, var_shape);
                        if compat_ok {
                            let (ct, cs) = self.composite_type_and_rank(
                                compat_ty,
                                Some(compat_shape),
                                resolved_ty,
                                var_shape,
                            )?;
                            self.linked_compat.insert(sym_id, (ct, cs));
                        } else {
                            self.error(
                                span,
                                format!("conflicting types for `{}`", self.symbol_name(name)),
                            );
                        }
                    }
                }
            }
            if flags.is_constexpr() {
                if !constexpr_type_invalid {
                    let prev = self.initializing_constexpr.replace(sym_id);
                    self.check_constexpr_initializer(sym_id, resolved_ty, init, span);
                    self.initializing_constexpr = prev;
                }
            } else if (is_global
                || flags.storage == Some(StorageClass::Static)
                || flags.is_thread_local())
                && !self.is_const_init_for_type(init, resolved_ty)
                && !self.init_contains_reported_nonconst_cl(init)
            {
                self.error(span, "initializer element is not a constant expression");
            }
        } else if flags.is_constexpr() {
            self.error(
                span,
                format!(
                    "`constexpr` variable `{}` must have an initializer",
                    self.symbol_name(name)
                ),
            );
        }
        // Check for variable definitions with incomplete type (void, incomplete record/enum, or
        // incomplete array without an explicit/inferred bound). Per C11 §6.9.2p1-p3 & §6.7.9p3,
        // a file-scope `extern` declaration with an initializer is a definition, whereas an
        // external-linkage tentative definition may have an incomplete record/enum/array type
        // completed later in the translation unit (verified at end-of-TU).
        let is_ext_tentative = is_global
            && init.is_none()
            && flags.storage != Some(StorageClass::Extern)
            && flags.storage != Some(StorageClass::Static)
            && !self
                .global_var_states
                .get(&sym_id)
                .is_some_and(|s| s.is_internal);
        if flags.storage != Some(StorageClass::Extern) || init.is_some() {
            let unqual = self.out.unqualified(resolved_ty);
            match *self.out.ty(unqual) {
                ResolvedType::Void => {
                    self.error(
                        span,
                        format!(
                            "variable `{}` has incomplete type `void`",
                            self.symbol_name(name)
                        ),
                    );
                }
                ResolvedType::Function { .. } => {
                    self.error(
                        span,
                        format!(
                            "variable `{}` cannot have function type",
                            self.symbol_name(name)
                        ),
                    );
                }
                ResolvedType::Record(rec_id)
                    if !self.out.records.index(rec_id).complete && !is_ext_tentative =>
                {
                    self.error(
                        span,
                        format!(
                            "variable `{}` has incomplete record type",
                            self.symbol_name(name)
                        ),
                    );
                }
                ResolvedType::Enum(eid)
                    if !self.out.enums.index(eid).complete && !is_ext_tentative =>
                {
                    self.error(
                        span,
                        format!(
                            "variable `{}` has incomplete enum type",
                            self.symbol_name(name)
                        ),
                    );
                }
                ResolvedType::Array { length: None, .. }
                    if !is_ext_tentative
                        && !self.rank_shape_top_explicit_array_bound(var_shape)
                        && !has_invalid_bound =>
                {
                    self.error(
                        span,
                        format!(
                            "variable `{}` has incomplete array type",
                            self.symbol_name(name)
                        ),
                    );
                }
                _ => {}
            }
        }
        self.out.node_types.insert(id, resolved_ty);
        Ok(())
    }

    fn complete_tentative_arrays(&mut self) -> crate::Result<()> {
        let order = self.global_var_order.clone();
        for sym_id in order {
            let Some(state) = self.global_var_states.get(&sym_id).cloned() else {
                continue;
            };
            if !state.has_tentative_def
                || state.has_initializer
                || self.out.symbol_has_unresolved_array_bound(sym_id)
            {
                continue;
            }
            let sym = *self.out.symbols.index(sym_id);
            let unqual = self.out.unqualified(sym.ty);
            let element = match *self.out.ty(unqual) {
                ResolvedType::Record(rec_id) if !self.out.records.index(rec_id).complete => {
                    if !state.is_internal {
                        self.error(
                            state.span,
                            format!(
                                "variable `{}` has incomplete record type",
                                self.symbol_name(sym.name)
                            ),
                        );
                    }
                    continue;
                }
                ResolvedType::Enum(eid) if !self.out.enums.index(eid).complete => {
                    if !state.is_internal {
                        self.error(
                            state.span,
                            format!(
                                "variable `{}` has incomplete enum type",
                                self.symbol_name(sym.name)
                            ),
                        );
                    }
                    continue;
                }
                ResolvedType::Array {
                    element,
                    length: None,
                } => element,
                _ => continue,
            };
            if state.is_internal {
                continue;
            }
            let quals = self.out.qualifiers(sym.ty);
            let arr_ty = self.intern_ty(ResolvedType::Array {
                element,
                length: Some(1),
            })?;
            let completed = self.apply_qualifiers(arr_ty, quals)?;
            let mut completed_shape = match self.symbol_ranks.get(&sym_id).copied() {
                Some(shape) => shape,
                None => self.rank_shape_from_resolved(completed)?,
            };
            if let RankShape::Array {
                element: elem_s, ..
            } = *self.rank_shape(completed_shape)
            {
                completed_shape = self.intern_rank_shape(RankShape::Array {
                    element: elem_s,
                    bound: ArrayBound::Known(1),
                })?;
            }
            if let Some((compat_ty, compat_shape)) = self.linked_compat.get(&sym_id).copied() {
                let compat_ok = self.out.types_compatible(compat_ty, completed)
                    && self.out.qualifiers(compat_ty) == self.out.qualifiers(completed)
                    && self.rank_shapes_compatible(compat_shape, completed_shape);
                if compat_ok {
                    let (ct, cs) = self.composite_type_and_rank(
                        compat_ty,
                        Some(compat_shape),
                        completed,
                        completed_shape,
                    )?;
                    self.linked_compat.insert(sym_id, (ct, cs));
                } else {
                    self.error(
                        state.span,
                        format!("conflicting types for `{}`", self.symbol_name(sym.name)),
                    );
                }
            }
            self.out.symbols.index_mut(sym_id).ty = completed;
            self.symbol_ranks.insert(sym_id, completed_shape);
            for decl_node in state.decl_nodes {
                self.out.node_types.insert(decl_node, completed);
            }
        }
        Ok(())
    }

    fn composite_type_and_rank(
        &mut self,
        prev_ty: ResolvedTypeId,
        prev_shape: Option<RankShapeId>,
        new_ty: ResolvedTypeId,
        new_shape: RankShapeId,
    ) -> crate::Result<(ResolvedTypeId, RankShapeId)> {
        let comp_ty = self.composite_type(prev_ty, new_ty)?;
        let comp_shape = match prev_shape {
            Some(ps) => self.composite_rank_shape(ps, new_shape)?,
            None => new_shape,
        };
        Ok((comp_ty, comp_shape))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iteratively and memoizedly composes compatible C types across pointers, arrays, functions, and enums"
    )]
    fn composite_type(
        &mut self,
        a: ResolvedTypeId,
        b: ResolvedTypeId,
    ) -> crate::Result<ResolvedTypeId> {
        enum Work {
            Visit(ResolvedTypeId, ResolvedTypeId),
            BuildArray {
                key: (ResolvedTypeId, ResolvedTypeId),
                quals: Qualifiers,
                length: Option<u64>,
            },
            BuildPointer {
                key: (ResolvedTypeId, ResolvedTypeId),
                quals: Qualifiers,
            },
            BuildFunction {
                key: (ResolvedTypeId, ResolvedTypeId),
                quals: Qualifiers,
                param_count: usize,
                fixed_params: Option<Vec<ResolvedTypeId>>,
                variadic: bool,
                has_prototype: bool,
            },
        }

        if self.out.unqualified(a) == self.out.unqualified(b) {
            return Ok(b);
        }
        let mut memo: HashMap<(ResolvedTypeId, ResolvedTypeId), ResolvedTypeId> =
            HashMap::default();
        let mut work = vec![Work::Visit(a, b)];
        let mut results: Vec<ResolvedTypeId> = Vec::new();
        while let Some(item) = work.pop() {
            match item {
                Work::Visit(cur_a, cur_b) => {
                    let key = (cur_a, cur_b);
                    if let Some(&cached) = memo.get(&key) {
                        results.push(cached);
                        continue;
                    }
                    let quals = self.out.qualifiers(cur_b);
                    let au = self.out.unqualified(cur_a);
                    let bu = self.out.unqualified(cur_b);
                    if au == bu {
                        memo.insert(key, cur_b);
                        results.push(cur_b);
                        continue;
                    }
                    match (self.out.ty(au).clone(), self.out.ty(bu).clone()) {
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
                            work.push(Work::BuildArray {
                                key,
                                quals,
                                length: lb.or(la),
                            });
                            work.push(Work::Visit(ea, eb));
                        }
                        (ResolvedType::Pointer(pa), ResolvedType::Pointer(pb)) => {
                            work.push(Work::BuildPointer { key, quals });
                            work.push(Work::Visit(pa, pb));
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
                        ) => match (ha, hb) {
                            (true, true) => {
                                let param_count = pa.len().min(pb.len());
                                work.push(Work::BuildFunction {
                                    key,
                                    quals,
                                    param_count,
                                    fixed_params: None,
                                    variadic: va || vb,
                                    has_prototype: true,
                                });
                                work.push(Work::Visit(ra, rb));
                                for (xa, xb) in pa.into_iter().zip(pb).rev() {
                                    work.push(Work::Visit(xa, xb));
                                }
                            }
                            (true, false) => {
                                work.push(Work::BuildFunction {
                                    key,
                                    quals,
                                    param_count: 0,
                                    fixed_params: Some(pa),
                                    variadic: va,
                                    has_prototype: true,
                                });
                                work.push(Work::Visit(ra, rb));
                            }
                            (false, true) => {
                                work.push(Work::BuildFunction {
                                    key,
                                    quals,
                                    param_count: 0,
                                    fixed_params: Some(pb),
                                    variadic: vb,
                                    has_prototype: true,
                                });
                                work.push(Work::Visit(ra, rb));
                            }
                            (false, false) => {
                                work.push(Work::BuildFunction {
                                    key,
                                    quals,
                                    param_count: 0,
                                    fixed_params: Some(Vec::new()),
                                    variadic: false,
                                    has_prototype: false,
                                });
                                work.push(Work::Visit(ra, rb));
                            }
                        },
                        (ResolvedType::Enum(_), ResolvedType::Int { .. }) => {
                            let res = self.apply_qualifiers(au, quals)?;
                            memo.insert(key, res);
                            results.push(res);
                        }
                        // `(ResolvedType::Int { .. }, ResolvedType::Enum(_))` also preserves `bu`.
                        _ => {
                            let res = self.apply_qualifiers(bu, quals)?;
                            memo.insert(key, res);
                            results.push(res);
                        }
                    }
                }
                Work::BuildArray { key, quals, length } => {
                    let elem = results.pop().unwrap_or(key.1);
                    let merged = self.intern_ty(ResolvedType::Array {
                        element: elem,
                        length,
                    })?;
                    let res = self.apply_qualifiers(merged, quals)?;
                    memo.insert(key, res);
                    results.push(res);
                }
                Work::BuildPointer { key, quals } => {
                    let pointee = results.pop().unwrap_or(key.1);
                    let merged = self.intern_ty(ResolvedType::Pointer(pointee))?;
                    let res = self.apply_qualifiers(merged, quals)?;
                    memo.insert(key, res);
                    results.push(res);
                }
                Work::BuildFunction {
                    key,
                    quals,
                    param_count,
                    fixed_params,
                    variadic,
                    has_prototype,
                } => {
                    let ret = results.pop().unwrap_or(key.1);
                    let params = if let Some(fp) = fixed_params {
                        fp
                    } else {
                        let start = results.len().saturating_sub(param_count);
                        results.split_off(start)
                    };
                    let merged = self.intern_ty(ResolvedType::Function {
                        params,
                        ret,
                        variadic,
                        has_prototype,
                    })?;
                    let res = self.apply_qualifiers(merged, quals)?;
                    memo.insert(key, res);
                    results.push(res);
                }
            }
        }
        Ok(results.pop().unwrap_or(b))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iteratively and memoizedly composes integer, float, pointer, array, function, and enum rank shapes"
    )]
    fn composite_rank_shape(
        &mut self,
        a: RankShapeId,
        b: RankShapeId,
    ) -> crate::Result<RankShapeId> {
        enum Work {
            Visit(RankShapeId, RankShapeId),
            BuildPointer((RankShapeId, RankShapeId)),
            BuildArray((RankShapeId, RankShapeId), ArrayBound),
            BuildFunction {
                key: (RankShapeId, RankShapeId),
                param_count: usize,
                fixed_params: Option<Vec<RankShapeId>>,
                variadic: bool,
                has_prototype: bool,
            },
        }

        if a == b {
            return Ok(b);
        }
        let mut memo: HashMap<(RankShapeId, RankShapeId), RankShapeId> = HashMap::default();
        let mut work = vec![Work::Visit(a, b)];
        let mut results: Vec<RankShapeId> = Vec::new();
        while let Some(item) = work.pop() {
            match item {
                Work::Visit(cur_a, cur_b) => {
                    let key = (cur_a, cur_b);
                    if let Some(&cached) = memo.get(&key) {
                        results.push(cached);
                        continue;
                    }
                    if cur_a == cur_b {
                        memo.insert(key, cur_b);
                        results.push(cur_b);
                        continue;
                    }
                    match (
                        self.rank_shape(cur_a).clone(),
                        self.rank_shape(cur_b).clone(),
                    ) {
                        (
                            RankShape::Int {
                                signed: sa,
                                width: wa,
                                rank: ra,
                            },
                            RankShape::Int {
                                signed: sb,
                                width: wb,
                                rank: rb,
                            },
                        ) if sa == sb && wa == wb => {
                            let res = self.intern_rank_shape(RankShape::Int {
                                signed: sb,
                                width: wb,
                                rank: rb.or(ra),
                            })?;
                            memo.insert(key, res);
                            results.push(res);
                        }
                        (
                            RankShape::Float { bits: ba, rank: ra },
                            RankShape::Float { bits: bb, rank: rb },
                        ) if ba == bb => {
                            let res = self.intern_rank_shape(RankShape::Float {
                                bits: bb,
                                rank: rb.or(ra),
                            })?;
                            memo.insert(key, res);
                            results.push(res);
                        }
                        (RankShape::Pointer(pa), RankShape::Pointer(pb)) => {
                            work.push(Work::BuildPointer(key));
                            work.push(Work::Visit(pa, pb));
                        }
                        (
                            RankShape::Array {
                                element: ea,
                                bound: ba,
                            },
                            RankShape::Array {
                                element: eb,
                                bound: bb,
                            },
                        ) => {
                            let bound = match (ba, bb) {
                                (_, ArrayBound::Known(n)) | (ArrayBound::Known(n), _) => {
                                    ArrayBound::Known(n)
                                }
                                (ArrayBound::Vla, _) | (_, ArrayBound::Vla) => ArrayBound::Vla,
                                (ArrayBound::NeedsLayout, _) | (_, ArrayBound::NeedsLayout) => {
                                    ArrayBound::NeedsLayout
                                }
                                (ArrayBound::Unsized, ArrayBound::Unsized) => ArrayBound::Unsized,
                            };
                            work.push(Work::BuildArray(key, bound));
                            work.push(Work::Visit(ea, eb));
                        }
                        (
                            RankShape::Function {
                                params: pa,
                                ret: ra,
                                variadic: va,
                                has_prototype: ha,
                            },
                            RankShape::Function {
                                params: pb,
                                ret: rb,
                                variadic: vb,
                                has_prototype: hb,
                            },
                        ) => match (ha, hb) {
                            (true, true) => {
                                let param_count = pa.len().min(pb.len());
                                work.push(Work::BuildFunction {
                                    key,
                                    param_count,
                                    fixed_params: None,
                                    variadic: va || vb,
                                    has_prototype: true,
                                });
                                work.push(Work::Visit(ra, rb));
                                for (xa, xb) in pa.into_iter().zip(pb).rev() {
                                    work.push(Work::Visit(xa, xb));
                                }
                            }
                            (true, false) => {
                                work.push(Work::BuildFunction {
                                    key,
                                    param_count: 0,
                                    fixed_params: Some(pa),
                                    variadic: va,
                                    has_prototype: true,
                                });
                                work.push(Work::Visit(ra, rb));
                            }
                            (false, true) => {
                                work.push(Work::BuildFunction {
                                    key,
                                    param_count: 0,
                                    fixed_params: Some(pb),
                                    variadic: vb,
                                    has_prototype: true,
                                });
                                work.push(Work::Visit(ra, rb));
                            }
                            (false, false) => {
                                work.push(Work::BuildFunction {
                                    key,
                                    param_count: 0,
                                    fixed_params: Some(Vec::new()),
                                    variadic: false,
                                    has_prototype: false,
                                });
                                work.push(Work::Visit(ra, rb));
                            }
                        },
                        (RankShape::Other(id), RankShape::Int { .. })
                            if matches!(
                                self.out.ty(self.out.unqualified(id)),
                                ResolvedType::Enum(_)
                            ) =>
                        {
                            memo.insert(key, cur_a);
                            results.push(cur_a);
                        }
                        // `(RankShape::Int { .. }, RankShape::Other(Enum(_)))` also preserves `cur_b`.
                        _ => {
                            memo.insert(key, cur_b);
                            results.push(cur_b);
                        }
                    }
                }
                Work::BuildPointer(key) => {
                    let inner = results.pop().unwrap_or(key.1);
                    let res = self.intern_rank_shape(RankShape::Pointer(inner))?;
                    memo.insert(key, res);
                    results.push(res);
                }
                Work::BuildArray(key, bound) => {
                    let element = results.pop().unwrap_or(key.1);
                    let res = self.intern_rank_shape(RankShape::Array { element, bound })?;
                    memo.insert(key, res);
                    results.push(res);
                }
                Work::BuildFunction {
                    key,
                    param_count,
                    fixed_params,
                    variadic,
                    has_prototype,
                } => {
                    let ret = results.pop().unwrap_or(key.1);
                    let params = if let Some(fp) = fixed_params {
                        fp
                    } else {
                        let start = results.len().saturating_sub(param_count);
                        results.split_off(start)
                    };
                    let res = self.intern_rank_shape(RankShape::Function {
                        params,
                        ret,
                        variadic,
                        has_prototype,
                    })?;
                    memo.insert(key, res);
                    results.push(res);
                }
            }
        }
        Ok(results.pop().unwrap_or(b))
    }

    fn infer_array_length(&self, init: &HirInit, element: ResolvedTypeId) -> Option<u64> {
        match init {
            HirInit::Expr(expr) => {
                let expr = self.unwrap_generic_expr(*expr);
                match self.cx.node(expr) {
                    HirNode::StringLiteral(sym)
                        if self.string_matches_array_elem(expr, element) =>
                    {
                        u64::try_from(self.string_literal_len(expr, *sym)).ok()
                    }
                    _ => None,
                }
            }
            HirInit::List(entries) => {
                if let [entry] = entries.as_slice()
                    && entry.designators.is_empty()
                    && let HirInit::Expr(expr) = entry.value
                {
                    let expr = self.unwrap_generic_expr(expr);
                    if let HirNode::StringLiteral(sym) = self.cx.node(expr)
                        && self.string_matches_array_elem(expr, element)
                    {
                        return u64::try_from(self.string_literal_len(expr, *sym)).ok();
                    }
                }
                let mut cursor: u64 = 0;
                let mut cursor_overflowed = false;
                let mut max_len: u64 = 0;
                let mut pos: usize = 0;
                while pos < entries.len() {
                    let before = pos;
                    let entry = entries.index(pos);
                    if entry.designators.is_empty() {
                        if cursor_overflowed {
                            return None;
                        }
                        let end = cursor.checked_add(1)?;
                        if end > max_len {
                            max_len = end;
                        }
                        self.advance_single_element(
                            entries,
                            &mut pos,
                            element,
                            false,
                            &mut HashSet::default(),
                            0,
                        );
                    } else {
                        let Some(idx) = self.const_index_at(&entry.designators, 0) else {
                            pos += 1;
                            continue;
                        };
                        cursor = idx;
                        cursor_overflowed = false;
                        let end = cursor.checked_add(1)?;
                        if end > max_len {
                            max_len = end;
                        }
                        if entry.designators.len() > 1 {
                            self.advance_designated_subobject(
                                entries,
                                &mut pos,
                                element,
                                entry.designators.index(1..),
                                &mut HashSet::default(),
                                0,
                            );
                        } else {
                            self.advance_single_element(
                                entries,
                                &mut pos,
                                element,
                                true,
                                &mut HashSet::default(),
                                0,
                            );
                        }
                    }
                    if pos == before {
                        pos += 1;
                    }
                    if let Some(next_cursor) = cursor.checked_add(1) {
                        cursor = next_cursor;
                    } else {
                        cursor_overflowed = true;
                    }
                }
                (max_len > 0).then_some(max_len)
            }
        }
    }

    fn is_zero_init_brace_elided(
        &self,
        target_ty: ResolvedTypeId,
        entry: &crate::node::InitEntry,
    ) -> bool {
        let mut visiting = HashSet::default();
        let mut memo = HashMap::default();
        self.is_zero_init_brace_elided_inner(target_ty, entry, &mut visiting, &mut memo, 0)
    }

    fn is_zero_init_brace_elided_inner(
        &self,
        target_ty: ResolvedTypeId,
        entry: &crate::node::InitEntry,
        visiting: &mut HashSet<RecordDefId>,
        memo: &mut HashMap<RecordDefId, bool>,
        depth: usize,
    ) -> bool {
        if depth >= MAX_SEMA_DEPTH {
            return false;
        }
        let HirInit::Expr(expr) = entry.value else {
            return false;
        };
        if self
            .out
            .node_type(expr)
            .is_some_and(|et| matches!(*self.out.ty(self.out.unqualified(et)), ResolvedType::Void))
        {
            return false;
        }
        let unqual = self.out.unqualified(target_ty);
        match *self.out.ty(unqual) {
            ResolvedType::Array { element, length } => {
                let unwrapped = self.unwrap_generic_expr(expr);
                let is_str_init = matches!(self.cx.node(unwrapped), HirNode::StringLiteral(_))
                    && self.string_matches_array_elem(unwrapped, element);
                if is_str_init {
                    return false;
                }
                if length == Some(0) {
                    return true;
                }
                self.is_zero_init_brace_elided_inner(element, entry, visiting, memo, depth + 1)
            }
            ResolvedType::Record(rec_id) => {
                if let Some(&cached) = memo.get(&rec_id) {
                    return cached;
                }
                let same_record = self.out.node_type(expr).is_some_and(|et| {
                    matches!(
                        self.out.ty(self.out.unqualified(et)),
                        ResolvedType::Record(r) if *r == rec_id
                    )
                });
                if same_record {
                    memo.insert(rec_id, false);
                    return false;
                }
                let rec = self.out.records.index(rec_id);
                if !rec.complete || !visiting.insert(rec_id) {
                    return false;
                }
                let res = match rec.kind {
                    RecordKind::Struct => {
                        let mut all_zero = true;
                        for f in &rec.fields {
                            if !self.field_is_initable(f) {
                                continue;
                            }
                            if !self.is_zero_init_brace_elided_inner(
                                f.ty,
                                entry,
                                visiting,
                                memo,
                                depth + 1,
                            ) {
                                all_zero = false;
                                break;
                            }
                        }
                        all_zero
                    }
                    RecordKind::Union => {
                        let first = rec.fields.iter().find(|f| self.field_is_initable(f));
                        match first {
                            None => true,
                            Some(f) => self.is_zero_init_brace_elided_inner(
                                f.ty,
                                entry,
                                visiting,
                                memo,
                                depth + 1,
                            ),
                        }
                    }
                };
                let _ = visiting.remove(&rec_id);
                memo.insert(rec_id, res);
                res
            }
            _ => false,
        }
    }

    fn advance_single_element(
        &self,
        entries: &[crate::node::InitEntry],
        pos: &mut usize,
        target_ty: ResolvedTypeId,
        first_designated: bool,
        visited: &mut HashSet<RecordDefId>,
        depth: usize,
    ) {
        if depth >= MAX_SEMA_DEPTH {
            *pos += 1;
            return;
        }
        let entry = entries.index(*pos);
        match entry.value {
            HirInit::List(_) => {
                *pos += 1;
            }
            HirInit::Expr(expr) => {
                let unqual = self.out.unqualified(target_ty);
                match *self.out.ty(unqual) {
                    ResolvedType::Array { element, length } => {
                        let unwrapped = self.unwrap_generic_expr(expr);
                        let is_str_init =
                            matches!(self.cx.node(unwrapped), HirNode::StringLiteral(_))
                                && self.string_matches_array_elem(unwrapped, element);
                        if is_str_init {
                            *pos += 1;
                            return;
                        }
                        if length == Some(0) {
                            return;
                        }
                        let len = length.unwrap_or(1).max(1);
                        self.advance_array_tail(
                            entries,
                            pos,
                            element,
                            0,
                            len,
                            first_designated,
                            visited,
                            depth + 1,
                        );
                    }
                    ResolvedType::Record(rec_id) => {
                        let same_record = self.out.node_type(expr).is_some_and(|et| {
                            matches!(
                                self.out.ty(self.out.unqualified(et)),
                                ResolvedType::Record(r) if *r == rec_id
                            )
                        });
                        if same_record || !visited.insert(rec_id) {
                            *pos += 1;
                            return;
                        }
                        let rec = self.out.records.index(rec_id);
                        match rec.kind {
                            RecordKind::Union => {
                                let first = rec.fields.iter().find(|f| self.field_is_initable(f));
                                if let Some(first) = first {
                                    self.advance_single_element(
                                        entries,
                                        pos,
                                        first.ty,
                                        first_designated,
                                        visited,
                                        depth + 1,
                                    );
                                }
                            }
                            RecordKind::Struct => {
                                self.advance_struct_tail(
                                    entries,
                                    pos,
                                    rec_id,
                                    0,
                                    first_designated,
                                    visited,
                                    depth + 1,
                                );
                            }
                        }
                        let _ = visited.remove(&rec_id);
                    }
                    _ => {
                        *pos += 1;
                    }
                }
            }
        }
    }

    fn advance_designated_subobject(
        &self,
        entries: &[crate::node::InitEntry],
        pos: &mut usize,
        agg_ty: ResolvedTypeId,
        sub_designators: &[Designator],
        visited: &mut HashSet<RecordDefId>,
        depth: usize,
    ) {
        if depth >= MAX_SEMA_DEPTH {
            *pos += 1;
            return;
        }
        let before = *pos;
        let unqual = self.out.unqualified(agg_ty);
        match *self.out.ty(unqual) {
            ResolvedType::Array { element, length } => {
                let Some(start_idx) = self.const_index_at(sub_designators, 0) else {
                    *pos += 1;
                    return;
                };
                if sub_designators.len() > 1 {
                    self.advance_designated_subobject(
                        entries,
                        pos,
                        element,
                        sub_designators.index(1..),
                        visited,
                        depth + 1,
                    );
                } else {
                    self.advance_single_element(entries, pos, element, true, visited, depth + 1);
                }
                if *pos == before {
                    *pos += 1;
                }
                let len = length.unwrap_or(0);
                self.advance_array_tail(
                    entries,
                    pos,
                    element,
                    start_idx.saturating_add(1),
                    len,
                    false,
                    visited,
                    depth + 1,
                );
            }
            ResolvedType::Record(rec_id) => {
                let rec = self.out.records.index(rec_id);
                if !rec.complete || !visited.insert(rec_id) {
                    *pos += 1;
                    return;
                }
                let Some(Designator::Field(fname)) = sub_designators.first() else {
                    let _ = visited.remove(&rec_id);
                    *pos += 1;
                    return;
                };
                let Some(path) =
                    self.find_record_field_path(rec_id, *fname, &mut HashSet::default())
                else {
                    let _ = visited.remove(&rec_id);
                    *pos += 1;
                    return;
                };
                let field_idx = path.index(0).1;
                let field_ty = rec.fields.index(field_idx).ty;
                if path.len() > 1 {
                    self.advance_designated_subobject(
                        entries,
                        pos,
                        field_ty,
                        sub_designators,
                        visited,
                        depth + 1,
                    );
                } else if sub_designators.len() > 1 {
                    self.advance_designated_subobject(
                        entries,
                        pos,
                        field_ty,
                        sub_designators.index(1..),
                        visited,
                        depth + 1,
                    );
                } else {
                    self.advance_single_element(entries, pos, field_ty, true, visited, depth + 1);
                }
                if *pos == before {
                    *pos += 1;
                }
                if rec.kind == RecordKind::Struct {
                    self.advance_struct_tail(
                        entries,
                        pos,
                        rec_id,
                        field_idx + 1,
                        false,
                        visited,
                        depth + 1,
                    );
                }
                let _ = visited.remove(&rec_id);
            }
            _ => {
                *pos += 1;
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "tracks array tail cursor, slice position, record cycle guard, and recursion depth"
    )]
    fn advance_array_tail(
        &self,
        entries: &[crate::node::InitEntry],
        pos: &mut usize,
        element: ResolvedTypeId,
        start_idx: u64,
        len: u64,
        first_designated: bool,
        visited: &mut HashSet<RecordDefId>,
        depth: usize,
    ) {
        if depth >= MAX_SEMA_DEPTH {
            return;
        }
        for idx in start_idx..len {
            let Some(next) = entries.get(*pos) else {
                break;
            };
            let allow_desig = idx == start_idx && first_designated;
            if !allow_desig && !next.designators.is_empty() {
                break;
            }
            if self.is_zero_init_brace_elided(element, next) {
                break;
            }
            let before = *pos;
            self.advance_single_element(entries, pos, element, allow_desig, visited, depth + 1);
            if *pos == before {
                *pos += 1;
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "tracks struct field cursor, slice position, record cycle guard, and recursion depth"
    )]
    fn advance_struct_tail(
        &self,
        entries: &[crate::node::InitEntry],
        pos: &mut usize,
        rec_id: RecordDefId,
        start_field: usize,
        first_designated: bool,
        visited: &mut HashSet<RecordDefId>,
        depth: usize,
    ) {
        if depth >= MAX_SEMA_DEPTH {
            return;
        }
        let fields = &self.out.records.index(rec_id).fields;
        let mut is_first = true;
        for field in fields.iter().skip(start_field) {
            if !self.field_is_initable(field) {
                continue;
            }
            let Some(next) = entries.get(*pos) else {
                break;
            };
            let allow_desig = is_first && first_designated;
            if !allow_desig && !next.designators.is_empty() {
                break;
            }
            if self.is_zero_init_brace_elided(field.ty, next) {
                continue;
            }
            is_first = false;
            let before = *pos;
            self.advance_single_element(entries, pos, field.ty, allow_desig, visited, depth + 1);
            if *pos == before {
                *pos += 1;
            }
        }
    }

    fn const_index_at(&self, designators: &[Designator], pos: usize) -> Option<u64> {
        let Designator::Index(expr) = designators.get(pos)? else {
            return None;
        };
        let val = self.out.const_value(*expr)?;
        u64::try_from(val).ok()
    }

    fn resolve_type_alias(
        &mut self,
        id: HirNodeId,
        name: Symbol,
        ty: HirTypeId,
        span: Span,
    ) -> crate::Result<()> {
        for &hoisted in self.cx.decl_hoisted(id) {
            self.resolve_item(hoisted)?;
        }
        let resolved_ty = self.resolve_type(ty, span)?;
        self.record_node_type_alias(id, ty);
        let shape = self.rank_shape_for_hir_type(ty, resolved_ty)?;
        self.out.node_types.insert(id, resolved_ty);
        if self.rank_shape_has_unresolved_array_bound(shape) && !self.hir_type_has_invalid_bound(ty)
        {
            if self.func.is_none() {
                self.error(
                    span,
                    "array size is not an integer constant expression (or requires a target layout)",
                );
            } else if self.rank_shape_is_variably_modified(shape) {
                self.record_vla_decl();
            }
        }
        let existing = self.current_scope().values.get(&name).copied();
        if let Some(prev_id) = existing {
            let prev = *self.out.symbols.index(prev_id);
            let prev_shape = self.symbol_ranks.get(&prev_id).copied();
            let same_typedef = matches!(prev.kind, HirSymbolKind::TypeAlias { .. })
                && !self.rank_shape_has_unresolved_array_bound(shape)
                && !prev_shape.is_some_and(|ps| self.rank_shape_has_unresolved_array_bound(ps))
                && self.out.types_identical_for_typedef(prev.ty, resolved_ty)
                && prev_shape.is_none_or(|ps| self.rank_shapes_identical(ps, shape));
            if same_typedef {
                self.out.name_resolutions.insert(id, prev_id);
                return Ok(());
            }
            self.error(
                span,
                format!("redefinition of typedef `{}`", self.symbol_name(name)),
            );
        }
        let sym_id = self.out.symbols.alloc(HirSymbol {
            name,
            ty: resolved_ty,
            kind: HirSymbolKind::TypeAlias { node: id },
            span,
        })?;
        let scope = self.current_scope_mut();
        scope.values.insert(name, sym_id);
        let _ = scope.value_types.remove(&name);
        self.out.name_resolutions.insert(id, sym_id);
        self.symbol_ranks.insert(sym_id, shape);
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "resolves record definitions, field constraints, bit-fields, flexible arrays, and duplicate member checks"
    )]
    fn resolve_record(
        &mut self,
        id: HirNodeId,
        kind: RecordKind,
        tag: Option<Symbol>,
        fields: &[Field],
        span: Span,
    ) -> crate::Result<()> {
        let record_id = if let Some(tag_sym) = tag {
            match self.lookup_tag_in_current_scope(tag_sym) {
                Some(TagEntry::Record(existing_id)) => {
                    let existing = self.out.records.index(existing_id);
                    if existing.kind != kind {
                        self.error(
                            span,
                            format!(
                                "tag `{}` redeclared with different kind",
                                self.symbol_name(tag_sym)
                            ),
                        );
                        self.alloc_record(kind, Some(tag_sym), Some(id))?
                    } else if existing.complete || existing.node.is_some() {
                        self.error(
                            span,
                            format!("redefinition of tag `{}`", self.symbol_name(tag_sym)),
                        );
                        self.alloc_record(kind, Some(tag_sym), Some(id))?
                    } else {
                        existing_id
                    }
                }
                Some(TagEntry::Enum(_)) => {
                    self.error(
                        span,
                        format!(
                            "tag `{}` redeclared with different kind",
                            self.symbol_name(tag_sym)
                        ),
                    );
                    self.alloc_record(kind, Some(tag_sym), Some(id))?
                }
                None => {
                    let rec = self.alloc_record(kind, Some(tag_sym), Some(id))?;
                    self.current_scope_mut()
                        .tags
                        .insert(tag_sym, TagEntry::Record(rec));
                    rec
                }
            }
        } else {
            self.alloc_record(kind, None, Some(id))?
        };

        let mut resolved_fields = Vec::with_capacity(fields.len());
        let mut seen_member_names: HashSet<Symbol> = HashSet::default();
        let mut has_incomplete_field = false;
        let mut has_flexible_array = false;
        for (field_idx, field) in fields.iter().enumerate() {
            let field_ty = self.resolve_type(field.ty, span)?;
            let field_shape = self.rank_shape_for_hir_type(field.ty, field_ty)?;
            let field_invalid_bound = self.hir_type_has_invalid_bound(field.ty);
            if self.rank_shape_has_unresolved_array_bound(field_shape) && !field_invalid_bound {
                self.error(
                    span,
                    "array member size is not an integer constant expression (or requires a target layout)",
                );
                has_incomplete_field = true;
                self.out
                    .unresolved_bound_fields
                    .insert((record_id, field_idx));
            }
            self.field_ranks.insert((record_id, field_idx), field_shape);
            let unqual_field = self.out.unqualified(field_ty);
            match *self.out.ty(unqual_field) {
                ResolvedType::Void | ResolvedType::Function { .. } => {
                    self.error(span, "field has invalid `void` or function type");
                    has_incomplete_field = true;
                }
                ResolvedType::Array { length: None, .. }
                    if !field_invalid_bound
                        && !self
                            .out
                            .field_has_unresolved_array_bound(record_id, field_idx) =>
                {
                    let valid_fam = kind == RecordKind::Struct
                        && field.bit_width.is_none()
                        && field.name.is_some()
                        && !seen_member_names.is_empty()
                        && field_idx + 1 == fields.len();
                    if valid_fam {
                        has_flexible_array = true;
                    } else {
                        self.error(span, "flexible array member must be the last field of a struct with more than one named member");
                        has_incomplete_field = true;
                    }
                }
                ResolvedType::Record(sub_rec)
                    if self.out.records.index(sub_rec).has_flexible_array =>
                {
                    if kind == RecordKind::Union {
                        has_flexible_array = true;
                    } else {
                        self.error(
                            span,
                            "field cannot have record type containing a flexible array member",
                        );
                        has_incomplete_field = true;
                    }
                }
                _ => {}
            }
            if self.contains_incomplete_record(field_ty) {
                self.error(span, "field has incomplete record type");
                has_incomplete_field = true;
            }
            if let Some(fname) = field.name {
                if !seen_member_names.insert(fname) {
                    self.error(
                        span,
                        format!("duplicate member `{}` in record", self.symbol_name(fname)),
                    );
                }
            } else if field.bit_width.is_none() {
                if let ResolvedType::Record(sub_rec) = *self.out.ty(unqual_field) {
                    let mut promoted = Vec::new();
                    self.collect_record_member_names(
                        sub_rec,
                        &mut HashSet::default(),
                        &mut promoted,
                    );
                    for pname in promoted {
                        if !seen_member_names.insert(pname) {
                            self.error(
                                span,
                                format!("duplicate member `{}` in record", self.symbol_name(pname)),
                            );
                        }
                    }
                } else if *self.out.ty(unqual_field) != ResolvedType::Error {
                    self.error(
                        span,
                        "unnamed member must be a bit-field or anonymous struct/union",
                    );
                }
            }
            let bit_width = match field.bit_width {
                Some(width_expr) => {
                    let _ = self.resolve_expr(width_expr)?;
                    if self.out.qualifiers(field_ty).is_atomic {
                        self.error(
                            self.cx.span(width_expr),
                            "bit-field cannot have `_Atomic` type",
                        );
                        has_incomplete_field = true;
                    }
                    let max_bits = match *self.out.ty(unqual_field) {
                        ResolvedType::Bool => Some(1_u32),
                        ResolvedType::Int { width, .. } => Some(width.bits()),
                        ResolvedType::Enum(eid) => self
                            .out
                            .enums
                            .index(eid)
                            .complete
                            .then(|| self.out.enum_underlying(eid).1.bits()),
                        ResolvedType::Error => None,
                        _ => {
                            self.error(
                                self.cx.span(width_expr),
                                "bit-field must have integer type",
                            );
                            has_incomplete_field = true;
                            None
                        }
                    };
                    if let Some(v) = self.eval_const_int(width_expr) {
                        if let Ok(w) = u32::try_from(v) {
                            if w == 0 && field.name.is_some() {
                                self.error(
                                    self.cx.span(width_expr),
                                    "named bit-field cannot have zero width",
                                );
                                has_incomplete_field = true;
                            } else if let Some(limit) = max_bits
                                && w > limit
                            {
                                self.error(
                                    self.cx.span(width_expr),
                                    format!("bit-field width {w} exceeds type width {limit}"),
                                );
                                has_incomplete_field = true;
                            }
                            Some(w)
                        } else {
                            self.error(self.cx.span(width_expr), "negative or oversized bit-field");
                            has_incomplete_field = true;
                            Some(0)
                        }
                    } else {
                        self.error(
                            self.cx.span(width_expr),
                            "bit-field width is not an integer constant expression (or requires a target layout)",
                        );
                        has_incomplete_field = true;
                        Some(0)
                    }
                }
                None => None,
            };
            resolved_fields.push(ResolvedField {
                name: field.name,
                ty: field_ty,
                bit_width,
            });
        }
        let rec = self.out.records.index_mut(record_id);
        rec.fields = resolved_fields;
        rec.complete = !has_incomplete_field;
        rec.has_flexible_array = has_flexible_array;
        rec.node = Some(id);
        if tag.is_none() {
            let scope = self.current_scope_mut();
            match kind {
                RecordKind::Struct => scope.last_anon_struct = Some(record_id),
                RecordKind::Union => scope.last_anon_union = Some(record_id),
            }
        }
        self.out.record_nodes.insert(id, record_id);
        let rec_ty = self.intern_ty(ResolvedType::Record(record_id))?;
        self.out.node_types.insert(id, rec_ty);
        Ok(())
    }

    fn collect_record_member_names(
        &self,
        rec_id: RecordDefId,
        visited: &mut HashSet<RecordDefId>,
        out: &mut Vec<Symbol>,
    ) {
        let mut stack = vec![rec_id];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            for field in &self.out.records.index(cur).fields {
                if let Some(name) = field.name {
                    out.push(name);
                } else if field.bit_width.is_none()
                    && let ResolvedType::Record(sub_rec) =
                        *self.out.ty(self.out.unqualified(field.ty))
                {
                    stack.push(sub_rec);
                }
            }
        }
    }

    fn contains_incomplete_record(&self, mut ty: ResolvedTypeId) -> bool {
        loop {
            ty = self.out.unqualified(ty);
            match self.out.ty(ty) {
                ResolvedType::Array { element, .. } => ty = *element,
                ResolvedType::Record(rec_id) => return !self.out.records.index(*rec_id).complete,
                ResolvedType::Enum(eid) => return !self.out.enums.index(*eid).complete,
                _ => return false,
            }
        }
    }

    fn resolve_forward_record(
        &mut self,
        id: HirNodeId,
        kind: RecordKind,
        tag: Symbol,
        span: Span,
    ) -> crate::Result<()> {
        let record_id = match self.lookup_tag_in_current_scope(tag) {
            Some(TagEntry::Record(existing_id)) => {
                if self.out.records.index(existing_id).kind != kind {
                    self.error(
                        span,
                        format!(
                            "tag `{}` redeclared with different kind",
                            self.symbol_name(tag)
                        ),
                    );
                }
                existing_id
            }
            Some(TagEntry::Enum(_)) => {
                self.error(
                    span,
                    format!(
                        "tag `{}` redeclared with different kind",
                        self.symbol_name(tag)
                    ),
                );
                return Ok(());
            }
            None => {
                let rec = self.alloc_record(kind, Some(tag), None)?;
                self.current_scope_mut()
                    .tags
                    .insert(tag, TagEntry::Record(rec));
                rec
            }
        };
        let rec_ty = self.intern_ty(ResolvedType::Record(record_id))?;
        self.out.node_types.insert(id, rec_ty);
        Ok(())
    }

    fn alloc_record(
        &mut self,
        kind: RecordKind,
        tag: Option<Symbol>,
        node: Option<HirNodeId>,
    ) -> crate::Result<RecordDefId> {
        Ok(self.out.records.alloc(RecordDef {
            kind,
            tag,
            fields: Vec::new(),
            complete: false,
            has_flexible_array: false,
            node,
        })?)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "resolves enum tag, enumerator constant expressions, range/overflow diagnostics, and wide underlying integer type selection"
    )]
    fn resolve_enum(
        &mut self,
        id: HirNodeId,
        tag: Option<Symbol>,
        variants: &[crate::node::EnumVariant],
        span: Span,
    ) -> crate::Result<()> {
        let enum_id = if let Some(tag_sym) = tag {
            match self.lookup_tag_in_current_scope(tag_sym) {
                Some(TagEntry::Enum(existing_id)) => {
                    let existing = self.out.enums.index(existing_id);
                    if existing.complete || existing.node.is_some() {
                        self.error(
                            span,
                            format!("redefinition of enum `{}`", self.symbol_name(tag_sym)),
                        );
                        self.alloc_enum(Some(tag_sym), Some(id))?
                    } else {
                        existing_id
                    }
                }
                Some(TagEntry::Record(_)) => {
                    self.error(
                        span,
                        format!(
                            "tag `{}` redeclared with different kind",
                            self.symbol_name(tag_sym)
                        ),
                    );
                    self.alloc_enum(Some(tag_sym), Some(id))?
                }
                None => {
                    let eid = self.alloc_enum(Some(tag_sym), Some(id))?;
                    self.current_scope_mut()
                        .tags
                        .insert(tag_sym, TagEntry::Enum(eid));
                    eid
                }
            }
        } else {
            self.alloc_enum(None, Some(id))?
        };

        let mut next_val: Option<i128> = Some(0);
        let mut min_val: Option<i128> = None;
        let mut max_val: Option<i128> = None;
        let mut prev_enum_ty: Option<(ResolvedTypeId, RankShapeId)> = None;
        let mut resolved_variants = Vec::with_capacity(variants.len());
        let mut variant_syms: Vec<HirSymbolId> = Vec::with_capacity(variants.len());
        for variant in variants {
            let (val, valid_range, explicit_ty) = match variant.value {
                Some(expr) => {
                    let expr_ty = self.resolve_expr(expr)?;
                    if let Some(v) = self.eval_const_int(expr) {
                        if v < i128::from(i64::MIN) || v > i128::from(u64::MAX) {
                            self.error(self.cx.span(expr), "enumerator value is out of range");
                            (v, false, None)
                        } else {
                            (v, true, Some((expr, expr_ty)))
                        }
                    } else {
                        self.error(
                            self.cx.span(expr),
                            "enumerator value is not an integer constant expression",
                        );
                        (next_val.unwrap_or(0), false, None)
                    }
                }
                None => {
                    if let Some(v) = next_val {
                        (v, true, None)
                    } else {
                        self.error(
                            span,
                            "enumerator value overflows representable integer range",
                        );
                        (0, false, None)
                    }
                }
            };
            resolved_variants.push(ResolvedEnumVariant {
                name: variant.name,
                value: val,
            });
            if self.current_scope().values.contains_key(&variant.name) {
                self.error(
                    span,
                    format!(
                        "redeclaration of enumerator `{}`",
                        self.symbol_name(variant.name)
                    ),
                );
            }
            let fits_in_int = select_enum_int_type(val, val, self.builtins.int_width)
                == Some((true, self.builtins.int_width));
            // Per C23 §6.7.2.2p12, while evaluating the enumerator list, an enumerator whose
            // value does not fit in `int` retains its promoted initializer type (or the previous
            // enumerator's type if uninitialized and representable) instead of prematurely
            // narrowing to a narrower unsigned type.
            let explicit_int = if !fits_in_int && let Some((expr, expr_ty)) = explicit_ty {
                let promoted = self
                    .out
                    .unqualified(self.integer_promote_expr(expr, expr_ty));
                if matches!(*self.out.ty(promoted), ResolvedType::Int { .. }) {
                    let raw_shape = self.expr_rank_shape(expr, expr_ty)?;
                    let shape = self.promote_rank_shape(expr, raw_shape)?;
                    Some((promoted, shape))
                } else {
                    None
                }
            } else {
                None
            };
            let (val_ty, val_shape) = if let Some(pair) = explicit_int {
                pair
            } else if !fits_in_int
                && explicit_ty.is_none()
                && let Some((prev_ty, prev_shape)) = prev_enum_ty
                && let ResolvedType::Int { signed, width } = *self.out.ty(prev_ty)
                && int_spec_fits(val, signed, width)
            {
                (prev_ty, prev_shape)
            } else {
                let (val_signed, val_width) =
                    select_enum_int_type(val, val, self.builtins.int_width)
                        .unwrap_or((true, self.builtins.int_width));
                let val_ty = self.builtin_int_for(val_signed, val_width);
                let val_shape = self.intern_rank_shape(RankShape::Int {
                    signed: val_signed,
                    width: val_width,
                    rank: Some(self.enum_int_rank(val_width)),
                })?;
                (val_ty, val_shape)
            };
            prev_enum_ty = Some((val_ty, val_shape));
            let sym_id = self.out.symbols.alloc(HirSymbol {
                name: variant.name,
                ty: val_ty,
                kind: HirSymbolKind::EnumConst {
                    enum_def: enum_id,
                    value: val,
                },
                span,
            })?;
            self.symbol_ranks.insert(sym_id, val_shape);
            let scope = self.current_scope_mut();
            scope.values.insert(variant.name, sym_id);
            let _ = scope.value_types.remove(&variant.name);
            if valid_range {
                min_val = Some(min_val.map_or(val, |lo| lo.min(val)));
                max_val = Some(max_val.map_or(val, |hi| hi.max(val)));
                variant_syms.push(sym_id);
            }
            next_val = val
                .checked_add(1)
                .filter(|&v| v >= i128::from(i64::MIN) && v <= i128::from(u64::MAX));
        }
        let (underlying_signed, underlying_width) = if let (Some(lo), Some(hi)) = (min_val, max_val)
        {
            if let Some(spec) = select_enum_int_type(lo, hi, self.builtins.int_width) {
                spec
            } else {
                self.error(
                    span,
                    "enumerator values cannot be represented in a common integer type",
                );
                (true, self.builtins.int_width)
            }
        } else {
            (true, self.builtins.int_width)
        };
        if (underlying_signed, underlying_width) != (true, self.builtins.int_width) {
            let enum_int_ty = self.builtin_int_for(underlying_signed, underlying_width);
            let enum_int_shape = self.intern_rank_shape(RankShape::Int {
                signed: underlying_signed,
                width: underlying_width,
                rank: Some(self.enum_int_rank(underlying_width)),
            })?;
            for sym_id in variant_syms {
                self.out.symbols.index_mut(sym_id).ty = enum_int_ty;
                self.symbol_ranks.insert(sym_id, enum_int_shape);
            }
        }
        let edef = self.out.enums.index_mut(enum_id);
        edef.variants = resolved_variants;
        edef.complete = true;
        edef.node = Some(id);
        edef.underlying_signed = underlying_signed;
        edef.underlying_width = underlying_width;
        if tag.is_none() {
            self.current_scope_mut().last_anon_enum = Some(enum_id);
        }
        self.out.enum_nodes.insert(id, enum_id);
        let enum_ty = self.intern_ty(ResolvedType::Enum(enum_id))?;
        self.out.node_types.insert(id, enum_ty);
        Ok(())
    }

    fn alloc_enum(
        &mut self,
        tag: Option<Symbol>,
        node: Option<HirNodeId>,
    ) -> crate::Result<EnumDefId> {
        Ok(self.out.enums.alloc(EnumDef {
            tag,
            variants: Vec::new(),
            complete: false,
            node,
            underlying_signed: true,
            underlying_width: self.builtins.int_width,
        })?)
    }

    fn builtin_int_for(&self, signed: bool, width: IntWidth) -> ResolvedTypeId {
        match (signed, width) {
            (true, w) if w == self.builtins.int_width => self.builtins.int_ty,
            (false, w) if w == self.builtins.int_width => self.builtins.uint_ty,
            (true, IntWidth::W32) => self.builtins.i32_ty,
            (false, IntWidth::W32) => self.builtins.u32_ty,
            (true, IntWidth::W64) => self.builtins.i64_ty,
            (false, IntWidth::W64) => self.builtins.u64_ty,
            _ => self.builtins.int_ty,
        }
    }

    fn enum_int_rank(&self, width: IntWidth) -> IntRank {
        if width == self.builtins.int_width {
            IntRank::Int
        } else if width == IntWidth::W32
            || (self.builtins.size_width == IntWidth::W64
                && self.builtins.size_rank == IntRank::Long)
        {
            IntRank::Long
        } else {
            IntRank::LongLong
        }
    }

    fn resolve_block_items(&mut self, block_id: HirNodeId) -> crate::Result<()> {
        if !self.consume_sema_visit(self.cx.span(block_id)) {
            return Ok(());
        }
        if self.recursion_depth >= MAX_SEMA_DEPTH {
            self.report_depth_limit(self.cx.span(block_id));
            return Ok(());
        }
        if !self.resolving_stmts.insert(block_id) {
            self.cutoff_events = self.cutoff_events.wrapping_add(1);
            self.error(self.cx.span(block_id), "cyclic statement definition");
            return Ok(());
        }
        self.recursion_depth += 1;
        let res = if let HirNode::Block(stmts) = self.cx.node(block_id) {
            let mut out = Ok(());
            for &stmt in stmts {
                if let Err(err) = self.resolve_stmt(stmt) {
                    out = Err(err);
                    break;
                }
            }
            out
        } else {
            self.resolve_stmt_inner(block_id)
        };
        self.recursion_depth -= 1;
        let _ = self.resolving_stmts.remove(&block_id);
        res
    }

    fn resolve_stmt(&mut self, id: HirNodeId) -> crate::Result<()> {
        if !self.consume_sema_visit(self.cx.span(id)) {
            return Ok(());
        }
        if self.recursion_depth >= MAX_SEMA_DEPTH {
            self.report_depth_limit(self.cx.span(id));
            return Ok(());
        }
        if !self.resolving_stmts.insert(id) {
            self.cutoff_events = self.cutoff_events.wrapping_add(1);
            self.error(self.cx.span(id), "cyclic statement definition");
            return Ok(());
        }
        self.recursion_depth += 1;
        let res = self.resolve_stmt_inner(id);
        self.recursion_depth -= 1;
        let _ = self.resolving_stmts.remove(&id);
        res
    }

    #[expect(
        clippy::too_many_lines,
        reason = "dispatches all HIR statement kinds including scope management, evaluated-expression checks, and declarations"
    )]
    fn resolve_stmt_inner(&mut self, id: HirNodeId) -> crate::Result<()> {
        let span = self.cx.span(id);
        match self.cx.node(id) {
            HirNode::Block(stmts) => {
                self.push_scope();
                for &stmt in stmts {
                    self.resolve_stmt(stmt)?;
                }
                self.pop_scope();
            }
            HirNode::Var { .. }
            | HirNode::TypeAlias { .. }
            | HirNode::Record { .. }
            | HirNode::ForwardRecord { .. }
            | HirNode::Enumeration { .. }
            | HirNode::StaticAssert { .. }
            | HirNode::Function { .. } => self.resolve_item(id)?,
            HirNode::Conditional {
                cond,
                then_block,
                else_block,
            } => self.resolve_conditional(*cond, *then_block, *else_block)?,
            HirNode::While { cond, body } => {
                self.push_scope();
                let res = (|| {
                    let cond_ty = self.resolve_expr(*cond)?;
                    self.check_scalar_condition(*cond, cond_ty, self.cx.span(*cond));
                    self.resolve_loop_body(*body)
                })();
                self.pop_scope();
                res?;
            }
            HirNode::DoWhile { body, cond } => {
                self.push_scope();
                let res: crate::Result<()> = (|| {
                    self.resolve_loop_body(*body)?;
                    let cond_ty = self.resolve_expr(*cond)?;
                    self.check_scalar_condition(*cond, cond_ty, self.cx.span(*cond));
                    Ok(())
                })();
                self.pop_scope();
                res?;
            }
            HirNode::For {
                init,
                cond,
                step,
                body,
            } => self.resolve_for(*init, *cond, *step, *body)?,
            HirNode::Switch { scrutinee, body } => self.resolve_switch(*scrutinee, *body)?,
            HirNode::Case { value, body } => self.resolve_case(*value, *body, span)?,
            HirNode::Default { body } => self.resolve_default(*body, span)?,
            HirNode::Label { name, body } => {
                if let Some(func) = self.func.as_mut() {
                    if func.labels.insert(*name) {
                        let active = func.active_vlas.clone();
                        func.label_vlas.insert(*name, active);
                    } else {
                        self.error(
                            span,
                            format!("duplicate label `{}`", self.symbol_name(*name)),
                        );
                    }
                }
                self.resolve_stmt(*body)?;
            }
            HirNode::Goto(target) => {
                if let Some(func) = self.func.as_mut() {
                    let active = func.active_vlas.clone();
                    func.gotos.push((*target, span, active));
                }
            }
            HirNode::Break => {
                let in_breakable = self
                    .func
                    .as_ref()
                    .is_some_and(|f| f.loop_depth > 0 || !f.switches.is_empty());
                if !in_breakable {
                    self.error(span, "`break` statement not within a loop or `switch`");
                }
            }
            HirNode::Continue => {
                let in_loop = self.func.as_ref().is_some_and(|f| f.loop_depth > 0);
                if !in_loop {
                    self.error(span, "`continue` statement not within a loop");
                }
            }
            HirNode::Return(expr) => {
                let expr_ty = match expr {
                    Some(e) => Some((*e, self.resolve_expr(*e)?)),
                    None => None,
                };
                if let Some(ret_ty) = self.func.as_ref().and_then(|f| f.ret_ty) {
                    if self.out.is_void(ret_ty) && expr_ty.is_some() {
                        self.error(span, "void function should not return a value");
                    } else if expr_ty.is_none()
                        && !self.out.is_void(ret_ty)
                        && !matches!(self.out.ty(ret_ty), ResolvedType::Error)
                    {
                        self.error(span, "non-void function must return a value");
                    } else if let Some((e, ety)) = expr_ty {
                        self.check_assignable(ret_ty, e, ety, self.cx.span(e))?;
                    }
                }
            }
            HirNode::ExprStmt(Some(expr)) => {
                let ety = self.resolve_expr(*expr)?;
                self.check_evaluated_expr(*expr, ety);
            }
            HirNode::ExprStmt(None) => {}
            _ => {
                let ety = self.resolve_expr(id)?;
                self.check_evaluated_expr(id, ety);
            }
        }
        Ok(())
    }

    fn resolve_scoped_stmt(&mut self, stmt: HirNodeId) -> crate::Result<()> {
        if matches!(self.cx.node(stmt), HirNode::Block(_)) {
            self.resolve_stmt(stmt)
        } else {
            self.push_scope();
            let res = self.resolve_stmt(stmt);
            self.pop_scope();
            res
        }
    }

    fn resolve_conditional(
        &mut self,
        cond: HirNodeId,
        then_block: HirNodeId,
        else_block: Option<HirNodeId>,
    ) -> crate::Result<()> {
        self.push_scope();
        let res = (|| {
            let cond_ty = self.resolve_expr(cond)?;
            self.check_scalar_condition(cond, cond_ty, self.cx.span(cond));
            self.resolve_scoped_stmt(then_block)?;
            if let Some(else_b) = else_block {
                self.resolve_scoped_stmt(else_b)?;
            }
            Ok(())
        })();
        self.pop_scope();
        res
    }

    fn resolve_loop_body(&mut self, body: HirNodeId) -> crate::Result<()> {
        if let Some(func) = self.func.as_mut() {
            func.loop_depth += 1;
        }
        let res = self.resolve_scoped_stmt(body);
        if let Some(func) = self.func.as_mut() {
            func.loop_depth -= 1;
        }
        res
    }

    fn validate_for_init(&mut self, init: HirNodeId) {
        match self.cx.node(init) {
            HirNode::Block(items) => {
                for &item in items {
                    self.validate_for_init_item(item);
                }
            }
            _ => self.validate_for_init_item(init),
        }
    }

    fn validate_for_init_item(&mut self, item: HirNodeId) {
        let span = self.cx.span(item);
        match self.cx.node(item) {
            HirNode::TypeAlias { name, .. } => {
                self.error(
                    span,
                    format!(
                        "declaration of typedef `{}` is not allowed in `for` loop initializer",
                        self.symbol_name(*name)
                    ),
                );
            }
            HirNode::Function { name, .. } => {
                self.error(
                    span,
                    format!(
                        "declaration of function `{}` is not allowed in `for` loop initializer",
                        self.symbol_name(*name)
                    ),
                );
            }
            HirNode::Var { name, flags, .. }
                if matches!(
                    flags.storage,
                    Some(StorageClass::Static | StorageClass::Extern)
                ) || flags.is_thread_local() =>
            {
                self.error(
                    span,
                    format!(
                        "declaration of non-automatic variable `{}` is not allowed in `for` loop initializer",
                        self.symbol_name(*name)
                    ),
                );
            }
            _ => {}
        }
    }

    fn resolve_for(
        &mut self,
        init: Option<HirNodeId>,
        cond: Option<HirNodeId>,
        step: Option<HirNodeId>,
        body: HirNodeId,
    ) -> crate::Result<()> {
        self.push_scope();
        if let Some(init) = init {
            self.validate_for_init(init);
            self.resolve_block_items(init)?;
        }
        if let Some(cond) = cond {
            let cond_ty = self.resolve_expr(cond)?;
            self.check_scalar_condition(cond, cond_ty, self.cx.span(cond));
        }
        if let Some(step) = step {
            let step_ty = self.resolve_expr(step)?;
            self.check_evaluated_expr(step, step_ty);
        }
        self.resolve_loop_body(body)?;
        self.pop_scope();
        Ok(())
    }

    fn resolve_switch(&mut self, scrutinee: HirNodeId, body: HirNodeId) -> crate::Result<()> {
        self.push_scope();
        let res = (|| {
            let scrut_ty = self.resolve_expr(scrutinee)?;
            if !self.out.is_integer(scrut_ty)
                && !matches!(
                    self.out.ty(self.out.unqualified(scrut_ty)),
                    ResolvedType::Error
                )
            {
                self.error(
                    self.cx.span(scrutinee),
                    "`switch` controlling expression must have integer type",
                );
            }
            let promoted = self.integer_promote_expr(scrutinee, scrut_ty);
            if let Some(func) = self.func.as_mut() {
                let active_vlas = func.active_vlas.clone();
                func.switches.push(SwitchFrame {
                    scrutinee_ty: promoted,
                    cases: HashSet::default(),
                    has_default: false,
                    active_vlas,
                });
            }
            let body_res = self.resolve_scoped_stmt(body);
            if let Some(func) = self.func.as_mut() {
                let _ = func.switches.pop();
            }
            body_res
        })();
        self.pop_scope();
        res
    }

    fn resolve_case(&mut self, value: HirNodeId, body: HirNodeId, span: Span) -> crate::Result<()> {
        let _ = self.resolve_expr(value)?;
        let const_val = self.eval_const_int(value);
        if let Some(val) = const_val {
            let mut vla_jump = false;
            if let Some(func) = self.func.as_mut() {
                if let Some(switch) = func.switches.last_mut() {
                    if func
                        .active_vlas
                        .iter()
                        .any(|v| !switch.active_vlas.contains(v))
                    {
                        vla_jump = true;
                    }
                    let scrut_ty = switch.scrutinee_ty;
                    let norm =
                        cast_const_int(val, self.out.ty(self.out.unqualified(scrut_ty)), &self.out)
                            .unwrap_or(val);
                    if !switch.cases.insert(norm) {
                        self.error(span, format!("duplicate case value `{norm}`"));
                    }
                } else {
                    self.error(span, "`case` label outside of `switch` statement");
                }
            } else {
                self.error(span, "`case` label outside of `switch` statement");
            }
            if vla_jump {
                self.error(
                    span,
                    "cannot jump into scope of variably modified declaration via `case`",
                );
            }
        } else {
            self.error(
                self.cx.span(value),
                "`case` label is not an integer constant expression",
            );
        }
        self.resolve_stmt(body)
    }

    fn resolve_default(&mut self, body: HirNodeId, span: Span) -> crate::Result<()> {
        let mut vla_jump = false;
        if let Some(func) = self.func.as_mut() {
            if let Some(switch) = func.switches.last_mut() {
                if func
                    .active_vlas
                    .iter()
                    .any(|v| !switch.active_vlas.contains(v))
                {
                    vla_jump = true;
                }
                if switch.has_default {
                    self.error(span, "duplicate `default` label in `switch` statement");
                } else {
                    switch.has_default = true;
                }
            } else {
                self.error(span, "`default` label outside of `switch` statement");
            }
        } else {
            self.error(span, "`default` label outside of `switch` statement");
        }
        if vla_jump {
            self.error(
                span,
                "cannot jump into scope of variably modified declaration via `default`",
            );
        }
        self.resolve_stmt(body)
    }

    fn resolve_init(
        &mut self,
        init: &HirInit,
        target_ty: ResolvedTypeId,
        span: Span,
    ) -> crate::Result<()> {
        if !self.consume_sema_visit(span) {
            return Ok(());
        }
        if self.recursion_depth >= MAX_SEMA_DEPTH {
            self.report_depth_limit(span);
            return Ok(());
        }
        self.recursion_depth += 1;
        let res = match init {
            HirInit::Expr(expr) => {
                let expr_ty = self.resolve_expr(*expr)?;
                if self.is_char_array_string_init(*expr, target_ty) {
                    self.check_char_array_string_init(*expr, target_ty, self.cx.span(*expr));
                    Ok(())
                } else {
                    self.check_assignable(target_ty, *expr, expr_ty, self.cx.span(*expr))
                }
            }
            HirInit::List(entries) => {
                let mut pos = 0;
                let mut pre_resolved = None;
                let mut visited_records = HashSet::default();
                self.resolve_init_list_into(
                    entries,
                    &mut pos,
                    target_ty,
                    span,
                    true,
                    None,
                    &mut pre_resolved,
                    &mut visited_records,
                )
            }
        };
        self.recursion_depth -= 1;
        res
    }

    fn type_has_forbidden_constexpr_qualifier(&self, root: ResolvedTypeId) -> bool {
        let mut worklist = vec![root];
        let mut visited_types: HashSet<ResolvedTypeId> = HashSet::default();
        let mut visited_records: HashSet<RecordDefId> = HashSet::default();
        while let Some(ty) = worklist.pop() {
            if !visited_types.insert(ty) {
                continue;
            }
            let quals = self.out.qualifiers(ty);
            if quals.is_volatile || quals.is_restrict || quals.is_atomic {
                return true;
            }
            let unqual = self.out.unqualified(ty);
            match self.out.ty(unqual) {
                ResolvedType::Array { element, .. } => {
                    worklist.push(*element);
                }
                ResolvedType::Record(rec_id) if visited_records.insert(*rec_id) => {
                    for field in &self.out.records.index(*rec_id).fields {
                        worklist.push(field.ty);
                    }
                }
                _ => {}
            }
        }
        false
    }

    #[expect(
        clippy::too_many_lines,
        reason = "validates and folds C23 constexpr initializers for bool, integer, float, pointer, and aggregate types"
    )]
    fn check_constexpr_initializer(
        &mut self,
        sym_id: HirSymbolId,
        resolved_ty: ResolvedTypeId,
        init: &HirInit,
        span: Span,
    ) {
        let unqual_id = self.out.unqualified(resolved_ty);
        if matches!(self.out.ty(unqual_id), ResolvedType::Bool) {
            match Self::unwrap_scalar_init(init) {
                ScalarInit::Empty => {
                    self.out.constexpr_values.insert(sym_id, 0);
                }
                ScalarInit::Expr(expr) => {
                    if let Some(raw) = self.eval_const_int(expr) {
                        self.out
                            .constexpr_values
                            .insert(sym_id, i128::from(raw != 0));
                    } else if self.is_const_bool_operand_ok(
                        expr,
                        &mut ConstEvalCtx::default(),
                        true,
                        true,
                    ) && let Some(truthy) = self.eval_const_bool(expr)
                    {
                        self.out.constexpr_values.insert(sym_id, i128::from(truthy));
                    } else {
                        self.error(
                            span,
                            "`constexpr` initializer is not a constant expression (or requires a target layout)",
                        );
                    }
                }
                ScalarInit::NonScalar => {
                    self.error(
                        span,
                        "`constexpr` initializer is not a constant expression (or requires a target layout)",
                    );
                }
            }
        } else if self.out.is_integer(resolved_ty) {
            let const_val = match Self::unwrap_scalar_init(init) {
                ScalarInit::Empty => Some(0_i128),
                ScalarInit::Expr(expr) => {
                    let expr_is_int = self.out.node_type(expr).is_some_and(|t| {
                        self.out.is_integer(t)
                            || matches!(self.out.ty(self.out.unqualified(t)), ResolvedType::Bool)
                    });
                    if expr_is_int {
                        self.eval_const_arith_int(expr)
                    } else {
                        None
                    }
                }
                ScalarInit::NonScalar => None,
            };
            if let Some(raw) = const_val
                && let Some(val) = cast_const_int(raw, self.out.ty(unqual_id), &self.out)
            {
                if val == raw {
                    self.out.constexpr_values.insert(sym_id, val);
                } else {
                    self.error(
                        span,
                        format!(
                            "`constexpr` initializer value {raw} is not representable in target integer type"
                        ),
                    );
                }
            } else {
                self.error(
                    span,
                    "`constexpr` initializer is not a constant expression (or requires a target layout)",
                );
            }
        } else if let ResolvedType::Float { bits } = *self.out.ty(unqual_id) {
            let float_val = if self.is_const_init(init) {
                match Self::unwrap_scalar_init(init) {
                    ScalarInit::Empty => Some(match bits {
                        32 => ImmediateFloat::F32(0.0),
                        128 => ImmediateFloat::F128(0),
                        _ => ImmediateFloat::F64(0.0),
                    }),
                    ScalarInit::Expr(expr) => {
                        let mut visited = ConstEvalCtx::default();
                        match bits {
                            32 => self
                                .eval_const_f32_operand(expr, &mut visited)
                                .map(ImmediateFloat::F32),
                            128 => self
                                .eval_const_f128_operand(expr, &mut visited)
                                .map(ImmediateFloat::F128),
                            _ => self
                                .eval_const_f64_operand(expr, &mut visited)
                                .map(ImmediateFloat::F64),
                        }
                    }
                    ScalarInit::NonScalar => None,
                }
            } else {
                None
            };
            if let Some(fv) = float_val {
                self.constexpr_float_values.insert(sym_id, fv);
            } else {
                self.error(span, "`constexpr` initializer is not a constant expression");
            }
        } else if let ResolvedType::Pointer(target_pointee) = *self.out.ty(unqual_id) {
            if self.is_const_init_for_type(init, resolved_ty) {
                match Self::unwrap_scalar_init(init) {
                    ScalarInit::Empty => {
                        self.constexpr_ptr_nonnull.insert(sym_id, false);
                        self.constexpr_ptr_base.insert(sym_id, StaticBase::Null);
                        self.constexpr_ptr_addr.insert(sym_id, StaticAddr::Null);
                        self.constexpr_ptr_carry.insert(sym_id, AddrCarry::NONE);
                        self.constexpr_ptr_int_null.insert(sym_id);
                    }
                    ScalarInit::Expr(expr) => {
                        let mut eval_ctx = ConstEvalCtx::default();
                        if let Some(nn) = self.eval_const_bool_guarded(expr, &mut eval_ctx, true) {
                            self.constexpr_ptr_nonnull.insert(sym_id, nn);
                        }
                        if let Some(b) = self.static_base_of(expr, &mut eval_ctx) {
                            self.constexpr_ptr_base.insert(sym_id, b);
                        }
                        if let Some(addr) = self.eval_const_static_addr_guarded(expr, &mut eval_ctx)
                        {
                            let addr =
                                self.demote_static_addr_on_ptr_conv(addr, expr, target_pointee);
                            self.constexpr_ptr_addr.insert(sym_id, addr);
                        }
                        let carry = self.addr_carry_guarded(expr, &mut eval_ctx);
                        self.constexpr_ptr_carry.insert(sym_id, carry);
                        if self.eval_const_int_guarded(expr, &mut eval_ctx) == Some(0)
                            || (self.static_base_of(expr, &mut eval_ctx) == Some(StaticBase::Null)
                                && self.is_const_int_via_ptr_cast_guarded(expr, &mut eval_ctx))
                        {
                            self.constexpr_ptr_int_null.insert(sym_id);
                        }
                    }
                    ScalarInit::NonScalar => {
                        self.error(span, "`constexpr` initializer is not a constant expression");
                    }
                }
            } else {
                self.error(span, "`constexpr` initializer is not a constant expression");
            }
        } else if !self.is_constexpr_init_for_type(init, resolved_ty) {
            self.error(
                span,
                "`constexpr` initializer is not a valid constant expression for target type",
            );
        }
    }

    fn eval_const_arith_int(&self, id: HirNodeId) -> Option<i128> {
        self.eval_const_arith_int_guarded(id, &mut ConstEvalCtx::default())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates C23 arithmetic constant expressions of integer type including float comparisons and float-to-int casts"
    )]
    fn eval_const_arith_int_guarded(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
    ) -> Option<i128> {
        let orig_id = id;
        let id = self.unwrap_generic_expr(id);
        if let Some(&cached) = visited.arith_int_memo.get(&id) {
            return cached;
        }
        let key = (id, ConstEvalKind::Int);
        let cutoffs_before = visited.enter(key)?;
        let res = (|| {
            if let Some(v) = self.eval_const_int_guarded(orig_id, visited) {
                return Some(v);
            }
            match self.cx.node(id) {
                HirNode::Unary { op, operand } => match op {
                    UnaryOp::Not => self
                        .eval_const_bool_guarded(*operand, visited, false)
                        .map(|b| i128::from(!b)),
                    UnaryOp::Plus => {
                        let v = self.eval_const_arith_int_guarded(*operand, visited)?;
                        self.cast_to_node_type(id, v)
                    }
                    UnaryOp::Neg => {
                        let v = self.eval_const_arith_int_guarded(*operand, visited)?;
                        self.eval_const_unary_neg(id, v)
                    }
                    UnaryOp::BitNot => {
                        let v = self.eval_const_arith_int_guarded(*operand, visited)?;
                        self.cast_to_node_type(id, !v)
                    }
                    _ => None,
                },
                HirNode::Cast { operand, .. } => {
                    let target = self.out.target_type(id)?;
                    let target_ty = self.out.ty(self.out.unqualified(target));
                    if matches!(target_ty, ResolvedType::Bool) {
                        self.eval_const_bool_guarded(*operand, visited, false)
                            .map(i128::from)
                    } else if self.out.is_integer(target) {
                        if let Some(fv) = self.eval_const_float_guarded(*operand, visited) {
                            cast_const_float_to_int(fv, target_ty, &self.out)
                        } else {
                            let iv = self.eval_const_arith_int_guarded(*operand, visited)?;
                            cast_const_int(iv, target_ty, &self.out)
                        }
                    } else {
                        None
                    }
                }
                HirNode::Binary { op, lhs, rhs } => match op {
                    BinaryOp::LogicalAnd => {
                        let a = self.eval_const_bool_guarded(*lhs, visited, false)?;
                        if a {
                            self.eval_const_bool_guarded(*rhs, visited, false)
                                .map(i128::from)
                        } else {
                            self.is_const_expr_mode_inner(*rhs, visited, false, false)
                                .then_some(0)
                        }
                    }
                    BinaryOp::LogicalOr => {
                        let a = self.eval_const_bool_guarded(*lhs, visited, false)?;
                        if a {
                            self.is_const_expr_mode_inner(*rhs, visited, false, false)
                                .then_some(1)
                        } else {
                            self.eval_const_bool_guarded(*rhs, visited, false)
                                .map(i128::from)
                        }
                    }
                    BinaryOp::Eq
                    | BinaryOp::Ne
                    | BinaryOp::Lt
                    | BinaryOp::Le
                    | BinaryOp::Gt
                    | BinaryOp::Ge => {
                        if let Some(cmp) = self.eval_const_float_cmp(*op, *lhs, *rhs, visited) {
                            Some(i128::from(cmp))
                        } else {
                            let a = self.eval_const_arith_int_guarded(*lhs, visited)?;
                            let b = self.eval_const_arith_int_guarded(*rhs, visited)?;
                            self.eval_const_int_binop_values(id, *op, *lhs, *rhs, a, b)
                        }
                    }
                    _ => {
                        let a = self.eval_const_arith_int_guarded(*lhs, visited)?;
                        let b = self.eval_const_arith_int_guarded(*rhs, visited)?;
                        self.eval_const_int_binop_values(id, *op, *lhs, *rhs, a, b)
                    }
                },
                HirNode::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } => {
                    let c = self.eval_const_bool_guarded(*cond, visited, false)?;
                    let (taken, untaken) = if c {
                        (*then_expr, *else_expr)
                    } else {
                        (*else_expr, *then_expr)
                    };
                    if !self.is_const_expr_mode_inner(untaken, visited, false, false) {
                        return None;
                    }
                    let raw = self.eval_const_arith_int_guarded(taken, visited)?;
                    self.cast_to_node_type(id, raw)
                }
                HirNode::CompoundLiteral { init, .. } if self.func.is_none() => {
                    let target = self.out.node_type(id)?;
                    let target_ty = self.out.ty(self.out.unqualified(target));
                    if matches!(target_ty, ResolvedType::Bool) {
                        match Self::unwrap_scalar_init(init) {
                            ScalarInit::Empty => Some(0),
                            ScalarInit::Expr(expr) => self
                                .eval_const_bool_guarded(expr, visited, false)
                                .map(i128::from),
                            ScalarInit::NonScalar => None,
                        }
                    } else if self.out.is_integer(target) {
                        match Self::unwrap_scalar_init(init) {
                            ScalarInit::Empty => Some(0),
                            ScalarInit::Expr(expr) => {
                                if let Some(fv) = self.eval_const_float_guarded(expr, visited) {
                                    cast_const_float_to_int(fv, target_ty, &self.out)
                                } else {
                                    let iv = self.eval_const_arith_int_guarded(expr, visited)?;
                                    cast_const_int(iv, target_ty, &self.out)
                                }
                            }
                            ScalarInit::NonScalar => None,
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            }
        })();
        if visited.leave(key, cutoffs_before) {
            visited.arith_int_memo.insert(id, res);
        }
        res
    }

    fn eval_const_f32_operand(&self, id: HirNodeId, visited: &mut ConstEvalCtx) -> Option<f32> {
        self.eval_const_f32_operand_mode(id, visited, true)
    }

    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        reason = "C constant conversion to single precision directly rounds integer or wider float to IEEE-754 f32 without double rounding"
    )]
    fn eval_const_f32_operand_mode(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
        strict: bool,
    ) -> Option<f32> {
        let id = self.unwrap_generic_expr(id);
        if let Some(fv) = self.eval_const_float_mode(id, visited, strict) {
            return match fv {
                ImmediateFloat::F32(v) => Some(v),
                ImmediateFloat::F64(v) => {
                    let narrowed = v as f32;
                    if strict && v.is_finite() && !narrowed.is_finite() {
                        None
                    } else {
                        Some(narrowed)
                    }
                }
                ImmediateFloat::F128(bits) => {
                    let narrowed = crate::float_lit::f128_bits_to_f32(bits);
                    if strict && crate::float_lit::f128_is_finite(bits) && !narrowed.is_finite() {
                        None
                    } else {
                        Some(narrowed)
                    }
                }
            };
        }
        let v = self.eval_const_arith_int_guarded(id, visited)?;
        let narrowed = v as f32;
        if strict && !narrowed.is_finite() {
            None
        } else {
            Some(narrowed)
        }
    }

    fn eval_const_f64_operand(&self, id: HirNodeId, visited: &mut ConstEvalCtx) -> Option<f64> {
        self.eval_const_f64_operand_mode(id, visited, true)
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "C constant integer-to-floating-point conversion rounds to IEEE-754 f64"
    )]
    fn eval_const_f64_operand_mode(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
        strict: bool,
    ) -> Option<f64> {
        let id = self.unwrap_generic_expr(id);
        if let Some(fv) = self.eval_const_float_mode(id, visited, strict) {
            return match fv {
                ImmediateFloat::F32(v) => Some(f64::from(v)),
                ImmediateFloat::F64(v) => Some(v),
                ImmediateFloat::F128(bits) => {
                    let narrowed = crate::float_lit::f128_bits_to_f64(bits);
                    if strict && crate::float_lit::f128_is_finite(bits) && !narrowed.is_finite() {
                        None
                    } else {
                        Some(narrowed)
                    }
                }
            };
        }
        self.eval_const_arith_int_guarded(id, visited)
            .map(|v| v as f64)
    }

    fn eval_const_f128_operand(&self, id: HirNodeId, visited: &mut ConstEvalCtx) -> Option<u128> {
        self.eval_const_f128_operand_mode(id, visited, true)
    }

    fn eval_const_f128_operand_mode(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
        strict: bool,
    ) -> Option<u128> {
        let id = self.unwrap_generic_expr(id);
        if let Some(fv) = self.eval_const_float_mode(id, visited, strict) {
            return Some(match fv {
                ImmediateFloat::F32(v) => crate::float_lit::f64_to_f128_bits(f64::from(v)),
                ImmediateFloat::F64(v) => crate::float_lit::f64_to_f128_bits(v),
                ImmediateFloat::F128(bits) => bits,
            });
        }
        self.eval_const_arith_int_guarded(id, visited)
            .map(crate::float_lit::i128_to_f128_bits)
    }

    fn eval_const_float_guarded(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
    ) -> Option<ImmediateFloat> {
        self.eval_const_float_mode(id, visited, true)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates C23 constant floating-point expressions across literals, unary/binary arithmetic, casts, ternary, and constexpr bindings"
    )]
    fn eval_const_float_mode(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
        strict: bool,
    ) -> Option<ImmediateFloat> {
        let id = self.unwrap_generic_expr(id);
        if let Some(&cached) = visited.float_memo.get(&(id, strict)) {
            return cached;
        }
        let key = (id, ConstEvalKind::Float { strict });
        let cutoffs_before = visited.enter(key)?;
        let res = (|| {
            if let Some(imm) = self.eval_immediate_float_const(id) {
                return Some(imm);
            }
            match self.cx.node(id) {
                HirNode::Name(_) => self
                    .out
                    .resolution(id)
                    .and_then(|sym_id| self.constexpr_float_values.get(&sym_id).copied()),
                HirNode::Unary { op, operand } => match op {
                    UnaryOp::Plus => self.eval_const_float_mode(*operand, visited, strict),
                    UnaryOp::Neg => {
                        self.eval_const_float_mode(*operand, visited, strict)
                            .map(|fv| match fv {
                                ImmediateFloat::F32(v) => ImmediateFloat::F32(-v),
                                ImmediateFloat::F64(v) => ImmediateFloat::F64(-v),
                                ImmediateFloat::F128(bits) => {
                                    ImmediateFloat::F128(bits ^ (1_u128 << 127))
                                }
                            })
                    }
                    _ => None,
                },
                HirNode::Binary { op, lhs, rhs } => {
                    let ResolvedType::Float { bits } = *self
                        .out
                        .node_type(id)
                        .map(|t| self.out.ty(self.out.unqualified(t)))?
                    else {
                        return None;
                    };
                    match bits {
                        32 => {
                            let a = self.eval_const_f32_operand_mode(*lhs, visited, strict)?;
                            let b = self.eval_const_f32_operand_mode(*rhs, visited, strict)?;
                            if strict && *op == BinaryOp::Div && b == 0.0 {
                                return None;
                            }
                            let raw = match op {
                                BinaryOp::Add => a + b,
                                BinaryOp::Sub => a - b,
                                BinaryOp::Mul => a * b,
                                BinaryOp::Div => a / b,
                                _ => return None,
                            };
                            if strict
                                && (raw.is_nan()
                                    || (a.is_finite() && b.is_finite() && !raw.is_finite()))
                            {
                                return None;
                            }
                            Some(ImmediateFloat::F32(raw))
                        }
                        64 => {
                            let a = self.eval_const_f64_operand_mode(*lhs, visited, strict)?;
                            let b = self.eval_const_f64_operand_mode(*rhs, visited, strict)?;
                            if strict && *op == BinaryOp::Div && b == 0.0 {
                                return None;
                            }
                            let raw = match op {
                                BinaryOp::Add => a + b,
                                BinaryOp::Sub => a - b,
                                BinaryOp::Mul => a * b,
                                BinaryOp::Div => a / b,
                                _ => return None,
                            };
                            if strict
                                && (raw.is_nan()
                                    || (a.is_finite() && b.is_finite() && !raw.is_finite()))
                            {
                                return None;
                            }
                            Some(ImmediateFloat::F64(raw))
                        }
                        128 => {
                            let a = self.eval_const_f128_operand_mode(*lhs, visited, strict)?;
                            let b = self.eval_const_f128_operand_mode(*rhs, visited, strict)?;
                            if strict && *op == BinaryOp::Div && crate::float_lit::f128_is_zero(b) {
                                return None;
                            }
                            let raw = match op {
                                BinaryOp::Add => crate::float_lit::f128_add(a, b),
                                BinaryOp::Sub => crate::float_lit::f128_sub(a, b),
                                BinaryOp::Mul => crate::float_lit::f128_mul(a, b),
                                BinaryOp::Div => crate::float_lit::f128_div(a, b),
                                _ => return None,
                            };
                            if strict
                                && (crate::float_lit::f128_is_nan(raw)
                                    || (crate::float_lit::f128_is_finite(a)
                                        && crate::float_lit::f128_is_finite(b)
                                        && !crate::float_lit::f128_is_finite(raw)))
                            {
                                return None;
                            }
                            Some(ImmediateFloat::F128(raw))
                        }
                        _ => None,
                    }
                }
                HirNode::Cast { operand, .. } => {
                    let target = self.out.target_type(id)?;
                    match *self.out.ty(self.out.unqualified(target)) {
                        ResolvedType::Float { bits: 32 } => self
                            .eval_const_f32_operand_mode(*operand, visited, strict)
                            .map(ImmediateFloat::F32),
                        ResolvedType::Float { bits: 64 } => self
                            .eval_const_f64_operand_mode(*operand, visited, strict)
                            .map(ImmediateFloat::F64),
                        ResolvedType::Float { bits: 128 } => self
                            .eval_const_f128_operand_mode(*operand, visited, strict)
                            .map(ImmediateFloat::F128),
                        _ => None,
                    }
                }
                HirNode::CompoundLiteral { init, .. } if self.func.is_none() => {
                    let ResolvedType::Float { bits: target_bits } = *self
                        .out
                        .node_type(id)
                        .map(|t| self.out.ty(self.out.unqualified(t)))?
                    else {
                        return None;
                    };
                    match Self::unwrap_scalar_init(init) {
                        ScalarInit::Empty => Some(match target_bits {
                            32 => ImmediateFloat::F32(0.0),
                            128 => ImmediateFloat::F128(0),
                            _ => ImmediateFloat::F64(0.0),
                        }),
                        ScalarInit::Expr(expr) => match target_bits {
                            32 => self
                                .eval_const_f32_operand_mode(expr, visited, strict)
                                .map(ImmediateFloat::F32),
                            64 => self
                                .eval_const_f64_operand_mode(expr, visited, strict)
                                .map(ImmediateFloat::F64),
                            128 => self
                                .eval_const_f128_operand_mode(expr, visited, strict)
                                .map(ImmediateFloat::F128),
                            _ => None,
                        },
                        ScalarInit::NonScalar => None,
                    }
                }
                HirNode::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } => {
                    let c = self.eval_const_bool_guarded(*cond, visited, false)?;
                    let (taken, untaken) = if c {
                        (*then_expr, *else_expr)
                    } else {
                        (*else_expr, *then_expr)
                    };
                    if !self.is_const_expr_mode_inner(untaken, visited, false, false) {
                        return None;
                    }
                    let ResolvedType::Float { bits: target_bits } = *self
                        .out
                        .node_type(id)
                        .map(|t| self.out.ty(self.out.unqualified(t)))?
                    else {
                        return None;
                    };
                    match target_bits {
                        32 => self
                            .eval_const_f32_operand_mode(taken, visited, strict)
                            .map(ImmediateFloat::F32),
                        64 => self
                            .eval_const_f64_operand_mode(taken, visited, strict)
                            .map(ImmediateFloat::F64),
                        128 => self
                            .eval_const_f128_operand_mode(taken, visited, strict)
                            .map(ImmediateFloat::F128),
                        _ => None,
                    }
                }
                _ => None,
            }
        })();
        if visited.leave(key, cutoffs_before) {
            visited.float_memo.insert((id, strict), res);
        }
        res
    }

    #[expect(
        clippy::float_cmp,
        reason = "IEEE-754 exact floating-point equality/inequality is required by C constant comparison semantics"
    )]
    fn eval_const_float_cmp(
        &self,
        op: BinaryOp,
        lhs: HirNodeId,
        rhs: HirNodeId,
        visited: &mut ConstEvalCtx,
    ) -> Option<bool> {
        let lhs_bits = match self
            .out
            .node_type(lhs)
            .map(|t| self.out.ty(self.out.unqualified(t)))
        {
            Some(ResolvedType::Float { bits }) => Some(*bits),
            _ => None,
        };
        let rhs_bits = match self
            .out
            .node_type(rhs)
            .map(|t| self.out.ty(self.out.unqualified(t)))
        {
            Some(ResolvedType::Float { bits }) => Some(*bits),
            _ => None,
        };
        if lhs_bits.is_none() && rhs_bits.is_none() {
            return None;
        }
        let common_bits = lhs_bits.unwrap_or(0).max(rhs_bits.unwrap_or(0));
        match common_bits {
            32 => {
                let a = self.eval_const_f32_operand(lhs, visited)?;
                let b = self.eval_const_f32_operand(rhs, visited)?;
                match op {
                    BinaryOp::Eq => Some(a == b),
                    BinaryOp::Ne => Some(a != b),
                    BinaryOp::Lt => Some(a < b),
                    BinaryOp::Le => Some(a <= b),
                    BinaryOp::Gt => Some(a > b),
                    BinaryOp::Ge => Some(a >= b),
                    _ => None,
                }
            }
            64 => {
                let a = self.eval_const_f64_operand(lhs, visited)?;
                let b = self.eval_const_f64_operand(rhs, visited)?;
                match op {
                    BinaryOp::Eq => Some(a == b),
                    BinaryOp::Ne => Some(a != b),
                    BinaryOp::Lt => Some(a < b),
                    BinaryOp::Le => Some(a <= b),
                    BinaryOp::Gt => Some(a > b),
                    BinaryOp::Ge => Some(a >= b),
                    _ => None,
                }
            }
            128 => {
                let a = self.eval_const_f128_operand(lhs, visited)?;
                let b = self.eval_const_f128_operand(rhs, visited)?;
                let ord = crate::float_lit::f128_partial_cmp(a, b);
                match op {
                    BinaryOp::Eq => Some(ord == Some(core::cmp::Ordering::Equal)),
                    BinaryOp::Ne => Some(ord != Some(core::cmp::Ordering::Equal)),
                    BinaryOp::Lt => Some(ord == Some(core::cmp::Ordering::Less)),
                    BinaryOp::Le => Some(matches!(
                        ord,
                        Some(core::cmp::Ordering::Less | core::cmp::Ordering::Equal)
                    )),
                    BinaryOp::Gt => Some(ord == Some(core::cmp::Ordering::Greater)),
                    BinaryOp::Ge => Some(matches!(
                        ord,
                        Some(core::cmp::Ordering::Greater | core::cmp::Ordering::Equal)
                    )),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn eval_const_bool(&self, id: HirNodeId) -> Option<bool> {
        self.eval_const_bool_guarded(id, &mut ConstEvalCtx::default(), true)
    }

    fn is_const_ptr_like_expr(&self, expr: HirNodeId) -> bool {
        let unwrapped = self.unwrap_generic_expr(expr);
        matches!(self.cx.node(unwrapped), HirNode::Nullptr)
            || self.out.node_type(expr).is_some_and(|t| {
                matches!(
                    self.out.ty(self.out.unqualified(t)),
                    ResolvedType::Pointer(_)
                        | ResolvedType::Array { .. }
                        | ResolvedType::Function { .. }
                )
            })
    }

    fn addr_carry_kind_for_base(&self, base: StaticBase) -> AddrCarry {
        match base {
            StaticBase::Null => AddrCarry::NONE,
            StaticBase::Symbol(sym_id)
                if matches!(
                    self.out.symbols.index(sym_id).kind,
                    HirSymbolKind::Function { .. }
                ) =>
            {
                AddrCarry::FUNC
            }
            StaticBase::Symbol(_) | StaticBase::StringLit(_) | StaticBase::CompoundLit(_) => {
                AddrCarry::OBJECT
            }
        }
    }

    /// Classifies whether `id` carries a non-null static object or function address (including
    /// through pointer/integer casts, offset arithmetic, and constant-condition ternaries).
    /// Proven-null expressions (`nullptr`, `(int *)0`, null `constexpr` pointers, null compound
    /// literals) evaluate to [`AddrCarry::NONE`].
    #[expect(
        clippy::too_many_lines,
        reason = "classifies address-carrying expressions across literals, casts, arithmetic, constant ternaries, compound literals, and constexpr pointers"
    )]
    fn addr_carry_guarded(&self, id: HirNodeId, visited: &mut ConstEvalCtx) -> AddrCarry {
        let id = self.unwrap_generic_expr(id);
        if let Some(&cached) = visited.addr_carrying_memo.get(&id) {
            return cached;
        }
        let key = (id, ConstEvalKind::AddrCarrying);
        let Some(cutoffs_before) = visited.enter(key) else {
            return AddrCarry::NONE;
        };
        let res = match self.cx.node(id) {
            HirNode::Nullptr => AddrCarry::NONE,
            HirNode::Cast { operand, .. } => {
                let target_ok = self.out.target_type(id).is_some_and(|t| {
                    matches!(
                        self.out.ty(self.out.unqualified(t)),
                        ResolvedType::Int { .. } | ResolvedType::Pointer(_)
                    )
                });
                if target_ok {
                    self.addr_carry_guarded(*operand, visited)
                } else {
                    AddrCarry::NONE
                }
            }
            HirNode::Binary {
                op: BinaryOp::Add | BinaryOp::Sub,
                lhs,
                rhs,
            } => {
                let l = self.addr_carry_guarded(*lhs, visited);
                let r = self.addr_carry_guarded(*rhs, visited);
                if !l.may_carry_addr() {
                    r
                } else if !r.may_carry_addr() {
                    l
                } else {
                    l.join(r)
                }
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                if let Some(c) = self
                    .eval_const_int_guarded(*cond, visited)
                    .map(|v| v != 0)
                    .or_else(|| self.eval_const_bool_guarded(*cond, visited, true))
                {
                    self.addr_carry_guarded(if c { *then_expr } else { *else_expr }, visited)
                } else {
                    let t = self.addr_carry_guarded(*then_expr, visited);
                    let e = self.addr_carry_guarded(*else_expr, visited);
                    t.join(e)
                }
            }
            HirNode::Name(_) => {
                if let Some(sym_id) = self.out.resolution(id)
                    && let Some(&carry) = self.constexpr_ptr_carry.get(&sym_id)
                {
                    carry
                } else if let Some(base) = self.static_base_of(id, visited) {
                    self.addr_carry_kind_for_base(base)
                } else {
                    AddrCarry::NONE
                }
            }
            HirNode::CompoundLiteral { init, .. } if self.func.is_none() => {
                match self
                    .out
                    .node_type(id)
                    .map(|t| self.out.ty(self.out.unqualified(t)))
                {
                    Some(ResolvedType::Array { .. }) => AddrCarry::OBJECT,
                    Some(ResolvedType::Pointer(_)) => match Self::unwrap_scalar_init(init) {
                        ScalarInit::Empty | ScalarInit::NonScalar => AddrCarry::NONE,
                        ScalarInit::Expr(expr) => self.addr_carry_guarded(expr, visited),
                    },
                    _ => AddrCarry::NONE,
                }
            }
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand,
            } => {
                if let Some(base) = self.static_lvalue_base_of(*operand, visited) {
                    self.addr_carry_kind_for_base(base)
                } else if let HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: ptr,
                } = self.cx.node(self.unwrap_generic_expr(*operand))
                {
                    self.addr_carry_guarded(*ptr, visited)
                } else {
                    AddrCarry::NONE
                }
            }
            _ => {
                if self.is_const_ptr_like_expr(id) {
                    self.static_base_of(id, visited)
                        .map_or(AddrCarry::NONE, |b| self.addr_carry_kind_for_base(b))
                } else {
                    AddrCarry::NONE
                }
            }
        };
        if visited.leave(key, cutoffs_before) {
            visited.addr_carrying_memo.insert(id, res);
        }
        res
    }

    /// Returns `true` if `id` is a chain of casts from a constant integer through at least one
    /// pointer type (e.g. `(void *)-1`), or a null pointer derived from integer `0` (such as
    /// `constexpr int *null_p = 0;` or file-scope `(int *){ 0 }`), with no static address base
    /// and without originating from `nullptr`.
    fn is_const_int_via_ptr_cast_guarded(&self, mut id: HirNodeId, ctx: &mut ConstEvalCtx) -> bool {
        let mut seen: HashSet<HirNodeId> = HashSet::default();
        let mut saw_ptr = false;
        while seen.insert(id) {
            id = self.unwrap_generic_expr(id);
            if self.eval_const_int_guarded(id, ctx).is_some() {
                return saw_ptr;
            }
            match self.cx.node(id) {
                HirNode::Name(_) => {
                    return self
                        .out
                        .resolution(id)
                        .is_some_and(|sym_id| self.constexpr_ptr_int_null.contains(&sym_id));
                }
                HirNode::CompoundLiteral { init, .. }
                    if self.func.is_none()
                        && self.out.node_type(id).is_some_and(|t| {
                            matches!(
                                self.out.ty(self.out.unqualified(t)),
                                ResolvedType::Pointer(_)
                            )
                        })
                        && self.static_base_of(id, ctx) == Some(StaticBase::Null) =>
                {
                    match Self::unwrap_scalar_init(init) {
                        ScalarInit::Empty => return true,
                        ScalarInit::Expr(expr) => {
                            saw_ptr = true;
                            id = expr;
                        }
                        ScalarInit::NonScalar => return false,
                    }
                }
                HirNode::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } => {
                    let Some(c) = self
                        .eval_const_int_guarded(*cond, ctx)
                        .map(|v| v != 0)
                        .or_else(|| self.eval_const_bool_guarded(*cond, ctx, true))
                    else {
                        return false;
                    };
                    let (taken, untaken) = if c {
                        (*then_expr, *else_expr)
                    } else {
                        (*else_expr, *then_expr)
                    };
                    if !self.is_const_bool_operand_ok(*cond, ctx, true, true)
                        || !self.is_const_expr_mode_inner(untaken, ctx, false, true)
                        || self.static_base_of(taken, ctx) != Some(StaticBase::Null)
                    {
                        return false;
                    }
                    id = taken;
                }
                HirNode::Cast { operand, .. } => {
                    if let Some(target) = self.out.target_type(id) {
                        match *self.out.ty(self.out.unqualified(target)) {
                            ResolvedType::Pointer(_) => {
                                saw_ptr = true;
                                id = *operand;
                                continue;
                            }
                            ResolvedType::Int { .. }
                            | ResolvedType::Enum(_)
                            | ResolvedType::Bool => {
                                id = *operand;
                                continue;
                            }
                            _ => return false,
                        }
                    }
                    return false;
                }
                _ => return false,
            }
        }
        false
    }

    fn is_const_init_for_type(&self, init: &HirInit, target_ty: ResolvedTypeId) -> bool {
        self.is_const_init_for_type_mode(init, target_ty, &mut ConstEvalCtx::default(), true)
    }

    fn is_constexpr_init_for_type(&self, init: &HirInit, target_ty: ResolvedTypeId) -> bool {
        self.is_const_init_for_type_mode_inner(
            init,
            target_ty,
            None,
            &mut ConstEvalCtx::default(),
            true,
            true,
            0,
        )
    }

    fn is_const_init_for_type_mode(
        &self,
        init: &HirInit,
        target_ty: ResolvedTypeId,
        visited: &mut ConstEvalCtx,
        evaluated: bool,
    ) -> bool {
        self.is_const_init_for_type_mode_inner(init, target_ty, None, visited, evaluated, false, 0)
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "validates static and C23 constexpr constant initializers against exact scalar and aggregate target types"
    )]
    fn is_const_init_for_type_mode_inner(
        &self,
        init: &HirInit,
        target_ty: ResolvedTypeId,
        bit_width: Option<u32>,
        visited: &mut ConstEvalCtx,
        evaluated: bool,
        constexpr_strict: bool,
        depth: usize,
    ) -> bool {
        if depth >= MAX_SEMA_DEPTH {
            visited.cutoff_events = visited.cutoff_events.wrapping_add(1);
            return false;
        }
        let unqual = self.out.unqualified(target_ty);
        match init {
            HirInit::Expr(expr) => match self.out.ty(unqual) {
                ResolvedType::Bool => {
                    if constexpr_strict {
                        self.eval_const_int_guarded(*expr, visited).is_some()
                            || (self.is_const_bool_operand_ok(*expr, visited, evaluated, true)
                                && (!evaluated
                                    || self
                                        .eval_const_bool_guarded(*expr, visited, true)
                                        .is_some()))
                    } else {
                        self.is_const_bool_operand_ok(*expr, visited, evaluated, true)
                    }
                }
                ResolvedType::Int { .. } | ResolvedType::Enum(_) => {
                    if self.addr_carry_guarded(*expr, visited).may_carry_addr()
                        || self.is_nullptr_expr_guarded(*expr, visited)
                    {
                        return false;
                    }
                    if constexpr_strict {
                        let expr_is_int = self.out.node_type(*expr).is_some_and(|t| {
                            self.out.is_integer(t)
                                || matches!(
                                    self.out.ty(self.out.unqualified(t)),
                                    ResolvedType::Bool
                                )
                        });
                        if !expr_is_int {
                            return false;
                        }
                        if !evaluated {
                            return self.is_const_expr_mode(*expr, visited, false);
                        }
                        let Some(raw) = self.eval_const_arith_int_guarded(*expr, visited) else {
                            return false;
                        };
                        let Some(val) = cast_const_int(raw, self.out.ty(unqual), &self.out) else {
                            return false;
                        };
                        if val != raw {
                            return false;
                        }
                        if let Some(bw) = bit_width
                            && bw > 0
                        {
                            let is_signed = match *self.out.ty(unqual) {
                                ResolvedType::Int { signed, .. } => signed,
                                ResolvedType::Enum(eid) => self.out.enum_underlying(eid).0,
                                _ => false,
                            };
                            if !int_fits_bit_width(raw, is_signed, bw) {
                                return false;
                            }
                        }
                        return true;
                    }
                    if self.is_const_ptr_like_expr(*expr)
                        && !(self.is_const_int_via_ptr_cast_guarded(*expr, visited)
                            && (self.layout.is_some()
                                || self.static_base_of(*expr, visited) == Some(StaticBase::Null)))
                    {
                        return false;
                    }
                    if evaluated
                        && let Some(fv) = self.eval_const_float_mode(*expr, visited, false)
                        && cast_const_float_to_int(fv, self.out.ty(unqual), &self.out).is_none()
                    {
                        return false;
                    }
                    self.is_const_expr_mode(*expr, visited, evaluated)
                }
                ResolvedType::Float { bits } => {
                    if self.addr_carry_guarded(*expr, visited).may_carry_addr()
                        || self.is_const_ptr_like_expr(*expr)
                        || !self.is_const_expr_mode(*expr, visited, evaluated)
                    {
                        return false;
                    }
                    if constexpr_strict && evaluated {
                        return match bits {
                            32 => self.eval_const_f32_operand(*expr, visited).is_some(),
                            128 => self.eval_const_f128_operand(*expr, visited).is_some(),
                            _ => self.eval_const_f64_operand(*expr, visited).is_some(),
                        };
                    }
                    true
                }
                ResolvedType::Pointer(_) => self.is_const_ptr_init_expr(*expr, visited, evaluated),
                ResolvedType::Array { .. } if self.is_char_array_string_init(*expr, target_ty) => {
                    !constexpr_strict || !self.char_array_string_exceeds_len(*expr, target_ty)
                }
                ResolvedType::Record(rec_id) if constexpr_strict => {
                    let unwrapped = self.unwrap_generic_expr(*expr);
                    let same_record = self.out.node_type(*expr).is_some_and(|et| {
                        matches!(
                            *self.out.ty(self.out.unqualified(et)),
                            ResolvedType::Record(r) if r == *rec_id
                        )
                    });
                    if !same_record {
                        return false;
                    }
                    if let HirNode::CompoundLiteral { init: cl_init, .. } = self.cx.node(unwrapped)
                    {
                        if self.func.is_some() {
                            return false;
                        }
                        if let Some(&cached) = visited
                            .const_record_init_memo
                            .get(&(unwrapped, target_ty, evaluated))
                        {
                            return cached;
                        }
                        let key = (unwrapped, ConstEvalKind::ConstRecordInit { evaluated });
                        let Some(cutoffs_before) = visited.enter(key) else {
                            return false;
                        };
                        let ok = self.is_const_init_for_type_mode_inner(
                            cl_init,
                            target_ty,
                            None,
                            visited,
                            evaluated,
                            true,
                            depth + 1,
                        );
                        if visited.leave(key, cutoffs_before) {
                            visited
                                .const_record_init_memo
                                .insert((unwrapped, target_ty, evaluated), ok);
                        }
                        ok
                    } else {
                        self.is_const_expr_mode(*expr, visited, evaluated)
                    }
                }
                _ => self.is_const_expr_mode(*expr, visited, evaluated),
            },
            HirInit::List(entries) => {
                if entries.is_empty() {
                    return true;
                }
                let mut pos = 0;
                let mut visited_records = HashSet::default();
                let mut ctx = ConstInitListCtx {
                    visited,
                    evaluated,
                    visited_records: &mut visited_records,
                    constexpr_strict,
                    scalar_bit_width: bit_width,
                    depth: depth + 1,
                };
                self.is_const_init_list_for_type_into(
                    entries, &mut pos, target_ty, true, None, &mut ctx,
                )
            }
        }
    }

    fn is_const_ptr_init_expr(
        &self,
        expr: HirNodeId,
        visited: &mut ConstEvalCtx,
        evaluated: bool,
    ) -> bool {
        let unwrapped = self.unwrap_generic_expr(expr);
        if let Some(&cached) = visited.const_ptr_init_memo.get(&(unwrapped, evaluated)) {
            return cached;
        }
        let key = (unwrapped, ConstEvalKind::ConstPtrInit { evaluated });
        let Some(cutoffs_before) = visited.enter(key) else {
            return false;
        };
        let res = if let HirNode::Ternary {
            cond,
            then_expr,
            else_expr,
        } = self.cx.node(unwrapped)
        {
            if evaluated
                && let Some(c) = self
                    .eval_const_int_guarded(*cond, visited)
                    .map(|v| v != 0)
                    .or_else(|| self.eval_const_bool_guarded(*cond, visited, true))
            {
                let (taken, untaken) = if c {
                    (*then_expr, *else_expr)
                } else {
                    (*else_expr, *then_expr)
                };
                self.is_const_bool_operand_ok(*cond, visited, true, true)
                    && self.is_const_ptr_init_expr(taken, visited, true)
                    && self.is_const_expr_mode(untaken, visited, false)
            } else {
                self.is_const_bool_operand_ok(*cond, visited, evaluated, true)
                    && self.is_const_ptr_init_expr(*then_expr, visited, evaluated)
                    && self.is_const_ptr_init_expr(*else_expr, visited, evaluated)
            }
        } else if self.addr_carry_guarded(expr, visited).must_carry_addr() {
            self.is_const_expr_mode(expr, visited, evaluated)
        } else if evaluated {
            self.eval_const_int_guarded(expr, visited) == Some(0)
                || matches!(self.cx.node(unwrapped), HirNode::Nullptr)
                || (self.static_base_of(expr, visited) == Some(StaticBase::Null)
                    && self.is_const_expr_mode(expr, visited, true))
        } else {
            self.is_const_expr_mode(expr, visited, false)
        };
        if visited.leave(key, cutoffs_before) {
            visited
                .const_ptr_init_memo
                .insert((unwrapped, evaluated), res);
        }
        res
    }

    fn resolve_one_designator_readonly(
        &self,
        designator: Designator,
        cur_ty: ResolvedTypeId,
    ) -> Option<(ResolvedTypeId, Option<u64>, Option<u32>)> {
        let unqual = self.out.unqualified(cur_ty);
        match designator {
            Designator::Index(idx_expr) => {
                let ResolvedType::Array { element, length } = *self.out.ty(unqual) else {
                    return None;
                };
                let val = self.eval_const_int_inner(idx_expr)?;
                if val < 0 {
                    return None;
                }
                if let Some(len) = length {
                    if val >= i128::from(len) {
                        return None;
                    }
                } else if val >= i128::from(u64::MAX) {
                    return None;
                }
                Some((element, u64::try_from(val).ok(), None))
            }
            Designator::Field(field_sym) => {
                let ResolvedType::Record(rec_id) = *self.out.ty(unqual) else {
                    return None;
                };
                if !self.out.records.index(rec_id).complete {
                    return None;
                }
                let (fidx, fty) = self.find_record_field(rec_id, field_sym)?;
                let fbw = self
                    .out
                    .records
                    .index(rec_id)
                    .fields
                    .get(fidx)
                    .and_then(|f| f.bit_width);
                Some((fty, u64::try_from(fidx).ok(), fbw))
            }
        }
    }

    fn is_const_init_list_for_type_into(
        &self,
        entries: &[crate::node::InitEntry],
        pos: &mut usize,
        target_ty: ResolvedTypeId,
        is_root: bool,
        lead: Option<&[Designator]>,
        ctx: &mut ConstInitListCtx<'_>,
    ) -> bool {
        if ctx.depth >= MAX_SEMA_DEPTH {
            return false;
        }
        ctx.depth += 1;
        let ok = self
            .is_const_init_list_for_type_into_inner(entries, pos, target_ty, is_root, lead, ctx);
        ctx.depth -= 1;
        ok
    }

    #[expect(
        clippy::too_many_lines,
        reason = "mirrors resolve_init_list_into to validate constant sub-initializers against exact destination types"
    )]
    fn is_const_init_list_for_type_into_inner(
        &self,
        entries: &[crate::node::InitEntry],
        pos: &mut usize,
        target_ty: ResolvedTypeId,
        is_root: bool,
        mut lead: Option<&[Designator]>,
        ctx: &mut ConstInitListCtx<'_>,
    ) -> bool {
        let unqual = self.out.unqualified(target_ty);
        match *self.out.ty(unqual) {
            ResolvedType::Array { element, length } => {
                let mut cursor = 0_u64;
                let in_bounds = |c: u64| length.is_none_or(|len| c < len);
                while *pos < entries.len() {
                    let entry = entries.index(*pos);
                    let had_empty_lead = lead.is_some_and(<[Designator]>::is_empty);
                    let cur_desigs: &[Designator] = if let Some(rem) = lead.take() {
                        rem
                    } else {
                        if !is_root && !entry.designators.is_empty() {
                            break;
                        }
                        &entry.designators
                    };
                    if !cur_desigs.is_empty() {
                        let Some((sub_ty, first_slot, sub_bw)) =
                            self.resolve_one_designator_readonly(*cur_desigs.index(0), target_ty)
                        else {
                            *pos += 1;
                            if !self.is_const_init_mode(&entry.value, ctx.visited, ctx.evaluated) {
                                return false;
                            }
                            continue;
                        };
                        let rest = cur_desigs.index(1..);
                        let prev_bw = ctx.scalar_bit_width;
                        ctx.scalar_bit_width = sub_bw;
                        let ok = self
                            .is_const_init_designated_entry(entries, pos, sub_ty, rest, entry, ctx);
                        ctx.scalar_bit_width = prev_bw;
                        if !ok {
                            return false;
                        }
                        if let Some(slot) = first_slot {
                            cursor = slot.saturating_add(1);
                        }
                        continue;
                    }
                    if !is_root && !in_bounds(cursor) {
                        break;
                    }
                    if !in_bounds(cursor) && ctx.constexpr_strict {
                        return false;
                    }
                    if let Some(len) = length
                        && cursor < len
                        && self.is_zero_init_brace_elided(element, entry)
                    {
                        if had_empty_lead {
                            lead = Some(&[]);
                        }
                        cursor = len;
                        continue;
                    }
                    match &entry.value {
                        HirInit::List(_) => {
                            *pos += 1;
                            let sub_ty = if in_bounds(cursor) {
                                element
                            } else {
                                self.builtins.error
                            };
                            if !self.is_const_init_for_type_mode_inner(
                                &entry.value,
                                sub_ty,
                                None,
                                ctx.visited,
                                ctx.evaluated,
                                ctx.constexpr_strict,
                                ctx.depth,
                            ) {
                                return false;
                            }
                            cursor = cursor.saturating_add(1);
                        }
                        HirInit::Expr(e) => {
                            let elem_unqual = self.out.unqualified(element);
                            let same_record_expr =
                                matches!(self.out.ty(elem_unqual), ResolvedType::Record(_))
                                    && self
                                        .out
                                        .node_type(*e)
                                        .is_some_and(|t| self.out.unqualified(t) == elem_unqual);
                            if in_bounds(cursor)
                                && self.can_brace_elide_into(element)
                                && !self.is_char_array_string_init(*e, element)
                                && !same_record_expr
                            {
                                let before = *pos;
                                if !self.is_const_init_list_for_type_into(
                                    entries,
                                    pos,
                                    element,
                                    false,
                                    Some(&[]),
                                    ctx,
                                ) {
                                    return false;
                                }
                                if *pos == before {
                                    if ctx.constexpr_strict
                                        || !self.is_const_init_mode(
                                            &entry.value,
                                            ctx.visited,
                                            ctx.evaluated,
                                        )
                                    {
                                        return false;
                                    }
                                    *pos += 1;
                                }
                            } else {
                                let is_braced_char_str = is_root
                                    && cursor == 0
                                    && entries.len() == 1
                                    && self.is_char_array_string_init(*e, target_ty);
                                *pos += 1;
                                if is_braced_char_str {
                                    if ctx.constexpr_strict
                                        && self.char_array_string_exceeds_len(*e, target_ty)
                                    {
                                        return false;
                                    }
                                } else {
                                    let sub_ty = if in_bounds(cursor) {
                                        element
                                    } else {
                                        self.builtins.error
                                    };
                                    if !self.is_const_init_for_type_mode_inner(
                                        &entry.value,
                                        sub_ty,
                                        None,
                                        ctx.visited,
                                        ctx.evaluated,
                                        ctx.constexpr_strict,
                                        ctx.depth,
                                    ) {
                                        return false;
                                    }
                                }
                            }
                            cursor = cursor.saturating_add(1);
                        }
                    }
                }
                true
            }
            ResolvedType::Record(rec_id) => {
                if !ctx.visited_records.insert(rec_id) {
                    *pos += 1;
                    return true;
                }
                let rec = self.out.records.index(rec_id);
                if !rec.complete {
                    let _ = ctx.visited_records.remove(&rec_id);
                    while *pos < entries.len() {
                        let entry = entries.index(*pos);
                        if !is_root && lead.is_none() && !entry.designators.is_empty() {
                            break;
                        }
                        lead = None;
                        *pos += 1;
                        if !self.is_const_init_mode(&entry.value, ctx.visited, ctx.evaluated) {
                            return false;
                        }
                    }
                    return true;
                }
                let is_union = rec.kind == RecordKind::Union;
                let fields: Vec<(bool, ResolvedTypeId, Option<u32>)> = rec
                    .fields
                    .iter()
                    .map(|f| (self.field_is_initable(f), f.ty, f.bit_width))
                    .collect();
                let mut cursor = 0_usize;
                let mut ok = true;
                while *pos < entries.len() {
                    let entry = entries.index(*pos);
                    let had_empty_lead = lead.is_some_and(<[Designator]>::is_empty);
                    let cur_desigs: &[Designator] = if let Some(rem) = lead.take() {
                        rem
                    } else {
                        if !is_root && !entry.designators.is_empty() {
                            break;
                        }
                        &entry.designators
                    };
                    if !cur_desigs.is_empty() {
                        if let Designator::Field(fname) = *cur_desigs.index(0)
                            && let Some(path) =
                                self.find_record_field_path(rec_id, fname, &mut HashSet::default())
                            && path.len() > 1
                        {
                            let outer_slot = path.index(0).1;
                            let outer_ty = fields.index(outer_slot).1;
                            let before = *pos;
                            if !self.is_const_init_list_for_type_into(
                                entries,
                                pos,
                                outer_ty,
                                false,
                                Some(cur_desigs),
                                ctx,
                            ) {
                                ok = false;
                                break;
                            }
                            if *pos == before {
                                *pos += 1;
                            }
                            cursor = if is_union {
                                fields.len()
                            } else {
                                outer_slot.saturating_add(1)
                            };
                            continue;
                        }
                        let Some((sub_ty, first_slot, sub_bw)) =
                            self.resolve_one_designator_readonly(*cur_desigs.index(0), target_ty)
                        else {
                            *pos += 1;
                            if !self.is_const_init_mode(&entry.value, ctx.visited, ctx.evaluated) {
                                ok = false;
                                break;
                            }
                            continue;
                        };
                        let first_slot = first_slot.and_then(|s| usize::try_from(s).ok());
                        let rest = cur_desigs.index(1..);
                        let prev_bw = ctx.scalar_bit_width;
                        ctx.scalar_bit_width = sub_bw;
                        let desig_ok = self
                            .is_const_init_designated_entry(entries, pos, sub_ty, rest, entry, ctx);
                        ctx.scalar_bit_width = prev_bw;
                        if !desig_ok {
                            ok = false;
                            break;
                        }
                        if let Some(slot) = first_slot {
                            cursor = if is_union {
                                fields.len()
                            } else {
                                slot.saturating_add(1)
                            };
                        }
                        continue;
                    }
                    while cursor < fields.len() && !fields.index(cursor).0 {
                        cursor += 1;
                    }
                    if !is_root && cursor >= fields.len() {
                        break;
                    }
                    if cursor >= fields.len() && ctx.constexpr_strict {
                        ok = false;
                        break;
                    }
                    let (field_ty, field_bw) = if cursor < fields.len() {
                        let f = fields.index(cursor);
                        (f.1, f.2)
                    } else {
                        (self.builtins.error, None)
                    };
                    if !is_union
                        && cursor < fields.len()
                        && self.is_zero_init_brace_elided(field_ty, entry)
                    {
                        if had_empty_lead {
                            lead = Some(&[]);
                        }
                        cursor = cursor.saturating_add(1);
                        continue;
                    }
                    match &entry.value {
                        HirInit::List(_) => {
                            *pos += 1;
                            if !self.is_const_init_for_type_mode_inner(
                                &entry.value,
                                field_ty,
                                field_bw,
                                ctx.visited,
                                ctx.evaluated,
                                ctx.constexpr_strict,
                                ctx.depth,
                            ) {
                                ok = false;
                                break;
                            }
                        }
                        HirInit::Expr(e) => {
                            let field_unqual = self.out.unqualified(field_ty);
                            let same_record_expr =
                                matches!(self.out.ty(field_unqual), ResolvedType::Record(_))
                                    && self
                                        .out
                                        .node_type(*e)
                                        .is_some_and(|t| self.out.unqualified(t) == field_unqual);
                            if cursor < fields.len()
                                && self.can_brace_elide_into(field_ty)
                                && !self.is_char_array_string_init(*e, field_ty)
                                && !same_record_expr
                            {
                                let before = *pos;
                                if !self.is_const_init_list_for_type_into(
                                    entries,
                                    pos,
                                    field_ty,
                                    false,
                                    Some(&[]),
                                    ctx,
                                ) {
                                    ok = false;
                                    break;
                                }
                                if *pos == before {
                                    *pos += 1;
                                    if !self.is_const_init_for_type_mode_inner(
                                        &entry.value,
                                        field_ty,
                                        field_bw,
                                        ctx.visited,
                                        ctx.evaluated,
                                        ctx.constexpr_strict,
                                        ctx.depth,
                                    ) {
                                        ok = false;
                                        break;
                                    }
                                }
                            } else {
                                *pos += 1;
                                if !self.is_const_init_for_type_mode_inner(
                                    &entry.value,
                                    field_ty,
                                    field_bw,
                                    ctx.visited,
                                    ctx.evaluated,
                                    ctx.constexpr_strict,
                                    ctx.depth,
                                ) {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    cursor = if is_union {
                        fields.len()
                    } else {
                        cursor.saturating_add(1)
                    };
                }
                let _ = ctx.visited_records.remove(&rec_id);
                ok
            }
            _ => {
                let is_err_ty = matches!(self.out.ty(unqual), ResolvedType::Error);
                let mut seen = 0_usize;
                while *pos < entries.len() {
                    let entry = entries.index(*pos);
                    let cur_desigs: &[Designator] = if let Some(rem) = lead.take() {
                        rem
                    } else {
                        if !is_root && !entry.designators.is_empty() {
                            break;
                        }
                        &entry.designators
                    };
                    if is_root && !is_err_ty && seen >= 1 {
                        return false;
                    }
                    *pos += 1;
                    seen += 1;
                    let valid = if cur_desigs.is_empty() {
                        self.is_const_init_for_type_mode_inner(
                            &entry.value,
                            target_ty,
                            ctx.scalar_bit_width,
                            ctx.visited,
                            ctx.evaluated,
                            ctx.constexpr_strict,
                            ctx.depth,
                        )
                    } else if !is_err_ty && ctx.constexpr_strict {
                        false
                    } else {
                        self.is_const_init_mode(&entry.value, ctx.visited, ctx.evaluated)
                    };
                    if !valid {
                        return false;
                    }
                    if !is_root {
                        break;
                    }
                }
                true
            }
        }
    }

    fn is_const_init_designated_entry(
        &self,
        entries: &[crate::node::InitEntry],
        pos: &mut usize,
        sub_ty: ResolvedTypeId,
        rest: &[Designator],
        entry: &crate::node::InitEntry,
        ctx: &mut ConstInitListCtx<'_>,
    ) -> bool {
        if rest.is_empty() {
            if let HirInit::Expr(e) = &entry.value {
                let sub_unqual = self.out.unqualified(sub_ty);
                let same_record_expr = matches!(self.out.ty(sub_unqual), ResolvedType::Record(_))
                    && self
                        .out
                        .node_type(*e)
                        .is_some_and(|t| self.out.unqualified(t) == sub_unqual);
                if self.can_brace_elide_into(sub_ty)
                    && !self.is_char_array_string_init(*e, sub_ty)
                    && !same_record_expr
                {
                    let before = *pos;
                    let ok = self.is_const_init_list_for_type_into(
                        entries,
                        pos,
                        sub_ty,
                        false,
                        Some(&[]),
                        ctx,
                    );
                    if *pos == before {
                        *pos += 1;
                        return ok
                            && self.is_const_init_for_type_mode_inner(
                                &entry.value,
                                sub_ty,
                                ctx.scalar_bit_width,
                                ctx.visited,
                                ctx.evaluated,
                                ctx.constexpr_strict,
                                ctx.depth,
                            );
                    }
                    return ok;
                }
            }
            *pos += 1;
            self.is_const_init_for_type_mode_inner(
                &entry.value,
                sub_ty,
                ctx.scalar_bit_width,
                ctx.visited,
                ctx.evaluated,
                ctx.constexpr_strict,
                ctx.depth,
            )
        } else {
            let before = *pos;
            let ok =
                self.is_const_init_list_for_type_into(entries, pos, sub_ty, false, Some(rest), ctx);
            if *pos == before {
                *pos += 1;
            }
            ok
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates C23 constant boolean truthiness across literals, floats, pointers, comparisons, casts, and short-circuit operators"
    )]
    fn eval_const_bool_guarded(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
        allow_addr: bool,
    ) -> Option<bool> {
        let id = self.unwrap_generic_expr(id);
        if let Some(&cached) = visited.bool_memo.get(&(id, allow_addr)) {
            return cached;
        }
        let visit_kind = if allow_addr {
            ConstEvalKind::Bool
        } else {
            ConstEvalKind::ArithBool
        };
        let key = (id, visit_kind);
        let cutoffs_before = visited.enter(key)?;
        let res = (|| {
            if let Some(v) = self.eval_const_int_guarded(id, visited) {
                return Some(v != 0);
            }
            if let Some(fv) = self.eval_const_float_guarded(id, visited) {
                return cast_const_float_to_int(fv, &ResolvedType::Bool, &self.out).map(|v| v != 0);
            }
            match self.cx.node(id) {
                HirNode::Nullptr if allow_addr => Some(false),
                HirNode::StringLiteral(_) if allow_addr => Some(true),
                HirNode::Name(_) if allow_addr => {
                    let sym_id = self.out.resolution(id)?;
                    if let Some(&addr) = self.constexpr_ptr_addr.get(&sym_id) {
                        return match addr {
                            StaticAddr::Null => Some(false),
                            other if other.is_known_nonnull(self.layout) => Some(true),
                            _ => None,
                        };
                    }
                    if let Some(&nn) = self.constexpr_ptr_nonnull.get(&sym_id) {
                        return Some(nn);
                    }
                    let sym = self.out.symbols.index(sym_id);
                    let var_ty = self.out.node_type(id).unwrap_or(sym.ty);
                    match sym.kind {
                        HirSymbolKind::Function { .. } => Some(true),
                        HirSymbolKind::GlobalVar { flags, .. }
                            if matches!(
                                self.out.ty(self.out.unqualified(var_ty)),
                                ResolvedType::Array { .. }
                            ) && !flags.is_thread_local()
                                && !self
                                    .global_var_states
                                    .get(&sym_id)
                                    .is_some_and(|s| s.is_thread_local) =>
                        {
                            Some(true)
                        }
                        HirSymbolKind::LocalVar { flags, .. }
                            if matches!(
                                self.out.ty(self.out.unqualified(var_ty)),
                                ResolvedType::Array { .. }
                            ) && flags.storage == Some(StorageClass::Static)
                                && !flags.is_thread_local() =>
                        {
                            Some(true)
                        }
                        _ => None,
                    }
                }
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand,
                } if allow_addr => self
                    .eval_const_static_lvalue_addr_guarded(*operand, visited)
                    .is_some_and(|addr| addr.is_known_nonnull(self.layout))
                    .then_some(true),
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand,
                } if allow_addr
                    && self.out.node_type(id).is_some_and(|t| {
                        matches!(
                            self.out.ty(self.out.unqualified(t)),
                            ResolvedType::Function { .. } | ResolvedType::Array { .. }
                        )
                    }) =>
                {
                    let addr = self.eval_const_static_addr_guarded(*operand, visited)?;
                    (addr != StaticAddr::Null && addr.is_known_nonnull(self.layout)).then_some(true)
                }
                HirNode::Member { .. } | HirNode::Index { .. }
                    if allow_addr
                        && self.out.node_type(id).is_some_and(|t| {
                            matches!(
                                self.out.ty(self.out.unqualified(t)),
                                ResolvedType::Array { .. }
                            )
                        }) =>
                {
                    self.eval_const_static_lvalue_addr_guarded(id, visited)
                        .is_some_and(|addr| addr.is_known_nonnull(self.layout))
                        .then_some(true)
                }
                HirNode::Unary {
                    op: UnaryOp::Not,
                    operand,
                } => self
                    .eval_const_bool_guarded(*operand, visited, allow_addr)
                    .map(|b| !b),
                HirNode::CompoundLiteral { init, .. } if self.func.is_none() => {
                    let target = self.out.node_type(id)?;
                    match *self.out.ty(self.out.unqualified(target)) {
                        ResolvedType::Array { .. } => {
                            let init_ok =
                                self.is_const_init_for_type_mode(init, target, visited, true);
                            (allow_addr && init_ok).then_some(true)
                        }
                        ResolvedType::Bool => match Self::unwrap_scalar_init(init) {
                            ScalarInit::Empty => Some(false),
                            ScalarInit::Expr(expr) => {
                                self.eval_const_bool_guarded(expr, visited, allow_addr)
                            }
                            ScalarInit::NonScalar => None,
                        },
                        ResolvedType::Pointer(_) if allow_addr => {
                            match Self::unwrap_scalar_init(init) {
                                ScalarInit::Empty => Some(false),
                                ScalarInit::Expr(expr) => {
                                    if self.eval_const_int_guarded(expr, visited) == Some(0)
                                        || matches!(
                                            self.cx.node(self.unwrap_generic_expr(expr)),
                                            HirNode::Nullptr
                                        )
                                    {
                                        Some(false)
                                    } else if self.is_const_ptr_like_expr(expr) {
                                        self.eval_const_bool_guarded(expr, visited, true)
                                    } else {
                                        None
                                    }
                                }
                                ScalarInit::NonScalar => None,
                            }
                        }
                        _ if self.out.is_integer(target) => self
                            .eval_const_arith_int_guarded(id, visited)
                            .map(|v| v != 0),
                        _ => None,
                    }
                }
                HirNode::Cast { operand, .. } => {
                    let target = self.out.target_type(id)?;
                    match *self.out.ty(self.out.unqualified(target)) {
                        ResolvedType::Bool => {
                            self.eval_const_bool_guarded(*operand, visited, allow_addr)
                        }
                        ResolvedType::Pointer(_) if allow_addr => {
                            if self.eval_const_int_guarded(*operand, visited) == Some(0)
                                || matches!(
                                    self.cx.node(self.unwrap_generic_expr(*operand)),
                                    HirNode::Nullptr
                                )
                            {
                                Some(false)
                            } else if self.is_const_ptr_like_expr(*operand) {
                                self.eval_const_bool_guarded(*operand, visited, true)
                            } else {
                                None
                            }
                        }
                        _ if self.out.is_integer(target) => self
                            .eval_const_arith_int_guarded(id, visited)
                            .map(|v| v != 0),
                        _ => None,
                    }
                }
                HirNode::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } => {
                    let c = self.eval_const_bool_guarded(*cond, visited, allow_addr)?;
                    let (taken, untaken) = if c {
                        (*then_expr, *else_expr)
                    } else {
                        (*else_expr, *then_expr)
                    };
                    if self.is_const_bool_operand_ok(untaken, visited, false, allow_addr) {
                        self.eval_const_bool_guarded(taken, visited, allow_addr)
                    } else {
                        None
                    }
                }
                HirNode::Binary {
                    op: BinaryOp::LogicalAnd,
                    lhs,
                    rhs,
                } => {
                    let a = self.eval_const_bool_guarded(*lhs, visited, allow_addr)?;
                    if a {
                        self.eval_const_bool_guarded(*rhs, visited, allow_addr)
                    } else {
                        self.is_const_bool_operand_ok(*rhs, visited, false, allow_addr)
                            .then_some(false)
                    }
                }
                HirNode::Binary {
                    op: BinaryOp::LogicalOr,
                    lhs,
                    rhs,
                } => {
                    let a = self.eval_const_bool_guarded(*lhs, visited, allow_addr)?;
                    if a {
                        self.is_const_bool_operand_ok(*rhs, visited, false, allow_addr)
                            .then_some(true)
                    } else {
                        self.eval_const_bool_guarded(*rhs, visited, allow_addr)
                    }
                }
                HirNode::Binary {
                    op: BinaryOp::Add | BinaryOp::Sub,
                    lhs,
                    rhs,
                } if allow_addr
                    && (self.is_const_ptr_like_expr(*lhs) || self.is_const_ptr_like_expr(*rhs)) =>
                {
                    self.eval_const_static_addr_guarded(id, visited)
                        .is_some_and(|addr| addr.is_known_nonnull(self.layout))
                        .then_some(true)
                }
                HirNode::Binary {
                    op:
                        op @ (BinaryOp::Eq
                        | BinaryOp::Ne
                        | BinaryOp::Lt
                        | BinaryOp::Le
                        | BinaryOp::Gt
                        | BinaryOp::Ge),
                    lhs,
                    rhs,
                } => {
                    if let Some(cmp) = self.eval_const_float_cmp(*op, *lhs, *rhs, visited) {
                        Some(cmp)
                    } else if allow_addr
                        && (self.is_const_ptr_like_expr(*lhs) || self.is_const_ptr_like_expr(*rhs))
                    {
                        self.eval_const_ptr_cmp(*op, *lhs, *rhs, visited)
                    } else {
                        self.eval_const_arith_int_guarded(id, visited)
                            .map(|v| v != 0)
                    }
                }
                _ => self
                    .eval_const_arith_int_guarded(id, visited)
                    .map(|v| v != 0),
            }
        })();
        if visited.leave(key, cutoffs_before) {
            visited.bool_memo.insert((id, allow_addr), res);
        }
        res
    }

    fn eval_const_ptr_cmp(
        &self,
        op: BinaryOp,
        lhs: HirNodeId,
        rhs: HirNodeId,
        visited: &mut ConstEvalCtx,
    ) -> Option<bool> {
        if matches!(op, BinaryOp::Eq | BinaryOp::Ne) {
            let la = self.eval_const_bool_guarded(lhs, visited, true);
            let rb = self.eval_const_bool_guarded(rhs, visited, true);
            if la == Some(false)
                && let Some(b) = rb
            {
                return Some(if op == BinaryOp::Eq { !b } else { b });
            }
            if rb == Some(false)
                && let Some(a) = la
            {
                return Some(if op == BinaryOp::Eq { !a } else { a });
            }
        }
        if !(self.is_const_ptr_like_expr(lhs) && self.is_const_ptr_like_expr(rhs)) {
            return None;
        }
        let base_l = self.static_base_of(lhs, visited)?;
        let base_r = self.static_base_of(rhs, visited)?;
        if base_l == StaticBase::Null || base_l != base_r {
            return None;
        }
        let addr_l = self.eval_const_static_addr_guarded(lhs, visited)?;
        let addr_r = self.eval_const_static_addr_guarded(rhs, visited)?;
        if !(addr_l.is_known_nonnull(self.layout) && addr_r.is_known_nonnull(self.layout)) {
            return None;
        }
        match op {
            BinaryOp::Eq | BinaryOp::Ne => {
                let eq = match (addr_l, addr_r) {
                    (StaticAddr::Func, StaticAddr::Func) => true,
                    (
                        StaticAddr::Object {
                            byte_offset: Some(o1),
                            ..
                        },
                        StaticAddr::Object {
                            byte_offset: Some(o2),
                            ..
                        },
                    ) => o1 == o2,
                    _ => return None,
                };
                Some(if op == BinaryOp::Eq { eq } else { !eq })
            }
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                let (
                    StaticAddr::Object {
                        byte_offset: Some(o1),
                        ..
                    },
                    StaticAddr::Object {
                        byte_offset: Some(o2),
                        ..
                    },
                ) = (addr_l, addr_r)
                else {
                    return None;
                };
                match op {
                    BinaryOp::Lt => Some(o1 < o2),
                    BinaryOp::Le => Some(o1 <= o2),
                    BinaryOp::Gt => Some(o1 > o2),
                    BinaryOp::Ge => Some(o1 >= o2),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn layout_free_bounds_for_object_type(&self, ty: ResolvedTypeId) -> LayoutFreeBounds {
        let mut visited = HashSet::default();
        let mut memo = HashMap::default();
        self.layout_free_bounds_for_object_type_inner(ty, &mut visited, &mut memo, 0)
    }

    fn layout_free_bounds_for_object_type_inner(
        &self,
        mut ty: ResolvedTypeId,
        visited: &mut HashSet<RecordDefId>,
        memo: &mut HashMap<RecordDefId, LayoutFreeBounds>,
        depth: usize,
    ) -> LayoutFreeBounds {
        if depth >= MAX_SEMA_DEPTH {
            return LayoutFreeBounds::OnePastEnd;
        }
        loop {
            match *self.out.ty(self.out.unqualified(ty)) {
                ResolvedType::Array {
                    length: None | Some(0),
                    ..
                }
                | ResolvedType::Void
                | ResolvedType::Function { .. }
                | ResolvedType::Qualified { .. }
                | ResolvedType::Error => return LayoutFreeBounds::OnePastEnd,
                ResolvedType::Array {
                    element,
                    length: Some(_),
                } => {
                    ty = element;
                }
                ResolvedType::Enum(eid) => {
                    return if self.out.enums.index(eid).complete {
                        LayoutFreeBounds::InObject
                    } else {
                        LayoutFreeBounds::OnePastEnd
                    };
                }
                ResolvedType::Record(rec_id) => {
                    if let Some(&cached) = memo.get(&rec_id) {
                        return cached;
                    }
                    let rec = self.out.records.index(rec_id);
                    if !rec.complete || !visited.insert(rec_id) {
                        return LayoutFreeBounds::OnePastEnd;
                    }
                    let mut result = LayoutFreeBounds::OnePastEnd;
                    for field in &rec.fields {
                        let has_size = if let Some(bw) = field.bit_width {
                            bw > 0
                                && self.layout_free_bounds_for_object_type_inner(
                                    field.ty,
                                    visited,
                                    memo,
                                    depth + 1,
                                ) == LayoutFreeBounds::InObject
                        } else {
                            self.layout_free_bounds_for_object_type_inner(
                                field.ty,
                                visited,
                                memo,
                                depth + 1,
                            ) == LayoutFreeBounds::InObject
                        };
                        if has_size {
                            result = LayoutFreeBounds::InObject;
                            break;
                        }
                    }
                    let _ = visited.remove(&rec_id);
                    memo.insert(rec_id, result);
                    return result;
                }
                ResolvedType::Bool
                | ResolvedType::Int { .. }
                | ResolvedType::Float { .. }
                | ResolvedType::Pointer(_) => return LayoutFreeBounds::InObject,
            }
        }
    }

    fn static_object_addr_for_type(&self, ty: ResolvedTypeId) -> StaticAddr {
        let base_size = self.layout.and_then(|layout| {
            self.type_size_and_align(ty, layout)
                .and_then(|(sz, _)| u64::try_from(sz).ok())
        });
        let layout_free = self.layout_free_bounds_for_object_type(ty);
        StaticAddr::Object {
            base_size,
            byte_offset: Some(0),
            layout_free,
        }
    }

    fn demote_static_addr_on_ptr_conv(
        &self,
        addr: StaticAddr,
        src_expr: HirNodeId,
        target_pointee: ResolvedTypeId,
    ) -> StaticAddr {
        let StaticAddr::Object {
            base_size,
            byte_offset,
            layout_free: LayoutFreeBounds::InObject,
        } = addr
        else {
            return addr;
        };
        let src_pointee = self.out.node_type(src_expr).and_then(|ty| {
            match *self.out.ty(self.out.unqualified(ty)) {
                ResolvedType::Pointer(inner) | ResolvedType::Array { element: inner, .. } => {
                    Some(inner)
                }
                _ => None,
            }
        });
        if src_pointee.is_some_and(|sp| self.out.types_same_layout_pointee(sp, target_pointee)) {
            addr
        } else {
            StaticAddr::Object {
                base_size,
                byte_offset,
                layout_free: LayoutFreeBounds::OnePastEnd,
            }
        }
    }

    fn apply_static_ptr_index_offset(
        &self,
        base_addr: StaticAddr,
        ptr_side: HirNodeId,
        signed_idx: i128,
    ) -> Option<StaticAddr> {
        let StaticAddr::Object {
            base_size,
            byte_offset,
            layout_free,
        } = base_addr
        else {
            return None;
        };
        let ptr_ty = self.out.node_type(ptr_side)?;
        let ptr_unqual = self.out.unqualified(ptr_ty);
        let (elem_ty, direct_array_len) = match *self.out.ty(ptr_unqual) {
            ResolvedType::Array { element, length } => (element, length),
            ResolvedType::Pointer(element) => (element, None),
            _ => return None,
        };
        if signed_idx == 0 {
            let mut new_layout_free = layout_free;
            if new_layout_free == LayoutFreeBounds::InObject
                && (matches!(
                    *self.out.ty(ptr_unqual),
                    ResolvedType::Array {
                        length: None | Some(0),
                        ..
                    }
                ) || self.layout_free_bounds_for_object_type(elem_ty)
                    != LayoutFreeBounds::InObject)
            {
                new_layout_free = LayoutFreeBounds::OnePastEnd;
            }
            return Some(StaticAddr::Object {
                base_size,
                byte_offset,
                layout_free: new_layout_free,
            });
        }
        let new_byte_offset = if let Some(layout) = self.layout {
            let (elem_sz, elem_align) = self.type_size_and_align(elem_ty, layout)?;
            let stride = align_up_u128(elem_sz, u128::from(elem_align))?;
            let stride_i128 = i128::try_from(stride).ok()?;
            // ISO C11 §6.5.6p8: every intermediate pointer arithmetic step must remain within
            // `[0, base_size]` of a known-size base object; any out-of-bounds step permanently
            // invalidates layout-aware offset tracking (`None`).
            base_size.zip(byte_offset).and_then(|(sz, off)| {
                if stride == 0 {
                    return None;
                }
                let sz_i128 = i128::from(sz);
                let off_i128 = i128::from(off);
                if off_i128 < 0 || off_i128 > sz_i128 {
                    return None;
                }
                let delta = signed_idx.checked_mul(stride_i128)?;
                let sum = off_i128.checked_add(delta)?;
                if sum < 0 || sum > sz_i128 {
                    return None;
                }
                i64::try_from(sum).ok()
            })
        } else {
            None
        };
        let mut new_layout_free = if layout_free == LayoutFreeBounds::InObject
            && let Some(len) = direct_array_len
            && let Ok(u_idx) = u64::try_from(signed_idx)
        {
            match u_idx.cmp(&len) {
                core::cmp::Ordering::Less => LayoutFreeBounds::InObject,
                core::cmp::Ordering::Equal => LayoutFreeBounds::OnePastEnd,
                core::cmp::Ordering::Greater => LayoutFreeBounds::Unknown,
            }
        } else if layout_free == LayoutFreeBounds::InObject
            && direct_array_len.is_none()
            && signed_idx == 1
        {
            // ISO C11 §6.5.6p7: a pointer to a non-array complete object behaves as a pointer to
            // the first element of a 1-element array, so `+ 1` is at most one-past-the-end.
            LayoutFreeBounds::OnePastEnd
        } else {
            LayoutFreeBounds::Unknown
        };
        if new_layout_free == LayoutFreeBounds::InObject
            && self.layout_free_bounds_for_object_type(elem_ty) != LayoutFreeBounds::InObject
        {
            new_layout_free = LayoutFreeBounds::OnePastEnd;
        }
        Some(StaticAddr::Object {
            base_size,
            byte_offset: new_byte_offset,
            layout_free: new_layout_free,
        })
    }

    fn apply_static_member_offset(
        &self,
        member_id: HirNodeId,
        base_addr: StaticAddr,
    ) -> Option<StaticAddr> {
        let StaticAddr::Object {
            base_size,
            byte_offset,
            layout_free,
        } = base_addr
        else {
            return None;
        };
        let single;
        let steps: &[(RecordDefId, usize)] =
            if let Some(path) = self.out.member_field_path(member_id) {
                path
            } else {
                single = [self.out.member_field(member_id)?];
                &single
            };
        if steps.is_empty() {
            return None;
        }
        let all_zero = steps.iter().all(|&(rec_id, field_idx)| {
            field_idx == 0 || self.out.records.index(rec_id).kind == RecordKind::Union
        });
        let new_byte_offset = if let Some(layout) = self.layout {
            (|| {
                let (sz, off) = base_size.zip(byte_offset)?;
                let off_u128 = u128::try_from(off).ok()?;
                let sz_u128 = u128::from(sz);
                let &(outer_rec_id, _) = steps.first()?;
                let (rec_sz, _) = self.record_size_and_align_inner(
                    outer_rec_id,
                    layout,
                    &mut HashSet::default(),
                    &mut HashMap::default(),
                    0,
                )?;
                let rec_end = off_u128.checked_add(rec_sz)?;
                if rec_end > sz_u128 || (rec_sz > 0 && off_u128 >= sz_u128) {
                    return None;
                }
                let mut field_off = off_u128;
                for &(rec_id, field_idx) in steps {
                    let field = self.out.records.index(rec_id).fields.get(field_idx)?;
                    if field.bit_width.is_some() {
                        return None;
                    }
                    let foff = self.record_field_offset(rec_id, field_idx, layout)?;
                    field_off = field_off.checked_add(u128::from(foff))?;
                }
                let &(leaf_rec_id, leaf_idx) = steps.last()?;
                let leaf_rec = self.out.records.index(leaf_rec_id);
                let leaf_field = leaf_rec.fields.get(leaf_idx)?;
                let is_flex_array = leaf_rec.kind == RecordKind::Struct
                    && leaf_idx > 0
                    && leaf_idx + 1 == leaf_rec.fields.len()
                    && leaf_field.bit_width.is_none()
                    && !self
                        .out
                        .field_has_unresolved_array_bound(leaf_rec_id, leaf_idx)
                    && matches!(
                        *self.out.ty(self.out.unqualified(leaf_field.ty)),
                        ResolvedType::Array { length: None, .. }
                    );
                let field_sz = if is_flex_array {
                    0_u128
                } else {
                    self.type_size_and_align(leaf_field.ty, layout)?.0
                };
                let field_end = field_off.checked_add(field_sz)?;
                if field_end > sz_u128 {
                    return None;
                }
                i64::try_from(field_off).ok()
            })()
        } else if all_zero && layout_free == LayoutFreeBounds::InObject {
            byte_offset
        } else {
            None
        };
        let mut new_layout_free = if layout_free == LayoutFreeBounds::InObject {
            LayoutFreeBounds::InObject
        } else {
            LayoutFreeBounds::Unknown
        };
        if new_layout_free == LayoutFreeBounds::InObject
            && self.out.node_type(member_id).is_some_and(|mty| {
                self.layout_free_bounds_for_object_type(mty) != LayoutFreeBounds::InObject
            })
        {
            new_layout_free = LayoutFreeBounds::OnePastEnd;
        }
        Some(StaticAddr::Object {
            base_size,
            byte_offset: new_byte_offset,
            layout_free: new_layout_free,
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates static pointer base, object size, and checked cumulative byte offset across all HIR pointer forms"
    )]
    fn eval_const_static_addr_guarded(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
    ) -> Option<StaticAddr> {
        let id = self.unwrap_generic_expr(id);
        if let Some(&cached) = visited.static_addr_memo.get(&id) {
            return cached;
        }
        let key = (id, ConstEvalKind::StaticAddr);
        let cutoffs_before = visited.enter(key)?;
        let res = (|| match self.cx.node(id) {
            HirNode::Nullptr => Some(StaticAddr::Null),
            HirNode::StringLiteral(_) => self
                .out
                .node_type(id)
                .map(|ty| self.static_object_addr_for_type(ty)),
            HirNode::Name(_) => {
                let sym_id = self.out.resolution(id)?;
                if let Some(&addr) = self.constexpr_ptr_addr.get(&sym_id) {
                    return Some(addr);
                }
                let sym = self.out.symbols.index(sym_id);
                let var_ty = self.out.node_type(id).unwrap_or(sym.ty);
                match sym.kind {
                    HirSymbolKind::Function { .. } => Some(StaticAddr::Func),
                    HirSymbolKind::GlobalVar { flags, .. }
                        if matches!(
                            self.out.ty(self.out.unqualified(var_ty)),
                            ResolvedType::Array { .. }
                        ) && !flags.is_thread_local()
                            && !self
                                .global_var_states
                                .get(&sym_id)
                                .is_some_and(|s| s.is_thread_local) =>
                    {
                        Some(self.static_object_addr_for_type(var_ty))
                    }
                    HirSymbolKind::LocalVar { flags, .. }
                        if matches!(
                            self.out.ty(self.out.unqualified(var_ty)),
                            ResolvedType::Array { .. }
                        ) && flags.storage == Some(StorageClass::Static)
                            && !flags.is_thread_local() =>
                    {
                        Some(self.static_object_addr_for_type(var_ty))
                    }
                    _ => None,
                }
            }
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand,
            } => self.eval_const_static_lvalue_addr_guarded(*operand, visited),
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } if self.out.node_type(id).is_some_and(|t| {
                matches!(
                    self.out.ty(self.out.unqualified(t)),
                    ResolvedType::Function { .. } | ResolvedType::Array { .. }
                )
            }) =>
            {
                self.eval_const_static_addr_guarded(*operand, visited)
                    .filter(|&addr| addr != StaticAddr::Null)
            }
            HirNode::Member { .. } | HirNode::Index { .. }
                if self.out.node_type(id).is_some_and(|t| {
                    matches!(
                        self.out.ty(self.out.unqualified(t)),
                        ResolvedType::Array { .. }
                    )
                }) =>
            {
                self.eval_const_static_lvalue_addr_guarded(id, visited)
            }
            HirNode::Binary {
                op: op @ (BinaryOp::Add | BinaryOp::Sub),
                lhs,
                rhs,
            } => {
                let (ptr_side, idx_side, sign) =
                    if self.is_const_ptr_like_expr(*lhs) && !self.is_const_ptr_like_expr(*rhs) {
                        (*lhs, *rhs, if *op == BinaryOp::Add { 1_i128 } else { -1 })
                    } else if *op == BinaryOp::Add
                        && self.is_const_ptr_like_expr(*rhs)
                        && !self.is_const_ptr_like_expr(*lhs)
                    {
                        (*rhs, *lhs, 1_i128)
                    } else {
                        return None;
                    };
                let idx = self
                    .eval_const_int_guarded(idx_side, visited)
                    .or_else(|| self.eval_const_arith_int_guarded(idx_side, visited))?;
                let signed_idx = idx.checked_mul(sign)?;
                let base_addr = self.eval_const_static_addr_guarded(ptr_side, visited)?;
                self.apply_static_ptr_index_offset(base_addr, ptr_side, signed_idx)
            }
            HirNode::Cast { operand, .. } => {
                let target = self.out.target_type(id)?;
                if let ResolvedType::Pointer(target_pointee) =
                    *self.out.ty(self.out.unqualified(target))
                {
                    if self.eval_const_int_guarded(*operand, visited) == Some(0)
                        || matches!(
                            self.cx.node(self.unwrap_generic_expr(*operand)),
                            HirNode::Nullptr
                        )
                    {
                        Some(StaticAddr::Null)
                    } else if self.is_const_ptr_like_expr(*operand) {
                        self.eval_const_static_addr_guarded(*operand, visited)
                            .map(|addr| {
                                self.demote_static_addr_on_ptr_conv(addr, *operand, target_pointee)
                            })
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let c = self.eval_const_bool_guarded(*cond, visited, true)?;
                let (taken, untaken) = if c {
                    (*then_expr, *else_expr)
                } else {
                    (*else_expr, *then_expr)
                };
                if self.is_const_expr_mode_inner(untaken, visited, false, true) {
                    let addr = self.eval_const_static_addr_guarded(taken, visited)?;
                    let demoted = if let Some(res_ty) = self.out.node_type(id)
                        && let ResolvedType::Pointer(target_pointee) =
                            *self.out.ty(self.out.unqualified(res_ty))
                    {
                        self.demote_static_addr_on_ptr_conv(addr, taken, target_pointee)
                    } else {
                        addr
                    };
                    Some(demoted)
                } else {
                    None
                }
            }
            HirNode::CompoundLiteral { init, .. } if self.func.is_none() => {
                let rty = self.out.node_type(id)?;
                match *self.out.ty(self.out.unqualified(rty)) {
                    ResolvedType::Array { .. } => {
                        self.eval_const_static_lvalue_addr_guarded(id, visited)
                    }
                    ResolvedType::Pointer(target_pointee) => match Self::unwrap_scalar_init(init) {
                        ScalarInit::Empty => Some(StaticAddr::Null),
                        ScalarInit::Expr(expr) => self
                            .eval_const_static_addr_guarded(expr, visited)
                            .map(|addr| {
                                self.demote_static_addr_on_ptr_conv(addr, expr, target_pointee)
                            }),
                        ScalarInit::NonScalar => None,
                    },
                    _ => None,
                }
            }
            _ => (self.eval_const_int_guarded(id, visited) == Some(0)).then_some(StaticAddr::Null),
        })();
        if visited.leave(key, cutoffs_before) {
            visited.static_addr_memo.insert(id, res);
        }
        res
    }

    fn eval_const_static_lvalue_addr_guarded(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
    ) -> Option<StaticAddr> {
        let id = self.unwrap_generic_expr(id);
        if let Some(&cached) = visited.static_lvalue_addr_memo.get(&id) {
            return cached;
        }
        let key = (id, ConstEvalKind::StaticLvalueAddr);
        let cutoffs_before = visited.enter(key)?;
        let res = (|| match self.cx.node(id) {
            HirNode::Name(_) => {
                let sym_id = self.out.resolution(id)?;
                let sym = self.out.symbols.index(sym_id);
                let var_ty = self.out.node_type(id).unwrap_or(sym.ty);
                match sym.kind {
                    HirSymbolKind::GlobalVar { flags, .. }
                        if !flags.is_thread_local()
                            && !self
                                .global_var_states
                                .get(&sym_id)
                                .is_some_and(|s| s.is_thread_local) =>
                    {
                        Some(self.static_object_addr_for_type(var_ty))
                    }
                    HirSymbolKind::Function { .. } => Some(StaticAddr::Func),
                    HirSymbolKind::LocalVar { flags, .. }
                        if flags.storage == Some(StorageClass::Static)
                            && !flags.is_thread_local() =>
                    {
                        Some(self.static_object_addr_for_type(var_ty))
                    }
                    _ => None,
                }
            }
            HirNode::StringLiteral(_) => self
                .out
                .node_type(id)
                .map(|ty| self.static_object_addr_for_type(ty)),
            HirNode::CompoundLiteral { init, .. } if self.func.is_none() => {
                let cl_ty = self.out.node_type(id)?;
                self.is_const_init_for_type_mode(init, cl_ty, visited, true)
                    .then(|| self.static_object_addr_for_type(cl_ty))
            }
            HirNode::Member {
                base, arrow: false, ..
            } => {
                let base_addr = self.eval_const_static_lvalue_addr_guarded(*base, visited)?;
                self.apply_static_member_offset(id, base_addr)
            }
            HirNode::Member {
                base, arrow: true, ..
            } => {
                let base_addr = self.eval_const_static_addr_guarded(*base, visited)?;
                self.apply_static_member_offset(id, base_addr)
            }
            HirNode::Index { base, index } => {
                let base_is_int = self
                    .out
                    .node_type(*base)
                    .is_some_and(|t| self.out.is_integer(t));
                let (ptr_side, idx_side) = if base_is_int {
                    (*index, *base)
                } else {
                    (*base, *index)
                };
                let idx = self
                    .eval_const_int_guarded(idx_side, visited)
                    .or_else(|| self.eval_const_arith_int_guarded(idx_side, visited))?;
                let ptr_is_array = self.out.node_type(ptr_side).is_some_and(|t| {
                    matches!(
                        self.out.ty(self.out.unqualified(t)),
                        ResolvedType::Array { .. }
                    )
                });
                let base_addr = if ptr_is_array {
                    self.eval_const_static_lvalue_addr_guarded(ptr_side, visited)?
                } else {
                    self.eval_const_static_addr_guarded(ptr_side, visited)?
                };
                self.apply_static_ptr_index_offset(base_addr, ptr_side, idx)
            }
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } => self.eval_const_static_addr_guarded(*operand, visited),
            _ => None,
        })();
        if visited.leave(key, cutoffs_before) {
            visited.static_lvalue_addr_memo.insert(id, res);
        }
        res
    }

    #[expect(
        clippy::too_many_lines,
        reason = "tracks static pointer provenance across literals, globals, functions, casts, offsets, and ternaries"
    )]
    fn static_base_of(&self, id: HirNodeId, visited: &mut ConstEvalCtx) -> Option<StaticBase> {
        let id = self.unwrap_generic_expr(id);
        if let Some(&cached) = visited.static_base_memo.get(&id) {
            return cached;
        }
        let key = (id, ConstEvalKind::StaticBase);
        let cutoffs_before = visited.enter(key)?;
        let res = (|| match self.cx.node(id) {
            HirNode::Nullptr => Some(StaticBase::Null),
            HirNode::StringLiteral(_) => Some(StaticBase::StringLit(id)),
            HirNode::Name(_) => {
                let sym_id = self.out.resolution(id)?;
                if let Some(&base) = self.constexpr_ptr_base.get(&sym_id) {
                    return Some(base);
                }
                let sym = self.out.symbols.index(sym_id);
                let var_ty = self.out.node_type(id).unwrap_or(sym.ty);
                match sym.kind {
                    HirSymbolKind::Function { .. } => Some(StaticBase::Symbol(sym_id)),
                    HirSymbolKind::GlobalVar { flags, .. }
                        if matches!(
                            self.out.ty(self.out.unqualified(var_ty)),
                            ResolvedType::Array { .. }
                        ) && !flags.is_thread_local()
                            && !self
                                .global_var_states
                                .get(&sym_id)
                                .is_some_and(|s| s.is_thread_local) =>
                    {
                        Some(StaticBase::Symbol(sym_id))
                    }
                    HirSymbolKind::LocalVar { flags, .. }
                        if matches!(
                            self.out.ty(self.out.unqualified(var_ty)),
                            ResolvedType::Array { .. }
                        ) && flags.storage == Some(StorageClass::Static)
                            && !flags.is_thread_local() =>
                    {
                        Some(StaticBase::Symbol(sym_id))
                    }
                    _ => None,
                }
            }
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand,
            } => self.static_lvalue_base_of(*operand, visited),
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } if self.out.node_type(id).is_some_and(|t| {
                matches!(
                    self.out.ty(self.out.unqualified(t)),
                    ResolvedType::Function { .. } | ResolvedType::Array { .. }
                )
            }) =>
            {
                self.static_base_of(*operand, visited)
                    .filter(|&b| b != StaticBase::Null)
            }
            HirNode::Member { .. } | HirNode::Index { .. }
                if self.out.node_type(id).is_some_and(|t| {
                    matches!(
                        self.out.ty(self.out.unqualified(t)),
                        ResolvedType::Array { .. }
                    )
                }) =>
            {
                self.static_lvalue_base_of(id, visited)
            }
            HirNode::Binary {
                op: op @ (BinaryOp::Add | BinaryOp::Sub),
                lhs,
                rhs,
            } => {
                if self.is_const_ptr_like_expr(*lhs) && !self.is_const_ptr_like_expr(*rhs) {
                    self.static_base_of(*lhs, visited)
                        .filter(|&b| b != StaticBase::Null)
                } else if *op == BinaryOp::Add
                    && self.is_const_ptr_like_expr(*rhs)
                    && !self.is_const_ptr_like_expr(*lhs)
                {
                    self.static_base_of(*rhs, visited)
                        .filter(|&b| b != StaticBase::Null)
                } else {
                    None
                }
            }
            HirNode::Cast { operand, .. } => {
                let target = self.out.target_type(id)?;
                if matches!(
                    self.out.ty(self.out.unqualified(target)),
                    ResolvedType::Pointer(_)
                ) {
                    if self.eval_const_int_guarded(*operand, visited) == Some(0)
                        || matches!(
                            self.cx.node(self.unwrap_generic_expr(*operand)),
                            HirNode::Nullptr
                        )
                    {
                        Some(StaticBase::Null)
                    } else if self.is_const_ptr_like_expr(*operand) {
                        self.static_base_of(*operand, visited)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                if let Some(c) = self.eval_const_bool_guarded(*cond, visited, true) {
                    self.static_base_of(if c { *then_expr } else { *else_expr }, visited)
                } else {
                    let tb = self.static_base_of(*then_expr, visited);
                    let eb = self.static_base_of(*else_expr, visited);
                    (tb.is_some() && tb == eb).then_some(tb).flatten()
                }
            }
            HirNode::CompoundLiteral { init, .. } if self.func.is_none() => {
                let rty = self.out.node_type(id)?;
                match self.out.ty(self.out.unqualified(rty)) {
                    ResolvedType::Array { .. } => Some(StaticBase::CompoundLit(id)),
                    ResolvedType::Pointer(_) => match Self::unwrap_scalar_init(init) {
                        ScalarInit::Empty => Some(StaticBase::Null),
                        ScalarInit::Expr(expr) => self.static_base_of(expr, visited),
                        ScalarInit::NonScalar => None,
                    },
                    _ => None,
                }
            }
            _ => (self.eval_const_int_guarded(id, visited) == Some(0)).then_some(StaticBase::Null),
        })();
        if visited.leave(key, cutoffs_before) {
            visited.static_base_memo.insert(id, res);
        }
        res
    }

    fn static_lvalue_base_of(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
    ) -> Option<StaticBase> {
        let id = self.unwrap_generic_expr(id);
        if let Some(&cached) = visited.static_lvalue_base_memo.get(&id) {
            return cached;
        }
        let key = (id, ConstEvalKind::StaticLvalueBase);
        let cutoffs_before = visited.enter(key)?;
        let res = (|| match self.cx.node(id) {
            HirNode::Name(_) => {
                let sym_id = self.out.resolution(id)?;
                match self.out.symbols.index(sym_id).kind {
                    HirSymbolKind::GlobalVar { flags, .. }
                        if !flags.is_thread_local()
                            && !self
                                .global_var_states
                                .get(&sym_id)
                                .is_some_and(|s| s.is_thread_local) =>
                    {
                        Some(StaticBase::Symbol(sym_id))
                    }
                    HirSymbolKind::Function { .. } => Some(StaticBase::Symbol(sym_id)),
                    HirSymbolKind::LocalVar { flags, .. }
                        if flags.storage == Some(StorageClass::Static)
                            && !flags.is_thread_local() =>
                    {
                        Some(StaticBase::Symbol(sym_id))
                    }
                    _ => None,
                }
            }
            HirNode::StringLiteral(_) => Some(StaticBase::StringLit(id)),
            HirNode::CompoundLiteral { .. } if self.func.is_none() => {
                Some(StaticBase::CompoundLit(id))
            }
            HirNode::Member {
                base, arrow: false, ..
            } => self
                .static_lvalue_base_of(*base, visited)
                .filter(|&b| b != StaticBase::Null),
            HirNode::Member {
                base, arrow: true, ..
            } => self
                .static_base_of(*base, visited)
                .filter(|&b| b != StaticBase::Null),
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand: base,
            } => self.static_base_of(*base, visited),
            HirNode::Index { base, index } => {
                let base_is_int = self
                    .out
                    .node_type(*base)
                    .is_some_and(|t| self.out.is_integer(t));
                let ptr_side = if base_is_int { *index } else { *base };
                self.static_base_of(ptr_side, visited)
                    .or_else(|| self.static_lvalue_base_of(ptr_side, visited))
                    .filter(|&b| b != StaticBase::Null)
            }
            _ => None,
        })();
        if visited.leave(key, cutoffs_before) {
            visited.static_lvalue_base_memo.insert(id, res);
        }
        res
    }

    fn unwrap_scalar_init(mut init: &HirInit) -> ScalarInit {
        loop {
            match init {
                HirInit::Expr(e) => return ScalarInit::Expr(*e),
                HirInit::List(entries) => match entries.as_slice() {
                    [] => return ScalarInit::Empty,
                    [only] if only.designators.is_empty() => init = &only.value,
                    _ => return ScalarInit::NonScalar,
                },
            }
        }
    }

    fn is_const_init(&self, init: &HirInit) -> bool {
        self.is_const_init_mode(init, &mut ConstEvalCtx::default(), true)
    }

    fn is_const_init_mode(
        &self,
        init: &HirInit,
        visited: &mut ConstEvalCtx,
        evaluated: bool,
    ) -> bool {
        let mut stack = vec![init];
        while let Some(cur) = stack.pop() {
            match cur {
                HirInit::Expr(expr) => {
                    if !self.is_const_expr_mode(*expr, visited, evaluated) {
                        return false;
                    }
                }
                HirInit::List(entries) => {
                    for entry in entries {
                        stack.push(&entry.value);
                    }
                }
            }
        }
        true
    }

    fn is_const_bool_operand_ok(
        &self,
        operand: HirNodeId,
        visited: &mut ConstEvalCtx,
        evaluated: bool,
        allow_addr: bool,
    ) -> bool {
        let is_ptr = self.is_const_ptr_like_expr(operand);
        let is_addr = self.addr_carry_guarded(operand, visited).may_carry_addr();
        if is_addr && !is_ptr {
            return false;
        }
        if !self.is_const_expr_mode_inner(operand, visited, evaluated, allow_addr) {
            return false;
        }
        if evaluated && (is_ptr || is_addr) {
            return self
                .eval_const_bool_guarded(operand, visited, allow_addr)
                .is_some();
        }
        true
    }

    fn is_const_expr_mode(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
        evaluated: bool,
    ) -> bool {
        self.is_const_expr_mode_inner(id, visited, evaluated, true)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "classifies every HIR constant-expression form cleanly in one dispatch"
    )]
    fn is_const_expr_mode_inner(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
        evaluated: bool,
        allow_addr: bool,
    ) -> bool {
        let memo_key = (id, false, evaluated, allow_addr);
        if let Some(&cached) = visited.const_expr_memo.get(&memo_key) {
            return cached;
        }
        let key = (
            id,
            ConstEvalKind::ConstExpr {
                is_addr: false,
                evaluated,
                allow_addr,
            },
        );
        let Some(cutoffs_before) = visited.enter(key) else {
            return false;
        };
        let res = (|| {
            if evaluated && self.eval_const_int_guarded(id, visited).is_some() {
                return true;
            }
            match self.cx.node(id) {
                HirNode::IntLiteral(_)
                | HirNode::CharLiteral { .. }
                | HirNode::BoolLiteral(_)
                | HirNode::FloatLiteral(_) => true,
                HirNode::StringLiteral(_) | HirNode::Nullptr => allow_addr,
                HirNode::AlignofExpr(operand) => {
                    !self.out.is_bit_field_designator(self.cx, *operand)
                        && self.out.node_type(*operand).is_some_and(|ty| {
                            let shape = self.expr_rank_shape_opt(*operand);
                            self.is_complete_object_type_with_shape(ty, shape)
                        })
                }
                HirNode::AlignofType(hir_ty) => self.out.target_type(id).is_some_and(|ty| {
                    let shape = self.node_target_rank_shape_opt(id, *hir_ty);
                    self.is_complete_object_type_with_shape(ty, shape)
                }),
                HirNode::SizeofExpr(operand) => {
                    !self.out.is_bit_field_designator(self.cx, *operand)
                        && self.out.node_type(*operand).is_some_and(|ty| {
                            let shape = self.expr_rank_shape_opt(*operand);
                            !shape.is_some_and(|s| self.rank_shape_is_vla(s))
                                && self.is_complete_object_type_with_shape(ty, shape)
                        })
                }
                HirNode::SizeofType(hir_ty) => self.out.target_type(id).is_some_and(|ty| {
                    let shape = self.node_target_rank_shape_opt(id, *hir_ty);
                    !shape.is_some_and(|s| self.rank_shape_is_vla(s))
                        && self.is_complete_object_type_with_shape(ty, shape)
                }),
                HirNode::Name(_) => {
                    self.out.resolution(id).is_some_and(|sym_id| {
                        if self.initializing_constexpr == Some(sym_id) {
                            return false;
                        }
                        let sym = self.out.symbols.index(sym_id);
                        let is_array = matches!(
                            self.out.ty(self.out.unqualified(sym.ty)),
                            ResolvedType::Array { .. }
                        );
                        let arith_ok = allow_addr || self.out.is_arithmetic(sym.ty);
                        match sym.kind {
                            HirSymbolKind::EnumConst { .. } => true,
                            HirSymbolKind::Function { .. } => allow_addr,
                            HirSymbolKind::GlobalVar { flags, .. } => {
                                let is_tls = flags.is_thread_local()
                                    || self
                                        .global_var_states
                                        .get(&sym_id)
                                        .is_some_and(|s| s.is_thread_local);
                                flags.is_constexpr() && !is_tls && !is_array && arith_ok
                            }
                            HirSymbolKind::LocalVar { flags, .. } => {
                                flags.is_constexpr()
                                    && !flags.is_thread_local()
                                    && !is_array
                                    && arith_ok
                            }
                            _ => false,
                        }
                    }) || (allow_addr && self.is_static_array_decay_mode(id, visited, evaluated))
                }
                HirNode::Member { .. } | HirNode::Index { .. } => {
                    allow_addr && self.is_static_array_decay_mode(id, visited, evaluated)
                }
                HirNode::Unary { op, operand } => match op {
                    UnaryOp::Plus | UnaryOp::Neg | UnaryOp::BitNot => {
                        if evaluated
                            && (self.eval_const_int_guarded(*operand, visited).is_some()
                                || (*op == UnaryOp::Neg
                                    && self
                                        .eval_const_arith_int_guarded(*operand, visited)
                                        .is_some_and(|v| {
                                            self.eval_const_unary_neg(id, v).is_none()
                                        })))
                        {
                            false
                        } else {
                            !self.addr_carry_guarded(*operand, visited).may_carry_addr()
                                && self
                                    .is_const_expr_mode_inner(*operand, visited, evaluated, false)
                        }
                    }
                    UnaryOp::Not => {
                        if evaluated && self.eval_const_int_guarded(*operand, visited).is_some() {
                            false
                        } else {
                            self.is_const_bool_operand_ok(*operand, visited, evaluated, allow_addr)
                        }
                    }
                    UnaryOp::AddressOf => {
                        allow_addr && self.is_static_address_expr_mode(*operand, visited, evaluated)
                    }
                    UnaryOp::Deref => {
                        allow_addr
                            && self.is_static_array_or_func_decay_mode(id, visited, evaluated)
                    }
                    _ => false,
                },
                HirNode::Binary { op, lhs, rhs } => {
                    if matches!(op, BinaryOp::LogicalAnd | BinaryOp::LogicalOr) {
                        if evaluated
                            && let Some(lhs_truthy) = self
                                .eval_const_int_guarded(*lhs, visited)
                                .map(|a| a != 0)
                                .or_else(|| self.eval_const_bool_guarded(*lhs, visited, allow_addr))
                        {
                            let short_circuit = (*op == BinaryOp::LogicalAnd && !lhs_truthy)
                                || (*op == BinaryOp::LogicalOr && lhs_truthy);
                            self.is_const_bool_operand_ok(*lhs, visited, true, allow_addr)
                                && self.is_const_bool_operand_ok(
                                    *rhs,
                                    visited,
                                    !short_circuit,
                                    allow_addr,
                                )
                        } else {
                            self.is_const_bool_operand_ok(*lhs, visited, evaluated, allow_addr)
                                && self
                                    .is_const_bool_operand_ok(*rhs, visited, evaluated, allow_addr)
                        }
                    } else {
                        let is_float = self.out.node_type(id).is_some_and(|t| self.out.is_float(t))
                            || self
                                .out
                                .node_type(*lhs)
                                .is_some_and(|t| self.out.is_float(t))
                            || self
                                .out
                                .node_type(*rhs)
                                .is_some_and(|t| self.out.is_float(t));
                        let lhs_ptr = self.is_const_ptr_like_expr(*lhs);
                        let rhs_ptr = self.is_const_ptr_like_expr(*rhs);
                        let lhs_carry = self.addr_carry_guarded(*lhs, visited);
                        let rhs_carry = self.addr_carry_guarded(*rhs, visited);
                        let lhs_addr = lhs_carry.may_carry_addr();
                        let rhs_addr = rhs_carry.may_carry_addr();
                        if is_float {
                            let ce_float_ok = !evaluated
                                || self.initializing_constexpr.is_none()
                                || match op {
                                    BinaryOp::Eq
                                    | BinaryOp::Ne
                                    | BinaryOp::Lt
                                    | BinaryOp::Le
                                    | BinaryOp::Gt
                                    | BinaryOp::Ge => self
                                        .eval_const_float_cmp(*op, *lhs, *rhs, visited)
                                        .is_some(),
                                    _ => self.eval_const_float_guarded(id, visited).is_some(),
                                };
                            ce_float_ok
                                && !lhs_addr
                                && !rhs_addr
                                && !lhs_ptr
                                && !rhs_ptr
                                && self.is_const_expr_mode_inner(*lhs, visited, evaluated, false)
                                && self.is_const_expr_mode_inner(*rhs, visited, evaluated, false)
                        } else if lhs_addr || rhs_addr || lhs_ptr || rhs_ptr {
                            if allow_addr {
                                match op {
                                    BinaryOp::Add => {
                                        let lhs_cand = lhs_addr || (!evaluated && lhs_ptr);
                                        let rhs_cand = rhs_addr || (!evaluated && rhs_ptr);
                                        let (addr_side, addr_carry, int_side) =
                                            if lhs_cand && !rhs_cand && !rhs_ptr {
                                                (*lhs, lhs_carry, *rhs)
                                            } else if rhs_cand && !lhs_cand && !lhs_ptr {
                                                (*rhs, rhs_carry, *lhs)
                                            } else {
                                                return false;
                                            };
                                        let base_ok =
                                            !evaluated || addr_carry.must_carry_object_addr();
                                        base_ok
                                            && self.is_const_expr_mode_inner(
                                                addr_side, visited, evaluated, true,
                                            )
                                            && self.is_const_expr_mode_inner(
                                                int_side, visited, evaluated, false,
                                            )
                                    }
                                    BinaryOp::Sub => {
                                        let lhs_cand = lhs_addr || (!evaluated && lhs_ptr);
                                        let rhs_cand = rhs_addr || (!evaluated && rhs_ptr);
                                        let base_ok =
                                            !evaluated || lhs_carry.must_carry_object_addr();
                                        lhs_cand
                                            && !rhs_cand
                                            && !rhs_ptr
                                            && base_ok
                                            && self.is_const_expr_mode_inner(
                                                *lhs, visited, evaluated, true,
                                            )
                                            && self.is_const_expr_mode_inner(
                                                *rhs, visited, evaluated, false,
                                            )
                                    }
                                    BinaryOp::Eq | BinaryOp::Ne if lhs_ptr || rhs_ptr => {
                                        let operands_ok = self.is_const_expr_mode_inner(
                                            *lhs, visited, evaluated, true,
                                        ) && self.is_const_expr_mode_inner(
                                            *rhs, visited, evaluated, true,
                                        );
                                        if !operands_ok {
                                            false
                                        } else if !evaluated {
                                            true
                                        } else {
                                            let la = self.static_base_of(*lhs, visited);
                                            let rb = self.static_base_of(*rhs, visited);
                                            match (la, rb) {
                                                (
                                                    Some(StaticBase::Null),
                                                    Some(StaticBase::Null),
                                                ) => true,
                                                (Some(StaticBase::Null), Some(_)) => {
                                                    self.eval_const_bool_guarded(
                                                        *rhs, visited, true,
                                                    ) == Some(true)
                                                }
                                                (Some(_), Some(StaticBase::Null)) => {
                                                    self.eval_const_bool_guarded(
                                                        *lhs, visited, true,
                                                    ) == Some(true)
                                                }
                                                (Some(a), Some(b)) => {
                                                    a == b
                                                        && self
                                                            .eval_const_static_addr_guarded(
                                                                *lhs, visited,
                                                            )
                                                            .is_some_and(|addr| {
                                                                addr.is_known_nonnull(self.layout)
                                                            })
                                                        && self
                                                            .eval_const_static_addr_guarded(
                                                                *rhs, visited,
                                                            )
                                                            .is_some_and(|addr| {
                                                                addr.is_known_nonnull(self.layout)
                                                            })
                                                }
                                                _ => false,
                                            }
                                        }
                                    }
                                    BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge
                                        if lhs_ptr && rhs_ptr =>
                                    {
                                        let operands_ok = self.is_const_expr_mode_inner(
                                            *lhs, visited, evaluated, true,
                                        ) && self.is_const_expr_mode_inner(
                                            *rhs, visited, evaluated, true,
                                        );
                                        if !operands_ok {
                                            false
                                        } else if !evaluated {
                                            true
                                        } else {
                                            let la = self.static_base_of(*lhs, visited);
                                            let rb = self.static_base_of(*rhs, visited);
                                            la.is_some_and(|b| b != StaticBase::Null)
                                                && la == rb
                                                && self
                                                    .eval_const_static_addr_guarded(*lhs, visited)
                                                    .is_some_and(|addr| {
                                                        addr.is_known_nonnull(self.layout)
                                                    })
                                                && self
                                                    .eval_const_static_addr_guarded(*rhs, visited)
                                                    .is_some_and(|addr| {
                                                        addr.is_known_nonnull(self.layout)
                                                    })
                                        }
                                    }
                                    _ => false,
                                }
                            } else {
                                false
                            }
                        } else if evaluated {
                            let lhs_val = self.eval_const_arith_int_guarded(*lhs, visited);
                            let rhs_val = self.eval_const_arith_int_guarded(*rhs, visited);
                            let invalid_eval = if let (Some(a), Some(b)) = (lhs_val, rhs_val) {
                                self.eval_const_int_binop_values(id, *op, *lhs, *rhs, a, b)
                                    .is_none()
                            } else if matches!(op, BinaryOp::Div | BinaryOp::Rem)
                                && rhs_val == Some(0)
                            {
                                true
                            } else if matches!(op, BinaryOp::Shl | BinaryOp::Shr) {
                                let (unsigned, op_bits) =
                                    match self.const_binary_operand_type(*op, *lhs, *rhs) {
                                        Some(ResolvedType::Int { signed, width }) => {
                                            (!*signed, width.bits())
                                        }
                                        Some(ResolvedType::Enum(eid)) => {
                                            let (es, ew) = self.out.enum_underlying(*eid);
                                            (!es, ew.bits())
                                        }
                                        Some(ResolvedType::Bool) => (true, 1),
                                        _ => (false, self.builtins.int_width.bits()),
                                    };
                                let bad_shift = rhs_val.is_some_and(|b| {
                                    u32::try_from(b).ok().is_none_or(|s| s >= op_bits)
                                });
                                let bad_neg_lhs = *op == BinaryOp::Shl
                                    && !unsigned
                                    && lhs_val.is_some_and(|a| a < 0);
                                bad_shift || bad_neg_lhs
                            } else {
                                false
                            };
                            if invalid_eval {
                                false
                            } else {
                                self.is_const_expr_mode_inner(*lhs, visited, true, false)
                                    && self.is_const_expr_mode_inner(*rhs, visited, true, false)
                            }
                        } else {
                            self.is_const_expr_mode_inner(*lhs, visited, false, false)
                                && self.is_const_expr_mode_inner(*rhs, visited, false, false)
                        }
                    }
                }
                HirNode::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } => {
                    if evaluated
                        && let Some(c) = self
                            .eval_const_int_guarded(*cond, visited)
                            .map(|v| v != 0)
                            .or_else(|| self.eval_const_bool_guarded(*cond, visited, allow_addr))
                    {
                        let (taken, untaken) = if c {
                            (*then_expr, *else_expr)
                        } else {
                            (*else_expr, *then_expr)
                        };
                        self.is_const_bool_operand_ok(*cond, visited, true, allow_addr)
                            && self.is_const_expr_mode_inner(taken, visited, true, allow_addr)
                            && self.is_const_expr_mode_inner(untaken, visited, false, true)
                    } else {
                        self.is_const_bool_operand_ok(*cond, visited, evaluated, allow_addr)
                            && self.is_const_expr_mode_inner(
                                *then_expr, visited, evaluated, allow_addr,
                            )
                            && self.is_const_expr_mode_inner(
                                *else_expr, visited, evaluated, allow_addr,
                            )
                    }
                }
                HirNode::Cast { operand, .. } => {
                    let Some(target) = self.out.target_type(id) else {
                        return false;
                    };
                    match *self.out.ty(self.out.unqualified(target)) {
                        ResolvedType::Bool => {
                            self.is_const_bool_operand_ok(*operand, visited, evaluated, allow_addr)
                        }
                        ResolvedType::Float { .. } => {
                            !self.addr_carry_guarded(*operand, visited).may_carry_addr()
                                && (!evaluated
                                    || self.initializing_constexpr.is_none()
                                    || self.eval_const_float_guarded(id, visited).is_some())
                                && self
                                    .is_const_expr_mode_inner(*operand, visited, evaluated, false)
                        }
                        ResolvedType::Pointer(_) => {
                            if !allow_addr {
                                false
                            } else if self.addr_carry_guarded(*operand, visited).must_carry_addr() {
                                self.is_const_expr_mode_inner(*operand, visited, evaluated, true)
                            } else if evaluated {
                                self.eval_const_int_guarded(*operand, visited) == Some(0)
                                    || matches!(
                                        self.cx.node(self.unwrap_generic_expr(*operand)),
                                        HirNode::Nullptr
                                    )
                                    || (self.static_base_of(*operand, visited)
                                        == Some(StaticBase::Null)
                                        && self.is_const_expr_mode_inner(
                                            *operand, visited, true, true,
                                        ))
                            } else {
                                self.is_const_expr_mode_inner(*operand, visited, false, true)
                            }
                        }
                        ResolvedType::Int { width, .. } => {
                            if self.is_nullptr_expr_guarded(*operand, visited) {
                                false
                            } else if self.addr_carry_guarded(*operand, visited).may_carry_addr() {
                                let ptr_bits = self.builtins.size_width.bits();
                                allow_addr
                                    && width.bits() >= ptr_bits
                                    && self.is_const_expr_mode_inner(
                                        *operand, visited, evaluated, true,
                                    )
                            } else if allow_addr
                                && self.layout.is_some()
                                && self.is_const_int_via_ptr_cast_guarded(*operand, visited)
                            {
                                true
                            } else if self.is_const_ptr_like_expr(*operand) {
                                allow_addr
                                    && self.is_const_int_via_ptr_cast_guarded(*operand, visited)
                                    && self.static_base_of(*operand, visited)
                                        == Some(StaticBase::Null)
                                    && self.is_const_expr_mode_inner(
                                        *operand, visited, evaluated, true,
                                    )
                            } else if evaluated
                                && let Some(fv) =
                                    self.eval_const_float_mode(*operand, visited, false)
                                && cast_const_float_to_int(
                                    fv,
                                    self.out.ty(self.out.unqualified(target)),
                                    &self.out,
                                )
                                .is_none()
                            {
                                false
                            } else {
                                self.is_const_expr_mode_inner(
                                    *operand, visited, evaluated, allow_addr,
                                )
                            }
                        }
                        ResolvedType::Enum(_) => {
                            if self.is_nullptr_expr_guarded(*operand, visited)
                                || self.addr_carry_guarded(*operand, visited).may_carry_addr()
                            {
                                false
                            } else if self.is_const_ptr_like_expr(*operand) {
                                allow_addr
                                    && self.is_const_int_via_ptr_cast_guarded(*operand, visited)
                                    && (self.layout.is_some()
                                        || (self.static_base_of(*operand, visited)
                                            == Some(StaticBase::Null)
                                            && self.is_const_expr_mode_inner(
                                                *operand, visited, evaluated, true,
                                            )))
                            } else if evaluated
                                && let Some(fv) =
                                    self.eval_const_float_mode(*operand, visited, false)
                                && cast_const_float_to_int(
                                    fv,
                                    self.out.ty(self.out.unqualified(target)),
                                    &self.out,
                                )
                                .is_none()
                            {
                                false
                            } else {
                                self.is_const_expr_mode_inner(
                                    *operand, visited, evaluated, allow_addr,
                                )
                            }
                        }
                        _ => false,
                    }
                }
                HirNode::GenericSelection { associations, .. } => self
                    .out
                    .generic_selection(id)
                    .and_then(|idx| associations.get(idx))
                    .is_some_and(|assoc| {
                        self.is_const_expr_mode_inner(assoc.expr, visited, evaluated, allow_addr)
                    }),
                HirNode::CompoundLiteral { init, .. } if self.func.is_none() => {
                    if !allow_addr && self.is_const_ptr_like_expr(id) {
                        false
                    } else if let Some(cl_ty) = self.out.node_type(id) {
                        self.is_const_init_for_type_mode(init, cl_ty, visited, evaluated)
                    } else {
                        self.is_const_init_mode(init, visited, evaluated)
                    }
                }
                _ => false,
            }
        })();
        if visited.leave(key, cutoffs_before) {
            visited.const_expr_memo.insert(memo_key, res);
        }
        res
    }

    fn is_static_array_decay_mode(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
        evaluated: bool,
    ) -> bool {
        self.out.node_type(id).is_some_and(|ty| {
            matches!(
                self.out.ty(self.out.unqualified(ty)),
                ResolvedType::Array { .. }
            )
        }) && self.is_static_address_expr_mode(id, visited, evaluated)
    }

    fn is_static_array_or_func_decay_mode(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
        evaluated: bool,
    ) -> bool {
        if evaluated
            && let HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } = self.cx.node(id)
            && !self
                .static_base_of(*operand, visited)
                .is_some_and(|b| b != StaticBase::Null)
        {
            return false;
        }
        self.out.node_type(id).is_some_and(|ty| {
            matches!(
                self.out.ty(self.out.unqualified(ty)),
                ResolvedType::Array { .. } | ResolvedType::Function { .. }
            )
        }) && self.is_static_address_expr_mode(id, visited, evaluated)
    }

    fn is_static_address_expr_mode(
        &self,
        id: HirNodeId,
        visited: &mut ConstEvalCtx,
        evaluated: bool,
    ) -> bool {
        let memo_key = (id, true, evaluated, true);
        if let Some(&cached) = visited.const_expr_memo.get(&memo_key) {
            return cached;
        }
        let key = (
            id,
            ConstEvalKind::ConstExpr {
                is_addr: true,
                evaluated,
                allow_addr: true,
            },
        );
        let Some(cutoffs_before) = visited.enter(key) else {
            return false;
        };
        let res = match self.cx.node(id) {
            HirNode::Name(_) => self.out.resolution(id).is_some_and(|sym_id| {
                match self.out.symbols.index(sym_id).kind {
                    HirSymbolKind::GlobalVar { flags, .. } => {
                        !flags.is_thread_local()
                            && !self
                                .global_var_states
                                .get(&sym_id)
                                .is_some_and(|s| s.is_thread_local)
                    }
                    HirSymbolKind::Function { .. } => true,
                    HirSymbolKind::LocalVar { flags, .. } => {
                        flags.storage == Some(StorageClass::Static) && !flags.is_thread_local()
                    }
                    _ => false,
                }
            }),
            HirNode::Member {
                base, arrow: false, ..
            } => {
                self.is_static_address_expr_mode(*base, visited, evaluated)
                    && (!evaluated
                        || self.static_lvalue_base_of(*base, visited).is_some_and(|b| {
                            self.addr_carry_kind_for_base(b).must_carry_object_addr()
                        }))
            }
            HirNode::Member {
                base, arrow: true, ..
            } => {
                self.is_const_expr_mode(*base, visited, evaluated)
                    && (!evaluated
                        || self.static_base_of(*base, visited).is_some_and(|b| {
                            self.addr_carry_kind_for_base(b).must_carry_object_addr()
                        }))
            }
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } => self.is_const_expr_mode(*operand, visited, evaluated),
            HirNode::Index { base, index } => {
                let base_is_int = self
                    .out
                    .node_type(*base)
                    .is_some_and(|t| self.out.is_integer(t));
                let (ptr_side, idx_side) = if base_is_int {
                    (*index, *base)
                } else {
                    (*base, *index)
                };
                let base_ok = !evaluated
                    || self
                        .static_base_of(ptr_side, visited)
                        .or_else(|| self.static_lvalue_base_of(ptr_side, visited))
                        .is_some_and(|b| self.addr_carry_kind_for_base(b).must_carry_object_addr());
                base_ok
                    && self.is_const_expr_mode_inner(ptr_side, visited, evaluated, true)
                    && self.is_const_expr_mode_inner(idx_side, visited, evaluated, false)
            }
            HirNode::GenericSelection { associations, .. } => self
                .out
                .generic_selection(id)
                .and_then(|idx| associations.get(idx))
                .is_some_and(|assoc| {
                    self.is_static_address_expr_mode(assoc.expr, visited, evaluated)
                }),
            HirNode::CompoundLiteral { init, .. } if self.func.is_none() => {
                if let Some(cl_ty) = self.out.node_type(id) {
                    self.is_const_init_for_type_mode(init, cl_ty, visited, evaluated)
                } else {
                    self.is_const_init_mode(init, visited, evaluated)
                }
            }
            HirNode::StringLiteral(_) => true,
            _ => false,
        };
        if visited.leave(key, cutoffs_before) {
            visited.const_expr_memo.insert(memo_key, res);
        }
        res
    }

    fn find_record_field_path(
        &self,
        rec_id: RecordDefId,
        field_name: Symbol,
        visited: &mut HashSet<RecordDefId>,
    ) -> Option<Vec<(RecordDefId, usize)>> {
        self.find_record_field_path_depth(rec_id, field_name, visited, 0)
    }

    fn find_record_field_path_depth(
        &self,
        rec_id: RecordDefId,
        field_name: Symbol,
        visited: &mut HashSet<RecordDefId>,
        depth: usize,
    ) -> Option<Vec<(RecordDefId, usize)>> {
        if depth >= MAX_SEMA_DEPTH || !visited.insert(rec_id) {
            return None;
        }
        let fields = &self.out.records.index(rec_id).fields;
        for (idx, field) in fields.iter().enumerate() {
            if field.name == Some(field_name) {
                return Some(vec![(rec_id, idx)]);
            }
        }
        for (idx, field) in fields.iter().enumerate() {
            if field.name.is_none()
                && field.bit_width.is_none()
                && let ResolvedType::Record(sub_rec) = *self.out.ty(self.out.unqualified(field.ty))
                && let Some(mut sub_path) =
                    self.find_record_field_path_depth(sub_rec, field_name, visited, depth + 1)
            {
                let mut full = Vec::with_capacity(sub_path.len() + 1);
                full.push((rec_id, idx));
                full.append(&mut sub_path);
                return Some(full);
            }
        }
        None
    }

    fn find_record_field(
        &self,
        rec_id: RecordDefId,
        field_name: Symbol,
    ) -> Option<(usize, ResolvedTypeId)> {
        let path = self.find_record_field_path(rec_id, field_name, &mut HashSet::default())?;
        let (leaf_rec, leaf_idx) = *path.last()?;
        let leaf_ty = self.out.records.index(leaf_rec).fields.index(leaf_idx).ty;
        Some((path.index(0).1, leaf_ty))
    }

    fn resolve_one_designator(
        &mut self,
        designator: Designator,
        cur_ty: ResolvedTypeId,
        entry_span: Span,
    ) -> crate::Result<(ResolvedTypeId, Option<u64>)> {
        let unqual = self.out.unqualified(cur_ty);
        match designator {
            Designator::Index(idx_expr) => {
                let _ = self.resolve_expr(idx_expr)?;
                let idx_val = self.eval_const_int(idx_expr);
                let idx_span = self.cx.span(idx_expr);
                match *self.out.ty(unqual) {
                    ResolvedType::Array { element, length } => match idx_val {
                        Some(val) if val < 0 => {
                            self.error(idx_span, "array designator index cannot be negative");
                            Ok((self.builtins.error, None))
                        }
                        Some(val) => {
                            if let Some(len) = length {
                                if val >= i128::from(len) {
                                    self.error(
                                        idx_span,
                                        format!(
                                            "array designator index {val} exceeds array bounds of {len}"
                                        ),
                                    );
                                    Ok((self.builtins.error, None))
                                } else {
                                    Ok((element, u64::try_from(val).ok()))
                                }
                            } else if val >= i128::from(u64::MAX) {
                                self.error(
                                    idx_span,
                                    format!("array designator index {val} overflows array size"),
                                );
                                Ok((self.builtins.error, None))
                            } else {
                                Ok((element, u64::try_from(val).ok()))
                            }
                        }
                        None => {
                            self.error(
                                idx_span,
                                "array designator index is not an integer constant expression (or requires a target layout)",
                            );
                            Ok((self.builtins.error, None))
                        }
                    },
                    ResolvedType::Error => Ok((self.builtins.error, None)),
                    _ => {
                        self.error(
                            idx_span,
                            "array designator cannot initialize non-array type",
                        );
                        Ok((self.builtins.error, None))
                    }
                }
            }
            Designator::Field(field_sym) => match *self.out.ty(unqual) {
                ResolvedType::Record(rec_id) => {
                    if !self.out.records.index(rec_id).complete {
                        self.error(
                            entry_span,
                            "cannot designate field in incomplete record type",
                        );
                        Ok((self.builtins.error, None))
                    } else if let Some((fidx, fty)) = self.find_record_field(rec_id, field_sym) {
                        Ok((fty, u64::try_from(fidx).ok()))
                    } else {
                        self.error(
                            entry_span,
                            format!(
                                "field `{}` does not exist in record",
                                self.symbol_name(field_sym)
                            ),
                        );
                        Ok((self.builtins.error, None))
                    }
                }
                ResolvedType::Error => Ok((self.builtins.error, None)),
                _ => {
                    self.error(
                        entry_span,
                        "field designator cannot initialize non-record type",
                    );
                    Ok((self.builtins.error, None))
                }
            },
        }
    }

    fn resolve_designators(
        &mut self,
        designators: &[Designator],
        root_ty: ResolvedTypeId,
        entry_span: Span,
    ) -> crate::Result<ResolvedTypeId> {
        let mut cur_ty = root_ty;
        for &designator in designators {
            let (next_ty, _) = self.resolve_one_designator(designator, cur_ty, entry_span)?;
            cur_ty = next_ty;
        }
        Ok(cur_ty)
    }

    fn is_char_array_string_init(&self, expr: HirNodeId, target_ty: ResolvedTypeId) -> bool {
        let expr = self.unwrap_generic_expr(expr);
        if !matches!(self.cx.node(expr), HirNode::StringLiteral(_)) {
            return false;
        }
        matches!(
            *self.out.ty(self.out.unqualified(target_ty)),
            ResolvedType::Array { element, .. } if self.string_matches_array_elem(expr, element)
        )
    }

    fn char_array_string_exceeds_len(&self, expr: HirNodeId, target_ty: ResolvedTypeId) -> bool {
        let expr = self.unwrap_generic_expr(expr);
        let HirNode::StringLiteral(sym) = self.cx.node(expr) else {
            return false;
        };
        let ResolvedType::Array {
            element,
            length: Some(len),
        } = *self.out.ty(self.out.unqualified(target_ty))
        else {
            return false;
        };
        if !self.string_matches_array_elem(expr, element) {
            return false;
        }
        let non_nul_units = self.string_literal_len(expr, *sym).saturating_sub(1);
        u64::try_from(non_nul_units).ok().is_none_or(|n| n > len)
    }

    fn check_char_array_string_init(
        &mut self,
        expr: HirNodeId,
        target_ty: ResolvedTypeId,
        span: Span,
    ) {
        if self.char_array_string_exceeds_len(expr, target_ty) {
            if self.in_constexpr_init {
                self.error(span, "initializer-string for array of chars is too long");
            } else {
                self.warning(span, "initializer-string for array of chars is too long");
            }
        }
    }

    fn unwrap_generic_expr(&self, mut id: HirNodeId) -> HirNodeId {
        let mut visited: HashSet<HirNodeId> = HashSet::default();
        while visited.insert(id) {
            let HirNode::GenericSelection { associations, .. } = self.cx.node(id) else {
                break;
            };
            let Some(idx) = self.out.generic_selection(id) else {
                break;
            };
            let Some(assoc) = associations.get(idx) else {
                break;
            };
            id = assoc.expr;
        }
        id
    }

    fn is_nullptr_expr(&self, id: HirNodeId) -> bool {
        self.is_nullptr_expr_guarded(id, &mut ConstEvalCtx::default())
    }

    fn is_nullptr_expr_guarded(&self, id: HirNodeId, visited: &mut ConstEvalCtx) -> bool {
        let id = self.unwrap_generic_expr(id);
        if let Some(&cached) = visited.nullptr_memo.get(&id) {
            return cached;
        }
        let key = (id, ConstEvalKind::Nullptr);
        let Some(cutoffs_before) = visited.enter(key) else {
            return false;
        };
        let res = match self.cx.node(id) {
            HirNode::Nullptr => true,
            HirNode::Comma { rhs, .. } => self.is_nullptr_expr_guarded(*rhs, visited),
            HirNode::GenericSelection { associations, .. } => self
                .out
                .generic_selection(id)
                .and_then(|idx| associations.get(idx))
                .is_some_and(|assoc| self.is_nullptr_expr_guarded(assoc.expr, visited)),
            HirNode::Ternary {
                then_expr,
                else_expr,
                ..
            } => {
                let then_np = self.is_nullptr_expr_guarded(*then_expr, visited);
                let else_np = self.is_nullptr_expr_guarded(*else_expr, visited);
                (then_np && (else_np || self.is_integer_null_const_guarded(*else_expr, visited)))
                    || (else_np && self.is_integer_null_const_guarded(*then_expr, visited))
            }
            _ => false,
        };
        if visited.leave(key, cutoffs_before) {
            visited.nullptr_memo.insert(id, res);
        }
        res
    }

    fn string_literal_elem_spec(&self, id: HirNodeId) -> (ResolvedTypeId, bool, IntWidth, IntRank) {
        match self.cx.string_literal_encoding(id) {
            StringEncoding::Narrow => (
                self.builtins.plain_char_ty,
                self.cx.plain_char_signed(),
                IntWidth::W8,
                IntRank::PlainChar,
            ),
            StringEncoding::Utf8 => {
                if self.cx.utf8_string_unsigned() {
                    (self.builtins.u8_ty, false, IntWidth::W8, IntRank::Char)
                } else {
                    (
                        self.builtins.plain_char_ty,
                        self.cx.plain_char_signed(),
                        IntWidth::W8,
                        IntRank::PlainChar,
                    )
                }
            }
            StringEncoding::Utf16 => (self.builtins.u16_ty, false, IntWidth::W16, IntRank::Short),
            StringEncoding::Utf32 => (
                self.builtins.u32_ty,
                false,
                IntWidth::W32,
                self.builtins.char32_rank,
            ),
            StringEncoding::Wide => (
                self.builtins.wchar_ty,
                self.builtins.wchar_signed,
                self.builtins.wchar_width,
                self.builtins.wchar_rank,
            ),
        }
    }

    fn string_literal_len(&self, id: HirNodeId, sym: Symbol) -> usize {
        match self.cx.string_literal_encoding(id) {
            StringEncoding::Narrow | StringEncoding::Utf8 => {
                self.cx.resolve_string_literal_bytes(id, sym).len() + 1
            }
            StringEncoding::Wide | StringEncoding::Utf16 | StringEncoding::Utf32 => {
                self.cx
                    .resolve_string_literal_units_with_wchar_width(
                        id,
                        sym,
                        self.builtins.wchar_width,
                    )
                    .len()
                    + 1
            }
        }
    }

    fn string_matches_array_elem(&self, str_id: HirNodeId, element: ResolvedTypeId) -> bool {
        let (_, str_signed, str_width, _) = self.string_literal_elem_spec(str_id);
        let match_sign = !matches!(
            self.cx.string_literal_encoding(str_id),
            StringEncoding::Narrow | StringEncoding::Utf8
        );
        matches!(
            *self.out.ty(self.out.unqualified(element)),
            ResolvedType::Int { signed, width }
                if width == str_width && (!match_sign || signed == str_signed)
        )
    }

    fn field_is_initable(&self, field: &ResolvedField) -> bool {
        let mut visited = HashSet::default();
        self.field_is_initable_inner(field, &mut visited)
    }

    fn field_is_initable_inner(
        &self,
        field: &ResolvedField,
        visited: &mut HashSet<RecordDefId>,
    ) -> bool {
        if field.name.is_some() {
            return true;
        }
        if field.bit_width.is_some() {
            return false;
        }
        if let ResolvedType::Record(sub_id) = *self.out.ty(self.out.unqualified(field.ty)) {
            return self.record_has_initable_field_inner(sub_id, visited);
        }
        false
    }

    fn record_has_initable_field_inner(
        &self,
        rec_id: RecordDefId,
        visited: &mut HashSet<RecordDefId>,
    ) -> bool {
        let mut stack = vec![rec_id];
        while let Some(cur) = stack.pop() {
            let rec = self.out.records.index(cur);
            if !rec.complete || !visited.insert(cur) {
                continue;
            }
            for field in &rec.fields {
                if field.name.is_some() {
                    return true;
                }
                if field.bit_width.is_none()
                    && let ResolvedType::Record(sub_id) =
                        *self.out.ty(self.out.unqualified(field.ty))
                {
                    stack.push(sub_id);
                }
            }
        }
        false
    }

    fn can_brace_elide_into(&self, target_ty: ResolvedTypeId) -> bool {
        match *self.out.ty(self.out.unqualified(target_ty)) {
            ResolvedType::Array { length, .. } => length != Some(0),
            ResolvedType::Record(rec_id) => {
                let mut visited = HashSet::default();
                self.record_has_initable_field_inner(rec_id, &mut visited)
            }
            _ => false,
        }
    }

    fn is_flexible_array_field(&self, rec_id: RecordDefId, field_idx: usize) -> bool {
        let rec = self.out.records.index(rec_id);
        rec.has_flexible_array && field_idx + 1 == rec.fields.len()
    }

    fn resolve_entry_expr(
        &mut self,
        entry_idx: usize,
        expr: HirNodeId,
        pre_resolved: &mut Option<(usize, ResolvedTypeId)>,
    ) -> crate::Result<ResolvedTypeId> {
        if let Some((cached_pos, cached_ty)) = *pre_resolved
            && cached_pos == entry_idx
        {
            return Ok(cached_ty);
        }
        let ty = self.resolve_expr(expr)?;
        *pre_resolved = Some((entry_idx, ty));
        Ok(ty)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "forwards initializer list walking state with recursion depth guard"
    )]
    fn resolve_init_list_into(
        &mut self,
        entries: &[crate::node::InitEntry],
        pos: &mut usize,
        target_ty: ResolvedTypeId,
        span: Span,
        is_root: bool,
        lead: Option<&[Designator]>,
        pre_resolved: &mut Option<(usize, ResolvedTypeId)>,
        visited_records: &mut HashSet<RecordDefId>,
    ) -> crate::Result<()> {
        if !self.consume_sema_visit(span) {
            return Ok(());
        }
        if self.recursion_depth >= MAX_SEMA_DEPTH {
            self.report_depth_limit(span);
            return Ok(());
        }
        self.recursion_depth += 1;
        let res = self.resolve_init_list_into_inner(
            entries,
            pos,
            target_ty,
            span,
            is_root,
            lead,
            pre_resolved,
            visited_records,
        );
        self.recursion_depth -= 1;
        res
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "walks designated and brace-elided initializer entries against aggregate destination types"
    )]
    fn resolve_init_list_into_inner(
        &mut self,
        entries: &[crate::node::InitEntry],
        pos: &mut usize,
        target_ty: ResolvedTypeId,
        span: Span,
        is_root: bool,
        mut lead: Option<&[Designator]>,
        pre_resolved: &mut Option<(usize, ResolvedTypeId)>,
        visited_records: &mut HashSet<RecordDefId>,
    ) -> crate::Result<()> {
        let unqual = self.out.unqualified(target_ty);
        match *self.out.ty(unqual) {
            ResolvedType::Array { element, length } => {
                let mut cursor = 0_u64;
                let in_bounds = |c: u64| length.is_none_or(|len| c < len);
                while *pos < entries.len() {
                    let entry = entries.index(*pos);
                    let had_empty_lead = lead.is_some_and(<[Designator]>::is_empty);
                    let cur_desigs: &[Designator] = if let Some(rem) = lead.take() {
                        rem
                    } else {
                        if !is_root && !entry.designators.is_empty() {
                            break;
                        }
                        &entry.designators
                    };
                    if !cur_desigs.is_empty() {
                        let entry_span = init_value_span(self.cx, &entry.value, span);
                        let (sub_ty, first_slot) = self.resolve_one_designator(
                            *cur_desigs.index(0),
                            target_ty,
                            entry_span,
                        )?;
                        let rest = cur_desigs.index(1..);
                        if rest.is_empty() {
                            if let HirInit::Expr(e) = &entry.value {
                                let expr_ty = self.resolve_entry_expr(*pos, *e, pre_resolved)?;
                                let sub_unqual = self.out.unqualified(sub_ty);
                                if self.can_brace_elide_into(sub_ty)
                                    && !self.is_char_array_string_init(*e, sub_ty)
                                    && !(matches!(self.out.ty(sub_unqual), ResolvedType::Record(_))
                                        && self.out.unqualified(expr_ty) == sub_unqual)
                                {
                                    let before = *pos;
                                    self.resolve_init_list_into(
                                        entries,
                                        pos,
                                        sub_ty,
                                        span,
                                        false,
                                        Some(&[]),
                                        pre_resolved,
                                        visited_records,
                                    )?;
                                    if *pos == before {
                                        self.check_assignable(sub_ty, *e, expr_ty, entry_span)?;
                                        *pos += 1;
                                    }
                                } else {
                                    if self.is_char_array_string_init(*e, sub_ty) {
                                        self.check_char_array_string_init(*e, sub_ty, entry_span);
                                    } else {
                                        self.check_assignable(sub_ty, *e, expr_ty, entry_span)?;
                                    }
                                    *pos += 1;
                                }
                            } else {
                                *pos += 1;
                                self.resolve_init(&entry.value, sub_ty, entry_span)?;
                            }
                        } else if sub_ty == self.builtins.error {
                            *pos += 1;
                            let _ =
                                self.resolve_designators(rest, self.builtins.error, entry_span)?;
                            self.resolve_init(&entry.value, self.builtins.error, entry_span)?;
                        } else {
                            let before = *pos;
                            self.resolve_init_list_into(
                                entries,
                                pos,
                                sub_ty,
                                span,
                                false,
                                Some(rest),
                                pre_resolved,
                                visited_records,
                            )?;
                            if *pos == before {
                                *pos += 1;
                            }
                        }
                        if let Some(slot) = first_slot {
                            cursor = slot.saturating_add(1);
                        }
                        continue;
                    }
                    if !is_root && !in_bounds(cursor) {
                        break;
                    }
                    if !in_bounds(cursor) {
                        let entry_span = init_value_span(self.cx, &entry.value, span);
                        if self.in_constexpr_init {
                            self.error(entry_span, "excess elements in array initializer");
                        } else {
                            self.warning(entry_span, "excess elements in array initializer");
                        }
                    }
                    if let Some(len) = length
                        && cursor < len
                    {
                        if let HirInit::Expr(e) = &entry.value {
                            let _ = self.resolve_entry_expr(*pos, *e, pre_resolved)?;
                        }
                        if self.is_zero_init_brace_elided(element, entry) {
                            if had_empty_lead {
                                lead = Some(&[]);
                            }
                            cursor = len;
                            continue;
                        }
                    }
                    match &entry.value {
                        HirInit::List(_) => {
                            *pos += 1;
                            let sub_ty = if in_bounds(cursor) {
                                element
                            } else {
                                self.builtins.error
                            };
                            self.resolve_init(&entry.value, sub_ty, span)?;
                            cursor = cursor.saturating_add(1);
                        }
                        HirInit::Expr(e) => {
                            let elem_unqual = self.out.unqualified(element);
                            let expr_ty = self.resolve_entry_expr(*pos, *e, pre_resolved)?;
                            if in_bounds(cursor)
                                && self.can_brace_elide_into(element)
                                && !self.is_char_array_string_init(*e, element)
                            {
                                if matches!(self.out.ty(elem_unqual), ResolvedType::Record(_))
                                    && self.out.unqualified(expr_ty) == elem_unqual
                                {
                                    *pos += 1;
                                } else {
                                    let before = *pos;
                                    self.resolve_init_list_into(
                                        entries,
                                        pos,
                                        element,
                                        span,
                                        false,
                                        Some(&[]),
                                        pre_resolved,
                                        visited_records,
                                    )?;
                                    if *pos == before {
                                        *pos += 1;
                                    }
                                }
                            } else {
                                let is_braced_char_str = is_root
                                    && cursor == 0
                                    && entries.len() == 1
                                    && self.is_char_array_string_init(*e, target_ty);
                                if in_bounds(cursor) {
                                    if is_braced_char_str {
                                        self.check_char_array_string_init(
                                            *e,
                                            target_ty,
                                            self.cx.span(*e),
                                        );
                                    } else if self.is_char_array_string_init(*e, element) {
                                        self.check_char_array_string_init(
                                            *e,
                                            element,
                                            self.cx.span(*e),
                                        );
                                    } else {
                                        self.check_assignable(
                                            element,
                                            *e,
                                            expr_ty,
                                            self.cx.span(*e),
                                        )?;
                                    }
                                }
                                *pos += 1;
                            }
                            cursor = cursor.saturating_add(1);
                        }
                    }
                }
            }
            ResolvedType::Record(rec_id) => {
                if !visited_records.insert(rec_id) {
                    *pos += 1;
                    return Ok(());
                }
                let rec_complete = self.out.records.index(rec_id).complete;
                let is_union = self.out.records.index(rec_id).kind == RecordKind::Union;
                let fields: Vec<(bool, ResolvedTypeId)> = self
                    .out
                    .records
                    .index(rec_id)
                    .fields
                    .iter()
                    .map(|f| (self.field_is_initable(f), f.ty))
                    .collect();
                let mut cursor = 0_usize;
                while *pos < entries.len() {
                    let entry = entries.index(*pos);
                    let had_empty_lead = lead.is_some_and(<[Designator]>::is_empty);
                    let cur_desigs: &[Designator] = if let Some(rem) = lead.take() {
                        rem
                    } else {
                        if !is_root && !entry.designators.is_empty() {
                            break;
                        }
                        &entry.designators
                    };
                    if !cur_desigs.is_empty() {
                        let entry_span = init_value_span(self.cx, &entry.value, span);
                        if rec_complete
                            && let Designator::Field(fname) = *cur_desigs.index(0)
                            && let Some(path) =
                                self.find_record_field_path(rec_id, fname, &mut HashSet::default())
                            && path.len() > 1
                        {
                            let outer_slot = path.index(0).1;
                            let outer_ty = fields.index(outer_slot).1;
                            let before = *pos;
                            self.resolve_init_list_into(
                                entries,
                                pos,
                                outer_ty,
                                span,
                                false,
                                Some(cur_desigs),
                                pre_resolved,
                                visited_records,
                            )?;
                            if *pos == before {
                                *pos += 1;
                            }
                            cursor = if is_union {
                                fields.len()
                            } else {
                                outer_slot.saturating_add(1)
                            };
                            continue;
                        }
                        let (sub_ty, first_slot) = self.resolve_one_designator(
                            *cur_desigs.index(0),
                            target_ty,
                            entry_span,
                        )?;
                        let first_slot = first_slot.and_then(|s| usize::try_from(s).ok());
                        let rest = cur_desigs.index(1..);
                        if let Some(slot) = first_slot
                            && self.is_flexible_array_field(rec_id, slot)
                            && (!rest.is_empty()
                                || !matches!(&entry.value, HirInit::List(v) if v.is_empty()))
                        {
                            self.error(entry_span, "cannot initialize flexible array member");
                        }
                        if rest.is_empty() {
                            if let HirInit::Expr(e) = &entry.value {
                                let expr_ty = self.resolve_entry_expr(*pos, *e, pre_resolved)?;
                                let sub_unqual = self.out.unqualified(sub_ty);
                                if self.can_brace_elide_into(sub_ty)
                                    && !self.is_char_array_string_init(*e, sub_ty)
                                    && !(matches!(self.out.ty(sub_unqual), ResolvedType::Record(_))
                                        && self.out.unqualified(expr_ty) == sub_unqual)
                                {
                                    let before = *pos;
                                    self.resolve_init_list_into(
                                        entries,
                                        pos,
                                        sub_ty,
                                        span,
                                        false,
                                        Some(&[]),
                                        pre_resolved,
                                        visited_records,
                                    )?;
                                    if *pos == before {
                                        self.check_assignable(sub_ty, *e, expr_ty, entry_span)?;
                                        *pos += 1;
                                    }
                                } else {
                                    if self.is_char_array_string_init(*e, sub_ty) {
                                        self.check_char_array_string_init(*e, sub_ty, entry_span);
                                    } else {
                                        self.check_assignable(sub_ty, *e, expr_ty, entry_span)?;
                                    }
                                    *pos += 1;
                                }
                            } else {
                                *pos += 1;
                                self.resolve_init(&entry.value, sub_ty, entry_span)?;
                            }
                        } else if sub_ty == self.builtins.error {
                            *pos += 1;
                            let _ =
                                self.resolve_designators(rest, self.builtins.error, entry_span)?;
                            self.resolve_init(&entry.value, self.builtins.error, entry_span)?;
                        } else {
                            let before = *pos;
                            self.resolve_init_list_into(
                                entries,
                                pos,
                                sub_ty,
                                span,
                                false,
                                Some(rest),
                                pre_resolved,
                                visited_records,
                            )?;
                            if *pos == before {
                                *pos += 1;
                            }
                        }
                        if let Some(slot) = first_slot {
                            cursor = if is_union {
                                fields.len()
                            } else {
                                slot.saturating_add(1)
                            };
                        }
                        continue;
                    }
                    while cursor < fields.len() && !fields.index(cursor).0 {
                        cursor += 1;
                    }
                    if !is_root && cursor >= fields.len() {
                        break;
                    }
                    if cursor >= fields.len() && rec_complete {
                        let entry_span = init_value_span(self.cx, &entry.value, span);
                        let msg = if is_union {
                            "excess elements in union initializer"
                        } else {
                            "excess elements in struct initializer"
                        };
                        if self.in_constexpr_init {
                            self.error(entry_span, msg);
                        } else {
                            self.warning(entry_span, msg);
                        }
                    }
                    let field_ty = if cursor < fields.len() {
                        fields.index(cursor).1
                    } else {
                        self.builtins.error
                    };
                    if cursor < fields.len()
                        && self.is_flexible_array_field(rec_id, cursor)
                        && !matches!(&entry.value, HirInit::List(v) if v.is_empty())
                    {
                        self.error(
                            init_value_span(self.cx, &entry.value, span),
                            "cannot initialize flexible array member",
                        );
                    }
                    if !is_union && cursor < fields.len() {
                        if let HirInit::Expr(e) = &entry.value {
                            let _ = self.resolve_entry_expr(*pos, *e, pre_resolved)?;
                        }
                        if self.is_zero_init_brace_elided(field_ty, entry) {
                            if had_empty_lead {
                                lead = Some(&[]);
                            }
                            cursor = cursor.saturating_add(1);
                            continue;
                        }
                    }
                    match &entry.value {
                        HirInit::List(_) => {
                            *pos += 1;
                            self.resolve_init(&entry.value, field_ty, span)?;
                        }
                        HirInit::Expr(e) => {
                            let field_unqual = self.out.unqualified(field_ty);
                            let expr_ty = self.resolve_entry_expr(*pos, *e, pre_resolved)?;
                            if cursor < fields.len()
                                && self.can_brace_elide_into(field_ty)
                                && !self.is_char_array_string_init(*e, field_ty)
                            {
                                if matches!(self.out.ty(field_unqual), ResolvedType::Record(_))
                                    && self.out.unqualified(expr_ty) == field_unqual
                                {
                                    *pos += 1;
                                } else {
                                    let before = *pos;
                                    self.resolve_init_list_into(
                                        entries,
                                        pos,
                                        field_ty,
                                        span,
                                        false,
                                        Some(&[]),
                                        pre_resolved,
                                        visited_records,
                                    )?;
                                    if *pos == before {
                                        self.check_assignable(
                                            field_ty,
                                            *e,
                                            expr_ty,
                                            self.cx.span(*e),
                                        )?;
                                        *pos += 1;
                                    }
                                }
                            } else {
                                if cursor < fields.len() {
                                    if self.is_char_array_string_init(*e, field_ty) {
                                        self.check_char_array_string_init(
                                            *e,
                                            field_ty,
                                            self.cx.span(*e),
                                        );
                                    } else {
                                        self.check_assignable(
                                            field_ty,
                                            *e,
                                            expr_ty,
                                            self.cx.span(*e),
                                        )?;
                                    }
                                }
                                *pos += 1;
                            }
                        }
                    }
                    cursor = if is_union {
                        fields.len()
                    } else {
                        cursor.saturating_add(1)
                    };
                }
                let _ = visited_records.remove(&rec_id);
            }
            _ => {
                let is_err_ty = matches!(self.out.ty(unqual), ResolvedType::Error);
                let mut seen = 0_usize;
                while *pos < entries.len() {
                    let entry_idx = *pos;
                    let entry = entries.index(entry_idx);
                    let cur_desigs: &[Designator] = if let Some(rem) = lead.take() {
                        rem
                    } else {
                        if !is_root && !entry.designators.is_empty() {
                            break;
                        }
                        &entry.designators
                    };
                    *pos += 1;
                    let entry_span = init_value_span(self.cx, &entry.value, span);
                    if is_root && !is_err_ty && seen >= 1 {
                        self.error(entry_span, "excess elements in scalar initializer");
                    }
                    seen += 1;
                    if !cur_desigs.is_empty() {
                        let sub_ty = self.resolve_designators(cur_desigs, target_ty, entry_span)?;
                        self.resolve_init(&entry.value, sub_ty, entry_span)?;
                    } else if let HirInit::Expr(e) = &entry.value {
                        let expr_ty = self.resolve_entry_expr(entry_idx, *e, pre_resolved)?;
                        if self.is_char_array_string_init(*e, target_ty) {
                            self.check_char_array_string_init(*e, target_ty, entry_span);
                        } else {
                            self.check_assignable(target_ty, *e, expr_ty, entry_span)?;
                        }
                    } else {
                        self.resolve_init(&entry.value, target_ty, entry_span)?;
                    }
                    if !is_root {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn resolve_expr(&mut self, id: HirNodeId) -> crate::Result<ResolvedTypeId> {
        if self.recursion_depth >= MAX_SEMA_DEPTH {
            self.report_depth_limit(self.cx.span(id));
            return Ok(self.builtins.error);
        }
        let cache_ctx = self.current_cache_ctx();
        if let Some(&(cached_ctx, cached_ty, cached_shape)) = self.expr_resolve_cache.get(&id)
            && cached_ctx == cache_ctx
        {
            self.out.node_types.insert(id, cached_ty);
            if let Some(shape) = cached_shape {
                self.node_ranks.insert(id, shape);
            }
            return Ok(cached_ty);
        }
        if !self.consume_sema_visit(self.cx.span(id)) {
            return Ok(self.builtins.error);
        }
        if !self.resolving_exprs.insert(id) {
            self.cutoff_events = self.cutoff_events.wrapping_add(1);
            self.error(self.cx.span(id), "cyclic expression");
            return Ok(self.builtins.error);
        }
        let cutoffs_before = self.cutoff_events;
        self.recursion_depth += 1;
        let res = self.resolve_expr_inner(id);
        self.recursion_depth -= 1;
        let _ = self.resolving_exprs.remove(&id);
        if let Ok(ty) = res
            && self.current_cache_ctx() == cache_ctx
            && self.cutoff_events == cutoffs_before
        {
            let shape = self.node_ranks.get(&id).copied();
            self.expr_resolve_cache.insert(id, (cache_ctx, ty, shape));
        }
        res
    }

    #[expect(
        clippy::too_many_lines,
        reason = "dispatches semantic type resolution across all HIR expression variants"
    )]
    fn resolve_expr_inner(&mut self, id: HirNodeId) -> crate::Result<ResolvedTypeId> {
        let span = self.cx.span(id);
        let ty = match self.cx.node(id) {
            HirNode::Name(sym) => self.resolve_name_expr(id, *sym, span),
            HirNode::IntLiteral(value) => {
                if let Some((signed, width)) = self.cx.int_literal_type(id) {
                    if !int_spec_fits(*value, signed, width) {
                        self.error(span, "integer constant is too large for its type");
                    }
                    self.intern_ty(ResolvedType::Int { signed, width })?
                } else {
                    if *value < i128::from(i64::MIN) || *value > i128::from(u64::MAX) {
                        self.error(span, "integer constant is too large for any integer type");
                    }
                    self.int_literal_type(*value)
                }
            }
            HirNode::BoolLiteral(_) => self.builtins.bool_ty,
            HirNode::Nullptr => self.builtins.ptr_void,
            HirNode::CharLiteral { value, encoding } => {
                match encoding {
                    CharEncoding::Utf8 if *value > 0xff => {
                        self.error(span, "UTF-8 character constant is out of range");
                    }
                    CharEncoding::Utf16 if *value > 0xffff => {
                        self.error(span, "UTF-16 character constant is out of range");
                    }
                    CharEncoding::Wide => {
                        let max_val = u64::MAX >> (64 - self.builtins.wchar_width.bits());
                        if u64::from(*value) > max_val {
                            self.error(
                                span,
                                "wide character constant is out of range for `wchar_t`",
                            );
                        }
                    }
                    _ => {}
                }
                match encoding {
                    CharEncoding::Narrow => self.builtins.int_ty,
                    CharEncoding::Utf8 => self.builtins.u8_ty,
                    CharEncoding::Utf16 => self.builtins.u16_ty,
                    CharEncoding::Utf32 => self.builtins.u32_ty,
                    CharEncoding::Wide => self.builtins.wchar_ty,
                }
            }
            HirNode::FloatLiteral(sym) => {
                let text = self.symbol_name(*sym);
                let rank = self.float_literal_rank(*sym);
                let valid = match rank {
                    FloatRank::Float | FloatRank::Decimal32 => {
                        crate::float_lit::parse_c_float_f32(text).is_some()
                    }
                    FloatRank::Decimal128 => {
                        crate::float_lit::parse_c_float_f128_bits(text).is_some()
                    }
                    FloatRank::Double | FloatRank::LongDouble | FloatRank::Decimal64 => {
                        crate::float_lit::parse_c_float_f64(text).is_some()
                    }
                };
                if !valid {
                    self.error(span, format!("invalid floating-point literal `{text}`"));
                }
                self.float_literal_type(*sym)
            }
            HirNode::StringLiteral(sym) => {
                if self.cx.string_literal_encoding(id) == StringEncoding::Wide
                    && let Some(units) = self.cx.string_literal_units(id)
                {
                    let max_val = u64::MAX >> (64 - self.builtins.wchar_width.bits());
                    let escapes = self.cx.string_literal_unit_escapes(id);
                    for (idx, &u) in units.iter().enumerate() {
                        let is_escape = escapes.and_then(|e| e.get(idx).copied()).unwrap_or(false);
                        if u64::from(u) > max_val && (is_escape || char::from_u32(u).is_none()) {
                            self.error(
                                span,
                                "escape sequence in wide string literal is out of range for `wchar_t`",
                            );
                            break;
                        }
                    }
                }
                let (elem_ty, _, _, _) = self.string_literal_elem_spec(id);
                let len = u64::try_from(self.string_literal_len(id, *sym)).ok();
                self.intern_ty(ResolvedType::Array {
                    element: elem_ty,
                    length: len,
                })?
            }
            HirNode::Assign { op, target, value } => {
                let target_ty = self.resolve_expr(*target)?;
                let value_ty = self.resolve_expr(*value)?;
                self.check_modifiable_lvalue(*target, target_ty, span);
                if let Some(binop) = op {
                    self.check_compound_assign(*binop, *target, target_ty, *value, value_ty, span);
                } else {
                    self.check_assignable(target_ty, *value, value_ty, span)?;
                }
                self.out.unqualified(target_ty)
            }
            HirNode::Binary { op, lhs, rhs } => self.resolve_binary(*op, *lhs, *rhs, span)?,
            HirNode::Unary { op, operand } => self.resolve_unary(*op, *operand, span)?,
            HirNode::Postfix { operand, .. } => {
                let ty = self.resolve_expr(*operand)?;
                self.check_modifiable_lvalue(*operand, ty, span);
                self.check_inc_dec_operand(*operand, ty, span);
                self.out.unqualified(ty)
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let cond_ty = self.resolve_expr(*cond)?;
                self.check_scalar_condition(*cond, cond_ty, self.cx.span(*cond));
                let then_ty = self.resolve_expr(*then_expr)?;
                let else_ty = self.resolve_expr(*else_expr)?;
                self.ternary_type(*then_expr, then_ty, *else_expr, else_ty, span)?
            }
            HirNode::Call { callee, args } => self.resolve_call(*callee, args, span)?,
            HirNode::Member { base, field, arrow } => {
                self.resolve_member(id, *base, *field, *arrow, span)?
            }
            HirNode::Index { base, index } => self.resolve_index(*base, *index, span)?,
            HirNode::Cast { ty, operand } => {
                let op_ty = self.resolve_expr(*operand)?;
                let target = self.resolve_type(*ty, span)?;
                let target_shape = self.rank_shape_for_hir_type(*ty, target)?;
                self.record_node_type_alias(id, *ty);
                self.check_evaluated_expr(*operand, op_ty);
                let is_nullptr = self.is_nullptr_expr(*operand);
                self.check_cast(target, *operand, op_ty, is_nullptr, span)?;
                self.out.node_target_types.insert(id, target);
                self.node_target_ranks.insert(id, target_shape);
                self.out.unqualified(target)
            }
            HirNode::Comma { lhs, rhs } => {
                let lhs_ty = self.resolve_expr(*lhs)?;
                self.check_evaluated_expr(*lhs, lhs_ty);
                let rhs_ty = self.resolve_expr(*rhs)?;
                self.check_evaluated_expr(*rhs, rhs_ty);
                self.decay_expr_value_type(*rhs, rhs_ty)?
            }
            HirNode::SizeofExpr(operand) => {
                self.unevaluated_depth += 1;
                let op_res = self.resolve_expr(*operand);
                self.unevaluated_depth -= 1;
                let op_ty = op_res?;
                let op_shape = self.expr_rank_shape(*operand, op_ty)?;
                if self.out.is_bit_field_designator(self.cx, *operand) {
                    self.error(span, "cannot apply `sizeof` to a bit-field");
                } else {
                    self.check_sizeof_type(op_ty, Some(op_shape), span);
                }
                self.builtins.size_ty
            }
            HirNode::AlignofExpr(operand) => {
                self.unevaluated_depth += 1;
                let op_res = self.resolve_expr(*operand);
                self.unevaluated_depth -= 1;
                let op_ty = op_res?;
                let op_shape = self.expr_rank_shape(*operand, op_ty)?;
                if self.out.is_bit_field_designator(self.cx, *operand) {
                    self.error(span, "cannot apply `_Alignof` to a bit-field");
                } else {
                    self.check_sizeof_type(op_ty, Some(op_shape), span);
                }
                self.builtins.size_ty
            }
            HirNode::SizeofType(ty) | HirNode::AlignofType(ty) => {
                let target = self.resolve_type(*ty, span)?;
                let target_shape = self.rank_shape_for_hir_type(*ty, target)?;
                self.record_node_type_alias(id, *ty);
                self.check_sizeof_type(target, Some(target_shape), span);
                self.out.node_target_types.insert(id, target);
                self.node_target_ranks.insert(id, target_shape);
                self.builtins.size_ty
            }
            HirNode::GenericSelection {
                controlling,
                associations,
                selected,
            } => self.resolve_generic(id, *controlling, associations, *selected, span)?,
            HirNode::CompoundLiteral { ty, init } => {
                let mut resolved_ty = self.resolve_type(*ty, span)?;
                let shape = self.rank_shape_for_hir_type(*ty, resolved_ty)?;
                self.record_node_type_alias(id, *ty);
                self.node_target_ranks.insert(id, shape);
                let is_vla = self.rank_shape_is_vla(shape);
                if is_vla && !self.hir_type_has_invalid_bound(*ty) {
                    self.error(
                        span,
                        "compound literal cannot have variable-length array type",
                    );
                }
                self.resolve_init(init, resolved_ty, span)?;
                if !self.rank_shape_top_explicit_array_bound(shape)
                    && let ResolvedType::Array {
                        element,
                        length: None,
                    } = *self.out.ty(self.out.unqualified(resolved_ty))
                    && let Some(len) = self.infer_array_length(init, element)
                {
                    let quals = self.out.qualifiers(resolved_ty);
                    let completed = self.intern_ty(ResolvedType::Array {
                        element,
                        length: Some(len),
                    })?;
                    resolved_ty = self.apply_qualifiers(completed, quals)?;
                }
                let unqual = self.out.unqualified(resolved_ty);
                if !is_vla
                    && !matches!(self.out.ty(unqual), ResolvedType::Error)
                    && !self.is_complete_object_type_with_shape(unqual, Some(shape))
                {
                    self.error(span, "compound literal has incomplete or non-object type");
                } else if self.func.is_none()
                    && !is_vla
                    && !matches!(self.out.ty(unqual), ResolvedType::Error)
                    && !self.is_const_init_for_type(init, resolved_ty)
                {
                    if !self.init_contains_reported_nonconst_cl(init) {
                        self.error(span, "initializer element is not a constant expression");
                    }
                    self.reported_nonconst_compound_lits.insert(id);
                }
                resolved_ty
            }
            _ => self.builtins.error,
        };
        self.out.node_types.insert(id, ty);
        let shape = self.compute_expr_rank_shape(id, ty)?;
        self.node_ranks.insert(id, shape);
        Ok(ty)
    }

    fn resolve_name_expr(&mut self, id: HirNodeId, sym: Symbol, span: Span) -> ResolvedTypeId {
        if let Some((sym_id, override_ty)) = self.lookup_value_with_type(sym) {
            self.out.name_resolutions.insert(id, sym_id);
            let info = *self.out.symbols.index(sym_id);
            if matches!(info.kind, HirSymbolKind::TypeAlias { .. }) {
                self.error(
                    span,
                    format!("type alias `{}` used as a value", self.symbol_name(sym)),
                );
                return self.builtins.error;
            }
            override_ty.map_or(info.ty, |(ty, _)| ty)
        } else {
            self.error(
                span,
                format!("undeclared identifier `{}`", self.symbol_name(sym)),
            );
            self.builtins.error
        }
    }

    fn is_lvalue(&self, mut expr: HirNodeId) -> bool {
        let mut visited: HashSet<HirNodeId> = HashSet::default();
        while visited.insert(expr) {
            match self.cx.node(expr) {
                HirNode::Name(_) => {
                    return self.out.resolution(expr).is_some_and(|sym_id| {
                        matches!(
                            self.out.symbols.index(sym_id).kind,
                            HirSymbolKind::LocalVar { .. }
                                | HirSymbolKind::GlobalVar { .. }
                                | HirSymbolKind::Param { .. }
                                | HirSymbolKind::PrototypeParam { .. }
                        )
                    });
                }
                HirNode::Unary {
                    op: UnaryOp::Deref, ..
                }
                | HirNode::Index { .. }
                | HirNode::CompoundLiteral { .. }
                | HirNode::StringLiteral(_) => return true,
                HirNode::Member { base, arrow, .. } => {
                    if *arrow {
                        return true;
                    }
                    expr = *base;
                }
                HirNode::GenericSelection { associations, .. } => {
                    let Some(next) = self
                        .out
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

    fn record_has_const_member(
        &self,
        rec_id: RecordDefId,
        visited: &mut HashSet<RecordDefId>,
    ) -> bool {
        let mut stack = Vec::new();
        if visited.insert(rec_id) {
            for field in &self.out.records.index(rec_id).fields {
                stack.push(field.ty);
            }
        }
        let mut visited_types: HashSet<ResolvedTypeId> = HashSet::default();
        while let Some(ty) = stack.pop() {
            if !visited_types.insert(ty) {
                continue;
            }
            if self.out.qualifiers(ty).is_const {
                return true;
            }
            match *self.out.ty(self.out.unqualified(ty)) {
                ResolvedType::Record(sub_id) => {
                    if visited.insert(sub_id) {
                        for field in &self.out.records.index(sub_id).fields {
                            stack.push(field.ty);
                        }
                    }
                }
                ResolvedType::Array { element, .. } => stack.push(element),
                _ => {}
            }
        }
        false
    }

    fn check_modifiable_lvalue(&mut self, expr: HirNodeId, ty: ResolvedTypeId, span: Span) {
        let unqual = self.out.unqualified(ty);
        if matches!(self.out.ty(unqual), ResolvedType::Error) {
            return;
        }
        if !self.is_lvalue(expr) {
            self.error(span, "expression is not assignable");
            return;
        }
        if self.out.qualifiers(ty).is_const {
            self.error(span, "cannot assign to const-qualified lvalue");
            return;
        }
        match *self.out.ty(unqual) {
            ResolvedType::Array { .. } => {
                self.error(span, "array type is not assignable");
            }
            ResolvedType::Function { .. } => {
                self.error(span, "function type is not assignable");
            }
            ResolvedType::Void => {
                self.error(span, "cannot assign to incomplete type `void`");
            }
            ResolvedType::Record(rec_id) => {
                if !self.out.records.index(rec_id).complete {
                    self.error(span, "cannot assign to incomplete record type");
                } else if self.record_has_const_member(rec_id, &mut HashSet::default()) {
                    self.error(
                        span,
                        "cannot assign to record containing const-qualified member",
                    );
                }
            }
            ResolvedType::Enum(eid) if !self.out.enums.index(eid).complete => {
                self.error(span, "cannot assign to incomplete enum type");
            }
            _ => {}
        }
    }

    fn int_literal_type(&self, value: i128) -> ResolvedTypeId {
        let int_bits = self.builtins.int_width.bits();
        let int_min = -(1_i128 << (int_bits - 1));
        let int_max = (1_i128 << (int_bits - 1)) - 1;
        if (int_min..=int_max).contains(&value) {
            self.builtins.int_ty
        } else if i32::try_from(value).is_ok() {
            self.builtins.i32_ty
        } else if i64::try_from(value).is_ok() {
            self.builtins.i64_ty
        } else {
            self.builtins.u64_ty
        }
    }

    fn check_inc_dec_operand(&mut self, operand: HirNodeId, ty: ResolvedTypeId, span: Span) {
        let unqual = self.out.unqualified(ty);
        match *self.out.ty(unqual) {
            ResolvedType::Bool
            | ResolvedType::Int { .. }
            | ResolvedType::Float { .. }
            | ResolvedType::Error => {}
            ResolvedType::Enum(eid) if self.out.enums.index(eid).complete => {}
            ResolvedType::Pointer(pointee) => {
                let pointee_shape = self.pointee_rank_shape_opt(self.expr_rank_shape_opt(operand));
                if !self.is_complete_object_type_with_shape(pointee, pointee_shape) {
                    self.error(
                        span,
                        "cannot increment or decrement pointer to incomplete or function type",
                    );
                }
            }
            _ => {
                self.error(
                    span,
                    "increment/decrement requires arithmetic or object-pointer operand",
                );
            }
        }
    }

    fn check_compound_assign(
        &mut self,
        op: BinaryOp,
        target: HirNodeId,
        target_ty: ResolvedTypeId,
        value: HirNodeId,
        value_ty: ResolvedTypeId,
        span: Span,
    ) {
        if matches!(
            op,
            BinaryOp::Eq
                | BinaryOp::Ne
                | BinaryOp::Lt
                | BinaryOp::Le
                | BinaryOp::Gt
                | BinaryOp::Ge
                | BinaryOp::LogicalAnd
                | BinaryOp::LogicalOr
        ) {
            self.error(span, "invalid operator in compound assignment");
            return;
        }
        let target_u = self.out.unqualified(target_ty);
        let value_u = self.out.unqualified(value_ty);
        if matches!(self.out.ty(target_u), ResolvedType::Error)
            || matches!(self.out.ty(value_u), ResolvedType::Error)
        {
            return;
        }
        match op {
            BinaryOp::Add | BinaryOp::Sub => {
                if self.out.is_arithmetic(target_u) && self.out.is_arithmetic(value_u) {
                    let _ = self.check_mixed_float_operands(target, target_u, value, value_u, span);
                    return;
                }
                if let ResolvedType::Pointer(pointee) = *self.out.ty(target_u) {
                    let pointee_shape =
                        self.pointee_rank_shape_opt(self.expr_rank_shape_opt(target));
                    if self.is_complete_object_type_with_shape(pointee, pointee_shape)
                        && self.out.is_integer(value_u)
                    {
                        return;
                    }
                }
                self.error(span, "invalid operands to compound assignment");
            }
            BinaryOp::Mul | BinaryOp::Div => {
                if self.out.is_arithmetic(target_u) && self.out.is_arithmetic(value_u) {
                    let _ = self.check_mixed_float_operands(target, target_u, value, value_u, span);
                } else {
                    self.error(span, "invalid operands to compound assignment");
                }
            }
            BinaryOp::Rem
            | BinaryOp::Shl
            | BinaryOp::Shr
            | BinaryOp::BitAnd
            | BinaryOp::BitOr
            | BinaryOp::BitXor => {
                if !(self.out.is_integer(target_u) && self.out.is_integer(value_u)) {
                    self.error(span, "invalid operands to integer compound assignment");
                }
            }
            BinaryOp::Eq
            | BinaryOp::Ne
            | BinaryOp::Lt
            | BinaryOp::Le
            | BinaryOp::Gt
            | BinaryOp::Ge
            | BinaryOp::LogicalAnd
            | BinaryOp::LogicalOr => {
                self.error(span, "invalid operator in compound assignment");
            }
        }
    }

    fn is_complete_object_type(&self, ty: ResolvedTypeId) -> bool {
        self.is_complete_object_type_with_shape(ty, None)
    }

    fn is_complete_object_type_with_shape(
        &self,
        mut ty: ResolvedTypeId,
        mut shape: Option<RankShapeId>,
    ) -> bool {
        loop {
            match *self.out.ty(self.out.unqualified(ty)) {
                ResolvedType::Void | ResolvedType::Function { .. } => return false,
                ResolvedType::Record(rec_id) => return self.out.records.index(rec_id).complete,
                ResolvedType::Enum(eid) => return self.out.enums.index(eid).complete,
                ResolvedType::Array { element, length } => {
                    let has_bound = length.is_some()
                        || shape.is_some_and(|s| {
                            matches!(
                                self.rank_shape(s),
                                RankShape::Array { bound, .. } if bound.is_explicit()
                            )
                        });
                    if !has_bound {
                        return false;
                    }
                    shape = shape.and_then(|s| match self.rank_shape(s) {
                        RankShape::Array { element, .. } => Some(*element),
                        _ => None,
                    });
                    ty = element;
                }
                _ => return true,
            }
        }
    }

    fn check_sizeof_type(&mut self, ty: ResolvedTypeId, shape: Option<RankShapeId>, span: Span) {
        let unqual = self.out.unqualified(ty);
        match *self.out.ty(unqual) {
            ResolvedType::Void => {
                self.error(span, "invalid application of `sizeof`/`alignof` to `void`");
            }
            ResolvedType::Function { .. } => {
                self.error(
                    span,
                    "invalid application of `sizeof`/`alignof` to function type",
                );
            }
            ResolvedType::Error => {}
            _ if !self.is_complete_object_type_with_shape(unqual, shape) => {
                self.error(
                    span,
                    "invalid application of `sizeof`/`alignof` to incomplete type",
                );
            }
            _ => {}
        }
    }

    fn check_scalar_condition(&mut self, expr: HirNodeId, ty: ResolvedTypeId, span: Span) {
        let unqual = self.out.unqualified(ty);
        if matches!(self.out.ty(unqual), ResolvedType::Array { .. }) {
            self.check_register_array_decay(expr, ty, span);
            return;
        }
        if matches!(
            self.out.ty(unqual),
            ResolvedType::Error | ResolvedType::Function { .. }
        ) {
            return;
        }
        if !self.out.is_scalar(unqual) {
            self.error(span, "controlling expression must have scalar type");
        }
    }

    fn check_assignable(
        &mut self,
        target_ty: ResolvedTypeId,
        value_expr: HirNodeId,
        value_ty: ResolvedTypeId,
        span: Span,
    ) -> crate::Result<()> {
        let lhs = self.out.unqualified(target_ty);
        let rhs_decayed = self.decay_expr_value_type(value_expr, value_ty)?;
        let rhs = self.out.unqualified(rhs_decayed);
        if matches!(self.out.ty(lhs), ResolvedType::Error)
            || matches!(self.out.ty(rhs), ResolvedType::Error)
        {
            return Ok(());
        }
        let is_incomplete_enum = |ty: ResolvedTypeId| {
            matches!(
                *self.out.ty(ty),
                ResolvedType::Enum(eid) if !self.out.enums.index(eid).complete
            )
        };
        let is_nullptr = self.is_nullptr_expr(value_expr);
        let ok = !is_incomplete_enum(lhs)
            && !is_incomplete_enum(rhs)
            && if is_nullptr {
                matches!(
                    self.out.ty(lhs),
                    ResolvedType::Bool | ResolvedType::Pointer(_)
                )
            } else {
                match (self.out.ty(lhs), self.out.ty(rhs)) {
                    (ResolvedType::Bool | ResolvedType::Int { .. } | ResolvedType::Enum(_), _) => {
                        self.out.is_scalar(rhs)
                    }
                    (ResolvedType::Float { .. }, _) => self.out.is_arithmetic(rhs),
                    (ResolvedType::Record(a), ResolvedType::Record(b)) => {
                        a == b && self.out.records.index(*a).complete
                    }
                    (ResolvedType::Pointer(_), _) => {
                        self.out.is_pointer(rhs) || self.out.is_integer(rhs)
                    }
                    _ => false,
                }
            };
        if !ok {
            self.error(span, "incompatible types in assignment or conversion");
        }
        Ok(())
    }

    fn is_void_deref(&self, mut expr: HirNodeId) -> bool {
        let mut visited: HashSet<HirNodeId> = HashSet::default();
        while visited.insert(expr) {
            match self.cx.node(expr) {
                HirNode::Unary {
                    op: UnaryOp::Deref, ..
                } => return true,
                HirNode::GenericSelection { associations, .. } => {
                    let Some(next) = self
                        .out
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

    fn check_evaluated_expr(&mut self, expr: HirNodeId, ty: ResolvedTypeId) {
        let u = self.out.unqualified(ty);
        match *self.out.ty(u) {
            ResolvedType::Array { .. } => {
                self.check_register_array_decay(expr, ty, self.cx.span(expr));
            }
            ResolvedType::Void => {
                if self.is_void_deref(expr) {
                    self.error(
                        self.cx.span(expr),
                        "cannot dereference pointer to incomplete type `void`",
                    );
                }
            }
            ResolvedType::Record(rec_id) if !self.out.records.index(rec_id).complete => {
                self.error(
                    self.cx.span(expr),
                    "cannot evaluate expression of incomplete record type",
                );
            }
            ResolvedType::Enum(eid) if !self.out.enums.index(eid).complete => {
                self.error(
                    self.cx.span(expr),
                    "cannot evaluate expression of incomplete enum type",
                );
            }
            _ => {}
        }
    }

    fn check_cast(
        &mut self,
        target_ty: ResolvedTypeId,
        operand: HirNodeId,
        operand_ty: ResolvedTypeId,
        is_nullptr: bool,
        span: Span,
    ) -> crate::Result<()> {
        let dst = self.out.unqualified(target_ty);
        let src_decayed = self.decay_expr_value_type(operand, operand_ty)?;
        let src = self.out.unqualified(src_decayed);
        if matches!(self.out.ty(dst), ResolvedType::Error | ResolvedType::Void)
            || matches!(self.out.ty(src), ResolvedType::Error)
        {
            return Ok(());
        }
        let is_incomplete_enum = |ty: ResolvedTypeId| {
            matches!(
                *self.out.ty(ty),
                ResolvedType::Enum(eid) if !self.out.enums.index(eid).complete
            )
        };
        let ok = !is_incomplete_enum(dst)
            && !is_incomplete_enum(src)
            && if is_nullptr {
                matches!(
                    self.out.ty(dst),
                    ResolvedType::Bool | ResolvedType::Pointer(_)
                )
            } else {
                match (self.out.ty(dst), self.out.ty(src)) {
                    (ResolvedType::Bool | ResolvedType::Int { .. } | ResolvedType::Enum(_), _) => {
                        self.out.is_scalar(src)
                    }
                    (ResolvedType::Float { .. }, _) => self.out.is_arithmetic(src),
                    (ResolvedType::Pointer(_), _) => {
                        self.out.is_pointer(src) || self.out.is_integer(src)
                    }
                    _ => false,
                }
            };
        if !ok {
            self.error(span, "invalid cast between incompatible types");
        }
        Ok(())
    }

    fn float_literal_rank(&self, sym: Symbol) -> FloatRank {
        let text = self.symbol_name(sym);
        if text.eq_ignore_ascii_case("inf")
            || text.eq_ignore_ascii_case("+inf")
            || text.eq_ignore_ascii_case("-inf")
            || text.eq_ignore_ascii_case("nan")
        {
            return FloatRank::Double;
        }
        if text.ends_with("df") || text.ends_with("DF") {
            FloatRank::Decimal32
        } else if text.ends_with("dd") || text.ends_with("DD") {
            FloatRank::Decimal64
        } else if text.ends_with("dl") || text.ends_with("DL") {
            FloatRank::Decimal128
        } else if text.ends_with('f') || text.ends_with('F') {
            FloatRank::Float
        } else if text.ends_with('l') || text.ends_with('L') {
            FloatRank::LongDouble
        } else {
            FloatRank::Double
        }
    }

    fn float_literal_type(&self, sym: Symbol) -> ResolvedTypeId {
        match self.float_literal_rank(sym) {
            FloatRank::Float | FloatRank::Decimal32 => self.builtins.f32_ty,
            FloatRank::Decimal128 => self.builtins.f128_ty,
            _ => self.builtins.f64_ty,
        }
    }

    fn check_pointer_arith_pointee(
        &mut self,
        ptr_expr: HirNodeId,
        pointee: ResolvedTypeId,
        span: Span,
    ) {
        let pointee_u = self.out.unqualified(pointee);
        if matches!(self.out.ty(pointee_u), ResolvedType::Error) {
            return;
        }
        let pointee_shape = self.pointee_rank_shape_opt(self.expr_rank_shape_opt(ptr_expr));
        if !self.is_complete_object_type_with_shape(pointee_u, pointee_shape) {
            self.error(
                span,
                "pointer arithmetic on pointer to incomplete or function type",
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "validates operand types and computes result types for all binary operators"
    )]
    fn resolve_binary(
        &mut self,
        op: BinaryOp,
        lhs: HirNodeId,
        rhs: HirNodeId,
        span: Span,
    ) -> crate::Result<ResolvedTypeId> {
        let lhs_ty = self.resolve_expr(lhs)?;
        let rhs_ty = self.resolve_expr(rhs)?;
        let lhs_decayed = self.decay_expr_value_type(lhs, lhs_ty)?;
        let rhs_decayed = self.decay_expr_value_type(rhs, rhs_ty)?;
        let lhs_u = self.out.unqualified(lhs_decayed);
        let rhs_u = self.out.unqualified(rhs_decayed);
        let either_err = matches!(self.out.ty(lhs_u), ResolvedType::Error)
            || matches!(self.out.ty(rhs_u), ResolvedType::Error);
        Ok(match op {
            BinaryOp::Eq | BinaryOp::Ne => {
                if !either_err {
                    let both_arith = self.out.is_arithmetic(lhs_u) && self.out.is_arithmetic(rhs_u);
                    let valid = both_arith
                        || (self.out.is_pointer(lhs_u) && self.out.is_pointer(rhs_u))
                        || (self.out.is_pointer(lhs_u)
                            && self.is_null_pointer_constant(rhs, rhs_ty))
                        || (self.out.is_pointer(rhs_u)
                            && self.is_null_pointer_constant(lhs, lhs_ty));
                    if !valid {
                        self.error(span, "invalid operands to equality operator");
                    } else if both_arith {
                        let _ = self.check_mixed_float_operands(
                            lhs,
                            lhs_decayed,
                            rhs,
                            rhs_decayed,
                            span,
                        );
                    }
                }
                self.builtins.int_ty
            }
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                if !either_err {
                    let both_arith = self.out.is_arithmetic(lhs_u) && self.out.is_arithmetic(rhs_u);
                    let is_obj_ptr = |expr: HirNodeId, u: ResolvedTypeId| {
                        !self.is_nullptr_expr(expr)
                            && matches!(
                                *self.out.ty(u),
                                ResolvedType::Pointer(pointee)
                                    if !matches!(
                                        *self.out.ty(self.out.unqualified(pointee)),
                                        ResolvedType::Function { .. }
                                    )
                            )
                    };
                    let valid = both_arith || (is_obj_ptr(lhs, lhs_u) && is_obj_ptr(rhs, rhs_u));
                    if !valid {
                        self.error(span, "invalid operands to relational operator");
                    } else if both_arith {
                        let _ = self.check_mixed_float_operands(
                            lhs,
                            lhs_decayed,
                            rhs,
                            rhs_decayed,
                            span,
                        );
                    }
                }
                self.builtins.int_ty
            }
            BinaryOp::LogicalAnd | BinaryOp::LogicalOr => {
                if !either_err && (!self.out.is_scalar(lhs_u) || !self.out.is_scalar(rhs_u)) {
                    self.error(span, "logical operator requires scalar operands");
                }
                self.builtins.int_ty
            }
            BinaryOp::Add => {
                if let ResolvedType::Pointer(pointee) = *self.out.ty(lhs_u)
                    && self.out.is_integer(rhs_u)
                {
                    self.check_pointer_arith_pointee(lhs, pointee, span);
                    lhs_decayed
                } else if self.out.is_integer(lhs_u)
                    && let ResolvedType::Pointer(pointee) = *self.out.ty(rhs_u)
                {
                    self.check_pointer_arith_pointee(rhs, pointee, span);
                    rhs_decayed
                } else if either_err {
                    self.builtins.error
                } else if self.out.is_arithmetic(lhs_u) && self.out.is_arithmetic(rhs_u) {
                    if self.check_mixed_float_operands(lhs, lhs_decayed, rhs, rhs_decayed, span) {
                        self.builtins.error
                    } else {
                        self.usual_arithmetic_exprs(lhs, lhs_decayed, rhs, rhs_decayed)
                    }
                } else {
                    self.error(span, "invalid operands to binary `+`");
                    self.builtins.error
                }
            }
            BinaryOp::Sub => {
                if let ResolvedType::Pointer(pointee) = *self.out.ty(lhs_u)
                    && self.out.is_integer(rhs_u)
                {
                    self.check_pointer_arith_pointee(lhs, pointee, span);
                    lhs_decayed
                } else if let (ResolvedType::Pointer(pa), ResolvedType::Pointer(pb)) =
                    (self.out.ty(lhs_u), self.out.ty(rhs_u))
                {
                    let (pa, pb) = (*pa, *pb);
                    self.check_pointer_arith_pointee(lhs, pa, span);
                    self.check_pointer_arith_pointee(rhs, pb, span);
                    let (lhs_pointee, _) = self.strip_effective_qualifiers(pa)?;
                    let (rhs_pointee, _) = self.strip_effective_qualifiers(pb)?;
                    let lhs_pshape = self.pointee_rank_shape_opt(self.expr_rank_shape_opt(lhs));
                    let rhs_pshape = self.pointee_rank_shape_opt(self.expr_rank_shape_opt(rhs));
                    let shapes_ok = lhs_pshape
                        .zip(rhs_pshape)
                        .is_none_or(|(sa, sb)| self.rank_shapes_compatible(sa, sb));
                    if !matches!(
                        self.out.ty(self.out.unqualified(lhs_pointee)),
                        ResolvedType::Error
                    ) && !matches!(
                        self.out.ty(self.out.unqualified(rhs_pointee)),
                        ResolvedType::Error
                    ) && (!self
                        .out
                        .types_compatible_qualified(lhs_pointee, rhs_pointee)
                        || !shapes_ok)
                    {
                        self.error(span, "cannot subtract pointers to incompatible types");
                    }
                    self.builtins.ptrdiff_ty
                } else if either_err {
                    self.builtins.error
                } else if self.out.is_arithmetic(lhs_u) && self.out.is_arithmetic(rhs_u) {
                    if self.check_mixed_float_operands(lhs, lhs_decayed, rhs, rhs_decayed, span) {
                        self.builtins.error
                    } else {
                        self.usual_arithmetic_exprs(lhs, lhs_decayed, rhs, rhs_decayed)
                    }
                } else {
                    self.error(span, "invalid operands to binary `-`");
                    self.builtins.error
                }
            }
            BinaryOp::Shl | BinaryOp::Shr => {
                if either_err {
                    self.builtins.error
                } else if self.out.is_integer(lhs_u) && self.out.is_integer(rhs_u) {
                    self.integer_promote_expr(lhs, lhs_decayed)
                } else {
                    self.error(span, "shift operator requires integer operands");
                    self.builtins.error
                }
            }
            BinaryOp::Mul | BinaryOp::Div => {
                if either_err {
                    self.builtins.error
                } else if self.out.is_arithmetic(lhs_u) && self.out.is_arithmetic(rhs_u) {
                    if self.check_mixed_float_operands(lhs, lhs_decayed, rhs, rhs_decayed, span) {
                        self.builtins.error
                    } else {
                        self.usual_arithmetic_exprs(lhs, lhs_decayed, rhs, rhs_decayed)
                    }
                } else {
                    self.error(span, "invalid operands to binary operator");
                    self.builtins.error
                }
            }
            BinaryOp::Rem | BinaryOp::BitAnd | BinaryOp::BitOr | BinaryOp::BitXor => {
                if either_err {
                    self.builtins.error
                } else if self.out.is_integer(lhs_u) && self.out.is_integer(rhs_u) {
                    self.usual_arithmetic_exprs(lhs, lhs_decayed, rhs, rhs_decayed)
                } else {
                    self.error(span, "integer binary operator requires integer operands");
                    self.builtins.error
                }
            }
        })
    }

    fn resolve_unary(
        &mut self,
        op: UnaryOp,
        operand: HirNodeId,
        span: Span,
    ) -> crate::Result<ResolvedTypeId> {
        let op_ty = self.resolve_expr(operand)?;
        match op {
            UnaryOp::AddressOf => {
                let is_fn = matches!(
                    self.out.ty(self.out.unqualified(op_ty)),
                    ResolvedType::Function { .. }
                );
                let is_err = matches!(
                    self.out.ty(self.out.unqualified(op_ty)),
                    ResolvedType::Error
                );
                if !is_err && !is_fn && !self.is_lvalue(operand) {
                    self.error(span, "cannot take address of non-lvalue expression");
                } else if self.out.is_bit_field_designator(self.cx, operand) {
                    self.error(span, "cannot take address of bit-field");
                } else if self.is_register_lvalue_object(operand) {
                    self.error(span, "cannot take address of `register` variable");
                }
                self.intern_ty(ResolvedType::Pointer(op_ty))
            }
            UnaryOp::Deref => {
                if self.is_nullptr_expr(operand) {
                    self.error(span, "cannot dereference `nullptr_t` expression");
                    return Ok(self.builtins.error);
                }
                let decayed = self.decay_expr_value_type(operand, op_ty)?;
                match self.out.ty(decayed) {
                    ResolvedType::Pointer(inner) => Ok(*inner),
                    ResolvedType::Error => Ok(self.builtins.error),
                    _ => {
                        self.error(span, "cannot dereference non-pointer expression");
                        Ok(self.builtins.error)
                    }
                }
            }
            UnaryOp::Not => {
                let decayed = self.decay_expr_value_type(operand, op_ty)?;
                let u = self.out.unqualified(decayed);
                if !matches!(self.out.ty(u), ResolvedType::Error) && !self.out.is_scalar(u) {
                    self.error(span, "logical negation requires scalar operand");
                }
                Ok(self.builtins.int_ty)
            }
            UnaryOp::Plus | UnaryOp::Neg => {
                let decayed = self.decay_expr_value_type(operand, op_ty)?;
                let u = self.out.unqualified(decayed);
                if matches!(self.out.ty(u), ResolvedType::Error) {
                    return Ok(self.builtins.error);
                }
                if !self.out.is_arithmetic(u) {
                    self.error(
                        span,
                        "unary arithmetic operator requires arithmetic operand",
                    );
                    return Ok(self.builtins.error);
                }
                Ok(if self.out.is_float(decayed) {
                    decayed
                } else {
                    self.integer_promote_expr(operand, decayed)
                })
            }
            UnaryOp::BitNot => {
                let decayed = self.decay_expr_value_type(operand, op_ty)?;
                let u = self.out.unqualified(decayed);
                if matches!(self.out.ty(u), ResolvedType::Error) {
                    return Ok(self.builtins.error);
                }
                if !self.out.is_integer(u) {
                    self.error(span, "bitwise complement requires integer operand");
                    return Ok(self.builtins.error);
                }
                Ok(self.integer_promote_expr(operand, decayed))
            }
            UnaryOp::PreInc | UnaryOp::PreDec => {
                self.check_modifiable_lvalue(operand, op_ty, span);
                self.check_inc_dec_operand(operand, op_ty, span);
                Ok(self.out.unqualified(op_ty))
            }
        }
    }

    fn is_integer_null_const(&self, expr: HirNodeId) -> bool {
        self.is_integer_null_const_guarded(expr, &mut ConstEvalCtx::default())
    }

    fn is_integer_null_const_guarded(&self, mut expr: HirNodeId, ctx: &mut ConstEvalCtx) -> bool {
        let mut visited: HashSet<HirNodeId> = HashSet::default();
        while visited.insert(expr) {
            match self.cx.node(expr) {
                HirNode::GenericSelection { associations, .. } => {
                    let Some(next) = self
                        .out
                        .generic_selection(expr)
                        .and_then(|idx| associations.get(idx))
                        .map(|assoc| assoc.expr)
                    else {
                        return false;
                    };
                    expr = next;
                }
                _ => {
                    return self
                        .out
                        .node_type(expr)
                        .is_some_and(|t| self.out.is_integer(t))
                        && self.eval_const_int_guarded(expr, ctx) == Some(0);
                }
            }
        }
        false
    }

    fn is_null_pointer_constant(&self, mut expr: HirNodeId, mut ty: ResolvedTypeId) -> bool {
        let mut visited: HashSet<HirNodeId> = HashSet::default();
        while visited.insert(expr) {
            match self.cx.node(expr) {
                HirNode::Nullptr => return true,
                HirNode::GenericSelection { associations, .. } => {
                    let Some(chosen) = self
                        .out
                        .generic_selection(expr)
                        .and_then(|idx| associations.get(idx))
                        .map(|assoc| assoc.expr)
                    else {
                        return false;
                    };
                    ty = self.out.node_type(chosen).unwrap_or(ty);
                    expr = chosen;
                }
                HirNode::Cast { operand, .. } => {
                    return if let ResolvedType::Pointer(inner) =
                        *self.out.ty(self.out.unqualified(ty))
                        && matches!(self.out.ty(inner), ResolvedType::Void)
                        && self.out.qualifiers(inner).is_empty()
                    {
                        self.is_integer_null_const(*operand)
                    } else if self.out.is_integer(ty) {
                        self.is_integer_null_const(expr)
                    } else {
                        false
                    };
                }
                _ => return self.is_integer_null_const(expr),
            }
        }
        false
    }

    const fn merge_qualifiers(a: Qualifiers, b: Qualifiers) -> Qualifiers {
        Qualifiers {
            is_const: a.is_const || b.is_const,
            is_volatile: a.is_volatile || b.is_volatile,
            is_restrict: a.is_restrict || b.is_restrict,
            is_atomic: a.is_atomic || b.is_atomic,
        }
    }

    fn ternary_nullptr_type(
        &mut self,
        then_arm: (HirNodeId, ResolvedTypeId, bool),
        else_arm: (HirNodeId, ResolvedTypeId, bool),
        span: Span,
    ) -> Option<ResolvedTypeId> {
        let a_nullptr = self.is_nullptr_expr(then_arm.0);
        let b_nullptr = self.is_nullptr_expr(else_arm.0);
        if !a_nullptr && !b_nullptr {
            return None;
        }
        if a_nullptr && b_nullptr {
            return Some(self.builtins.ptr_void);
        }
        let (other_expr, other_ty, other_ptr) = if a_nullptr { else_arm } else { then_arm };
        if other_ptr {
            return Some(other_ty);
        }
        if self.is_integer_null_const(other_expr) {
            return Some(self.builtins.ptr_void);
        }
        self.error(span, "incompatible operand types in conditional expression");
        Some(self.builtins.error)
    }

    fn ternary_type(
        &mut self,
        then_expr: HirNodeId,
        then_ty: ResolvedTypeId,
        else_expr: HirNodeId,
        else_ty: ResolvedTypeId,
        span: Span,
    ) -> crate::Result<ResolvedTypeId> {
        let a = self.decay_expr_value_type(then_expr, then_ty)?;
        let b = self.decay_expr_value_type(else_expr, else_ty)?;
        let au = self.out.unqualified(a);
        let bu = self.out.unqualified(b);
        if matches!(self.out.ty(au), ResolvedType::Error)
            || matches!(self.out.ty(bu), ResolvedType::Error)
        {
            return Ok(self.builtins.error);
        }
        if self.out.is_void(au) && self.out.is_void(bu) {
            self.check_evaluated_expr(then_expr, then_ty);
            self.check_evaluated_expr(else_expr, else_ty);
            return Ok(self.builtins.void);
        }
        if self.out.is_void(au) || self.out.is_void(bu) {
            self.error(span, "incompatible operand types in conditional expression");
            return Ok(self.builtins.void);
        }
        if self.out.is_arithmetic(au) && self.out.is_arithmetic(bu) {
            if self.check_mixed_float_operands(then_expr, a, else_expr, b, span) {
                return Ok(self.builtins.error);
            }
            return Ok(self.usual_arithmetic_exprs(then_expr, a, else_expr, b));
        }
        if let (ResolvedType::Record(ra), ResolvedType::Record(rb)) =
            (self.out.ty(au), self.out.ty(bu))
        {
            let (ra, rb) = (*ra, *rb);
            if ra == rb {
                if !self.out.records.index(ra).complete {
                    self.error(span, "conditional operand has incomplete record type");
                    return Ok(self.builtins.error);
                }
                return Ok(au);
            }
            self.error(span, "incompatible record types in conditional expression");
            return Ok(self.builtins.error);
        }
        let a_ptr = self.out.is_pointer(au);
        let b_ptr = self.out.is_pointer(bu);
        if a_ptr || b_ptr {
            if let Some(ty) =
                self.ternary_nullptr_type((then_expr, a, a_ptr), (else_expr, b, b_ptr), span)
            {
                return Ok(ty);
            }
            let a_null = self.is_null_pointer_constant(then_expr, then_ty);
            let b_null = self.is_null_pointer_constant(else_expr, else_ty);
            if a_null && b_ptr && (!b_null || !a_ptr) {
                return Ok(b);
            }
            if b_null && a_ptr && (!a_null || !b_ptr) {
                return Ok(a);
            }
            if let (ResolvedType::Pointer(pa), ResolvedType::Pointer(pb)) =
                (self.out.ty(au), self.out.ty(bu))
            {
                let (pa, pb) = (*pa, *pb);
                let (lhs_pointee, lhs_quals) = self.strip_effective_qualifiers(pa)?;
                let (rhs_pointee, rhs_quals) = self.strip_effective_qualifiers(pb)?;
                let merged_quals = Self::merge_qualifiers(lhs_quals, rhs_quals);
                if self.out.is_void(lhs_pointee) || self.out.is_void(rhs_pointee) {
                    let qvoid = self.apply_qualifiers(self.builtins.void, merged_quals)?;
                    return self.intern_ty(ResolvedType::Pointer(qvoid));
                }
                let lhs_pshape = self.pointee_rank_shape_opt(self.expr_rank_shape_opt(then_expr));
                let rhs_pshape = self.pointee_rank_shape_opt(self.expr_rank_shape_opt(else_expr));
                let shapes_ok = lhs_pshape
                    .zip(rhs_pshape)
                    .is_none_or(|(sa, sb)| self.rank_shapes_compatible(sa, sb));
                if self
                    .out
                    .types_compatible_qualified(lhs_pointee, rhs_pointee)
                    && shapes_ok
                {
                    let comp = self.composite_type(lhs_pointee, rhs_pointee)?;
                    let qcomp = self.apply_qualifiers(comp, merged_quals)?;
                    return self.intern_ty(ResolvedType::Pointer(qcomp));
                }
                if self.has_atomic_mismatch(lhs_pointee, rhs_pointee) {
                    self.error(
                        span,
                        "incompatible atomic pointer types in conditional expression",
                    );
                    return Ok(self.builtins.error);
                }
                return Ok(a);
            }
            if self.out.is_integer(au) || self.out.is_integer(bu) {
                return Ok(if a_ptr { a } else { b });
            }
            self.error(span, "incompatible operand types in conditional expression");
            return Ok(self.builtins.error);
        }
        self.error(span, "incompatible operand types in conditional expression");
        Ok(self.builtins.error)
    }

    fn resolve_call(
        &mut self,
        callee: HirNodeId,
        args: &[HirNodeId],
        span: Span,
    ) -> crate::Result<ResolvedTypeId> {
        let callee_ty = self.resolve_expr(callee)?;
        let mut arg_types = Vec::with_capacity(args.len());
        for &arg in args {
            arg_types.push(self.resolve_expr(arg)?);
        }
        let unqual = self.out.unqualified(callee_ty);
        let fn_ty = match self.out.ty(unqual) {
            ResolvedType::Pointer(inner) => self.out.unqualified(*inner),
            _ => unqual,
        };
        let fn_info = match self.out.ty(fn_ty) {
            ResolvedType::Function {
                params,
                ret,
                variadic,
                has_prototype,
            } => Some((params.clone(), *ret, *variadic, *has_prototype)),
            ResolvedType::Error => return Ok(self.builtins.error),
            _ => None,
        };
        if let Some((param_types, ret, variadic, has_prototype)) = fn_info {
            if has_prototype {
                let expected = param_types.len();
                let valid = if variadic {
                    args.len() >= expected
                } else {
                    args.len() == expected
                };
                if !valid {
                    self.error(
                        span,
                        format!(
                            "wrong number of arguments in call (expected {}{}, got {})",
                            if variadic { "at least " } else { "" },
                            expected,
                            args.len()
                        ),
                    );
                }
                for ((&param_ty, &arg), &arg_ty) in
                    param_types.iter().zip(args.iter()).zip(arg_types.iter())
                {
                    self.check_assignable(param_ty, arg, arg_ty, self.cx.span(arg))?;
                }
            }
            let ret_u = self.out.unqualified(ret);
            if !matches!(self.out.ty(ret_u), ResolvedType::Void | ResolvedType::Error)
                && !self.is_complete_object_type(ret_u)
            {
                self.error(span, "calling function with incomplete return type");
            }
            for (&arg, &arg_ty) in args.iter().zip(arg_types.iter()) {
                let decayed = self.decay_expr_value_type(arg, arg_ty)?;
                let au = self.out.unqualified(decayed);
                match *self.out.ty(au) {
                    ResolvedType::Void => {
                        self.error(
                            self.cx.span(arg),
                            "cannot pass `void` expression as argument",
                        );
                    }
                    ResolvedType::Record(rec_id) if !self.out.records.index(rec_id).complete => {
                        self.error(self.cx.span(arg), "argument has incomplete record type");
                    }
                    ResolvedType::Enum(eid) if !self.out.enums.index(eid).complete => {
                        self.error(self.cx.span(arg), "argument has incomplete enum type");
                    }
                    _ => {}
                }
            }
            Ok(ret_u)
        } else {
            self.error(span, "called object is not a function or function pointer");
            Ok(self.builtins.error)
        }
    }

    fn resolve_member(
        &mut self,
        id: HirNodeId,
        base: HirNodeId,
        field: Symbol,
        arrow: bool,
        span: Span,
    ) -> crate::Result<ResolvedTypeId> {
        let base_ty = self.resolve_expr(base)?;
        let (record_ty, base_quals) = if arrow {
            let decayed = self.decay_expr_value_type(base, base_ty)?;
            match self.out.ty(decayed) {
                ResolvedType::Pointer(inner) => {
                    let inner = *inner;
                    (self.out.unqualified(inner), self.out.qualifiers(inner))
                }
                ResolvedType::Error => return Ok(self.builtins.error),
                _ => {
                    self.error(span, "member access with `->` requires a pointer to record");
                    return Ok(self.builtins.error);
                }
            }
        } else {
            (self.out.unqualified(base_ty), self.out.qualifiers(base_ty))
        };
        match self.out.ty(record_ty) {
            ResolvedType::Record(rec_id) => {
                let rec_id = *rec_id;
                if let Some(path) =
                    self.find_record_field_path(rec_id, field, &mut HashSet::default())
                {
                    let mut quals = base_quals;
                    let mut field_ty = record_ty;
                    for &(step_rec, step_idx) in &path {
                        let fty = self.out.records.index(step_rec).fields.index(step_idx).ty;
                        quals = Self::merge_qualifiers(quals, self.out.qualifiers(fty));
                        field_ty = fty;
                    }
                    let &(leaf_rec, leaf_idx) = path.last().unwrap_or(&(rec_id, 0));
                    self.out.member_fields.insert(id, (leaf_rec, leaf_idx));
                    if path.len() > 1 {
                        self.out.member_field_paths.insert(id, path);
                    }
                    self.apply_qualifiers(field_ty, quals)
                } else {
                    self.error(
                        span,
                        format!("no member named `{}` in record", self.symbol_name(field)),
                    );
                    Ok(self.builtins.error)
                }
            }
            ResolvedType::Error => Ok(self.builtins.error),
            _ => {
                self.error(span, "member access on non-record type");
                Ok(self.builtins.error)
            }
        }
    }

    /// Extracts and strips effective CVR (`const`/`volatile`/`restrict`) qualifiers on `ty`,
    /// peeling through nested array layers per C11 §6.7.3p9 while preserving `_Atomic`
    /// qualification on the returned pointee/element type (ISO C11 §6.2.5p26, §6.7.3p2).
    fn strip_effective_qualifiers(
        &mut self,
        mut ty: ResolvedTypeId,
    ) -> crate::Result<(ResolvedTypeId, Qualifiers)> {
        let mut array_layers: Vec<(ResolvedTypeId, ResolvedTypeId, Option<u64>)> = Vec::new();
        let mut merged = Qualifiers::default();
        let leaf = loop {
            let outer_quals = self.out.qualifiers(ty);
            let outer_cvr = Qualifiers {
                is_atomic: false,
                ..outer_quals
            };
            merged = Self::merge_qualifiers(merged, outer_cvr);
            let inner = self.out.unqualified(ty);
            if let ResolvedType::Array { element, length } = *self.out.ty(inner) {
                array_layers.push((inner, element, length));
                ty = element;
            } else if outer_quals.is_atomic {
                break self.intern_ty(ResolvedType::Qualified {
                    inner,
                    qualifiers: Qualifiers {
                        is_atomic: true,
                        ..Qualifiers::default()
                    },
                })?;
            } else {
                break inner;
            }
        };
        let mut cur = leaf;
        for (orig_arr, orig_elem, length) in array_layers.into_iter().rev() {
            cur = if cur == orig_elem {
                orig_arr
            } else {
                self.intern_ty(ResolvedType::Array {
                    element: cur,
                    length,
                })?
            };
        }
        Ok((cur, merged))
    }

    /// Returns `true` if `a` and `b` disagree on `_Atomic` qualification at the top level or
    /// across corresponding nested array element types.
    fn has_atomic_mismatch(&self, mut a: ResolvedTypeId, mut b: ResolvedTypeId) -> bool {
        loop {
            if self.out.qualifiers(a).is_atomic != self.out.qualifiers(b).is_atomic {
                return true;
            }
            let au = self.out.unqualified(a);
            let bu = self.out.unqualified(b);
            match (self.out.ty(au), self.out.ty(bu)) {
                (
                    ResolvedType::Array { element: ea, .. },
                    ResolvedType::Array { element: eb, .. },
                ) => {
                    a = *ea;
                    b = *eb;
                }
                _ => return false,
            }
        }
    }

    /// Checks whether `a` and `b` are compatible after peeling CVR qualifiers at top level and
    /// across nested `Array` elements while requiring matching `_Atomic` qualification (read-only
    /// counterpart of `strip_effective_qualifiers` + `types_compatible_qualified`).
    fn types_compatible_ignoring_effective_qualifiers(
        &self,
        mut a: ResolvedTypeId,
        mut b: ResolvedTypeId,
    ) -> bool {
        loop {
            if self.out.qualifiers(a).is_atomic != self.out.qualifiers(b).is_atomic {
                return false;
            }
            let au = self.out.unqualified(a);
            let bu = self.out.unqualified(b);
            match (self.out.ty(au), self.out.ty(bu)) {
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
                    if la.is_some() && lb.is_some() && la != lb {
                        return false;
                    }
                    a = *ea;
                    b = *eb;
                }
                _ => return self.out.types_compatible(au, bu),
            }
        }
    }

    fn apply_qualifiers(
        &mut self,
        mut ty: ResolvedTypeId,
        mut extra: Qualifiers,
    ) -> crate::Result<ResolvedTypeId> {
        if extra.is_empty() {
            return Ok(ty);
        }
        let mut array_layers: Vec<(ResolvedTypeId, ResolvedTypeId, Option<u64>)> = Vec::new();
        let leaf = loop {
            let merged = Self::merge_qualifiers(self.out.qualifiers(ty), extra);
            let inner = self.out.unqualified(ty);
            if let ResolvedType::Array { element, length } = *self.out.ty(inner) {
                // Per ISO C11 §6.7.3p9, `const`/`volatile`/`restrict` on an array type qualify the
                // element type, whereas `_Atomic` is prohibited on array types (§6.7.3p2) and must
                // never be pushed down onto array elements.
                let elem_quals = Qualifiers {
                    is_atomic: false,
                    ..merged
                };
                if elem_quals.is_empty() {
                    break inner;
                }
                array_layers.push((inner, element, length));
                ty = element;
                extra = elem_quals;
            } else {
                break self.intern_ty(ResolvedType::Qualified {
                    inner,
                    qualifiers: merged,
                })?;
            }
        };
        let mut cur = leaf;
        for (orig_arr, orig_elem, length) in array_layers.into_iter().rev() {
            cur = if cur == orig_elem {
                orig_arr
            } else {
                self.intern_ty(ResolvedType::Array {
                    element: cur,
                    length,
                })?
            };
        }
        Ok(cur)
    }

    fn resolve_index(
        &mut self,
        base: HirNodeId,
        index: HirNodeId,
        span: Span,
    ) -> crate::Result<ResolvedTypeId> {
        let base_ty = self.resolve_expr(base)?;
        let index_ty = self.resolve_expr(index)?;
        let lhs = self.decay_expr_value_type(base, base_ty)?;
        let rhs = self.decay_expr_value_type(index, index_ty)?;
        match (self.out.ty(lhs), self.out.ty(rhs)) {
            (ResolvedType::Pointer(elem), _) => {
                let elem = *elem;
                if !self.out.is_integer(rhs)
                    && !matches!(self.out.ty(self.out.unqualified(rhs)), ResolvedType::Error)
                {
                    self.error(span, "array subscript is not an integer");
                }
                let elem_shape = self.pointee_rank_shape_opt(self.expr_rank_shape_opt(base));
                if !self.is_complete_object_type_with_shape(elem, elem_shape) {
                    self.error(
                        span,
                        "cannot subscript pointer to incomplete or function type",
                    );
                }
                Ok(elem)
            }
            (_, ResolvedType::Pointer(elem)) => {
                let elem = *elem;
                if !self.out.is_integer(lhs)
                    && !matches!(self.out.ty(self.out.unqualified(lhs)), ResolvedType::Error)
                {
                    self.error(span, "array subscript is not an integer");
                }
                let elem_shape = self.pointee_rank_shape_opt(self.expr_rank_shape_opt(index));
                if !self.is_complete_object_type_with_shape(elem, elem_shape) {
                    self.error(
                        span,
                        "cannot subscript pointer to incomplete or function type",
                    );
                }
                Ok(elem)
            }
            (ResolvedType::Error, _) | (_, ResolvedType::Error) => Ok(self.builtins.error),
            _ => {
                self.error(span, "subscripted value is neither an array nor a pointer");
                Ok(self.builtins.error)
            }
        }
    }

    fn resolve_generic_assoc_types(
        &mut self,
        associations: &[GenericAssociation],
        span: Span,
        assoc_types: &mut Vec<Option<ResolvedTypeId>>,
        assoc_shapes: &mut Vec<Option<RankShapeId>>,
    ) -> crate::Result<bool> {
        let mut default_count = 0_usize;
        let mut dup_needs_layout = false;
        for assoc in associations {
            let (assoc_ty, assoc_shape) = if let Some(ty) = assoc.ty {
                let rty = self.resolve_type(ty, span)?;
                let shape = self.rank_shape_for_hir_type(ty, rty)?;
                if !self.is_complete_object_type_with_shape(rty, Some(shape))
                    && !matches!(self.out.ty(self.out.unqualified(rty)), ResolvedType::Error)
                {
                    self.error(
                        span,
                        "`_Generic` association type must be a complete object type",
                    );
                } else if self.rank_shape_is_variably_modified(shape) {
                    self.error(
                        span,
                        "`_Generic` association type cannot be variably modified",
                    );
                }
                let mut saw_dup = false;
                let mut saw_needs_layout = false;
                for (prev_ty, prev_shape) in assoc_types.iter().zip(assoc_shapes.iter()) {
                    if let (Some(pt), Some(ps)) = (*prev_ty, *prev_shape) {
                        match self.generic_types_compat(pt, ps, rty, shape) {
                            GenericCompat::Compatible => {
                                saw_dup = true;
                                break;
                            }
                            GenericCompat::NeedsLayout => {
                                saw_needs_layout = true;
                            }
                            GenericCompat::Incompatible => {}
                        }
                    }
                }
                if saw_dup {
                    self.error(
                        span,
                        "duplicate compatible type in `_Generic` association list",
                    );
                } else if saw_needs_layout {
                    dup_needs_layout = true;
                }
                (Some(rty), Some(shape))
            } else {
                default_count += 1;
                if default_count > 1 {
                    self.error(span, "duplicate `default` association in `_Generic`");
                }
                (None, None)
            };
            assoc_types.push(assoc_ty);
            assoc_shapes.push(assoc_shape);
        }
        Ok(dup_needs_layout)
    }

    fn resolve_generic(
        &mut self,
        id: HirNodeId,
        controlling: HirNodeId,
        associations: &[GenericAssociation],
        selected: Option<usize>,
        span: Span,
    ) -> crate::Result<ResolvedTypeId> {
        self.unevaluated_depth += 1;
        let ctrl_res = self.resolve_expr(controlling);
        self.unevaluated_depth -= 1;
        let ctrl_ty = ctrl_res?;
        let ctrl_decayed = self.decay_value_type(ctrl_ty)?;
        let raw_ctrl_shape = self.expr_rank_shape(controlling, ctrl_ty)?;
        let ctrl_shape = self.decay_rank_shape(raw_ctrl_shape)?;
        let mut assoc_types = Vec::with_capacity(associations.len());
        let mut assoc_shapes = Vec::with_capacity(associations.len());
        let dup_needs_layout = self.resolve_generic_assoc_types(
            associations,
            span,
            &mut assoc_types,
            &mut assoc_shapes,
        )?;
        let ctrl_is_nullptr = self.is_nullptr_expr(controlling);
        let (resolved_match, match_count, match_needs_layout) = if ctrl_is_nullptr {
            (None, 0, false)
        } else {
            self.match_generic_associations(ctrl_decayed, ctrl_shape, &assoc_types, &assoc_shapes)
        };
        let selection_needs_layout = match_needs_layout || dup_needs_layout;
        let chosen = if match_count > 1 || selection_needs_layout {
            None
        } else {
            let frontend_ok = (!self.cx.is_generic_tentative(id))
                .then_some(selected)
                .flatten()
                .filter(|&idx| idx < associations.len())
                .filter(
                    |&idx| match (*assoc_types.index(idx), *assoc_shapes.index(idx)) {
                        (Some(sel_ty), Some(sel_shape)) => {
                            !ctrl_is_nullptr
                                && self.generic_types_compat(
                                    ctrl_decayed,
                                    ctrl_shape,
                                    sel_ty,
                                    sel_shape,
                                ) == GenericCompat::Compatible
                        }
                        (None, _) => resolved_match.is_none(),
                        _ => false,
                    },
                );
            frontend_ok
                .or(resolved_match)
                .or_else(|| assoc_types.iter().position(Option::is_none))
        };
        let mut expr_types = Vec::with_capacity(associations.len());
        for (idx, assoc) in associations.iter().enumerate() {
            let expr_ty = if chosen == Some(idx) {
                self.resolve_expr(assoc.expr)?
            } else {
                self.unevaluated_depth += 1;
                let res = self.resolve_expr(assoc.expr);
                self.unevaluated_depth -= 1;
                res?
            };
            expr_types.push(expr_ty);
        }
        if match_count > 1 {
            self.error(
                span,
                "controlling expression matches multiple `_Generic` associations",
            );
            return Ok(self.builtins.error);
        }
        if selection_needs_layout {
            self.error(
                span,
                "`_Generic` selection requires a target layout to resolve layout-dependent array bounds",
            );
            return Ok(self.builtins.error);
        }
        if let Some(idx) = chosen {
            if self.generic_selection_reaches_self(id, associations.index(idx).expr) {
                self.error(span, "cyclic `_Generic` selection");
                return Ok(self.builtins.error);
            }
            self.out.generic_selections.insert(id, idx);
            Ok(*expr_types.index(idx))
        } else {
            self.error(
                span,
                "controlling expression does not match any `_Generic` association",
            );
            Ok(self.builtins.error)
        }
    }

    fn generic_types_compat(
        &self,
        ta: ResolvedTypeId,
        sa: RankShapeId,
        tb: ResolvedTypeId,
        sb: RankShapeId,
    ) -> GenericCompat {
        if !self.out.types_compatible_qualified(ta, tb) {
            return GenericCompat::Incompatible;
        }
        self.rank_shapes_generic_compat(sa, sb)
    }

    fn match_generic_associations(
        &self,
        ctrl_decayed: ResolvedTypeId,
        ctrl_shape: RankShapeId,
        assoc_types: &[Option<ResolvedTypeId>],
        assoc_shapes: &[Option<RankShapeId>],
    ) -> (Option<usize>, usize, bool) {
        let mut first_match = None;
        let mut match_count = 0_usize;
        let mut needs_layout = false;
        for (idx, (&ty, &shape)) in assoc_types.iter().zip(assoc_shapes.iter()).enumerate() {
            if let (Some(t), Some(s)) = (ty, shape) {
                match self.generic_types_compat(ctrl_decayed, ctrl_shape, t, s) {
                    GenericCompat::Compatible => {
                        if first_match.is_none() {
                            first_match = Some(idx);
                        }
                        match_count += 1;
                    }
                    GenericCompat::NeedsLayout => {
                        needs_layout = true;
                    }
                    GenericCompat::Incompatible => {}
                }
            }
        }
        (first_match, match_count, needs_layout)
    }

    fn generic_selection_reaches_self(&self, id: HirNodeId, mut cur: HirNodeId) -> bool {
        let mut seen: HashSet<HirNodeId> = HashSet::default();
        while seen.insert(cur) {
            if cur == id {
                return true;
            }
            if let HirNode::GenericSelection {
                associations: inner_assocs,
                ..
            } = self.cx.node(cur)
                && let Some(inner_idx) = self.out.generic_selection(cur)
                && let Some(inner_assoc) = inner_assocs.get(inner_idx)
            {
                cur = inner_assoc.expr;
            } else {
                break;
            }
        }
        false
    }

    fn resolve_type(&mut self, id: HirTypeId, span: Span) -> crate::Result<ResolvedTypeId> {
        if self.recursion_depth >= MAX_SEMA_DEPTH {
            self.report_depth_limit(span);
            return Ok(self.builtins.error);
        }
        if self.cx.is_decl_specifier_type(id)
            && let Some(pinned) = self.pinned_specifier_resolutions.get(&id).cloned()
        {
            self.hir_type_ranks.insert(id, pinned.shape);
            self.out.hir_type_map.insert(id, pinned.ty);
            for (alias_hty, alias_sym) in pinned.aliases {
                self.out.type_alias_resolutions.insert(alias_hty, alias_sym);
            }
            return Ok(pinned.ty);
        }
        let cache_ctx = self.current_cache_ctx();
        if let Some(&(cached_ctx, cached_ty, cached_shape)) = self.type_resolve_cache.get(&id)
            && cached_ctx == cache_ctx
        {
            self.hir_type_ranks.insert(id, cached_shape);
            self.out.hir_type_map.insert(id, cached_ty);
            return Ok(cached_ty);
        }
        if !self.consume_sema_visit(span) {
            return Ok(self.builtins.error);
        }
        if !self.resolving_types.insert(id) {
            self.cutoff_events = self.cutoff_events.wrapping_add(1);
            self.error(span, "cyclic type definition");
            return Ok(self.builtins.error);
        }
        let cutoffs_before = self.cutoff_events;
        self.recursion_depth += 1;
        let res = self.resolve_type_inner(id, span);
        self.recursion_depth -= 1;
        let _ = self.resolving_types.remove(&id);
        if let Ok(rty) = res {
            if self.cx.is_decl_specifier_type(id) {
                let shape = self.rank_shape_for_hir_type(id, rty)?;
                let mut aliases = Vec::new();
                self.collect_type_aliases(id, &mut aliases, &mut HashSet::default());
                self.pinned_specifier_resolutions.insert(
                    id,
                    PinnedSpecifier {
                        ty: rty,
                        shape,
                        aliases,
                    },
                );
            }
            if self.current_cache_ctx() == cache_ctx && self.cutoff_events == cutoffs_before {
                let shape = self.rank_shape_for_hir_type(id, rty)?;
                self.type_resolve_cache.insert(id, (cache_ctx, rty, shape));
            }
        }
        res
    }

    #[expect(
        clippy::too_many_lines,
        reason = "resolves all HIR type variants and records corresponding C rank shapes"
    )]
    fn resolve_type_inner(&mut self, id: HirTypeId, span: Span) -> crate::Result<ResolvedTypeId> {
        let mut rank_shape: Option<RankShapeId> = None;
        let resolved = match self.cx.ty(id) {
            HirType::Void => self.builtins.void,
            HirType::Bool => self.builtins.bool_ty,
            HirType::Int { signed, width } => {
                rank_shape = Some(self.intern_rank_shape(RankShape::Int {
                    signed: *signed,
                    width: *width,
                    rank: self.cx.int_type_rank(id),
                })?);
                self.intern_ty(ResolvedType::Int {
                    signed: *signed,
                    width: *width,
                })?
            }
            HirType::Float { bits } => {
                rank_shape = Some(self.intern_rank_shape(RankShape::Float {
                    bits: *bits,
                    rank: self.cx.float_type_rank(id),
                })?);
                self.intern_ty(ResolvedType::Float { bits: *bits })?
            }
            HirType::Pointer(inner) => {
                let inner_rty = self.resolve_type(*inner, span)?;
                let inner_shape = self.rank_shape_for_hir_type(*inner, inner_rty)?;
                rank_shape = Some(self.intern_rank_shape(RankShape::Pointer(inner_shape))?);
                self.intern_ty(ResolvedType::Pointer(inner_rty))?
            }
            HirType::Array { element, length } => {
                let elem_rty = self.resolve_type(*element, span)?;
                let elem_shape = self.rank_shape_for_hir_type(*element, elem_rty)?;
                let mut resolved_len = *length;
                let mut array_bound = resolved_len.map_or(ArrayBound::Unsized, ArrayBound::Known);
                if resolved_len.is_none()
                    && let Some(len_expr) = self.cx.array_length_expr(id)
                {
                    let len_ty = self.resolve_expr(len_expr)?;
                    let len_u = self.out.unqualified(len_ty);
                    if !matches!(self.out.ty(len_u), ResolvedType::Error)
                        && !self.out.is_integer(len_u)
                    {
                        self.error(self.cx.span(len_expr), "array size must have integer type");
                        self.invalid_array_bounds.insert(id);
                        array_bound = ArrayBound::Vla;
                    } else if let Some(val) = self.eval_const_int(len_expr) {
                        if let Ok(len) = u64::try_from(val) {
                            resolved_len = Some(len);
                            array_bound = ArrayBound::Known(len);
                        } else if val < 0 {
                            self.error(self.cx.span(len_expr), "array size cannot be negative");
                            self.invalid_array_bounds.insert(id);
                            array_bound = ArrayBound::Vla;
                        } else {
                            self.error(self.cx.span(len_expr), "array size is too large");
                            self.invalid_array_bounds.insert(id);
                            array_bound = ArrayBound::Vla;
                        }
                    } else if self.layout.is_none()
                        && matches!(
                            self.eval_layout_free_ice(len_expr, &mut ConstEvalCtx::default()),
                            LayoutFreeIce::NeedsLayout
                        )
                    {
                        array_bound = ArrayBound::NeedsLayout;
                    } else {
                        array_bound = ArrayBound::Vla;
                    }
                }
                let elem_u = self.out.unqualified(elem_rty);
                if !matches!(self.out.ty(elem_u), ResolvedType::Error)
                    && !self.is_complete_object_type_with_shape(elem_u, Some(elem_shape))
                {
                    self.error(span, "array element has incomplete or function type");
                } else if let ResolvedType::Record(rec_id) = *self.out.ty(elem_u)
                    && self.out.records.index(rec_id).has_flexible_array
                {
                    self.error(
                        span,
                        "array element cannot have record type containing a flexible array member",
                    );
                }
                rank_shape = Some(self.intern_rank_shape(RankShape::Array {
                    element: elem_shape,
                    bound: array_bound,
                })?);
                self.intern_ty(ResolvedType::Array {
                    element: elem_rty,
                    length: resolved_len,
                })?
            }
            HirType::Function {
                params,
                ret,
                variadic,
            } => {
                // Resolve return type in the enclosing scope before opening prototype scope so
                // tags introduced in the return type remain visible to the enclosing scope.
                let ret_rty = self.resolve_type(*ret, span)?;
                let ret_shape = self.rank_shape_for_hir_type(*ret, ret_rty)?;
                if matches!(
                    self.out.ty(self.out.unqualified(ret_rty)),
                    ResolvedType::Array { .. } | ResolvedType::Function { .. }
                ) {
                    self.error(span, "function cannot return array or function type");
                }
                self.push_scope();
                let mut resolved_params = Vec::with_capacity(params.len());
                let mut param_shapes = Vec::with_capacity(params.len());
                let param_res: crate::Result<()> = (|| {
                    for (index, &param) in params.iter().enumerate() {
                        for &hoisted in self.cx.func_type_param_hoisted(id, index) {
                            self.resolve_item(hoisted)?;
                        }
                        let pty = self.resolve_type(param, span)?;
                        let decayed = self.decay_param_type(pty)?;
                        let raw_pshape = self.rank_shape_for_hir_type(param, pty)?;
                        let pshape = self.decay_rank_shape(raw_pshape)?;
                        if self.out.is_void(decayed) {
                            let is_single_unqualified_void = params.len() == 1
                                && !*variadic
                                && self.cx.func_type_param_name(id, index).is_none()
                                && self.out.qualifiers(pty).is_empty();
                            if !is_single_unqualified_void {
                                self.error(span, "invalid `void` parameter in function type");
                            }
                        }
                        resolved_params.push(decayed);
                        param_shapes.push(pshape);
                        if let Some(pname) = self.cx.func_type_param_name(id, index) {
                            if self.current_scope().values.contains_key(&pname) {
                                self.error(
                                    span,
                                    format!(
                                        "redefinition of parameter `{}`",
                                        self.symbol_name(pname)
                                    ),
                                );
                            }
                            let psym = self.out.symbols.alloc(HirSymbol {
                                name: pname,
                                ty: decayed,
                                kind: HirSymbolKind::PrototypeParam {
                                    func_type: id,
                                    index,
                                },
                                span,
                            })?;
                            self.current_scope_mut().values.insert(pname, psym);
                            self.symbol_ranks.insert(psym, pshape);
                        }
                    }
                    Ok(())
                })();
                self.pop_scope();
                param_res?;
                if resolved_params.len() == 1
                    && !*variadic
                    && self.cx.func_type_param_name(id, 0).is_none()
                    && self.out.is_void(*resolved_params.index(0))
                    && self.out.qualifiers(*resolved_params.index(0)).is_empty()
                {
                    resolved_params.clear();
                    param_shapes.clear();
                }
                let has_prototype = !self.cx.is_unprototyped_func_type(id);
                rank_shape = Some(self.intern_rank_shape(RankShape::Function {
                    params: param_shapes,
                    ret: ret_shape,
                    variadic: *variadic,
                    has_prototype,
                })?);
                self.intern_ty(ResolvedType::Function {
                    params: resolved_params,
                    ret: ret_rty,
                    variadic: *variadic,
                    has_prototype,
                })?
            }
            HirType::Qualified { inner, qualifiers } => {
                let inner_rty = self.resolve_type(*inner, span)?;
                rank_shape = Some(self.rank_shape_for_hir_type(*inner, inner_rty)?);
                let mut eff_quals = *qualifiers;
                if eff_quals.is_atomic {
                    let inner_unqual = self.out.unqualified(inner_rty);
                    let inner_quals = self.out.qualifiers(inner_rty);
                    match self.out.ty(inner_unqual) {
                        ResolvedType::Array { .. } => {
                            self.error(span, "`_Atomic` cannot be applied to an array type");
                            eff_quals.is_atomic = false;
                        }
                        ResolvedType::Function { .. } => {
                            self.error(span, "`_Atomic` cannot be applied to a function type");
                            eff_quals.is_atomic = false;
                        }
                        ResolvedType::Error => {}
                        _ if self.cx.is_atomic_specifier_type(id) => {
                            if inner_quals.is_atomic {
                                self.error(
                                    span,
                                    "`_Atomic` type specifier cannot be applied to an atomic type",
                                );
                            } else if !inner_quals.is_empty() {
                                self.error(
                                    span,
                                    "`_Atomic` type specifier cannot be applied to a qualified type",
                                );
                            }
                        }
                        _ => {}
                    }
                }
                if eff_quals.is_restrict {
                    // ISO C99/C11/C23 §6.7.3p2 & §6.7.3p9: `restrict` applies to the element type
                    // of an array typedef and requires a pointer to an object (non-function) type.
                    let mut target = self.out.unqualified(inner_rty);
                    let mut seen_arr: HashSet<ResolvedTypeId> = HashSet::default();
                    while seen_arr.insert(target)
                        && let ResolvedType::Array { element, .. } = *self.out.ty(target)
                    {
                        target = self.out.unqualified(element);
                    }
                    let valid_restrict = match *self.out.ty(target) {
                        ResolvedType::Error => true,
                        ResolvedType::Pointer(pointee) => !matches!(
                            *self.out.ty(self.out.unqualified(pointee)),
                            ResolvedType::Function { .. }
                        ),
                        _ => false,
                    };
                    if !valid_restrict {
                        self.error(span, "`restrict` requires a pointer to an object type");
                        eff_quals.is_restrict = false;
                    }
                }
                self.apply_qualifiers(inner_rty, eff_quals)?
            }
            HirType::Tag { kind, name } => self.resolve_tag_type(id, *kind, *name, span)?,
            HirType::Named(sym) => match self.lookup_value(*sym) {
                Some(sym_id)
                    if matches!(
                        self.out.symbols.index(sym_id).kind,
                        HirSymbolKind::TypeAlias { .. }
                    ) =>
                {
                    self.out.type_alias_resolutions.insert(id, sym_id);
                    if let Some(&shape) = self.symbol_ranks.get(&sym_id) {
                        rank_shape = Some(shape);
                    }
                    self.out.symbols.index(sym_id).ty
                }
                _ => {
                    let _ = self.out.type_alias_resolutions.remove(&id);
                    self.error(
                        span,
                        format!("unknown type name `{}`", self.symbol_name(*sym)),
                    );
                    self.builtins.error
                }
            },
        };
        let final_shape = match rank_shape {
            Some(shape) => shape,
            None => self.rank_shape_from_resolved(resolved)?,
        };
        self.hir_type_ranks.insert(id, final_shape);
        self.out.hir_type_map.insert(id, resolved);
        Ok(resolved)
    }

    fn rank_shape_for_hir_type(
        &mut self,
        hty: HirTypeId,
        rty: ResolvedTypeId,
    ) -> crate::Result<RankShapeId> {
        if let Some(&shape) = self.hir_type_ranks.get(&hty) {
            return Ok(shape);
        }
        self.rank_shape_from_resolved(rty)
    }

    fn node_target_rank_shape(
        &mut self,
        id: HirNodeId,
        hty: HirTypeId,
        rty: ResolvedTypeId,
    ) -> crate::Result<RankShapeId> {
        if let Some(&shape) = self.node_target_ranks.get(&id) {
            return Ok(shape);
        }
        self.rank_shape_for_hir_type(hty, rty)
    }

    fn node_target_rank_shape_opt(&self, id: HirNodeId, hty: HirTypeId) -> Option<RankShapeId> {
        self.node_target_ranks
            .get(&id)
            .copied()
            .or_else(|| self.hir_type_ranks.get(&hty).copied())
    }

    fn expr_rank_shape_opt(&self, id: HirNodeId) -> Option<RankShapeId> {
        self.node_ranks.get(&id).copied()
    }

    fn strip_hir_type_qualifiers(&self, mut hty: HirTypeId) -> HirTypeId {
        let mut visited: HashSet<HirTypeId> = HashSet::default();
        while visited.insert(hty)
            && let HirType::Qualified { inner, .. } = *self.cx.ty(hty)
        {
            hty = inner;
        }
        hty
    }

    fn collect_type_aliases(
        &self,
        hty: HirTypeId,
        out: &mut Vec<(HirTypeId, HirSymbolId)>,
        visited: &mut HashSet<HirTypeId>,
    ) {
        let mut stack = vec![hty];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            match self.cx.ty(cur) {
                HirType::Named(_) => {
                    if let Some(&sym_id) = self.out.type_alias_resolutions.get(&cur) {
                        out.push((cur, sym_id));
                    }
                }
                HirType::Qualified { inner, .. } | HirType::Pointer(inner) => {
                    stack.push(*inner);
                }
                HirType::Array { element, .. } => {
                    stack.push(*element);
                }
                HirType::Function { params, ret, .. } => {
                    stack.push(*ret);
                    for &p in params.iter().rev() {
                        stack.push(p);
                    }
                }
                _ => {}
            }
        }
    }

    fn record_node_nested_type_aliases(&mut self, node_id: HirNodeId, hty: HirTypeId) {
        let mut nested = Vec::new();
        self.collect_type_aliases(hty, &mut nested, &mut HashSet::default());
        for (alias_hty, sym_id) in nested {
            self.out
                .node_nested_type_alias_resolutions
                .insert((node_id, alias_hty), sym_id);
        }
    }

    fn record_node_type_alias(&mut self, node_id: HirNodeId, hty: HirTypeId) {
        let stripped = self.strip_hir_type_qualifiers(hty);
        match *self.cx.ty(stripped) {
            HirType::Named(_) => {
                if let Some(&sym_id) = self.out.type_alias_resolutions.get(&stripped) {
                    self.out.node_type_alias_resolutions.insert(node_id, sym_id);
                }
            }
            HirType::Pointer(inner) => {
                let inner_stripped = self.strip_hir_type_qualifiers(inner);
                if matches!(self.cx.ty(inner_stripped), HirType::Named(_))
                    && let Some(&sym_id) = self.out.type_alias_resolutions.get(&inner_stripped)
                {
                    self.out
                        .node_pointee_type_alias_resolutions
                        .insert(node_id, sym_id);
                }
            }
            _ => {}
        }
        self.record_node_nested_type_aliases(node_id, hty);
    }

    fn pointee_rank_shape_opt(&self, shape: Option<RankShapeId>) -> Option<RankShapeId> {
        let sid = shape?;
        match self.rank_shape(sid) {
            RankShape::Pointer(inner) | RankShape::Array { element: inner, .. } => Some(*inner),
            RankShape::Function { .. } => Some(sid),
            _ => None,
        }
    }

    fn is_register_lvalue_object(&self, mut id: HirNodeId) -> bool {
        let mut visited: HashSet<HirNodeId> = HashSet::default();
        while visited.insert(id) {
            id = self.unwrap_generic_expr(id);
            match self.cx.node(id) {
                HirNode::Name(_) => {
                    return self.out.resolution(id).is_some_and(|sym_id| {
                        match self.out.symbols.index(sym_id).kind {
                            HirSymbolKind::LocalVar { flags, .. } => {
                                flags.storage == Some(StorageClass::Register)
                            }
                            HirSymbolKind::Param { func, index } => {
                                self.cx.is_register_param(func, index)
                            }
                            _ => false,
                        }
                    });
                }
                HirNode::Member {
                    base, arrow: false, ..
                } => {
                    id = *base;
                }
                HirNode::Index { base, index } => {
                    let base_is_array = self.out.node_type(*base).is_some_and(|t| {
                        matches!(
                            self.out.ty(self.out.unqualified(t)),
                            ResolvedType::Array { .. }
                        )
                    });
                    if base_is_array {
                        id = *base;
                    } else {
                        let index_is_array = self.out.node_type(*index).is_some_and(|t| {
                            matches!(
                                self.out.ty(self.out.unqualified(t)),
                                ResolvedType::Array { .. }
                            )
                        });
                        if index_is_array {
                            id = *index;
                        } else {
                            return false;
                        }
                    }
                }
                _ => return false,
            }
        }
        false
    }

    fn check_register_array_decay(&mut self, expr: HirNodeId, ty: ResolvedTypeId, span: Span) {
        if self.unevaluated_depth > 0 {
            return;
        }
        let unqual = self.out.unqualified(ty);
        if matches!(self.out.ty(unqual), ResolvedType::Array { .. })
            && self.is_register_lvalue_object(expr)
            && self.reported_register_decays.insert(expr)
        {
            self.error(
                span,
                "cannot implicitly convert `register` array to pointer",
            );
        }
    }

    fn decay_expr_value_type(
        &mut self,
        expr: HirNodeId,
        ty: ResolvedTypeId,
    ) -> crate::Result<ResolvedTypeId> {
        self.check_register_array_decay(expr, ty, self.cx.span(expr));
        self.decay_value_type(ty)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iteratively and memoizedly constructs canonical interned RankShapeIds from ResolvedTypeIds"
    )]
    fn rank_shape_from_resolved(&mut self, root: ResolvedTypeId) -> crate::Result<RankShapeId> {
        enum Work {
            Visit(ResolvedTypeId),
            BuildPointer(ResolvedTypeId),
            BuildArray(ResolvedTypeId, ArrayBound),
            BuildFunction {
                key: ResolvedTypeId,
                param_count: usize,
                variadic: bool,
                has_prototype: bool,
            },
        }

        let root_u = self.out.unqualified(root);
        if let Some(&cached) = self.resolved_rank_shapes.get(&root_u) {
            return Ok(cached);
        }
        let mut work = vec![Work::Visit(root_u)];
        let mut results: Vec<RankShapeId> = Vec::new();
        while let Some(item) = work.pop() {
            match item {
                Work::Visit(u) => {
                    if let Some(&cached) = self.resolved_rank_shapes.get(&u) {
                        results.push(cached);
                        continue;
                    }
                    match self.out.ty(u) {
                        ResolvedType::Int { signed, width } => {
                            let id = self.intern_rank_shape(RankShape::Int {
                                signed: *signed,
                                width: *width,
                                rank: None,
                            })?;
                            self.resolved_rank_shapes.insert(u, id);
                            results.push(id);
                        }
                        ResolvedType::Float { bits } => {
                            let id = self.intern_rank_shape(RankShape::Float {
                                bits: *bits,
                                rank: None,
                            })?;
                            self.resolved_rank_shapes.insert(u, id);
                            results.push(id);
                        }
                        ResolvedType::Pointer(inner) => {
                            let inner_u = self.out.unqualified(*inner);
                            work.push(Work::BuildPointer(u));
                            work.push(Work::Visit(inner_u));
                        }
                        ResolvedType::Array { element, length } => {
                            let elem_u = self.out.unqualified(*element);
                            let bound = length.map_or(ArrayBound::Unsized, ArrayBound::Known);
                            work.push(Work::BuildArray(u, bound));
                            work.push(Work::Visit(elem_u));
                        }
                        ResolvedType::Function {
                            params,
                            ret,
                            variadic,
                            has_prototype,
                        } => {
                            let ret_u = self.out.unqualified(*ret);
                            let param_us: Vec<ResolvedTypeId> =
                                params.iter().map(|&p| self.out.unqualified(p)).collect();
                            let param_count = param_us.len();
                            let variadic = *variadic;
                            let has_prototype = *has_prototype;
                            work.push(Work::BuildFunction {
                                key: u,
                                param_count,
                                variadic,
                                has_prototype,
                            });
                            work.push(Work::Visit(ret_u));
                            for pu in param_us.into_iter().rev() {
                                work.push(Work::Visit(pu));
                            }
                        }
                        _ => {
                            let id = self.intern_rank_shape(RankShape::Other(u))?;
                            self.resolved_rank_shapes.insert(u, id);
                            results.push(id);
                        }
                    }
                }
                Work::BuildPointer(u) => {
                    let inner = match results.pop() {
                        Some(id) => id,
                        None => self.intern_rank_shape(RankShape::Other(u))?,
                    };
                    let id = self.intern_rank_shape(RankShape::Pointer(inner))?;
                    self.resolved_rank_shapes.insert(u, id);
                    results.push(id);
                }
                Work::BuildArray(u, bound) => {
                    let element = match results.pop() {
                        Some(id) => id,
                        None => self.intern_rank_shape(RankShape::Other(u))?,
                    };
                    let id = self.intern_rank_shape(RankShape::Array { element, bound })?;
                    self.resolved_rank_shapes.insert(u, id);
                    results.push(id);
                }
                Work::BuildFunction {
                    key,
                    param_count,
                    variadic,
                    has_prototype,
                } => {
                    let ret = match results.pop() {
                        Some(id) => id,
                        None => self.intern_rank_shape(RankShape::Other(key))?,
                    };
                    let start = results.len().saturating_sub(param_count);
                    let params = results.split_off(start);
                    let id = self.intern_rank_shape(RankShape::Function {
                        params,
                        ret,
                        variadic,
                        has_prototype,
                    })?;
                    self.resolved_rank_shapes.insert(key, id);
                    results.push(id);
                }
            }
        }
        match results.pop() {
            Some(id) => Ok(id),
            None => self.intern_rank_shape(RankShape::Other(root_u)),
        }
    }

    fn decay_rank_shape(&mut self, shape: RankShapeId) -> crate::Result<RankShapeId> {
        match *self.rank_shape(shape) {
            RankShape::Array { element, .. } => self.intern_rank_shape(RankShape::Pointer(element)),
            RankShape::Function { .. } => self.intern_rank_shape(RankShape::Pointer(shape)),
            _ => Ok(shape),
        }
    }

    fn expr_rank_shape(
        &mut self,
        id: HirNodeId,
        rty: ResolvedTypeId,
    ) -> crate::Result<RankShapeId> {
        if let Some(&shape) = self.node_ranks.get(&id) {
            return Ok(shape);
        }
        self.rank_shape_from_resolved(rty)
    }

    fn promote_bitfield_rank_shape(
        &mut self,
        bw: u32,
        signed: bool,
        width: IntWidth,
        rank: Option<IntRank>,
    ) -> crate::Result<RankShapeId> {
        let int_width = self.builtins.int_width;
        let int_bits = int_width.bits();
        let shape = if bw < int_bits || (signed && bw == int_bits) {
            RankShape::Int {
                signed: true,
                width: int_width,
                rank: Some(IntRank::Int),
            }
        } else if !signed && bw == int_bits {
            RankShape::Int {
                signed: false,
                width: int_width,
                rank: Some(IntRank::Int),
            }
        } else {
            RankShape::Int {
                signed,
                width,
                rank,
            }
        };
        self.intern_rank_shape(shape)
    }

    fn promote_rank_shape(
        &mut self,
        expr: HirNodeId,
        shape: RankShapeId,
    ) -> crate::Result<RankShapeId> {
        let int_width = self.builtins.int_width;
        let int_bits = int_width.bits();
        let shape_data = self.rank_shape(shape).clone();
        if let Some(bw) = self.out.expr_bit_width(self.cx, expr) {
            match shape_data {
                RankShape::Int {
                    signed,
                    width,
                    rank,
                } => return self.promote_bitfield_rank_shape(bw, signed, width, rank),
                RankShape::Other(id) => match *self.out.ty(self.out.unqualified(id)) {
                    ResolvedType::Bool => {
                        return self.intern_rank_shape(RankShape::Int {
                            signed: true,
                            width: int_width,
                            rank: Some(IntRank::Int),
                        });
                    }
                    ResolvedType::Enum(eid) => {
                        let (es, ew) = self.out.enum_underlying(eid);
                        return self.promote_bitfield_rank_shape(
                            bw,
                            es,
                            ew,
                            Some(self.enum_int_rank(ew)),
                        );
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        match shape_data {
            RankShape::Int { width, .. } if width.bits() < int_bits => {
                self.intern_rank_shape(RankShape::Int {
                    signed: true,
                    width: int_width,
                    rank: Some(IntRank::Int),
                })
            }
            RankShape::Int {
                signed,
                width: _,
                rank: Some(IntRank::PlainChar | IntRank::Char | IntRank::Short),
            } => self.intern_rank_shape(RankShape::Int {
                signed,
                width: int_width,
                rank: Some(IntRank::Int),
            }),
            RankShape::Other(id) => match *self.out.ty(self.out.unqualified(id)) {
                ResolvedType::Bool => self.intern_rank_shape(RankShape::Int {
                    signed: true,
                    width: int_width,
                    rank: Some(IntRank::Int),
                }),
                ResolvedType::Enum(eid) => {
                    let (es, ew) = self.out.enum_underlying(eid);
                    if ew.bits() < int_bits {
                        self.intern_rank_shape(RankShape::Int {
                            signed: true,
                            width: int_width,
                            rank: Some(IntRank::Int),
                        })
                    } else {
                        let erank = self.enum_int_rank(ew);
                        self.intern_rank_shape(RankShape::Int {
                            signed: es,
                            width: ew,
                            rank: Some(erank),
                        })
                    }
                }
                _ => Ok(shape),
            },
            _ => Ok(shape),
        }
    }

    fn default_int_rank(&self, width: IntWidth) -> IntRank {
        match width {
            IntWidth::W8 => IntRank::Char,
            IntWidth::W16 => {
                if self.builtins.int_width == IntWidth::W16 {
                    IntRank::Int
                } else {
                    IntRank::Short
                }
            }
            IntWidth::W32 => {
                if self.builtins.int_width == IntWidth::W16 {
                    IntRank::Long
                } else {
                    IntRank::Int
                }
            }
            IntWidth::W64 => self.enum_int_rank(IntWidth::W64),
        }
    }

    fn usual_arith_rank_shape(
        &mut self,
        lhs: HirNodeId,
        lhs_shape: RankShapeId,
        rhs: HirNodeId,
        rhs_shape: RankShapeId,
        fallback_ty: ResolvedTypeId,
    ) -> crate::Result<RankShapeId> {
        if self.out.is_float(fallback_ty) {
            let lf = match *self.rank_shape(lhs_shape) {
                RankShape::Float { bits, rank } => Some((bits, rank)),
                _ => None,
            };
            let rf = match *self.rank_shape(rhs_shape) {
                RankShape::Float { bits, rank } => Some((bits, rank)),
                _ => None,
            };
            return match (lf, rf) {
                (Some((ba, ra)), Some((bb, rb))) => {
                    let fa = ra.unwrap_or_else(|| default_float_rank(ba));
                    let fb = rb.unwrap_or_else(|| default_float_rank(bb));
                    let (bits, rank) = match fa.cmp(&fb) {
                        core::cmp::Ordering::Greater => (ba, ra),
                        core::cmp::Ordering::Less => (bb, rb),
                        core::cmp::Ordering::Equal => (ba.max(bb), ra.or(rb)),
                    };
                    self.intern_rank_shape(RankShape::Float { bits, rank })
                }
                (Some((bits, rank)), None) | (None, Some((bits, rank))) => {
                    self.intern_rank_shape(RankShape::Float { bits, rank })
                }
                (None, None) => self.rank_shape_from_resolved(fallback_ty),
            };
        }
        let a_id = self.promote_rank_shape(lhs, lhs_shape)?;
        let b_id = self.promote_rank_shape(rhs, rhs_shape)?;
        let (
            &RankShape::Int {
                signed: sa,
                width: wa,
                rank: ra,
            },
            &RankShape::Int {
                signed: sb,
                width: wb,
                rank: rb,
            },
        ) = (self.rank_shape(a_id), self.rank_shape(b_id))
        else {
            return self.rank_shape_from_resolved(fallback_ty);
        };
        let era = ra.unwrap_or_else(|| self.default_int_rank(wa));
        let erb = rb.unwrap_or_else(|| self.default_int_rank(wb));
        if sa == sb {
            let chosen = match (wa.bits(), era).cmp(&(wb.bits(), erb)) {
                core::cmp::Ordering::Greater => RankShape::Int {
                    signed: sa,
                    width: wa,
                    rank: ra,
                },
                core::cmp::Ordering::Less => RankShape::Int {
                    signed: sb,
                    width: wb,
                    rank: rb,
                },
                core::cmp::Ordering::Equal => RankShape::Int {
                    signed: sa,
                    width: wa,
                    rank: ra.or(rb),
                },
            };
            return self.intern_rank_shape(chosen);
        }
        let ((ws, rs, ers), (wu, ru, eru)) = if sa {
            ((wa, ra, era), (wb, rb, erb))
        } else {
            ((wb, rb, erb), (wa, ra, era))
        };
        let chosen = if ws.bits() > wu.bits() {
            RankShape::Int {
                signed: true,
                width: ws,
                rank: rs,
            }
        } else if wu.bits() > ws.bits() || eru >= ers {
            RankShape::Int {
                signed: false,
                width: wu,
                rank: ru,
            }
        } else {
            RankShape::Int {
                signed: false,
                width: ws,
                rank: rs,
            }
        };
        self.intern_rank_shape(chosen)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "mirrors resolve_expr to propagate C integer rank through all expression kinds"
    )]
    fn compute_expr_rank_shape(
        &mut self,
        id: HirNodeId,
        ty: ResolvedTypeId,
    ) -> crate::Result<RankShapeId> {
        let int_shape = RankShape::Int {
            signed: true,
            width: self.builtins.int_width,
            rank: Some(IntRank::Int),
        };
        match self.cx.node(id) {
            HirNode::Name(sym) => {
                if let Some((_, Some((_, shape)))) = self.lookup_value_with_type(*sym) {
                    return Ok(shape);
                }
                if let Some(shape) = self
                    .out
                    .resolution(id)
                    .and_then(|sym_id| self.symbol_ranks.get(&sym_id).copied())
                {
                    Ok(shape)
                } else {
                    self.rank_shape_from_resolved(ty)
                }
            }
            HirNode::IntLiteral(_) => {
                if let ResolvedType::Int { signed, width } = *self.out.ty(self.out.unqualified(ty))
                {
                    self.intern_rank_shape(RankShape::Int {
                        signed,
                        width,
                        rank: self.cx.int_literal_rank(id),
                    })
                } else {
                    self.rank_shape_from_resolved(ty)
                }
            }
            HirNode::CharLiteral { encoding, .. } => match encoding {
                CharEncoding::Narrow => self.intern_rank_shape(int_shape),
                CharEncoding::Utf8 => self.intern_rank_shape(RankShape::Int {
                    signed: false,
                    width: IntWidth::W8,
                    rank: Some(IntRank::Char),
                }),
                CharEncoding::Utf16 => self.intern_rank_shape(RankShape::Int {
                    signed: false,
                    width: IntWidth::W16,
                    rank: Some(IntRank::Short),
                }),
                CharEncoding::Utf32 => self.intern_rank_shape(RankShape::Int {
                    signed: false,
                    width: IntWidth::W32,
                    rank: Some(self.builtins.char32_rank),
                }),
                CharEncoding::Wide => self.intern_rank_shape(RankShape::Int {
                    signed: self.builtins.wchar_signed,
                    width: self.builtins.wchar_width,
                    rank: Some(self.builtins.wchar_rank),
                }),
            },
            HirNode::FloatLiteral(sym) => {
                let bits = match *self.out.ty(self.out.unqualified(ty)) {
                    ResolvedType::Float { bits } => bits,
                    _ => 64,
                };
                let rank = self.float_literal_rank(*sym);
                self.intern_rank_shape(RankShape::Float {
                    bits,
                    rank: Some(rank),
                })
            }
            HirNode::StringLiteral(_) => {
                let len = match *self.out.ty(self.out.unqualified(ty)) {
                    ResolvedType::Array { length, .. } => length,
                    _ => None,
                };
                let (_, signed, width, rank) = self.string_literal_elem_spec(id);
                let elem = self.intern_rank_shape(RankShape::Int {
                    signed,
                    width,
                    rank: Some(rank),
                })?;
                self.intern_rank_shape(RankShape::Array {
                    element: elem,
                    bound: len.map_or(ArrayBound::Unsized, ArrayBound::Known),
                })
            }
            HirNode::Assign { target, .. } => match self.node_ranks.get(target).copied() {
                Some(shape) => Ok(shape),
                None => self.rank_shape_from_resolved(ty),
            },
            HirNode::Postfix { operand, .. } => match self.node_ranks.get(operand).copied() {
                Some(shape) => Ok(shape),
                None => self.rank_shape_from_resolved(ty),
            },
            HirNode::Unary { op, operand } => {
                let op_ty = self.out.node_type(*operand).unwrap_or(self.builtins.error);
                let op_shape = self.expr_rank_shape(*operand, op_ty)?;
                match op {
                    UnaryOp::AddressOf => self.intern_rank_shape(RankShape::Pointer(op_shape)),
                    UnaryOp::Deref => {
                        let decayed = self.decay_rank_shape(op_shape)?;
                        match *self.rank_shape(decayed) {
                            RankShape::Pointer(inner) => Ok(inner),
                            _ => self.rank_shape_from_resolved(ty),
                        }
                    }
                    UnaryOp::Not => self.intern_rank_shape(int_shape),
                    UnaryOp::Plus | UnaryOp::Neg | UnaryOp::BitNot => {
                        let decayed = self.decay_rank_shape(op_shape)?;
                        if self.out.is_float(ty) {
                            Ok(decayed)
                        } else {
                            self.promote_rank_shape(*operand, decayed)
                        }
                    }
                    UnaryOp::PreInc | UnaryOp::PreDec => Ok(op_shape),
                }
            }
            HirNode::Binary { op, lhs, rhs } => {
                let lty = self.out.node_type(*lhs).unwrap_or(self.builtins.error);
                let rty = self.out.node_type(*rhs).unwrap_or(self.builtins.error);
                let raw_l = self.expr_rank_shape(*lhs, lty)?;
                let raw_r = self.expr_rank_shape(*rhs, rty)?;
                let lshape = self.decay_rank_shape(raw_l)?;
                let rshape = self.decay_rank_shape(raw_r)?;
                match op {
                    BinaryOp::Eq
                    | BinaryOp::Ne
                    | BinaryOp::Lt
                    | BinaryOp::Le
                    | BinaryOp::Gt
                    | BinaryOp::Ge
                    | BinaryOp::LogicalAnd
                    | BinaryOp::LogicalOr => self.intern_rank_shape(int_shape),
                    BinaryOp::Add => {
                        if matches!(self.rank_shape(lshape), RankShape::Pointer(_)) {
                            Ok(lshape)
                        } else if matches!(self.rank_shape(rshape), RankShape::Pointer(_)) {
                            Ok(rshape)
                        } else {
                            self.usual_arith_rank_shape(*lhs, lshape, *rhs, rshape, ty)
                        }
                    }
                    BinaryOp::Sub => {
                        if matches!(self.rank_shape(lshape), RankShape::Pointer(_))
                            && !matches!(self.rank_shape(rshape), RankShape::Pointer(_))
                        {
                            Ok(lshape)
                        } else if matches!(self.rank_shape(lshape), RankShape::Pointer(_)) {
                            self.intern_rank_shape(RankShape::Int {
                                signed: true,
                                width: self.builtins.size_width,
                                rank: Some(self.builtins.size_rank),
                            })
                        } else {
                            self.usual_arith_rank_shape(*lhs, lshape, *rhs, rshape, ty)
                        }
                    }
                    BinaryOp::Shl | BinaryOp::Shr => self.promote_rank_shape(*lhs, lshape),
                    BinaryOp::Mul
                    | BinaryOp::Div
                    | BinaryOp::Rem
                    | BinaryOp::BitAnd
                    | BinaryOp::BitOr
                    | BinaryOp::BitXor => {
                        self.usual_arith_rank_shape(*lhs, lshape, *rhs, rshape, ty)
                    }
                }
            }
            HirNode::Ternary {
                then_expr,
                else_expr,
                ..
            } => {
                let tty = self
                    .out
                    .node_type(*then_expr)
                    .unwrap_or(self.builtins.error);
                let ety = self
                    .out
                    .node_type(*else_expr)
                    .unwrap_or(self.builtins.error);
                let raw_t = self.expr_rank_shape(*then_expr, tty)?;
                let raw_e = self.expr_rank_shape(*else_expr, ety)?;
                let tshape = self.decay_rank_shape(raw_t)?;
                let eshape = self.decay_rank_shape(raw_e)?;
                if self.out.is_arithmetic(tty) && self.out.is_arithmetic(ety) {
                    self.usual_arith_rank_shape(*then_expr, tshape, *else_expr, eshape, ty)
                } else if matches!(self.rank_shape(tshape), RankShape::Pointer(_))
                    || matches!(self.rank_shape(eshape), RankShape::Pointer(_))
                {
                    let a_ptr = matches!(self.rank_shape(tshape), RankShape::Pointer(_));
                    let b_ptr = matches!(self.rank_shape(eshape), RankShape::Pointer(_));
                    let a_nullptr = self.is_nullptr_expr(*then_expr);
                    let b_nullptr = self.is_nullptr_expr(*else_expr);
                    let a_null = self.is_null_pointer_constant(*then_expr, tty);
                    let b_null = self.is_null_pointer_constant(*else_expr, ety);
                    if (a_nullptr && b_ptr && !b_nullptr)
                        || (a_null && b_ptr && (!b_null || !a_ptr))
                    {
                        Ok(eshape)
                    } else if (b_nullptr && a_ptr && !a_nullptr)
                        || (b_null && a_ptr && (!a_null || !b_ptr))
                    {
                        Ok(tshape)
                    } else if let (&RankShape::Pointer(pa), &RankShape::Pointer(pb)) =
                        (self.rank_shape(tshape), self.rank_shape(eshape))
                    {
                        if let ResolvedType::Pointer(pointee) =
                            *self.out.ty(self.out.unqualified(ty))
                            && self.out.is_void(pointee)
                        {
                            let void_s =
                                self.intern_rank_shape(RankShape::Other(self.builtins.void))?;
                            self.intern_rank_shape(RankShape::Pointer(void_s))
                        } else {
                            let pointees_compat = (|| -> bool {
                                let au = self.out.unqualified(tty);
                                let bu = self.out.unqualified(ety);
                                let lhs_pointee = match *self.out.ty(au) {
                                    ResolvedType::Pointer(p)
                                    | ResolvedType::Array { element: p, .. } => p,
                                    ResolvedType::Function { .. } => au,
                                    _ => return false,
                                };
                                let rhs_pointee = match *self.out.ty(bu) {
                                    ResolvedType::Pointer(p)
                                    | ResolvedType::Array { element: p, .. } => p,
                                    ResolvedType::Function { .. } => bu,
                                    _ => return false,
                                };
                                self.types_compatible_ignoring_effective_qualifiers(
                                    lhs_pointee,
                                    rhs_pointee,
                                ) && self.rank_shapes_compatible(pa, pb)
                            })();
                            if pointees_compat {
                                let comp = self.composite_rank_shape(pa, pb)?;
                                self.intern_rank_shape(RankShape::Pointer(comp))
                            } else {
                                Ok(tshape)
                            }
                        }
                    } else if a_ptr {
                        Ok(tshape)
                    } else {
                        Ok(eshape)
                    }
                } else {
                    Ok(tshape)
                }
            }
            HirNode::Call { callee, .. } => {
                let cty = self.out.node_type(*callee).unwrap_or(self.builtins.error);
                let callee_shape = self.expr_rank_shape(*callee, cty)?;
                match *self.rank_shape(callee_shape) {
                    RankShape::Function { ret, .. } => Ok(ret),
                    RankShape::Pointer(inner) => match *self.rank_shape(inner) {
                        RankShape::Function { ret, .. } => Ok(ret),
                        _ => self.rank_shape_from_resolved(ty),
                    },
                    _ => self.rank_shape_from_resolved(ty),
                }
            }
            HirNode::Member { .. } => {
                if let Some(shape) = self
                    .out
                    .member_field(id)
                    .and_then(|key| self.field_ranks.get(&key).copied())
                {
                    Ok(shape)
                } else {
                    self.rank_shape_from_resolved(ty)
                }
            }
            HirNode::Index { base, index } => {
                let bty = self.out.node_type(*base).unwrap_or(self.builtins.error);
                let ity = self.out.node_type(*index).unwrap_or(self.builtins.error);
                let raw_b = self.expr_rank_shape(*base, bty)?;
                let raw_i = self.expr_rank_shape(*index, ity)?;
                let bshape = self.decay_rank_shape(raw_b)?;
                let ishape = self.decay_rank_shape(raw_i)?;
                match (self.rank_shape(bshape), self.rank_shape(ishape)) {
                    (&RankShape::Pointer(elem), _) | (_, &RankShape::Pointer(elem)) => Ok(elem),
                    _ => self.rank_shape_from_resolved(ty),
                }
            }
            HirNode::Cast { ty: hty, .. } => self.node_target_rank_shape(id, *hty, ty),
            HirNode::Comma { rhs, .. } => {
                let rty = self.out.node_type(*rhs).unwrap_or(self.builtins.error);
                let raw_r = self.expr_rank_shape(*rhs, rty)?;
                self.decay_rank_shape(raw_r)
            }
            HirNode::SizeofExpr(_)
            | HirNode::SizeofType(_)
            | HirNode::AlignofExpr(_)
            | HirNode::AlignofType(_) => self.intern_rank_shape(RankShape::Int {
                signed: false,
                width: self.builtins.size_width,
                rank: Some(self.builtins.size_rank),
            }),
            HirNode::GenericSelection { associations, .. } => {
                if let Some(shape) = self
                    .out
                    .generic_selection(id)
                    .and_then(|idx| self.node_ranks.get(&associations.index(idx).expr).copied())
                {
                    Ok(shape)
                } else {
                    self.rank_shape_from_resolved(ty)
                }
            }
            HirNode::CompoundLiteral { ty: hty, .. } => {
                let mut shape = self.node_target_rank_shape(id, *hty, ty)?;
                if let (
                    &RankShape::Array { element, .. },
                    &ResolvedType::Array {
                        length: Some(len), ..
                    },
                ) = (
                    self.rank_shape(shape),
                    self.out.ty(self.out.unqualified(ty)),
                ) {
                    shape = self.intern_rank_shape(RankShape::Array {
                        element,
                        bound: ArrayBound::Known(len),
                    })?;
                }
                Ok(shape)
            }
            _ => self.rank_shape_from_resolved(ty),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "checks structural rank-shape compatibility for `_Generic` while distinguishing unresolved layout-dependent array bounds"
    )]
    fn rank_shapes_generic_compat(&self, a: RankShapeId, b: RankShapeId) -> GenericCompat {
        let mut stack = vec![(a, b)];
        let mut visited: HashSet<(RankShapeId, RankShapeId)> = HashSet::default();
        let mut needs_layout = false;
        while let Some((cur_a, cur_b)) = stack.pop() {
            if !visited.insert((cur_a, cur_b)) {
                continue;
            }
            // Do not short-circuit `cur_a == cur_b`: distinct layout-dependent bounds such as
            // `int[sizeof(char)]` and `int[sizeof(double)]` intern to the same `RankShapeId`
            // (`ArrayBound::NeedsLayout`), so structural traversal is required to report
            // `GenericCompat::NeedsLayout` rather than false compatibility.
            match (self.rank_shape(cur_a), self.rank_shape(cur_b)) {
                (
                    RankShape::Int {
                        signed: sa,
                        width: wa,
                        rank: ra,
                    },
                    RankShape::Int {
                        signed: sb,
                        width: wb,
                        rank: rb,
                    },
                ) => {
                    if sa != sb
                        || wa != wb
                        || !match (ra, rb) {
                            (Some(x), Some(y)) => x == y,
                            _ => true,
                        }
                    {
                        return GenericCompat::Incompatible;
                    }
                }
                (
                    RankShape::Float { bits: ba, rank: ra },
                    RankShape::Float { bits: bb, rank: rb },
                ) => {
                    let default_rank = default_float_rank(*ba);
                    if ba != bb || ra.unwrap_or(default_rank) != rb.unwrap_or(default_rank) {
                        return GenericCompat::Incompatible;
                    }
                }
                (RankShape::Pointer(pa), RankShape::Pointer(pb)) => {
                    stack.push((*pa, *pb));
                }
                (
                    RankShape::Array {
                        element: ea,
                        bound: ba,
                    },
                    RankShape::Array {
                        element: eb,
                        bound: bb,
                    },
                ) => {
                    match (*ba, *bb) {
                        (ArrayBound::Known(la), ArrayBound::Known(lb)) if la != lb => {
                            return GenericCompat::Incompatible;
                        }
                        (
                            ArrayBound::NeedsLayout,
                            ArrayBound::Known(_) | ArrayBound::NeedsLayout,
                        )
                        | (ArrayBound::Known(_), ArrayBound::NeedsLayout) => {
                            needs_layout = true;
                        }
                        _ => {}
                    }
                    stack.push((*ea, *eb));
                }
                (
                    RankShape::Function {
                        params: pa,
                        ret: ra,
                        variadic: va,
                        has_prototype: ha,
                    },
                    RankShape::Function {
                        params: pb,
                        ret: rb,
                        variadic: vb,
                        has_prototype: hb,
                    },
                ) => {
                    stack.push((*ra, *rb));
                    match (*ha, *hb) {
                        (true, true) => {
                            if va != vb || pa.len() != pb.len() {
                                return GenericCompat::Incompatible;
                            }
                            for (&xa, &xb) in pa.iter().zip(pb.iter()) {
                                stack.push((xa, xb));
                            }
                        }
                        (true, false) => {
                            if *va || !pa.iter().all(|&p| self.rank_shape_default_arg_promoted(p)) {
                                return GenericCompat::Incompatible;
                            }
                        }
                        (false, true) => {
                            if *vb || !pb.iter().all(|&p| self.rank_shape_default_arg_promoted(p)) {
                                return GenericCompat::Incompatible;
                            }
                        }
                        (false, false) => {}
                    }
                }
                (
                    RankShape::Other(other_id),
                    RankShape::Int {
                        signed,
                        width,
                        rank,
                    },
                )
                | (
                    RankShape::Int {
                        signed,
                        width,
                        rank,
                    },
                    RankShape::Other(other_id),
                ) if matches!(
                    self.out.ty(self.out.unqualified(*other_id)),
                    ResolvedType::Enum(_)
                ) =>
                {
                    if let ResolvedType::Enum(eid) = *self.out.ty(self.out.unqualified(*other_id)) {
                        if !self.out.enums.index(eid).complete {
                            return GenericCompat::Incompatible;
                        }
                        let (es, ew) = self.out.enum_underlying(eid);
                        let erank = self.enum_int_rank(ew);
                        if !(*signed == es && *width == ew && rank.is_none_or(|r| r == erank)) {
                            return GenericCompat::Incompatible;
                        }
                    } else {
                        return GenericCompat::Incompatible;
                    }
                }
                (RankShape::Other(oa), RankShape::Other(ob))
                    if !self.out.types_compatible(*oa, *ob) =>
                {
                    return GenericCompat::Incompatible;
                }
                _ => {}
            }
        }
        if needs_layout {
            GenericCompat::NeedsLayout
        } else {
            GenericCompat::Compatible
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "checks structural rank-shape compatibility across integers, floats, pointers, arrays, functions, and complete enums"
    )]
    fn rank_shapes_compatible(&self, a: RankShapeId, b: RankShapeId) -> bool {
        if a == b {
            return true;
        }
        let mut stack = vec![(a, b)];
        let mut visited: HashSet<(RankShapeId, RankShapeId)> = HashSet::default();
        while let Some((cur_a, cur_b)) = stack.pop() {
            if cur_a == cur_b || !visited.insert((cur_a, cur_b)) {
                continue;
            }
            match (self.rank_shape(cur_a), self.rank_shape(cur_b)) {
                (
                    RankShape::Int {
                        signed: sa,
                        width: wa,
                        rank: ra,
                    },
                    RankShape::Int {
                        signed: sb,
                        width: wb,
                        rank: rb,
                    },
                ) => {
                    if sa != sb
                        || wa != wb
                        || !match (ra, rb) {
                            (Some(x), Some(y)) => x == y,
                            _ => true,
                        }
                    {
                        return false;
                    }
                }
                (
                    RankShape::Float { bits: ba, rank: ra },
                    RankShape::Float { bits: bb, rank: rb },
                ) => {
                    let default_rank = default_float_rank(*ba);
                    if ba != bb || ra.unwrap_or(default_rank) != rb.unwrap_or(default_rank) {
                        return false;
                    }
                }
                (RankShape::Pointer(pa), RankShape::Pointer(pb)) => {
                    stack.push((*pa, *pb));
                }
                (
                    RankShape::Array {
                        element: ea,
                        bound: ba,
                    },
                    RankShape::Array {
                        element: eb,
                        bound: bb,
                    },
                ) => {
                    let la = ba.length();
                    let lb = bb.length();
                    if !(la.is_none() || lb.is_none() || la == lb) {
                        return false;
                    }
                    stack.push((*ea, *eb));
                }
                (
                    RankShape::Function {
                        params: pa,
                        ret: ra,
                        variadic: va,
                        has_prototype: ha,
                    },
                    RankShape::Function {
                        params: pb,
                        ret: rb,
                        variadic: vb,
                        has_prototype: hb,
                    },
                ) => {
                    stack.push((*ra, *rb));
                    match (*ha, *hb) {
                        (true, true) => {
                            if va != vb || pa.len() != pb.len() {
                                return false;
                            }
                            for (&xa, &xb) in pa.iter().zip(pb.iter()) {
                                stack.push((xa, xb));
                            }
                        }
                        (true, false) => {
                            if *va || !pa.iter().all(|&p| self.rank_shape_default_arg_promoted(p)) {
                                return false;
                            }
                        }
                        (false, true) => {
                            if *vb || !pb.iter().all(|&p| self.rank_shape_default_arg_promoted(p)) {
                                return false;
                            }
                        }
                        (false, false) => {}
                    }
                }
                (
                    RankShape::Other(other_id),
                    RankShape::Int {
                        signed,
                        width,
                        rank,
                    },
                )
                | (
                    RankShape::Int {
                        signed,
                        width,
                        rank,
                    },
                    RankShape::Other(other_id),
                ) if matches!(
                    self.out.ty(self.out.unqualified(*other_id)),
                    ResolvedType::Enum(_)
                ) =>
                {
                    if let ResolvedType::Enum(eid) = *self.out.ty(self.out.unqualified(*other_id)) {
                        if !self.out.enums.index(eid).complete {
                            return false;
                        }
                        let (es, ew) = self.out.enum_underlying(eid);
                        let erank = self.enum_int_rank(ew);
                        if !(*signed == es && *width == ew && rank.is_none_or(|r| r == erank)) {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }
                (RankShape::Other(oa), RankShape::Other(ob))
                    if !self.out.types_compatible(*oa, *ob) =>
                {
                    return false;
                }
                _ => {}
            }
        }
        true
    }

    fn rank_shapes_identical(&self, a: RankShapeId, b: RankShapeId) -> bool {
        if a == b {
            return true;
        }
        let mut stack = vec![(a, b)];
        let mut visited: HashSet<(RankShapeId, RankShapeId)> = HashSet::default();
        while let Some((cur_a, cur_b)) = stack.pop() {
            if cur_a == cur_b || !visited.insert((cur_a, cur_b)) {
                continue;
            }
            match (self.rank_shape(cur_a), self.rank_shape(cur_b)) {
                (
                    RankShape::Int {
                        signed: sa,
                        width: wa,
                        rank: ra,
                    },
                    RankShape::Int {
                        signed: sb,
                        width: wb,
                        rank: rb,
                    },
                ) => {
                    if sa != sb
                        || wa != wb
                        || !match (ra, rb) {
                            (Some(x), Some(y)) => x == y,
                            _ => true,
                        }
                    {
                        return false;
                    }
                }
                (
                    RankShape::Float { bits: ba, rank: ra },
                    RankShape::Float { bits: bb, rank: rb },
                ) => {
                    let default_rank = default_float_rank(*ba);
                    if ba != bb || ra.unwrap_or(default_rank) != rb.unwrap_or(default_rank) {
                        return false;
                    }
                }
                (RankShape::Pointer(pa), RankShape::Pointer(pb)) => {
                    stack.push((*pa, *pb));
                }
                (
                    RankShape::Array {
                        element: ea,
                        bound: ba,
                    },
                    RankShape::Array {
                        element: eb,
                        bound: bb,
                    },
                ) => {
                    if ba != bb {
                        return false;
                    }
                    stack.push((*ea, *eb));
                }
                (
                    RankShape::Function {
                        params: pa,
                        ret: ra,
                        variadic: va,
                        has_prototype: ha,
                    },
                    RankShape::Function {
                        params: pb,
                        ret: rb,
                        variadic: vb,
                        has_prototype: hb,
                    },
                ) => {
                    if ha != hb || va != vb || pa.len() != pb.len() {
                        return false;
                    }
                    stack.push((*ra, *rb));
                    for (&xa, &xb) in pa.iter().zip(pb.iter()) {
                        stack.push((xa, xb));
                    }
                }
                (RankShape::Other(oa), RankShape::Other(ob)) => {
                    if !self.out.types_identical_for_typedef(*oa, *ob) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        true
    }

    fn rank_shape_default_arg_promoted(&self, shape: RankShapeId) -> bool {
        !matches!(
            self.rank_shape(shape),
            RankShape::Int {
                rank: Some(IntRank::PlainChar | IntRank::Char | IntRank::Short),
                ..
            }
        )
    }

    fn resolve_inline_tag_def(
        &mut self,
        def_node: HirNodeId,
        kind: TagKind,
        span: Span,
    ) -> crate::Result<Option<ResolvedTypeId>> {
        match kind {
            TagKind::Struct | TagKind::Union => {
                let expected_kind = if kind == TagKind::Struct {
                    RecordKind::Struct
                } else {
                    RecordKind::Union
                };
                if let Some(rec_id) = self.out.record_for_node(def_node) {
                    if self.out.records.index(rec_id).kind != expected_kind {
                        self.error(span, "inline type definition has mismatched record kind");
                    }
                    return Ok(Some(self.intern_ty(ResolvedType::Record(rec_id))?));
                }
                if self.out.enum_for_node(def_node).is_some() {
                    self.error(
                        span,
                        "inline type definition refers to an enum, not a record",
                    );
                    return Ok(Some(self.builtins.error));
                }
            }
            TagKind::Enum => {
                if let Some(enum_id) = self.out.enum_for_node(def_node) {
                    return Ok(Some(self.intern_ty(ResolvedType::Enum(enum_id))?));
                }
                if self.out.record_for_node(def_node).is_some() {
                    self.error(
                        span,
                        "inline type definition refers to a record, not an enum",
                    );
                    return Ok(Some(self.builtins.error));
                }
            }
        }
        Ok(None)
    }

    fn resolve_tag_type(
        &mut self,
        id: HirTypeId,
        kind: TagKind,
        name: Option<Symbol>,
        span: Span,
    ) -> crate::Result<ResolvedTypeId> {
        if let Some(def_node) = self.cx.inline_type_def(id)
            && let Some(resolved) = self.resolve_inline_tag_def(def_node, kind, span)?
        {
            return Ok(resolved);
        }
        match (kind, name) {
            (TagKind::Struct | TagKind::Union, Some(sym)) => {
                let rec_kind = if kind == TagKind::Struct {
                    RecordKind::Struct
                } else {
                    RecordKind::Union
                };
                match self.lookup_tag(sym) {
                    Some(TagEntry::Record(rec_id)) => {
                        if self.out.records.index(rec_id).kind != rec_kind {
                            self.error(
                                span,
                                format!(
                                    "tag `{}` referenced with wrong record kind",
                                    self.symbol_name(sym)
                                ),
                            );
                        }
                        self.intern_ty(ResolvedType::Record(rec_id))
                    }
                    Some(TagEntry::Enum(_)) => {
                        self.error(
                            span,
                            format!(
                                "tag `{}` refers to an enum, not a record",
                                self.symbol_name(sym)
                            ),
                        );
                        Ok(self.builtins.error)
                    }
                    None => {
                        // Forward declaration of an incomplete record tag in the current scope.
                        let rec_id = self.alloc_record(rec_kind, Some(sym), None)?;
                        self.current_scope_mut()
                            .tags
                            .insert(sym, TagEntry::Record(rec_id));
                        self.intern_ty(ResolvedType::Record(rec_id))
                    }
                }
            }
            (TagKind::Struct | TagKind::Union, None) => {
                let rec_kind = if kind == TagKind::Struct {
                    RecordKind::Struct
                } else {
                    RecordKind::Union
                };
                if let Some(rec_id) = self.lookup_anon_record(rec_kind) {
                    self.intern_ty(ResolvedType::Record(rec_id))
                } else {
                    let rec_id = self.alloc_record(rec_kind, None, None)?;
                    self.intern_ty(ResolvedType::Record(rec_id))
                }
            }
            (TagKind::Enum, Some(sym)) => match self.lookup_tag(sym) {
                Some(TagEntry::Enum(enum_id)) => self.intern_ty(ResolvedType::Enum(enum_id)),
                Some(TagEntry::Record(_)) => {
                    self.error(
                        span,
                        format!(
                            "tag `{}` refers to a record, not an enum",
                            self.symbol_name(sym)
                        ),
                    );
                    Ok(self.builtins.error)
                }
                None => {
                    let enum_id = self.alloc_enum(Some(sym), None)?;
                    self.current_scope_mut()
                        .tags
                        .insert(sym, TagEntry::Enum(enum_id));
                    self.intern_ty(ResolvedType::Enum(enum_id))
                }
            },
            (TagKind::Enum, None) => {
                if let Some(enum_id) = self.lookup_anon_enum() {
                    self.intern_ty(ResolvedType::Enum(enum_id))
                } else {
                    let enum_id = self.alloc_enum(None, None)?;
                    self.intern_ty(ResolvedType::Enum(enum_id))
                }
            }
        }
    }

    fn decay_param_type(&mut self, ty: ResolvedTypeId) -> crate::Result<ResolvedTypeId> {
        self.decay(ty, true)
    }

    fn decay_value_type(&mut self, ty: ResolvedTypeId) -> crate::Result<ResolvedTypeId> {
        self.decay(ty, false)
    }

    fn decay(
        &mut self,
        ty: ResolvedTypeId,
        keep_qualifiers: bool,
    ) -> crate::Result<ResolvedTypeId> {
        let outer_quals = self.out.qualifiers(ty);
        let unqual = self.out.unqualified(ty);
        match self.out.ty(unqual) {
            ResolvedType::Array { element, .. } => {
                let elem = self.apply_qualifiers(*element, outer_quals)?;
                self.intern_ty(ResolvedType::Pointer(elem))
            }
            ResolvedType::Function { .. } => self.intern_ty(ResolvedType::Pointer(unqual)),
            _ => Ok(if keep_qualifiers { ty } else { unqual }),
        }
    }

    fn integer_promote(&self, ty: ResolvedTypeId) -> ResolvedTypeId {
        let unqual = self.out.unqualified(ty);
        match *self.out.ty(unqual) {
            ResolvedType::Bool => self.builtins.int_ty,
            ResolvedType::Enum(eid) => {
                let (es, ew) = self.out.enum_underlying(eid);
                if ew.bits() < self.builtins.int_width.bits() {
                    self.builtins.int_ty
                } else {
                    self.builtin_int_for(es, ew)
                }
            }
            ResolvedType::Int { width, .. } if width.bits() < self.builtins.int_width.bits() => {
                self.builtins.int_ty
            }
            _ => unqual,
        }
    }

    fn integer_promote_expr(&self, expr: HirNodeId, ty: ResolvedTypeId) -> ResolvedTypeId {
        let unqual = self.out.unqualified(ty);
        if let Some(bw) = self.out.expr_bit_width(self.cx, expr) {
            let int_bits = self.builtins.int_width.bits();
            return match *self.out.ty(unqual) {
                ResolvedType::Bool => self.builtins.int_ty,
                ResolvedType::Enum(eid) => {
                    let (es, ew) = self.out.enum_underlying(eid);
                    if bw < int_bits || (es && bw == int_bits) {
                        self.builtins.int_ty
                    } else if !es && bw == int_bits {
                        self.builtins.uint_ty
                    } else {
                        self.builtin_int_for(es, ew)
                    }
                }
                ResolvedType::Int { signed, .. } => {
                    if bw < int_bits || (signed && bw == int_bits) {
                        self.builtins.int_ty
                    } else if !signed && bw == int_bits {
                        self.builtins.uint_ty
                    } else {
                        unqual
                    }
                }
                _ => unqual,
            };
        }
        self.integer_promote(ty)
    }

    fn float_expr_is_decimal(&self, expr: HirNodeId, ty: ResolvedTypeId) -> Option<bool> {
        let unqual = self.out.unqualified(ty);
        if !self.out.is_float(unqual) {
            return None;
        }
        let rank = match self
            .expr_rank_shape_opt(expr)
            .map(|sid| self.rank_shape(sid))
        {
            Some(RankShape::Float { bits, rank }) => {
                rank.unwrap_or_else(|| default_float_rank(*bits))
            }
            _ => match *self.out.ty(unqual) {
                ResolvedType::Float { bits } => default_float_rank(bits),
                _ => return None,
            },
        };
        Some(is_decimal_float_rank(rank))
    }

    fn check_mixed_float_operands(
        &mut self,
        lhs: HirNodeId,
        lhs_ty: ResolvedTypeId,
        rhs: HirNodeId,
        rhs_ty: ResolvedTypeId,
        span: Span,
    ) -> bool {
        if let (Some(ld), Some(rd)) = (
            self.float_expr_is_decimal(lhs, lhs_ty),
            self.float_expr_is_decimal(rhs, rhs_ty),
        ) && ld != rd
        {
            self.error(
                span,
                "cannot mix standard floating-point and decimal floating-point types in arithmetic operation",
            );
            return true;
        }
        false
    }

    fn usual_arithmetic_exprs(
        &self,
        lhs_expr: HirNodeId,
        lhs: ResolvedTypeId,
        rhs_expr: HirNodeId,
        rhs: ResolvedTypeId,
    ) -> ResolvedTypeId {
        let lhs = self.out.unqualified(lhs);
        let rhs = self.out.unqualified(rhs);
        match (self.out.ty(lhs), self.out.ty(rhs)) {
            (ResolvedType::Error, _) | (_, ResolvedType::Error) => self.builtins.error,
            (ResolvedType::Float { bits: a }, ResolvedType::Float { bits: b }) => {
                if let (Some(ld), Some(rd)) = (
                    self.float_expr_is_decimal(lhs_expr, lhs),
                    self.float_expr_is_decimal(rhs_expr, rhs),
                ) && ld != rd
                {
                    return self.builtins.error;
                }
                if *a >= *b { lhs } else { rhs }
            }
            (ResolvedType::Float { .. }, _) => lhs,
            (_, ResolvedType::Float { .. }) => rhs,
            _ => {
                let a = self.integer_promote_expr(lhs_expr, lhs);
                let b = self.integer_promote_expr(rhs_expr, rhs);
                match (self.out.ty(a), self.out.ty(b)) {
                    (
                        ResolvedType::Int {
                            signed: sa,
                            width: wa,
                        },
                        ResolvedType::Int {
                            signed: _,
                            width: wb,
                        },
                    ) => {
                        let bits_a = wa.bits();
                        let bits_b = wb.bits();
                        if bits_a > bits_b {
                            a
                        } else if bits_b > bits_a {
                            b
                        } else if !*sa {
                            a
                        } else {
                            b
                        }
                    }
                    _ => a,
                }
            }
        }
    }

    fn rank_shape_has_unresolved_array_bound(&self, mut shape: RankShapeId) -> bool {
        loop {
            match *self.rank_shape(shape) {
                RankShape::Array { element, bound } => {
                    if bound.is_unresolved() {
                        return true;
                    }
                    shape = element;
                }
                RankShape::Pointer(inner) => shape = inner,
                // Per ISO C11 §6.2.5p20 / §6.7.6p3 and C23 N2778, a function type is derived only
                // from its return type; parameter prototype declarations with VLA/VM bounds do not
                // make the enclosing function type itself variably modified.
                RankShape::Function { ret, .. } => shape = ret,
                _ => return false,
            }
        }
    }

    fn rank_shape_is_variably_modified(&self, mut shape: RankShapeId) -> bool {
        loop {
            match *self.rank_shape(shape) {
                RankShape::Array { element, bound } => {
                    if bound.is_vla() {
                        return true;
                    }
                    shape = element;
                }
                RankShape::Pointer(inner) => shape = inner,
                // Per ISO C11 §6.2.5p20 / §6.7.6p3 and C23 N2778, a function type is variably
                // modified only if its return type is variably modified.
                RankShape::Function { ret, .. } => shape = ret,
                _ => return false,
            }
        }
    }

    fn rank_shape_has_unresolved_array_len(&self, mut shape: RankShapeId) -> bool {
        loop {
            match *self.rank_shape(shape) {
                RankShape::Array { element, bound } => {
                    if bound.is_unresolved() {
                        return true;
                    }
                    shape = element;
                }
                _ => return false,
            }
        }
    }

    fn hir_type_has_invalid_bound(&self, ty: HirTypeId) -> bool {
        let mut stack = vec![ty];
        let mut visited: HashSet<HirTypeId> = HashSet::default();
        while let Some(cur) = stack.pop() {
            if self.invalid_array_bounds.contains(&cur) {
                return true;
            }
            if !visited.insert(cur) {
                continue;
            }
            match self.cx.ty(cur) {
                HirType::Array { element, .. }
                | HirType::Pointer(element)
                | HirType::Qualified { inner: element, .. } => {
                    stack.push(*element);
                }
                HirType::Function { params, ret, .. } => {
                    stack.push(*ret);
                    for &p in params {
                        stack.push(p);
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn rank_shape_top_explicit_array_bound(&self, shape: RankShapeId) -> bool {
        matches!(
            self.rank_shape(shape),
            RankShape::Array { bound, .. } if bound.is_explicit()
        )
    }

    fn rank_shape_is_vla(&self, mut shape: RankShapeId) -> bool {
        loop {
            match *self.rank_shape(shape) {
                RankShape::Array { element, bound } => {
                    if bound.is_vla() {
                        return true;
                    }
                    shape = element;
                }
                _ => return false,
            }
        }
    }

    fn eval_char_literal(&self, c: u32, encoding: CharEncoding) -> i128 {
        match encoding {
            CharEncoding::Narrow => {
                if c <= 0xff && self.cx.plain_char_signed() {
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::cast_possible_wrap,
                        reason = "ordinary narrow character constants convert through signed plain char"
                    )]
                    let signed = (c as u8) as i8;
                    i128::from(signed)
                } else {
                    cast_const_int(
                        i128::from(c),
                        &ResolvedType::Int {
                            signed: true,
                            width: self.builtins.int_width,
                        },
                        &self.out,
                    )
                    .unwrap_or_else(|| i128::from(c))
                }
            }
            CharEncoding::Utf8 => i128::from(c & 0xff),
            CharEncoding::Utf16 => i128::from(c & 0xffff),
            CharEncoding::Utf32 => i128::from(c),
            CharEncoding::Wide => cast_const_int(
                i128::from(c),
                &ResolvedType::Int {
                    signed: self.builtins.wchar_signed,
                    width: self.builtins.wchar_width,
                },
                &self.out,
            )
            .unwrap_or_else(|| i128::from(c)),
        }
    }

    fn eval_const_int(&mut self, id: HirNodeId) -> Option<i128> {
        let val = self.eval_const_int_inner(id)?;
        self.out.const_values.insert(id, val);
        Some(val)
    }

    /// Evaluates a floating-point constant (optionally wrapped in unary `+`, `-`, or `_Generic`)
    /// when it appears as the immediate operand of a cast in an integer constant expression
    /// (C11 §6.6p6, C23 §6.6p8).
    fn eval_immediate_float_const(&self, mut id: HirNodeId) -> Option<ImmediateFloat> {
        let mut visited: HashSet<HirNodeId> = HashSet::default();
        let mut negate = false;
        loop {
            id = self.unwrap_generic_expr(id);
            if !visited.insert(id) {
                return None;
            }
            match self.cx.node(id) {
                HirNode::FloatLiteral(sym) => {
                    let text = self.symbol_name(*sym);
                    return match self.float_literal_rank(*sym) {
                        FloatRank::Float | FloatRank::Decimal32 => {
                            let val = crate::float_lit::parse_c_float_f32(text)?;
                            Some(ImmediateFloat::F32(if negate { -val } else { val }))
                        }
                        FloatRank::Decimal128 => {
                            let bits = crate::float_lit::parse_c_float_f128_bits(text)?;
                            let signed_bits = if negate { bits ^ (1_u128 << 127) } else { bits };
                            Some(ImmediateFloat::F128(signed_bits))
                        }
                        _ => {
                            let val = crate::float_lit::parse_c_float_f64(text)?;
                            Some(ImmediateFloat::F64(if negate { -val } else { val }))
                        }
                    };
                }
                HirNode::Name(_) => {
                    let sym_id = self.out.resolution(id)?;
                    if self.initializing_constexpr == Some(sym_id) {
                        return None;
                    }
                    let fv = *self.constexpr_float_values.get(&sym_id)?;
                    return Some(if negate {
                        match fv {
                            ImmediateFloat::F32(v) => ImmediateFloat::F32(-v),
                            ImmediateFloat::F64(v) => ImmediateFloat::F64(-v),
                            ImmediateFloat::F128(bits) => {
                                ImmediateFloat::F128(bits ^ (1_u128 << 127))
                            }
                        }
                    } else {
                        fv
                    });
                }
                HirNode::Unary {
                    op: UnaryOp::Plus,
                    operand,
                } => id = *operand,
                HirNode::Unary {
                    op: UnaryOp::Neg,
                    operand,
                } => {
                    negate = !negate;
                    id = *operand;
                }
                _ => return None,
            }
        }
    }

    fn eval_const_int_inner(&self, id: HirNodeId) -> Option<i128> {
        self.eval_const_int_guarded(id, &mut ConstEvalCtx::default())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates every HIR integer constant-expression form in one guarded recursive dispatch"
    )]
    fn eval_const_int_guarded(&self, id: HirNodeId, visited: &mut ConstEvalCtx) -> Option<i128> {
        if let Some(&cached) = visited.int_memo.get(&id) {
            return cached;
        }
        let key = (id, ConstEvalKind::PureInt);
        let cutoffs_before = visited.enter(key)?;
        let result = (|| match self.cx.node(id) {
            HirNode::IntLiteral(v) => {
                let in_range = if let Some((signed, width)) = self.cx.int_literal_type(id) {
                    int_spec_fits(*v, signed, width)
                } else {
                    *v >= i128::from(i64::MIN) && *v <= i128::from(u64::MAX)
                };
                in_range.then_some(*v)
            }
            HirNode::CharLiteral { value, encoding } => {
                Some(self.eval_char_literal(*value, *encoding))
            }
            HirNode::BoolLiteral(b) => Some(i128::from(*b)),
            HirNode::Name(_) => {
                let sym_id = self.out.resolution(id)?;
                match self.out.symbols.index(sym_id).kind {
                    HirSymbolKind::EnumConst { value, .. } => Some(value),
                    _ => self.out.constexpr_values.get(&sym_id).copied(),
                }
            }
            HirNode::Unary { op, operand } => {
                let v = self.eval_const_int_guarded(*operand, visited)?;
                match op {
                    UnaryOp::Plus => self.cast_to_node_type(id, v),
                    UnaryOp::Neg => self.eval_const_unary_neg(id, v),
                    UnaryOp::Not => Some(i128::from(v == 0)),
                    UnaryOp::BitNot => self.cast_to_node_type(id, !v),
                    _ => None,
                }
            }
            HirNode::Binary { op, lhs, rhs } => {
                self.eval_const_binary_node(id, *op, *lhs, *rhs, visited)
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let c = self.eval_const_int_guarded(*cond, visited)?;
                let (taken, untaken) = if c != 0 {
                    (*then_expr, *else_expr)
                } else {
                    (*else_expr, *then_expr)
                };
                if !self.is_structural_const_int_guarded(untaken, visited) {
                    return None;
                }
                let raw = self.eval_const_int_guarded(taken, visited)?;
                self.cast_to_node_type(id, raw)
            }
            HirNode::Cast { operand, .. } => {
                let resolved = self.out.target_type(id)?;
                let target_ty = self.out.ty(self.out.unqualified(resolved));
                if let Some(fv) = self.eval_immediate_float_const(*operand) {
                    return cast_const_float_to_int(fv, target_ty, &self.out);
                }
                if matches!(target_ty, ResolvedType::Bool)
                    && matches!(
                        self.cx.node(self.unwrap_generic_expr(*operand)),
                        HirNode::Nullptr
                    )
                {
                    return Some(0);
                }
                let v = self.eval_const_int_guarded(*operand, visited)?;
                cast_const_int(v, target_ty, &self.out)
            }
            HirNode::GenericSelection { associations, .. } => {
                let idx = self.out.generic_selection(id)?;
                self.eval_const_int_guarded(associations.get(idx)?.expr, visited)
            }
            HirNode::SizeofType(hir_ty) => {
                let layout = self.layout?;
                let target = self.out.target_type(id)?;
                let shape = self.node_target_rank_shape_opt(id, *hir_ty);
                if shape.is_some_and(|s| self.rank_shape_is_vla(s))
                    || !self.is_complete_object_type_with_shape(target, shape)
                {
                    return None;
                }
                let (size, _) = self.type_size_and_align(target, layout)?;
                i128::try_from(size).ok()
            }
            HirNode::SizeofExpr(operand) => {
                if self.out.is_bit_field_designator(self.cx, *operand) {
                    return None;
                }
                let layout = self.layout?;
                let op_ty = self.out.node_type(*operand)?;
                let shape = self.expr_rank_shape_opt(*operand);
                if shape.is_some_and(|s| self.rank_shape_is_vla(s))
                    || !self.is_complete_object_type_with_shape(op_ty, shape)
                {
                    return None;
                }
                let (size, _) = self.type_size_and_align(op_ty, layout)?;
                i128::try_from(size).ok()
            }
            HirNode::AlignofType(hir_ty) => {
                let layout = self.layout?;
                let target = self.out.target_type(id)?;
                let shape = self.node_target_rank_shape_opt(id, *hir_ty);
                if !self.is_complete_object_type_with_shape(target, shape) {
                    return None;
                }
                let align = self.type_align(target, layout)?;
                Some(i128::from(align))
            }
            HirNode::AlignofExpr(operand) => {
                if self.out.is_bit_field_designator(self.cx, *operand) {
                    return None;
                }
                let layout = self.layout?;
                let op_ty = self.out.node_type(*operand)?;
                let shape = self.expr_rank_shape_opt(*operand);
                if !self.is_complete_object_type_with_shape(op_ty, shape) {
                    return None;
                }
                let align = self.type_align(op_ty, layout)?;
                Some(i128::from(align))
            }
            _ => None,
        })();
        if visited.leave(key, cutoffs_before) {
            visited.int_memo.insert(id, result);
        }
        result
    }

    fn is_structural_const_int_guarded(&self, id: HirNodeId, visited: &mut ConstEvalCtx) -> bool {
        if let Some(&cached) = visited.structural_int_memo.get(&id) {
            return cached;
        }
        let key = (id, ConstEvalKind::StructuralInt);
        let Some(cutoffs_before) = visited.enter(key) else {
            return false;
        };
        let res = match self.cx.node(id) {
            HirNode::IntLiteral(_) | HirNode::CharLiteral { .. } | HirNode::BoolLiteral(_) => true,
            HirNode::Name(_) => self.out.resolution(id).is_some_and(|sym_id| {
                if self.initializing_constexpr == Some(sym_id) {
                    return false;
                }
                match self.out.symbols.index(sym_id).kind {
                    HirSymbolKind::EnumConst { .. } => true,
                    _ => self.out.constexpr_values.contains_key(&sym_id),
                }
            }),
            HirNode::Unary { op, operand } => {
                matches!(
                    op,
                    UnaryOp::Plus | UnaryOp::Neg | UnaryOp::Not | UnaryOp::BitNot
                ) && self.is_structural_const_int_guarded(*operand, visited)
            }
            HirNode::Binary { lhs, rhs, .. } => {
                self.is_structural_const_int_guarded(*lhs, visited)
                    && self.is_structural_const_int_guarded(*rhs, visited)
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.is_structural_const_int_guarded(*cond, visited)
                    && self.is_structural_const_int_guarded(*then_expr, visited)
                    && self.is_structural_const_int_guarded(*else_expr, visited)
            }
            HirNode::Cast { operand, .. } => self.out.target_type(id).is_some_and(|resolved| {
                let target_ty = self.out.ty(self.out.unqualified(resolved));
                if !self.out.is_integer(resolved) {
                    return false;
                }
                if self.eval_immediate_float_const(*operand).is_some() {
                    return true;
                }
                if matches!(target_ty, ResolvedType::Bool)
                    && matches!(
                        self.cx.node(self.unwrap_generic_expr(*operand)),
                        HirNode::Nullptr
                    )
                {
                    return true;
                }
                self.is_structural_const_int_guarded(*operand, visited)
            }),
            HirNode::GenericSelection { associations, .. } => self
                .out
                .generic_selection(id)
                .and_then(|idx| associations.get(idx))
                .is_some_and(|assoc| self.is_structural_const_int_guarded(assoc.expr, visited)),
            HirNode::SizeofType(hir_ty) => self.out.target_type(id).is_some_and(|ty| {
                let shape = self.node_target_rank_shape_opt(id, *hir_ty);
                !shape.is_some_and(|s| self.rank_shape_is_vla(s))
                    && self.is_complete_object_type_with_shape(ty, shape)
            }),
            HirNode::SizeofExpr(operand) => {
                !self.out.is_bit_field_designator(self.cx, *operand)
                    && self.out.node_type(*operand).is_some_and(|ty| {
                        let shape = self.expr_rank_shape_opt(*operand);
                        !shape.is_some_and(|s| self.rank_shape_is_vla(s))
                            && self.is_complete_object_type_with_shape(ty, shape)
                    })
            }
            HirNode::AlignofType(hir_ty) => self.out.target_type(id).is_some_and(|ty| {
                let shape = self.node_target_rank_shape_opt(id, *hir_ty);
                self.is_complete_object_type_with_shape(ty, shape)
            }),
            HirNode::AlignofExpr(operand) => {
                !self.out.is_bit_field_designator(self.cx, *operand)
                    && self.out.node_type(*operand).is_some_and(|ty| {
                        let shape = self.expr_rank_shape_opt(*operand);
                        self.is_complete_object_type_with_shape(ty, shape)
                    })
            }
            _ => false,
        };
        if visited.leave(key, cutoffs_before) {
            visited.structural_int_memo.insert(id, res);
        }
        res
    }

    fn init_contains_reported_nonconst_cl(&self, init: &HirInit) -> bool {
        if self.reported_nonconst_compound_lits.is_empty() {
            return false;
        }
        let mut exprs: Vec<HirNodeId> = Vec::new();
        let mut inits: Vec<&HirInit> = vec![init];
        while let Some(cur) = inits.pop() {
            match cur {
                HirInit::Expr(e) => exprs.push(*e),
                HirInit::List(entries) => {
                    for entry in entries {
                        inits.push(&entry.value);
                    }
                }
            }
        }
        let mut seen: HashSet<HirNodeId> = HashSet::default();
        while let Some(id) = exprs.pop() {
            if !seen.insert(id) {
                continue;
            }
            if self.reported_nonconst_compound_lits.contains(&id) {
                return true;
            }
            match self.cx.node(id) {
                HirNode::Unary { operand, .. }
                | HirNode::Postfix { operand, .. }
                | HirNode::Cast { operand, .. }
                | HirNode::Member { base: operand, .. } => exprs.push(*operand),
                HirNode::Binary { lhs, rhs, .. }
                | HirNode::Assign {
                    target: lhs,
                    value: rhs,
                    ..
                }
                | HirNode::Comma { lhs, rhs }
                | HirNode::Index {
                    base: lhs,
                    index: rhs,
                } => {
                    exprs.push(*lhs);
                    exprs.push(*rhs);
                }
                HirNode::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } => {
                    exprs.push(*cond);
                    exprs.push(*then_expr);
                    exprs.push(*else_expr);
                }
                HirNode::GenericSelection { associations, .. } => {
                    if let Some(idx) = self.out.generic_selection(id)
                        && let Some(assoc) = associations.get(idx)
                    {
                        exprs.push(assoc.expr);
                    }
                }
                HirNode::CompoundLiteral { init: sub_init, .. } => {
                    let mut sub_inits: Vec<&HirInit> = vec![sub_init];
                    while let Some(cur) = sub_inits.pop() {
                        match cur {
                            HirInit::Expr(e) => exprs.push(*e),
                            HirInit::List(entries) => {
                                for entry in entries {
                                    sub_inits.push(&entry.value);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        false
    }

    #[expect(
        clippy::too_many_lines,
        reason = "distinguishes genuine layout-dependent ICEs from layout-independent UB/overflow failures when layout is None"
    )]
    fn eval_layout_free_ice(&self, id: HirNodeId, visited: &mut ConstEvalCtx) -> LayoutFreeIce {
        if let Some(&cached) = visited.layout_free_ice_memo.get(&id) {
            return cached;
        }
        let key = (id, ConstEvalKind::LayoutFreeIce);
        let Some(cutoffs_before) = visited.enter(key) else {
            return LayoutFreeIce::Invalid;
        };
        let res = (|| match self.cx.node(id) {
            HirNode::IntLiteral(v) => {
                let in_range = if let Some((signed, width)) = self.cx.int_literal_type(id) {
                    int_spec_fits(*v, signed, width)
                } else {
                    *v >= i128::from(i64::MIN) && *v <= i128::from(u64::MAX)
                };
                if in_range {
                    LayoutFreeIce::Value(*v)
                } else {
                    LayoutFreeIce::Invalid
                }
            }
            HirNode::CharLiteral { value, encoding } => {
                LayoutFreeIce::Value(self.eval_char_literal(*value, *encoding))
            }
            HirNode::BoolLiteral(b) => LayoutFreeIce::Value(i128::from(*b)),
            HirNode::Name(_) => self
                .out
                .resolution(id)
                .map_or(LayoutFreeIce::Invalid, |sym| {
                    if self.initializing_constexpr == Some(sym) {
                        return LayoutFreeIce::Invalid;
                    }
                    match self.out.symbols.index(sym).kind {
                        HirSymbolKind::EnumConst { value, .. } => LayoutFreeIce::Value(value),
                        _ => self
                            .out
                            .constexpr_values
                            .get(&sym)
                            .copied()
                            .map_or(LayoutFreeIce::Invalid, LayoutFreeIce::Value),
                    }
                }),
            HirNode::SizeofType(_)
            | HirNode::SizeofExpr(_)
            | HirNode::AlignofType(_)
            | HirNode::AlignofExpr(_) => {
                if self.is_structural_const_int_guarded(id, visited) {
                    LayoutFreeIce::NeedsLayout
                } else {
                    LayoutFreeIce::Invalid
                }
            }
            HirNode::GenericSelection { associations, .. } => self
                .out
                .generic_selection(id)
                .and_then(|idx| associations.get(idx))
                .map_or(LayoutFreeIce::Invalid, |assoc| {
                    self.eval_layout_free_ice(assoc.expr, visited)
                }),
            HirNode::Unary { op, operand } => match self.eval_layout_free_ice(*operand, visited) {
                LayoutFreeIce::Invalid => LayoutFreeIce::Invalid,
                LayoutFreeIce::NeedsLayout => {
                    if matches!(
                        op,
                        UnaryOp::Plus | UnaryOp::Neg | UnaryOp::Not | UnaryOp::BitNot
                    ) {
                        LayoutFreeIce::NeedsLayout
                    } else {
                        LayoutFreeIce::Invalid
                    }
                }
                LayoutFreeIce::Value(v) => match op {
                    UnaryOp::Plus => self
                        .cast_to_node_type(id, v)
                        .map_or(LayoutFreeIce::Invalid, LayoutFreeIce::Value),
                    UnaryOp::Neg => self
                        .eval_const_unary_neg(id, v)
                        .map_or(LayoutFreeIce::Invalid, LayoutFreeIce::Value),
                    UnaryOp::Not => LayoutFreeIce::Value(i128::from(v == 0)),
                    UnaryOp::BitNot => self
                        .cast_to_node_type(id, !v)
                        .map_or(LayoutFreeIce::Invalid, LayoutFreeIce::Value),
                    _ => LayoutFreeIce::Invalid,
                },
            },
            HirNode::Cast { operand, .. } => {
                let Some(resolved) = self.out.target_type(id) else {
                    return LayoutFreeIce::Invalid;
                };
                if !self.out.is_integer(resolved) {
                    return LayoutFreeIce::Invalid;
                }
                let target_ty = self.out.ty(self.out.unqualified(resolved));
                if let Some(fv) = self.eval_immediate_float_const(*operand) {
                    return cast_const_float_to_int(fv, target_ty, &self.out)
                        .map_or(LayoutFreeIce::Invalid, LayoutFreeIce::Value);
                }
                if matches!(target_ty, ResolvedType::Bool)
                    && matches!(
                        self.cx.node(self.unwrap_generic_expr(*operand)),
                        HirNode::Nullptr
                    )
                {
                    return LayoutFreeIce::Value(0);
                }
                match self.eval_layout_free_ice(*operand, visited) {
                    LayoutFreeIce::Invalid => LayoutFreeIce::Invalid,
                    LayoutFreeIce::NeedsLayout => LayoutFreeIce::NeedsLayout,
                    LayoutFreeIce::Value(v) => cast_const_int(v, target_ty, &self.out)
                        .map_or(LayoutFreeIce::Invalid, LayoutFreeIce::Value),
                }
            }
            HirNode::Binary { op, lhs, rhs } => match op {
                BinaryOp::LogicalAnd => match self.eval_layout_free_ice(*lhs, visited) {
                    LayoutFreeIce::Invalid => LayoutFreeIce::Invalid,
                    LayoutFreeIce::Value(0) => {
                        if self.is_structural_const_int_guarded(*rhs, visited) {
                            LayoutFreeIce::Value(0)
                        } else {
                            LayoutFreeIce::Invalid
                        }
                    }
                    LayoutFreeIce::Value(_) => match self.eval_layout_free_ice(*rhs, visited) {
                        LayoutFreeIce::Invalid => LayoutFreeIce::Invalid,
                        LayoutFreeIce::NeedsLayout => LayoutFreeIce::NeedsLayout,
                        LayoutFreeIce::Value(r) => LayoutFreeIce::Value(i128::from(r != 0)),
                    },
                    LayoutFreeIce::NeedsLayout => {
                        if self.is_structural_const_int_guarded(*rhs, visited) {
                            LayoutFreeIce::NeedsLayout
                        } else {
                            LayoutFreeIce::Invalid
                        }
                    }
                },
                BinaryOp::LogicalOr => match self.eval_layout_free_ice(*lhs, visited) {
                    LayoutFreeIce::Invalid => LayoutFreeIce::Invalid,
                    LayoutFreeIce::Value(v) if v != 0 => {
                        if self.is_structural_const_int_guarded(*rhs, visited) {
                            LayoutFreeIce::Value(1)
                        } else {
                            LayoutFreeIce::Invalid
                        }
                    }
                    LayoutFreeIce::Value(_) => match self.eval_layout_free_ice(*rhs, visited) {
                        LayoutFreeIce::Invalid => LayoutFreeIce::Invalid,
                        LayoutFreeIce::NeedsLayout => LayoutFreeIce::NeedsLayout,
                        LayoutFreeIce::Value(r) => LayoutFreeIce::Value(i128::from(r != 0)),
                    },
                    LayoutFreeIce::NeedsLayout => {
                        if self.is_structural_const_int_guarded(*rhs, visited) {
                            LayoutFreeIce::NeedsLayout
                        } else {
                            LayoutFreeIce::Invalid
                        }
                    }
                },
                _ => {
                    let l = self.eval_layout_free_ice(*lhs, visited);
                    let r = self.eval_layout_free_ice(*rhs, visited);
                    match (l, r) {
                        (LayoutFreeIce::Invalid, _) | (_, LayoutFreeIce::Invalid) => {
                            LayoutFreeIce::Invalid
                        }
                        (LayoutFreeIce::Value(a), LayoutFreeIce::Value(b)) => self
                            .eval_const_int_binop_values(id, *op, *lhs, *rhs, a, b)
                            .map_or(LayoutFreeIce::Invalid, LayoutFreeIce::Value),
                        _ => {
                            if matches!(op, BinaryOp::Div | BinaryOp::Rem)
                                && r == LayoutFreeIce::Value(0)
                            {
                                LayoutFreeIce::Invalid
                            } else if matches!(op, BinaryOp::Shl | BinaryOp::Shr) {
                                let (unsigned, op_bits) =
                                    match self.const_binary_operand_type(*op, *lhs, *rhs) {
                                        Some(ResolvedType::Int { signed, width }) => {
                                            (!*signed, width.bits())
                                        }
                                        Some(ResolvedType::Enum(eid)) => {
                                            let (es, ew) = self.out.enum_underlying(*eid);
                                            (!es, ew.bits())
                                        }
                                        Some(ResolvedType::Bool) => (true, 1),
                                        _ => (false, self.builtins.int_width.bits()),
                                    };
                                let bad_shift = matches!(r, LayoutFreeIce::Value(b) if u32::try_from(b).ok().is_none_or(|s| s >= op_bits));
                                let bad_neg_lhs = *op == BinaryOp::Shl
                                    && !unsigned
                                    && matches!(l, LayoutFreeIce::Value(a) if a < 0);
                                if bad_shift || bad_neg_lhs {
                                    LayoutFreeIce::Invalid
                                } else {
                                    LayoutFreeIce::NeedsLayout
                                }
                            } else {
                                LayoutFreeIce::NeedsLayout
                            }
                        }
                    }
                }
            },
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => match self.eval_layout_free_ice(*cond, visited) {
                LayoutFreeIce::Invalid => LayoutFreeIce::Invalid,
                LayoutFreeIce::Value(c) => {
                    let (taken, untaken) = if c != 0 {
                        (*then_expr, *else_expr)
                    } else {
                        (*else_expr, *then_expr)
                    };
                    if self.is_structural_const_int_guarded(untaken, visited) {
                        match self.eval_layout_free_ice(taken, visited) {
                            LayoutFreeIce::Invalid => LayoutFreeIce::Invalid,
                            LayoutFreeIce::NeedsLayout => LayoutFreeIce::NeedsLayout,
                            LayoutFreeIce::Value(raw) => self
                                .cast_to_node_type(id, raw)
                                .map_or(LayoutFreeIce::Invalid, LayoutFreeIce::Value),
                        }
                    } else {
                        LayoutFreeIce::Invalid
                    }
                }
                LayoutFreeIce::NeedsLayout => {
                    if self.is_structural_const_int_guarded(*then_expr, visited)
                        && self.is_structural_const_int_guarded(*else_expr, visited)
                    {
                        LayoutFreeIce::NeedsLayout
                    } else {
                        LayoutFreeIce::Invalid
                    }
                }
            },
            _ => LayoutFreeIce::Invalid,
        })();
        if visited.leave(key, cutoffs_before) {
            visited.layout_free_ice_memo.insert(id, res);
        }
        res
    }

    fn eval_const_binary_node(
        &self,
        id: HirNodeId,
        op: BinaryOp,
        lhs: HirNodeId,
        rhs: HirNodeId,
        visited: &mut ConstEvalCtx,
    ) -> Option<i128> {
        let a = self.eval_const_int_guarded(lhs, visited)?;
        let eval_op = match op {
            BinaryOp::LogicalAnd => {
                if a == 0 {
                    return self
                        .is_structural_const_int_guarded(rhs, visited)
                        .then_some(0);
                }
                return Some(i128::from(self.eval_const_int_guarded(rhs, visited)? != 0));
            }
            BinaryOp::LogicalOr => {
                if a != 0 {
                    return self
                        .is_structural_const_int_guarded(rhs, visited)
                        .then_some(1);
                }
                return Some(i128::from(self.eval_const_int_guarded(rhs, visited)? != 0));
            }
            BinaryOp::Add => EvalBinOp::Add,
            BinaryOp::Sub => EvalBinOp::Sub,
            BinaryOp::Mul => EvalBinOp::Mul,
            BinaryOp::Div => EvalBinOp::Div,
            BinaryOp::Rem => EvalBinOp::Rem,
            BinaryOp::Eq => EvalBinOp::Eq,
            BinaryOp::Ne => EvalBinOp::Ne,
            BinaryOp::Lt => EvalBinOp::Lt,
            BinaryOp::Le => EvalBinOp::Le,
            BinaryOp::Gt => EvalBinOp::Gt,
            BinaryOp::Ge => EvalBinOp::Ge,
            BinaryOp::BitAnd => EvalBinOp::BitAnd,
            BinaryOp::BitOr => EvalBinOp::BitOr,
            BinaryOp::BitXor => EvalBinOp::BitXor,
            BinaryOp::Shl | BinaryOp::Shr => {
                let b = self.eval_const_int_guarded(rhs, visited)?;
                return self.eval_const_int_binop_values(id, op, lhs, rhs, a, b);
            }
        };
        let b = self.eval_const_int_guarded(rhs, visited)?;
        let _ = eval_op;
        self.eval_const_int_binop_values(id, op, lhs, rhs, a, b)
    }

    fn eval_const_unary_neg(&self, id: HirNodeId, v: i128) -> Option<i128> {
        let node_ty = self
            .out
            .node_type(id)
            .map(|t| self.out.ty(self.out.unqualified(t)));
        let (unsigned, op_bits) = match node_ty {
            Some(ResolvedType::Int { signed, width }) => (!*signed, width.bits()),
            Some(ResolvedType::Enum(eid)) => {
                let (es, ew) = self.out.enum_underlying(*eid);
                (!es, ew.bits())
            }
            Some(ResolvedType::Bool) => (true, 1),
            _ => (false, self.builtins.int_width.bits()),
        };
        let neg = if unsigned {
            v.wrapping_neg()
        } else {
            let cv = node_ty.map_or(v, |t| cast_const_int(v, t, &self.out).unwrap_or(v));
            cv.checked_neg().filter(|&r| fits_signed_bits(r, op_bits))?
        };
        self.cast_to_node_type(id, neg)
    }

    fn eval_const_int_binop_values(
        &self,
        id: HirNodeId,
        op: BinaryOp,
        lhs: HirNodeId,
        rhs: HirNodeId,
        a: i128,
        b: i128,
    ) -> Option<i128> {
        let op_ty = self.const_binary_operand_type(op, lhs, rhs);
        let ca = op_ty.map_or(a, |t| cast_const_int(a, t, &self.out).unwrap_or(a));
        let (unsigned, op_bits) = match op_ty {
            Some(ResolvedType::Int { signed, width }) => (!*signed, width.bits()),
            Some(ResolvedType::Enum(eid)) => {
                let (es, ew) = self.out.enum_underlying(*eid);
                (!es, ew.bits())
            }
            Some(ResolvedType::Bool) => (true, 1),
            _ => (false, self.builtins.int_width.bits()),
        };
        if matches!(op, BinaryOp::Shl | BinaryOp::Shr) {
            let shift = u32::try_from(b).ok().filter(|&s| s < op_bits)?;
            #[expect(
                clippy::cast_sign_loss,
                reason = "unsigned C constant shift operates on two's-complement bit patterns"
            )]
            let res = match op {
                BinaryOp::Shl if unsigned => ((ca as u128).wrapping_shl(shift)).cast_signed(),
                BinaryOp::Shl => {
                    let max_val = signed_int_bounds(op_bits).1;
                    if ca < 0 || ca > (max_val >> shift) {
                        return None;
                    }
                    ca << shift
                }
                _ if unsigned => ((ca as u128).wrapping_shr(shift)).cast_signed(),
                _ => ca.wrapping_shr(shift),
            };
            return self.cast_to_node_type(id, res);
        }
        let eval_op = match op {
            BinaryOp::Add => EvalBinOp::Add,
            BinaryOp::Sub => EvalBinOp::Sub,
            BinaryOp::Mul => EvalBinOp::Mul,
            BinaryOp::Div => EvalBinOp::Div,
            BinaryOp::Rem => EvalBinOp::Rem,
            BinaryOp::Eq => EvalBinOp::Eq,
            BinaryOp::Ne => EvalBinOp::Ne,
            BinaryOp::Lt => EvalBinOp::Lt,
            BinaryOp::Le => EvalBinOp::Le,
            BinaryOp::Gt => EvalBinOp::Gt,
            BinaryOp::Ge => EvalBinOp::Ge,
            BinaryOp::BitAnd => EvalBinOp::BitAnd,
            BinaryOp::BitOr => EvalBinOp::BitOr,
            BinaryOp::BitXor => EvalBinOp::BitXor,
            _ => return None,
        };
        let cb = op_ty.map_or(b, |t| cast_const_int(b, t, &self.out).unwrap_or(b));
        let res = eval_const_binary(eval_op, ca, cb, unsigned, op_bits)?;
        self.cast_to_node_type(id, res)
    }

    fn type_align(&self, mut ty: ResolvedTypeId, layout: ResolveLayout) -> Option<u64> {
        loop {
            let unqual = self.out.unqualified(ty);
            if let ResolvedType::Array { element, .. } = *self.out.ty(unqual) {
                ty = element;
            } else {
                break;
            }
        }
        let mut memo: HashMap<RecordDefId, Option<(u128, u64)>> = HashMap::default();
        self.type_size_and_align_inner(ty, layout, &mut HashSet::default(), &mut memo, 0)
            .map(|(_, align)| align)
    }

    fn type_size_and_align(
        &self,
        ty: ResolvedTypeId,
        layout: ResolveLayout,
    ) -> Option<(u128, u64)> {
        let mut memo: HashMap<RecordDefId, Option<(u128, u64)>> = HashMap::default();
        let (size, align) =
            self.type_size_and_align_inner(ty, layout, &mut HashSet::default(), &mut memo, 0)?;
        if size > max_size_t(layout) {
            return None;
        }
        Some((size, align))
    }

    fn type_size_and_align_inner(
        &self,
        ty: ResolvedTypeId,
        layout: ResolveLayout,
        visited: &mut HashSet<RecordDefId>,
        memo: &mut HashMap<RecordDefId, Option<(u128, u64)>>,
        depth: usize,
    ) -> Option<(u128, u64)> {
        if depth >= MAX_SEMA_DEPTH {
            return None;
        }
        let max_int = u64::from(layout.max_int_align.max(1));
        match self.out.ty(self.out.unqualified(ty)) {
            ResolvedType::Bool => Some((1, 1)),
            ResolvedType::Int { width, .. } => {
                let sz = u64::from(width.bits()) / 8;
                Some((u128::from(sz), sz.min(max_int).max(1)))
            }
            ResolvedType::Float { bits } => {
                let sz = u64::from(*bits) / 8;
                let align = if *bits == 128 {
                    u64::from(layout.f128_align.max(1))
                } else {
                    sz.min(max_int).max(1)
                };
                Some((u128::from(sz), align))
            }
            ResolvedType::Pointer(_) => Some((
                u128::from(layout.pointer_bytes),
                u64::from(layout.pointer_align.max(1)),
            )),
            ResolvedType::Enum(eid) => {
                if !self.out.enums.index(*eid).complete {
                    return None;
                }
                let (_, ew) = self.out.enum_underlying(*eid);
                let sz = u64::from(ew.bits()) / 8;
                Some((u128::from(sz), sz.min(max_int).max(1)))
            }
            ResolvedType::Array { .. } => {
                let mut lengths: Vec<u64> = Vec::new();
                let mut cur = ty;
                while let ResolvedType::Array { element, length } =
                    *self.out.ty(self.out.unqualified(cur))
                {
                    lengths.push(length?);
                    cur = element;
                }
                let (mut size, align) =
                    self.type_size_and_align_inner(cur, layout, visited, memo, depth + 1)?;
                for len in lengths.into_iter().rev() {
                    let stride = align_up_u128(size, u128::from(align))?;
                    size = stride.checked_mul(u128::from(len))?;
                    if size > max_size_t(layout) {
                        return None;
                    }
                }
                Some((size, align))
            }
            ResolvedType::Record(rec_id) => {
                self.record_size_and_align_inner(*rec_id, layout, visited, memo, depth + 1)
            }
            ResolvedType::Void
            | ResolvedType::Function { .. }
            | ResolvedType::Qualified { .. }
            | ResolvedType::Error => None,
        }
    }

    fn record_size_and_align_inner(
        &self,
        rec_id: RecordDefId,
        layout: ResolveLayout,
        visited: &mut HashSet<RecordDefId>,
        memo: &mut HashMap<RecordDefId, Option<(u128, u64)>>,
        depth: usize,
    ) -> Option<(u128, u64)> {
        if let Some(&cached) = memo.get(&rec_id) {
            return cached;
        }
        if depth >= MAX_SEMA_DEPTH {
            return None;
        }
        let rec = self.out.records.index(rec_id);
        if !rec.complete || !visited.insert(rec_id) {
            return None;
        }
        let max_sz = max_size_t(layout);
        let result = match rec.kind {
            RecordKind::Union => {
                let mut max_size = 0_u128;
                let mut max_align = 1_u64;
                let mut ok = true;
                for field in &rec.fields {
                    let Some((fs, fa)) =
                        self.type_size_and_align_inner(field.ty, layout, visited, memo, depth + 1)
                    else {
                        ok = false;
                        break;
                    };
                    let eff_size = match (field.name, field.bit_width) {
                        (None, Some(bw)) => u128::from(bw.div_ceil(8)),
                        _ => fs,
                    };
                    if eff_size > max_size {
                        max_size = eff_size;
                    }
                    if (field.bit_width.is_none() || field.name.is_some()) && fa > max_align {
                        max_align = fa;
                    }
                }
                if ok {
                    align_up_u128(max_size, u128::from(max_align))
                        .filter(|&sz| sz <= max_sz)
                        .map(|sz| (sz, max_align))
                } else {
                    None
                }
            }
            RecordKind::Struct => {
                self.struct_size_and_align_inner(rec_id, rec, layout, max_sz, visited, memo, depth)
            }
        };
        let _ = visited.remove(&rec_id);
        memo.insert(rec_id, result);
        result
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "computes struct layout with bit-fields, cycle guard, memoization, and recursion depth"
    )]
    fn struct_size_and_align_inner(
        &self,
        rec_id: RecordDefId,
        rec: &RecordDef,
        layout: ResolveLayout,
        max_sz: u128,
        visited: &mut HashSet<RecordDefId>,
        memo: &mut HashMap<RecordDefId, Option<(u128, u64)>>,
        depth: usize,
    ) -> Option<(u128, u64)> {
        let mut bit_cursor = 0_u128;
        let mut max_align = 1_u64;
        for (idx, field) in rec.fields.iter().enumerate() {
            let (f_size, f_align) = if idx > 0
                && idx + 1 == rec.fields.len()
                && field.bit_width.is_none()
                && !self.out.field_has_unresolved_array_bound(rec_id, idx)
                && let ResolvedType::Array {
                    element,
                    length: None,
                } = *self.out.ty(self.out.unqualified(field.ty))
            {
                self.type_size_and_align_inner(element, layout, visited, memo, depth + 1)
                    .map(|(_, ea)| (0_u128, ea))?
            } else {
                self.type_size_and_align_inner(field.ty, layout, visited, memo, depth + 1)?
            };
            if let Some(bw) = field.bit_width {
                if field.name.is_some() && f_align > max_align {
                    max_align = f_align;
                }
                if bw == 0 {
                    let align_bits = u128::from(f_align).checked_mul(8)?;
                    bit_cursor = align_up_u128(bit_cursor, align_bits)?;
                    continue;
                }
                let unit_bits = f_size.max(1).checked_mul(8)?;
                let align_bits = u128::from(f_align.max(1)).checked_mul(8)?;
                if (bit_cursor % align_bits).checked_add(u128::from(bw))? > unit_bits {
                    bit_cursor = align_up_u128(bit_cursor, align_bits)?;
                }
                bit_cursor = bit_cursor.checked_add(u128::from(bw))?;
            } else {
                if f_align > max_align {
                    max_align = f_align;
                }
                let byte_off = align_up_u128(bit_cursor.div_ceil(8), u128::from(f_align))?;
                let next_bytes = byte_off.checked_add(f_size)?;
                if next_bytes > max_sz {
                    return None;
                }
                bit_cursor = next_bytes.checked_mul(8)?;
            }
        }
        align_up_u128(bit_cursor.div_ceil(8), u128::from(max_align))
            .filter(|&sz| sz <= max_sz)
            .map(|sz| (sz, max_align))
    }

    fn record_field_offset(
        &self,
        rec_id: RecordDefId,
        target_idx: usize,
        layout: ResolveLayout,
    ) -> Option<u64> {
        let rec = self.out.records.index(rec_id);
        if !rec.complete || target_idx >= rec.fields.len() {
            return None;
        }
        if rec.kind == RecordKind::Union || target_idx == 0 {
            return Some(0);
        }
        let max_sz = max_size_t(layout);
        let mut visited = HashSet::default();
        let mut memo = HashMap::default();
        let mut bit_cursor = 0_u128;
        for (idx, field) in rec.fields.iter().enumerate() {
            let (f_size, f_align) = if idx > 0
                && idx + 1 == rec.fields.len()
                && field.bit_width.is_none()
                && !self.out.field_has_unresolved_array_bound(rec_id, idx)
                && let ResolvedType::Array {
                    element,
                    length: None,
                } = *self.out.ty(self.out.unqualified(field.ty))
            {
                self.type_size_and_align_inner(element, layout, &mut visited, &mut memo, 0)
                    .map(|(_, ea)| (0_u128, ea))?
            } else {
                self.type_size_and_align_inner(field.ty, layout, &mut visited, &mut memo, 0)?
            };
            if let Some(bw) = field.bit_width {
                if idx == target_idx {
                    return None;
                }
                if bw == 0 {
                    let align_bits = u128::from(f_align).checked_mul(8)?;
                    bit_cursor = align_up_u128(bit_cursor, align_bits)?;
                    continue;
                }
                let unit_bits = f_size.max(1).checked_mul(8)?;
                let align_bits = u128::from(f_align.max(1)).checked_mul(8)?;
                if (bit_cursor % align_bits).checked_add(u128::from(bw))? > unit_bits {
                    bit_cursor = align_up_u128(bit_cursor, align_bits)?;
                }
                bit_cursor = bit_cursor.checked_add(u128::from(bw))?;
            } else {
                let byte_off = align_up_u128(bit_cursor.div_ceil(8), u128::from(f_align))?;
                if idx == target_idx {
                    return (byte_off <= max_sz)
                        .then(|| u64::try_from(byte_off).ok())
                        .flatten();
                }
                let next_bytes = byte_off.checked_add(f_size)?;
                if next_bytes > max_sz {
                    return None;
                }
                bit_cursor = next_bytes.checked_mul(8)?;
            }
        }
        None
    }

    fn cast_to_node_type(&self, id: HirNodeId, v: i128) -> Option<i128> {
        let Some(t) = self.out.node_type(id) else {
            return Some(v);
        };
        cast_const_int(v, self.out.ty(self.out.unqualified(t)), &self.out)
    }

    fn const_binary_operand_type(
        &self,
        op: BinaryOp,
        lhs: HirNodeId,
        rhs: HirNodeId,
    ) -> Option<&ResolvedType> {
        let lt = self.out.node_type(lhs)?;
        let ty_id = if matches!(op, BinaryOp::Shl | BinaryOp::Shr) {
            self.integer_promote_expr(lhs, lt)
        } else {
            let rt = self.out.node_type(rhs)?;
            self.usual_arithmetic_exprs(lhs, lt, rhs, rt)
        };
        Some(self.out.ty(self.out.unqualified(ty_id)))
    }
}

#[derive(Debug, Clone, Copy)]
enum ScalarInit {
    Empty,
    Expr(HirNodeId),
    NonScalar,
}

#[derive(Debug, Clone, Copy)]
enum EvalBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    BitAnd,
    BitOr,
    BitXor,
}

const fn align_up_u128(value: u128, align: u128) -> Option<u128> {
    if align <= 1 {
        return Some(value);
    }
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

const fn max_size_t(layout: ResolveLayout) -> u128 {
    let bits = (layout.pointer_bytes as u32).saturating_mul(8);
    if bits >= 128 {
        u128::MAX
    } else if bits == 0 {
        0
    } else {
        (1_u128 << bits) - 1
    }
}

const fn int_spec_fits(val: i128, signed: bool, width: IntWidth) -> bool {
    let bits = width.bits();
    if signed {
        let lo = -(1_i128 << (bits - 1));
        let hi = (1_i128 << (bits - 1)) - 1;
        val >= lo && val <= hi
    } else {
        let hi = (1_i128 << bits) - 1;
        val >= 0 && val <= hi
    }
}

const fn select_enum_int_type(
    min_val: i128,
    max_val: i128,
    int_width: IntWidth,
) -> Option<(bool, IntWidth)> {
    let int_bits = int_width.bits();
    let int_min = -(1_i128 << (int_bits - 1));
    let int_max = (1_i128 << (int_bits - 1)) - 1;
    let uint_max = (1_i128 << int_bits) - 1;
    if min_val >= int_min && max_val <= int_max {
        Some((true, int_width))
    } else if min_val >= 0 && max_val <= uint_max {
        Some((false, int_width))
    } else if int_bits < 32 && min_val >= -(1_i128 << 31) && max_val < (1_i128 << 31) {
        Some((true, IntWidth::W32))
    } else if int_bits < 32 && min_val >= 0 && max_val < (1_i128 << 32) {
        Some((false, IntWidth::W32))
    } else if min_val >= i64::MIN as i128 && max_val <= i64::MAX as i128 {
        Some((true, IntWidth::W64))
    } else if min_val >= 0 && max_val <= u64::MAX as i128 {
        Some((false, IntWidth::W64))
    } else {
        None
    }
}

const fn signed_int_bounds(bits: u32) -> (i128, i128) {
    if bits >= 128 {
        (i128::MIN, i128::MAX)
    } else if bits <= 1 {
        (-1, 0)
    } else {
        (-(1_i128 << (bits - 1)), (1_i128 << (bits - 1)) - 1)
    }
}

const fn fits_signed_bits(val: i128, bits: u32) -> bool {
    let (min_val, max_val) = signed_int_bounds(bits);
    val >= min_val && val <= max_val
}

#[expect(
    clippy::cast_sign_loss,
    reason = "unsigned C constant arithmetic operates on two's-complement bit patterns"
)]
fn eval_const_binary(
    op: EvalBinOp,
    a: i128,
    b: i128,
    unsigned: bool,
    op_bits: u32,
) -> Option<i128> {
    match op {
        EvalBinOp::Add => {
            if unsigned {
                Some(a.wrapping_add(b))
            } else {
                a.checked_add(b).filter(|&r| fits_signed_bits(r, op_bits))
            }
        }
        EvalBinOp::Sub => {
            if unsigned {
                Some(a.wrapping_sub(b))
            } else {
                a.checked_sub(b).filter(|&r| fits_signed_bits(r, op_bits))
            }
        }
        EvalBinOp::Mul => {
            if unsigned {
                Some(a.wrapping_mul(b))
            } else {
                a.checked_mul(b).filter(|&r| fits_signed_bits(r, op_bits))
            }
        }
        EvalBinOp::Div => {
            if b == 0 {
                None
            } else if unsigned {
                Some(((a as u128).wrapping_div(b as u128)).cast_signed())
            } else {
                let min_val = signed_int_bounds(op_bits).0;
                if b == -1 && a == min_val {
                    None
                } else {
                    Some(a.wrapping_div(b))
                }
            }
        }
        EvalBinOp::Rem => {
            if b == 0 {
                None
            } else if unsigned {
                Some(((a as u128).wrapping_rem(b as u128)).cast_signed())
            } else {
                let min_val = signed_int_bounds(op_bits).0;
                if b == -1 && a == min_val {
                    None
                } else {
                    Some(a.wrapping_rem(b))
                }
            }
        }
        EvalBinOp::Eq => Some(i128::from(a == b)),
        EvalBinOp::Ne => Some(i128::from(a != b)),
        EvalBinOp::Lt => Some(i128::from(if unsigned {
            (a as u128) < (b as u128)
        } else {
            a < b
        })),
        EvalBinOp::Le => Some(i128::from(if unsigned {
            (a as u128) <= (b as u128)
        } else {
            a <= b
        })),
        EvalBinOp::Gt => Some(i128::from(if unsigned {
            (a as u128) > (b as u128)
        } else {
            a > b
        })),
        EvalBinOp::Ge => Some(i128::from(if unsigned {
            (a as u128) >= (b as u128)
        } else {
            a >= b
        })),
        EvalBinOp::BitAnd => Some(a & b),
        EvalBinOp::BitOr => Some(a | b),
        EvalBinOp::BitXor => Some(a ^ b),
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "C constant integer casts perform defined two's-complement truncation"
)]
fn cast_const_int(v: i128, ty: &ResolvedType, out: &ResolvedHir) -> Option<i128> {
    match ty {
        ResolvedType::Bool => Some(i128::from(v != 0)),
        ResolvedType::Enum(eid) => {
            let (signed, width) = out.enum_underlying(*eid);
            cast_const_int(v, &ResolvedType::Int { signed, width }, out)
        }
        ResolvedType::Int { signed, width } => Some(match (signed, width) {
            (true, IntWidth::W8) => i128::from(v as i8),
            (false, IntWidth::W8) => i128::from(v as u8),
            (true, IntWidth::W16) => i128::from(v as i16),
            (false, IntWidth::W16) => i128::from(v as u16),
            (true, IntWidth::W32) => i128::from(v as i32),
            (false, IntWidth::W32) => i128::from(v as u32),
            (true, IntWidth::W64) => i128::from(v as i64),
            (false, IntWidth::W64) => i128::from(v as u64),
        }),
        _ => None,
    }
}

fn intern_type(out: &mut ResolvedHir, ty: ResolvedType) -> crate::Result<ResolvedTypeId> {
    if let Some(&id) = out.type_intern.get(&ty) {
        return Ok(id);
    }
    let id = out.types.alloc(ty.clone())?;
    out.type_intern.insert(ty, id);
    Ok(id)
}

/// Default non-decimal floating-point rank for an unannotated [`HirType::Float`].
///
/// Decimal floating-point types (`_Decimal32`/`64`/`128`) are identified strictly via explicit
/// `set_float_type_rank` annotations or `df`/`dd`/`dl` literal suffixes, so unannotated 128-bit
/// floats (e.g. binary `f128` raised from MIR) remain standard binary floating-point.
const fn default_float_rank(bits: u32) -> FloatRank {
    if bits <= 32 {
        FloatRank::Float
    } else if bits >= 128 {
        FloatRank::LongDouble
    } else {
        FloatRank::Double
    }
}

fn init_value_span(cx: &HirContext, mut init: &HirInit, fallback: Span) -> Span {
    loop {
        match init {
            HirInit::Expr(e) => return cx.span(*e),
            HirInit::List(entries) => match entries.first() {
                Some(first) => init = &first.value,
                None => return fallback,
            },
        }
    }
}

const fn is_decimal_float_rank(rank: FloatRank) -> bool {
    matches!(
        rank,
        FloatRank::Decimal32 | FloatRank::Decimal64 | FloatRank::Decimal128
    )
}

struct ConstInitListCtx<'a> {
    visited: &'a mut ConstEvalCtx,
    evaluated: bool,
    visited_records: &'a mut HashSet<RecordDefId>,
    constexpr_strict: bool,
    scalar_bit_width: Option<u32>,
    depth: usize,
}

const fn int_fits_bit_width(raw: i128, signed: bool, bit_width: u32) -> bool {
    if bit_width == 0 {
        return raw == 0;
    }
    if signed {
        if bit_width >= 128 {
            true
        } else {
            let half = 1_i128 << (bit_width - 1);
            raw >= -half && raw < half
        }
    } else if bit_width >= 128 {
        raw >= 0
    } else {
        raw >= 0 && raw < (1_i128 << bit_width)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ConstEvalKind {
    PureInt,
    StructuralInt,
    LayoutFreeIce,
    Int,
    Float {
        strict: bool,
    },
    Bool,
    ArithBool,
    StaticAddr,
    StaticLvalueAddr,
    StaticBase,
    StaticLvalueBase,
    AddrCarrying,
    Nullptr,
    ConstPtrInit {
        evaluated: bool,
    },
    ConstRecordInit {
        evaluated: bool,
    },
    ConstExpr {
        is_addr: bool,
        evaluated: bool,
        allow_addr: bool,
    },
}

#[derive(Debug, Default)]
struct ConstEvalCtx {
    active: HashSet<(HirNodeId, ConstEvalKind)>,
    int_memo: HashMap<HirNodeId, Option<i128>>,
    structural_int_memo: HashMap<HirNodeId, bool>,
    layout_free_ice_memo: HashMap<HirNodeId, LayoutFreeIce>,
    arith_int_memo: HashMap<HirNodeId, Option<i128>>,
    float_memo: HashMap<(HirNodeId, bool), Option<ImmediateFloat>>,
    bool_memo: HashMap<(HirNodeId, bool), Option<bool>>,
    static_addr_memo: HashMap<HirNodeId, Option<StaticAddr>>,
    static_lvalue_addr_memo: HashMap<HirNodeId, Option<StaticAddr>>,
    static_base_memo: HashMap<HirNodeId, Option<StaticBase>>,
    static_lvalue_base_memo: HashMap<HirNodeId, Option<StaticBase>>,
    addr_carrying_memo: HashMap<HirNodeId, AddrCarry>,
    nullptr_memo: HashMap<HirNodeId, bool>,
    const_expr_memo: HashMap<(HirNodeId, bool, bool, bool), bool>,
    const_ptr_init_memo: HashMap<(HirNodeId, bool), bool>,
    const_record_init_memo: HashMap<(HirNodeId, ResolvedTypeId, bool), bool>,
    steps: usize,
    cutoff_events: usize,
}

impl ConstEvalCtx {
    fn enter(&mut self, key: (HirNodeId, ConstEvalKind)) -> Option<usize> {
        if self.steps >= MAX_CONST_EVAL_STEPS
            || self.active.len() >= MAX_SEMA_DEPTH
            || !self.active.insert(key)
        {
            self.cutoff_events = self.cutoff_events.wrapping_add(1);
            return None;
        }
        self.steps += 1;
        Some(self.cutoff_events)
    }

    fn leave(&mut self, key: (HirNodeId, ConstEvalKind), cutoffs_before: usize) -> bool {
        let _ = self.active.remove(&key);
        self.cutoff_events == cutoffs_before
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayoutFreeBounds {
    /// Proven strictly within the base object (offset 0 of a complete non-empty object, a member
    /// of an `InObject` record, or `arr[idx]` with `0 <= idx < len` on an `InObject` array).
    InObject,
    /// Proven non-null (e.g. one-past-end `arr + len` or offset 0 of an incomplete/zero-length
    /// array), but further positive member/index offsets are not proven in bounds.
    OnePastEnd,
    /// Cannot prove non-nullness without a target layout.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaticAddr {
    Null,
    Func,
    Object {
        base_size: Option<u64>,
        byte_offset: Option<i64>,
        layout_free: LayoutFreeBounds,
    },
}

impl StaticAddr {
    fn is_known_nonnull(self, layout: Option<ResolveLayout>) -> bool {
        match self {
            Self::Null => false,
            Self::Func => true,
            Self::Object {
                base_size,
                byte_offset,
                layout_free,
            } => {
                if layout.is_some() {
                    match (byte_offset, base_size) {
                        (Some(0), _) => true,
                        (Some(off), Some(sz)) if off >= 0 => {
                            u64::try_from(off).is_ok_and(|o| o <= sz)
                        }
                        _ => false,
                    }
                } else {
                    matches!(
                        layout_free,
                        LayoutFreeBounds::InObject | LayoutFreeBounds::OnePastEnd
                    )
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GenericCompat {
    Incompatible,
    Compatible,
    NeedsLayout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AddrCarry {
    may_none: bool,
    may_object: bool,
    may_func: bool,
}

impl AddrCarry {
    const NONE: Self = Self {
        may_none: true,
        may_object: false,
        may_func: false,
    };
    const OBJECT: Self = Self {
        may_none: false,
        may_object: true,
        may_func: false,
    };
    const FUNC: Self = Self {
        may_none: false,
        may_object: false,
        may_func: true,
    };

    const fn may_carry_addr(self) -> bool {
        self.may_object || self.may_func
    }

    const fn must_carry_addr(self) -> bool {
        !self.may_none && (self.may_object || self.may_func)
    }

    const fn must_carry_object_addr(self) -> bool {
        !self.may_none && !self.may_func && self.may_object
    }

    const fn join(self, other: Self) -> Self {
        Self {
            may_none: self.may_none || other.may_none,
            may_object: self.may_object || other.may_object,
            may_func: self.may_func || other.may_func,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaticBase {
    Null,
    Symbol(HirSymbolId),
    StringLit(HirNodeId),
    CompoundLit(HirNodeId),
}

#[derive(Debug, Clone, Copy)]
enum ImmediateFloat {
    F32(f32),
    F64(f64),
    F128(u128),
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "C floating-to-integer constant cast truncates toward zero after finiteness and range checks"
)]
fn cast_const_float_to_int(
    v: ImmediateFloat,
    ty: &ResolvedType,
    out: &ResolvedHir,
) -> Option<i128> {
    match v {
        ImmediateFloat::F128(bits) => cast_const_f128_to_int(bits, ty, out),
        ImmediateFloat::F32(v) => {
            cast_const_float_to_int(ImmediateFloat::F64(f64::from(v)), ty, out)
        }
        ImmediateFloat::F64(v) => match ty {
            // C11/C23 §6.3.1.2p1: ±0.0 converts to `_Bool` 0; every other value (including ±inf
            // and NaN) converts to 1.
            ResolvedType::Bool => Some(i128::from(v != 0.0)),
            ResolvedType::Enum(eid) => {
                if !v.is_finite() {
                    return None;
                }
                let (signed, width) = out.enum_underlying(*eid);
                cast_const_float_to_int(
                    ImmediateFloat::F64(v),
                    &ResolvedType::Int { signed, width },
                    out,
                )
            }
            ResolvedType::Int { signed, width } => {
                if !v.is_finite() || !(-1e30..=1e30).contains(&v) {
                    return None;
                }
                let trunc = v as i128;
                let bits = width.bits();
                if bits >= 128 {
                    return if *signed {
                        Some(trunc)
                    } else {
                        (trunc >= 0).then_some(trunc)
                    };
                }
                let (min, max) = if *signed {
                    (-(1_i128 << (bits - 1)), (1_i128 << (bits - 1)) - 1)
                } else {
                    (0, (1_i128 << bits) - 1)
                };
                (min..=max).contains(&trunc).then_some(trunc)
            }
            _ => None,
        },
    }
}

#[expect(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "exact IEEE-754 binary128 truncation checks exponent and target integer bounds explicitly"
)]
fn cast_const_f128_to_int(bits: u128, ty: &ResolvedType, out: &ResolvedHir) -> Option<i128> {
    // C11/C23 §6.3.1.2p1: ±0.0 has all non-sign bits zero; every other f128 (including ±inf and
    // NaN) converts to `_Bool` 1.
    if matches!(ty, ResolvedType::Bool) {
        return Some(i128::from((bits & !(1_u128 << 127)) != 0));
    }
    let neg = (bits >> 127) != 0;
    let biased_exp = ((bits >> 112) & 0x7fff) as i32;
    let frac = bits & ((1_u128 << 112) - 1);
    if biased_exp == 0x7fff {
        return None;
    }
    match ty {
        ResolvedType::Enum(eid) => {
            let (signed, width) = out.enum_underlying(*eid);
            cast_const_f128_to_int(bits, &ResolvedType::Int { signed, width }, out)
        }
        ResolvedType::Int { signed, width } => {
            let mag: u128 = if biased_exp < 16383 {
                0
            } else {
                let exp = biased_exp - 16383;
                let mant = (1_u128 << 112) | frac;
                if exp <= 112 {
                    mant >> (112 - exp)
                } else if exp < 128 {
                    mant.checked_shl((exp - 112) as u32)?
                } else {
                    return None;
                }
            };
            let wbits = width.bits();
            if *signed {
                let max_neg = 1_u128 << (wbits - 1);
                let max_pos = max_neg - 1;
                if neg {
                    if mag > max_neg {
                        return None;
                    }
                    Some(mag.wrapping_neg() as i128)
                } else {
                    if mag > max_pos {
                        return None;
                    }
                    Some(mag as i128)
                }
            } else {
                if neg && mag > 0 {
                    return None;
                }
                let max_u = if wbits >= 128 {
                    u128::MAX
                } else {
                    (1_u128 << wbits) - 1
                };
                if mag > max_u {
                    return None;
                }
                Some(mag as i128)
            }
        }
        _ => None,
    }
}

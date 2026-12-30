//! The HIR container: arenas for nodes and types plus parallel spans.

use crate::alloc_prelude::*;
use crate::node::HirNode;
use crate::types::{FloatRank, HirType, IntRank, IntWidth};
use core::ops::Index;
use stratum_arena::{Arena, Id, Interner, Symbol};
use stratum_diagnostics::Span;
use stratum_utils::{HashMap, HashSet};

/// Identifies an [`HirNode`] within a [`HirContext`].
pub type HirNodeId = Id<HirNode>;

/// Identifies an [`HirType`] within a [`HirContext`].
pub type HirTypeId = Id<HirType>;

/// Encoding prefix carried by a [`HirNode::CharLiteral`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CharEncoding {
    /// Ordinary narrow character constant (`'a'`).
    #[default]
    Narrow,
    /// UTF-8 character constant (`u8'a'`).
    Utf8,
    /// Wide character constant (`L'a'`).
    Wide,
    /// UTF-16 character constant (`u'a'`).
    Utf16,
    /// UTF-32 character constant (`U'a'`).
    Utf32,
}

impl CharEncoding {
    /// Returns the source-language prefix spelling (empty for [`Self::Narrow`]).
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Narrow => "",
            Self::Utf8 => "u8",
            Self::Wide => "L",
            Self::Utf16 => "u",
            Self::Utf32 => "U",
        }
    }
}

/// Encoding prefix carried by a [`HirNode::StringLiteral`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum StringEncoding {
    /// Ordinary narrow string literal (`"..."`).
    #[default]
    Narrow,
    /// UTF-8 string literal (`u8"..."`).
    Utf8,
    /// Wide string literal (`L"..."`).
    Wide,
    /// UTF-16 string literal (`u"..."`).
    Utf16,
    /// UTF-32 string literal (`U"..."`).
    Utf32,
}

impl StringEncoding {
    /// Returns the source-language prefix spelling (empty for [`Self::Narrow`]).
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Narrow => "",
            Self::Utf8 => "u8",
            Self::Wide => "L",
            Self::Utf16 => "u",
            Self::Utf32 => "U",
        }
    }
}

/// Owns every [`HirNode`], [`HirType`], [`Span`], and interned [`Symbol`] for one HIR program.
///
/// A `HirContext` is the single source of truth a frontend's [`HirBridge`](crate::HirBridge)
/// writes into during lowering and that later compiler stages read from. Nodes and types live in
/// flat arenas addressed by [`HirNodeId`] and [`HirTypeId`], while source locations live in a
/// parallel span table so [`HirNode`] stays compact. Use [`HirContext::set_root`] to mark the
/// translation unit entry point and [`HirContext::dump_root`] to inspect it deterministically.
///
/// # Examples
///
/// ```
/// use stratum_hir::{HirContext, HirNode};
/// use stratum_diagnostics::{SourceMap, Span};
///
/// let mut map = SourceMap::new();
/// let file = map.add_root("t.c", "1").unwrap();
/// let mut hir = HirContext::new();
/// let lit = hir.alloc(HirNode::IntLiteral(1), Span::new(file, 0, 1)).unwrap();
/// assert_eq!(hir.node(lit), &HirNode::IntLiteral(1));
/// ```
#[derive(Debug)]
pub struct HirContext {
    interner: Interner,
    types: Arena<HirType>,
    nodes: Arena<HirNode>,
    spans: Vec<Span>,
    root: Option<HirNodeId>,
    int_literal_types: HashMap<HirNodeId, (bool, IntWidth)>,
    int_literal_ranks: HashMap<HirNodeId, IntRank>,
    int_type_ranks: HashMap<HirTypeId, IntRank>,
    float_type_ranks: HashMap<HirTypeId, FloatRank>,
    string_literal_bytes: HashMap<HirNodeId, Vec<u8>>,
    string_literal_encodings: HashMap<HirNodeId, StringEncoding>,
    string_literal_units: HashMap<HirNodeId, Vec<u32>>,
    string_literal_unit_escapes: HashMap<HirNodeId, Vec<bool>>,
    array_length_exprs: HashMap<HirTypeId, HirNodeId>,
    tentative_generics: HashSet<HirNodeId>,
    tail_calls: HashSet<HirNodeId>,
    unprototyped_functions: HashSet<HirNodeId>,
    unprototyped_func_types: HashSet<HirTypeId>,
    register_params: HashSet<(HirNodeId, usize)>,
    func_param_hoisted: HashMap<(HirNodeId, usize), Vec<HirNodeId>>,
    func_type_param_hoisted: HashMap<(HirTypeId, usize), Vec<HirNodeId>>,
    func_type_param_names: HashMap<(HirTypeId, usize), Symbol>,
    func_typedef_aliases: HashMap<HirNodeId, HirNodeId>,
    func_decl_specifier_types: HashMap<HirNodeId, HirTypeId>,
    var_init_hoisted: HashMap<HirNodeId, Vec<HirNodeId>>,
    decl_hoisted: HashMap<HirNodeId, Vec<HirNodeId>>,
    record_non_member_decls: HashMap<HirNodeId, Vec<(usize, HirNodeId)>>,
    inline_type_defs: HashMap<HirTypeId, HirNodeId>,
    inline_type_def_nodes: HashSet<HirNodeId>,
    atomic_specifier_types: HashSet<HirTypeId>,
    decl_specifier_types: HashSet<HirTypeId>,
    size_type_rank: Option<IntRank>,
    int_width: Option<IntWidth>,
    pointer_width: Option<IntWidth>,
    plain_char_signed: bool,
    utf8_string_unsigned: bool,
    wchar_type: Option<(bool, IntWidth, IntRank)>,
}

impl HirContext {
    /// Creates an empty HIR context.
    #[must_use]
    pub fn new() -> Self {
        Self {
            interner: Interner::new(),
            types: Arena::new(),
            nodes: Arena::new(),
            spans: Vec::new(),
            root: None,
            int_literal_types: HashMap::default(),
            int_literal_ranks: HashMap::default(),
            int_type_ranks: HashMap::default(),
            float_type_ranks: HashMap::default(),
            string_literal_bytes: HashMap::default(),
            string_literal_encodings: HashMap::default(),
            string_literal_units: HashMap::default(),
            string_literal_unit_escapes: HashMap::default(),
            array_length_exprs: HashMap::default(),
            tentative_generics: HashSet::default(),
            tail_calls: HashSet::default(),
            unprototyped_functions: HashSet::default(),
            unprototyped_func_types: HashSet::default(),
            register_params: HashSet::default(),
            func_param_hoisted: HashMap::default(),
            func_type_param_hoisted: HashMap::default(),
            func_type_param_names: HashMap::default(),
            func_typedef_aliases: HashMap::default(),
            func_decl_specifier_types: HashMap::default(),
            var_init_hoisted: HashMap::default(),
            decl_hoisted: HashMap::default(),
            record_non_member_decls: HashMap::default(),
            inline_type_defs: HashMap::default(),
            inline_type_def_nodes: HashSet::default(),
            atomic_specifier_types: HashSet::default(),
            decl_specifier_types: HashSet::default(),
            size_type_rank: None,
            int_width: None,
            pointer_width: None,
            plain_char_signed: true,
            utf8_string_unsigned: true,
            wchar_type: None,
        }
    }

    /// Interns `text`, returning a reusable [`Symbol`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the internal string interner has reached
    /// its `u32::MAX` symbol capacity.
    pub fn intern(&mut self, text: &str) -> crate::Result<Symbol> {
        Ok(self.interner.intern(text)?)
    }

    /// Resolves a [`Symbol`] back to its string.
    ///
    /// # Errors
    ///
    /// Returns an error if `symbol` was not produced by this context.
    pub fn resolve(&self, symbol: Symbol) -> crate::Result<&str> {
        Ok(self.interner.resolve(symbol)?)
    }

    /// Returns the shared interner, mainly for dumping and debugging.
    #[must_use]
    pub fn interner(&self) -> &Interner {
        &self.interner
    }

    /// Allocates a [`HirType`] and returns its [`HirTypeId`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the type arena has reached its `u32::MAX`
    /// element capacity.
    pub fn alloc_type(&mut self, ty: HirType) -> crate::Result<HirTypeId> {
        Ok(self.types.alloc(ty)?)
    }

    /// Returns the type for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this context.
    #[must_use]
    pub fn ty(&self, id: HirTypeId) -> &HirType {
        self.types.index(id)
    }

    /// Allocates a [`HirNode`] with its source [`Span`] and returns its [`HirNodeId`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the node arena has reached its `u32::MAX`
    /// element capacity.
    pub fn alloc(&mut self, node: HirNode, span: Span) -> crate::Result<HirNodeId> {
        let id = self.nodes.alloc(node)?;
        self.spans.push(span);
        Ok(id)
    }

    /// Returns the node for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this context.
    #[must_use]
    pub fn node(&self, id: HirNodeId) -> &HirNode {
        self.nodes.index(id)
    }

    /// Returns the source span for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this context.
    #[must_use]
    pub fn span(&self, id: HirNodeId) -> Span {
        *self.spans.index(id.index())
    }

    /// Returns the number of nodes allocated.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub(crate) fn type_count(&self) -> usize {
        self.types.len()
    }

    /// Sets the root node of the program (typically a [`HirNode::Module`]).
    pub fn set_root(&mut self, root: HirNodeId) {
        self.root = Some(root);
    }

    /// Returns the root node id, if one has been set.
    #[must_use]
    pub fn root(&self) -> Option<HirNodeId> {
        self.root
    }

    /// Records the frontend-selected integer type `(signed, width)` for an integer literal node.
    pub fn set_int_literal_type(&mut self, id: HirNodeId, signed: bool, width: IntWidth) {
        self.int_literal_types.insert(id, (signed, width));
    }

    /// Returns the frontend-selected integer type `(signed, width)` for an integer literal node,
    /// if recorded.
    #[must_use]
    pub fn int_literal_type(&self, id: HirNodeId) -> Option<(bool, IntWidth)> {
        self.int_literal_types.get(&id).copied()
    }

    /// Records the source-language [`IntRank`] for an integer literal node.
    pub fn set_int_literal_rank(&mut self, id: HirNodeId, rank: IntRank) {
        self.int_literal_ranks.insert(id, rank);
    }

    /// Returns the source-language [`IntRank`] recorded for an integer literal node, if any.
    #[must_use]
    pub fn int_literal_rank(&self, id: HirNodeId) -> Option<IntRank> {
        self.int_literal_ranks.get(&id).copied()
    }

    /// Records the source-language [`IntRank`] for an [`HirType::Int`] entry.
    pub fn set_int_type_rank(&mut self, id: HirTypeId, rank: IntRank) {
        self.int_type_ranks.insert(id, rank);
    }

    /// Returns the source-language [`IntRank`] recorded for `id`, if any.
    #[must_use]
    pub fn int_type_rank(&self, id: HirTypeId) -> Option<IntRank> {
        self.int_type_ranks.get(&id).copied()
    }

    /// Records the source-language [`FloatRank`] for an [`HirType::Float`] entry.
    pub fn set_float_type_rank(&mut self, id: HirTypeId, rank: FloatRank) {
        self.float_type_ranks.insert(id, rank);
    }

    /// Returns the source-language [`FloatRank`] recorded for `id`, if any.
    #[must_use]
    pub fn float_type_rank(&self, id: HirTypeId) -> Option<FloatRank> {
        self.float_type_ranks.get(&id).copied()
    }

    /// Records the exact narrow-string byte sequence for a [`HirNode::StringLiteral`] node when
    /// it differs from the UTF-8 encoding of its interned text (e.g. `"\xff"`).
    pub fn set_string_literal_bytes(&mut self, id: HirNodeId, bytes: Vec<u8>) {
        self.string_literal_bytes.insert(id, bytes);
    }

    /// Returns the exact narrow-string byte sequence recorded for `id`, if any.
    #[must_use]
    pub fn string_literal_bytes(&self, id: HirNodeId) -> Option<&[u8]> {
        self.string_literal_bytes.get(&id).map(Vec::as_slice)
    }

    /// Returns the narrow-string bytes for [`HirNode::StringLiteral`] node `id`, preferring any
    /// explicitly preserved byte sequence and otherwise falling back to the UTF-8 bytes of `sym`.
    #[must_use]
    pub fn resolve_string_literal_bytes(&self, id: HirNodeId, sym: Symbol) -> &[u8] {
        self.string_literal_bytes
            .get(&id)
            .map_or_else(|| self.resolve(sym).unwrap_or("").as_bytes(), Vec::as_slice)
    }

    /// Records the encoding prefix for a [`HirNode::StringLiteral`] node.
    pub fn set_string_literal_encoding(&mut self, id: HirNodeId, encoding: StringEncoding) {
        if encoding == StringEncoding::Narrow {
            let _ = self.string_literal_encodings.remove(&id);
        } else {
            self.string_literal_encodings.insert(id, encoding);
        }
    }

    /// Returns the encoding prefix recorded for `id` (defaulting to [`StringEncoding::Narrow`]).
    #[must_use]
    pub fn string_literal_encoding(&self, id: HirNodeId) -> StringEncoding {
        self.string_literal_encodings
            .get(&id)
            .copied()
            .unwrap_or(StringEncoding::Narrow)
    }

    /// Records the decoded code-unit sequence for a wide, UTF-16, or UTF-32
    /// [`HirNode::StringLiteral`] node.
    pub fn set_string_literal_units(&mut self, id: HirNodeId, units: Vec<u32>) {
        self.string_literal_units.insert(id, units);
    }

    /// Returns the explicit code-unit sequence recorded for `id`, if any.
    #[must_use]
    pub fn string_literal_units(&self, id: HirNodeId) -> Option<&[u32]> {
        self.string_literal_units.get(&id).map(Vec::as_slice)
    }

    /// Records per-unit escape provenance (`true` for escape sequences, `false` for unescaped
    /// source characters) parallel to [`Self::string_literal_units`].
    pub fn set_string_literal_unit_escapes(&mut self, id: HirNodeId, escapes: Vec<bool>) {
        self.string_literal_unit_escapes.insert(id, escapes);
    }

    /// Returns the per-unit escape provenance flags recorded for `id`, if any.
    #[must_use]
    pub fn string_literal_unit_escapes(&self, id: HirNodeId) -> Option<&[bool]> {
        self.string_literal_unit_escapes.get(&id).map(Vec::as_slice)
    }

    /// Returns the decoded code units for a wide, UTF-16, or UTF-32 [`HirNode::StringLiteral`]
    /// node, falling back to encoding `sym` when explicit units were not recorded.
    ///
    /// When `wchar_type` is not explicitly configured on the context, `L"..."` literals fall back
    /// to `int_width` (matching [`resolve`](crate::resolve)), or 32-bit if neither is set.
    #[must_use]
    pub fn resolve_string_literal_units(&self, id: HirNodeId, sym: Symbol) -> Vec<u32> {
        let wchar_width = self
            .wchar_type
            .map_or_else(|| self.int_width.unwrap_or(IntWidth::W32), |(_, w, _)| w);
        self.resolve_string_literal_units_with_wchar_width(id, sym, wchar_width)
    }

    /// Returns the decoded code units for a wide, UTF-16, or UTF-32 [`HirNode::StringLiteral`]
    /// node using an explicit target `wchar_t` width `wchar_width`.
    #[must_use]
    pub fn resolve_string_literal_units_with_wchar_width(
        &self,
        id: HirNodeId,
        sym: Symbol,
        wchar_width: IntWidth,
    ) -> Vec<u32> {
        let wide_is_u16 = self.string_literal_encoding(id) == StringEncoding::Wide
            && wchar_width == IntWidth::W16;
        if let Some(units) = self.string_literal_units.get(&id) {
            if !wide_is_u16 {
                return units.clone();
            }
            let escapes = self.string_literal_unit_escapes.get(&id);
            let mut out = Vec::with_capacity(units.len());
            for (idx, &u) in units.iter().enumerate() {
                let is_escape = escapes.and_then(|e| e.get(idx).copied()).unwrap_or(false);
                if u <= 0xffff {
                    out.push(u);
                } else if !is_escape && let Some(ch) = char::from_u32(u) {
                    let mut buf = [0_u16; 2];
                    for unit in ch.encode_utf16(&mut buf) {
                        out.push(u32::from(*unit));
                    }
                } else {
                    out.push(u & 0xffff);
                }
            }
            return out;
        }
        let text = self.resolve(sym).unwrap_or("");
        match self.string_literal_encoding(id) {
            StringEncoding::Utf16 => text.encode_utf16().map(u32::from).collect(),
            StringEncoding::Wide if wide_is_u16 => text.encode_utf16().map(u32::from).collect(),
            _ => text.chars().map(u32::from).collect(),
        }
    }

    /// Marks a [`HirNode::Call`] node as a guaranteed tail call (corresponding to MIR
    /// `return_call`).
    pub fn mark_tail_call(&mut self, id: HirNodeId) {
        self.tail_calls.insert(id);
    }

    /// Returns `true` if `id` was marked as a guaranteed tail call.
    #[must_use]
    pub fn is_tail_call(&self, id: HirNodeId) -> bool {
        self.tail_calls.contains(&id)
    }

    /// Records whether plain `char` is signed in this translation unit's data model.
    pub const fn set_plain_char_signed(&mut self, signed: bool) {
        self.plain_char_signed = signed;
    }

    /// Returns `true` if plain `char` is signed in this translation unit's data model
    /// (defaults to `true`).
    #[must_use]
    pub const fn plain_char_signed(&self) -> bool {
        self.plain_char_signed
    }

    /// Records whether UTF-8 string literals (`u8"..."`) have element type `unsigned char`
    /// (`char8_t`, ISO C23) rather than plain `char` (ISO C11/C17).
    pub const fn set_utf8_string_unsigned(&mut self, unsigned: bool) {
        self.utf8_string_unsigned = unsigned;
    }

    /// Returns `true` if UTF-8 string literals (`u8"..."`) have element type `unsigned char`
    /// (`char8_t`, ISO C23; defaults to `true`), or `false` if they have element type plain `char`
    /// (ISO C11/C17).
    #[must_use]
    pub const fn utf8_string_unsigned(&self) -> bool {
        self.utf8_string_unsigned
    }

    /// Records the source-language `(signed, width, rank)` of `wchar_t` for wide string literals.
    pub const fn set_wchar_type(&mut self, signed: bool, width: IntWidth, rank: IntRank) {
        self.wchar_type = Some((signed, width, rank));
    }

    /// Returns the recorded `(signed, width, rank)` of `wchar_t`, if set by the frontend.
    #[must_use]
    pub const fn wchar_type(&self) -> Option<(bool, IntWidth, IntRank)> {
        self.wchar_type
    }

    /// Associates a lowered length expression node with an [`HirType::Array`] whose static length
    /// could not be evaluated directly by the frontend.
    pub fn set_array_length_expr(&mut self, id: HirTypeId, expr: HirNodeId) {
        self.array_length_exprs.insert(id, expr);
    }

    /// Returns the deferred length expression node for an [`HirType::Array`], if recorded.
    #[must_use]
    pub fn array_length_expr(&self, id: HirTypeId) -> Option<HirNodeId> {
        self.array_length_exprs.get(&id).copied()
    }

    /// Marks a [`HirNode::GenericSelection`] as having only a tentative frontend fallback selection
    /// (because the frontend could not determine the controlling expression's type).
    pub fn mark_generic_tentative(&mut self, id: HirNodeId) {
        self.tentative_generics.insert(id);
    }

    /// Returns `true` if `id` was marked as a tentative `_Generic` selection by the frontend.
    #[must_use]
    pub fn is_generic_tentative(&self, id: HirNodeId) -> bool {
        self.tentative_generics.contains(&id)
    }

    /// Records the source-language [`IntRank`] of `size_t` / `ptrdiff_t` for this translation unit.
    pub const fn set_size_type_rank(&mut self, rank: IntRank) {
        self.size_type_rank = Some(rank);
    }

    /// Returns the source-language [`IntRank`] of `size_t` / `ptrdiff_t`, if recorded by the
    /// frontend.
    #[must_use]
    pub const fn size_type_rank(&self) -> Option<IntRank> {
        self.size_type_rank
    }

    /// Marks a [`HirNode::Function`] as having an unspecified (non-prototype) parameter list `()`.
    pub fn mark_unprototyped_function(&mut self, id: HirNodeId) {
        self.unprototyped_functions.insert(id);
    }

    /// Returns `true` if `id` is a [`HirNode::Function`] with an unspecified (non-prototype)
    /// parameter list `()`.
    #[must_use]
    pub fn is_unprototyped_function(&self, id: HirNodeId) -> bool {
        self.unprototyped_functions.contains(&id)
    }

    /// Marks a [`HirType::Function`] as having an unspecified (non-prototype) parameter list `()`.
    pub fn mark_unprototyped_func_type(&mut self, id: HirTypeId) {
        self.unprototyped_func_types.insert(id);
    }

    /// Returns `true` if `id` is a [`HirType::Function`] with an unspecified (non-prototype)
    /// parameter list `()`.
    #[must_use]
    pub fn is_unprototyped_func_type(&self, id: HirTypeId) -> bool {
        self.unprototyped_func_types.contains(&id)
    }

    /// Attaches inline aggregate/enum definitions declared in parameter `param_index` of
    /// [`HirNode::Function`] `func` so semantic resolution evaluates them inside `func`'s
    /// parameter/prototype scope after earlier parameters are visible.
    pub fn set_func_param_hoisted(
        &mut self,
        func: HirNodeId,
        param_index: usize,
        items: Vec<HirNodeId>,
    ) {
        if !items.is_empty() {
            self.func_param_hoisted.insert((func, param_index), items);
        }
    }

    /// Returns any inline definitions attached to parameter `param_index` of [`HirNode::Function`]
    /// `func`.
    #[must_use]
    pub fn func_param_hoisted(&self, func: HirNodeId, param_index: usize) -> &[HirNodeId] {
        self.func_param_hoisted
            .get(&(func, param_index))
            .map_or(&[], Vec::as_slice)
    }

    /// Marks parameter `param_index` of [`HirNode::Function`] `func` as declared with the
    /// `register` storage-class specifier so semantic resolution rejects taking its address.
    pub fn mark_register_param(&mut self, func: HirNodeId, param_index: usize) {
        self.register_params.insert((func, param_index));
    }

    /// Returns `true` if parameter `param_index` of [`HirNode::Function`] `func` was declared
    /// with the `register` storage-class specifier.
    #[must_use]
    pub fn is_register_param(&self, func: HirNodeId, param_index: usize) -> bool {
        self.register_params.contains(&(func, param_index))
    }

    /// Attaches inline aggregate/enum definitions declared in parameter `param_index` of
    /// [`HirType::Function`] `func_ty` so semantic resolution evaluates them inside its
    /// prototype scope.
    pub fn set_func_type_param_hoisted(
        &mut self,
        func_ty: HirTypeId,
        param_index: usize,
        items: Vec<HirNodeId>,
    ) {
        if !items.is_empty() {
            self.func_type_param_hoisted
                .insert((func_ty, param_index), items);
        }
    }

    /// Returns any inline definitions attached to parameter `param_index` of
    /// [`HirType::Function`] `func_ty`.
    #[must_use]
    pub fn func_type_param_hoisted(&self, func_ty: HirTypeId, param_index: usize) -> &[HirNodeId] {
        self.func_type_param_hoisted
            .get(&(func_ty, param_index))
            .map_or(&[], Vec::as_slice)
    }

    /// Records the optional parameter name at `param_index` of [`HirType::Function`] `func_ty`
    /// so later parameter types/expressions in the same prototype can refer to it.
    pub fn set_func_type_param_name(
        &mut self,
        func_ty: HirTypeId,
        param_index: usize,
        name: Symbol,
    ) {
        self.func_type_param_names
            .insert((func_ty, param_index), name);
    }

    /// Returns the optional parameter name recorded for `param_index` of [`HirType::Function`]
    /// `func_ty`.
    #[must_use]
    pub fn func_type_param_name(&self, func_ty: HirTypeId, param_index: usize) -> Option<Symbol> {
        self.func_type_param_names
            .get(&(func_ty, param_index))
            .copied()
    }

    /// Associates a [`HirNode::Function`] declaration created via a function `typedef` with the
    /// defining [`HirNode::TypeAlias`] node so semantic resolution inherits the typedef's
    /// already-resolved signature and tag identities without re-evaluating its parameters in the
    /// declaration's lexical scope, and C raising preserves the `typedef` declaration form.
    pub fn set_func_typedef_alias(&mut self, func: HirNodeId, alias: HirNodeId) {
        self.func_typedef_aliases.insert(func, alias);
    }

    /// Returns the defining [`HirNode::TypeAlias`] node for a function declared via a function
    /// `typedef`, if any.
    #[must_use]
    pub fn func_typedef_alias(&self, func: HirNodeId) -> Option<HirNodeId> {
        self.func_typedef_aliases.get(&func).copied()
    }

    /// Associates a [`HirNode::Function`] declared via a function `typedef` with the shared
    /// declaration-specifier [`HirTypeId`] of its multi-declarator declaration, so semantic
    /// resolution pins the specifier before declarator shadowing and C raising coalesces sibling
    /// declarators.
    pub fn set_func_decl_specifier_type(&mut self, func: HirNodeId, ty: HirTypeId) {
        self.func_decl_specifier_types.insert(func, ty);
    }

    /// Returns the shared declaration-specifier [`HirTypeId`] recorded for a function `typedef`
    /// declarator, if any.
    #[must_use]
    pub fn func_decl_specifier_type(&self, func: HirNodeId) -> Option<HirTypeId> {
        self.func_decl_specifier_types.get(&func).copied()
    }

    /// Attaches inline aggregate/enum definitions declared inside the initializer of
    /// [`HirNode::Var`] `var` so semantic resolution evaluates them after `var` enters scope
    /// (ISO C11 §6.2.1p7).
    pub fn set_var_init_hoisted(&mut self, var: HirNodeId, items: Vec<HirNodeId>) {
        if !items.is_empty() {
            self.var_init_hoisted.insert(var, items);
        }
    }

    /// Returns any inline definitions attached to the initializer of [`HirNode::Var`] `var`.
    #[must_use]
    pub fn var_init_hoisted(&self, var: HirNodeId) -> &[HirNodeId] {
        self.var_init_hoisted.get(&var).map_or(&[], Vec::as_slice)
    }

    /// Attaches inline aggregate/enum definitions declared inside the declarator of a
    /// [`HirNode::Var`], [`HirNode::TypeAlias`], or [`HirNode::Function`] so sibling declarators
    /// remain contiguous for raising while semantic resolution evaluates them before the
    /// declarator's type and name enter scope (ISO C11 §6.2.1p7).
    pub fn set_decl_hoisted(&mut self, decl: HirNodeId, items: Vec<HirNodeId>) {
        if !items.is_empty() {
            self.decl_hoisted.insert(decl, items);
        }
    }

    /// Returns any inline definitions attached to the declarator of `decl`.
    #[must_use]
    pub fn decl_hoisted(&self, decl: HirNodeId) -> &[HirNodeId] {
        self.decl_hoisted.get(&decl).map_or(&[], Vec::as_slice)
    }

    /// Records non-member tag/enum declarations (e.g. `enum { K = 42 };`, `struct Helper { ... };`,
    /// or `struct Fwd;`) that originally appeared inside [`HirNode::Record`] `record` before the
    /// given `field_index` (`0..=fields.len()`), so raising back to C preserves them when `record`
    /// is rendered inline.
    pub fn set_record_non_member_decls(
        &mut self,
        record: HirNodeId,
        decls: Vec<(usize, HirNodeId)>,
    ) {
        if !decls.is_empty() {
            self.record_non_member_decls.insert(record, decls);
        }
    }

    /// Returns any `(field_index, decl_node)` non-member declarations recorded for
    /// [`HirNode::Record`] `record`.
    #[must_use]
    pub fn record_non_member_decls(&self, record: HirNodeId) -> &[(usize, HirNodeId)] {
        self.record_non_member_decls
            .get(&record)
            .map_or(&[], Vec::as_slice)
    }

    /// Associates a specific [`HirTypeId`] occurrence with the hoisted inline record or enum
    /// definition node (`def`) that was originally defined at that type position, so raising back
    /// to C inlines `def` at its exact defining site rather than at an earlier forward reference.
    pub fn set_inline_type_def(&mut self, ty: HirTypeId, def: HirNodeId) {
        self.inline_type_defs.insert(ty, def);
        self.inline_type_def_nodes.insert(def);
    }

    /// Returns the hoisted inline record/enum definition pinned to `ty`, if any.
    #[must_use]
    pub fn inline_type_def(&self, ty: HirTypeId) -> Option<HirNodeId> {
        self.inline_type_defs.get(&ty).copied()
    }

    /// Returns `true` if `def` is pinned to a specific [`HirTypeId`] defining occurrence.
    #[must_use]
    pub fn has_inline_type_def_for_node(&self, def: HirNodeId) -> bool {
        self.inline_type_def_nodes.contains(&def)
    }

    /// Marks `ty` as an ISO C11/C23 `_Atomic(type-name)` atomic type specifier so semantic
    /// resolution enforces the stricter §6.7.2.4p3 constraints (forbidding qualified, already
    /// atomic, array, and function operand types, including through `typedef`/`typeof`).
    pub fn mark_atomic_specifier_type(&mut self, ty: HirTypeId) {
        self.atomic_specifier_types.insert(ty);
    }

    /// Returns `true` if `ty` originated from an `_Atomic(type-name)` atomic type specifier.
    #[must_use]
    pub fn is_atomic_specifier_type(&self, ty: HirTypeId) -> bool {
        self.atomic_specifier_types.contains(&ty)
    }

    /// Marks `ty` as a shared declaration-specifier base type shared across comma-separated
    /// declarators in a single declaration (ISO C11 §6.2.1p7 / §6.7), so semantic resolution
    /// resolves it once before earlier declarators can shadow names referenced in the specifier.
    pub fn mark_decl_specifier_type(&mut self, ty: HirTypeId) {
        self.decl_specifier_types.insert(ty);
    }

    /// Returns `true` if `ty` is a shared declaration-specifier base type.
    #[must_use]
    pub fn is_decl_specifier_type(&self, ty: HirTypeId) -> bool {
        self.decl_specifier_types.contains(&ty)
    }

    /// Records the frontend target's C `int` width so layout-free semantic resolution and C
    /// raising remain consistent with the lowered HIR types.
    pub const fn set_int_width(&mut self, width: IntWidth) {
        self.int_width = Some(width);
    }

    /// Returns the recorded target C `int` width, if set.
    #[must_use]
    pub const fn int_width(&self) -> Option<IntWidth> {
        self.int_width
    }

    /// Records the frontend target's pointer / `size_t` width so layout-free semantic resolution
    /// stays consistent with the lowered HIR types.
    pub const fn set_pointer_width(&mut self, width: IntWidth) {
        self.pointer_width = Some(width);
    }

    /// Returns the recorded target pointer / `size_t` width, if set.
    #[must_use]
    pub const fn pointer_width(&self) -> Option<IntWidth> {
        self.pointer_width
    }
}

impl Default for HirContext {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::HirContext;
    use crate::alloc_prelude::*;
    use crate::node::HirNode;
    use crate::types::{HirType, IntWidth};
    use stratum_diagnostics::{SourceMap, Span};

    fn span() -> Span {
        let mut map = SourceMap::new();
        let file = map.add_root("t.c", "int main(void){return 0;}").unwrap();
        Span::new(file, 0, 1)
    }

    #[test]
    fn alloc_tracks_spans() {
        let mut hir = HirContext::new();
        let s = span();
        let a = hir.alloc(HirNode::IntLiteral(1), s).unwrap();
        let b = hir.alloc(HirNode::IntLiteral(2), s).unwrap();
        assert_eq!(hir.node(a), &HirNode::IntLiteral(1));
        assert_eq!(hir.node(b), &HirNode::IntLiteral(2));
        assert_eq!(hir.span(a), s);
        assert_eq!(hir.node_count(), 2);
    }

    #[test]
    fn interning_round_trips() {
        let mut hir = HirContext::new();
        let sym = hir.intern("main").unwrap();
        assert_eq!(hir.resolve(sym).unwrap(), "main");
        assert_eq!(hir.interner().resolve(sym).unwrap(), "main");
    }

    #[test]
    fn types_are_stored() {
        let mut hir = HirContext::new();
        let ty = hir
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        assert_eq!(
            hir.ty(ty),
            &HirType::Int {
                signed: true,
                width: IntWidth::W32
            }
        );
    }

    #[test]
    fn root_round_trips() {
        let mut hir = HirContext::new();
        assert_eq!(hir.root(), None);
        let m = hir.alloc(HirNode::Module(Vec::new()), span()).unwrap();
        hir.set_root(m);
        assert_eq!(hir.root(), Some(m));
    }

    #[test]
    fn default_constructs_empty_context() {
        let hir = HirContext::default();
        assert_eq!(hir.node_count(), 0);
        assert_eq!(hir.root(), None);
    }

    #[test]
    fn side_tables_round_trip_literal_and_array_metadata() {
        let mut hir = HirContext::new();
        let s = span();
        let lit = hir.alloc(HirNode::IntLiteral(42), s).unwrap();
        assert_eq!(hir.int_literal_type(lit), None);
        hir.set_int_literal_type(lit, false, IntWidth::W32);
        assert_eq!(hir.int_literal_type(lit), Some((false, IntWidth::W32)));

        let elem = hir
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let arr = hir
            .alloc_type(HirType::Array {
                element: elem,
                length: None,
            })
            .unwrap();
        assert_eq!(hir.array_length_expr(arr), None);
        hir.set_array_length_expr(arr, lit);
        assert_eq!(hir.array_length_expr(arr), Some(lit));
    }

    #[test]
    fn wide_string_encodes_utf16_surrogates_when_wchar_is_16_bit() {
        let mut hir = HirContext::new();
        hir.set_wchar_type(false, IntWidth::W16, crate::IntRank::Short);
        let s = span();
        // U+1F600 (😀) encodes to surrogate pair 0xD83D, 0xDE00 in UTF-16.
        let sym = hir.intern("A\u{1F600}").unwrap();
        let n_fallback = hir.alloc(HirNode::StringLiteral(sym), s).unwrap();
        hir.set_string_literal_encoding(n_fallback, crate::StringEncoding::Wide);
        assert_eq!(
            hir.resolve_string_literal_units(n_fallback, sym),
            vec![0x0041, 0xD83D, 0xDE00]
        );

        let n_explicit = hir.alloc(HirNode::StringLiteral(sym), s).unwrap();
        hir.set_string_literal_encoding(n_explicit, crate::StringEncoding::Wide);
        hir.set_string_literal_units(n_explicit, vec![0x0041, 0x1F600]);
        assert_eq!(
            hir.resolve_string_literal_units(n_explicit, sym),
            vec![0x0041, 0xD83D, 0xDE00]
        );
    }
}

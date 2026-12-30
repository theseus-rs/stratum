//! Arena-backed MIR module, global, function, basic block, stack slot, and value storage.

use crate::alloc_prelude::*;
use crate::debug::MirDebugInfo;
use crate::inst::{InstKind, Terminator};
use crate::layout::DataLayout;
use crate::types::{FloatKind, IntBits, MirType, MirTypeId};
use crate::value::ConstValue;
use core::ops::{Index, IndexMut};
use stratum_arena::{Arena, Id, Interner, Symbol};
use stratum_diagnostics::{FileId, Span};
use stratum_utils::HashMap;

/// Identifies a [`GlobalVar`] within a [`MirModule`].
pub type GlobalId = Id<GlobalVar>;

/// Identifies a [`MirFunction`] within a [`MirModule`].
pub type FuncId = Id<MirFunction>;

/// Identifies a [`StackSlot`] within a [`MirFunction`].
pub type StackSlotId = Id<StackSlot>;

/// Identifies an SSA [`ValueData`] within a [`MirFunction`].
pub type ValueId = Id<ValueData>;

/// Identifies an [`InstData`] within a [`MirFunction`].
pub type InstId = Id<InstData>;

/// Identifies a [`BasicBlock`] within a [`MirFunction`].
pub type BlockId = Id<BasicBlock>;

/// Linkage visibility for globals and functions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Linkage {
    /// Externally visible definition or declaration (`external`).
    #[default]
    External,
    /// Translation-unit-private (`static` / `internal`).
    Internal,
    /// Weak linkage (`weak`).
    Weak,
    /// Tentative common definition (`common`).
    Common,
}

impl Linkage {
    /// Returns the canonical textual spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Internal => "internal",
            Self::Weak => "weak",
            Self::Common => "common",
        }
    }

    /// Parses a linkage specifier from its canonical spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "external" => Some(Self::External),
            "internal" => Some(Self::Internal),
            "weak" => Some(Self::Weak),
            "common" => Some(Self::Common),
            _ => None,
        }
    }
}

/// Function inlining policy hint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum InlineHint {
    /// Default heuristic inlining.
    #[default]
    Default,
    /// Source-requested `inline` hint.
    Hint,
    /// Mandatory inlining (`always_inline`).
    Always,
    /// Forbid inlining (`noinline`).
    Never,
}

/// Function-level semantic attributes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FuncAttrs {
    /// Inlining preference.
    pub inline: InlineHint,
    /// Function never returns normally (`_Noreturn`).
    pub noreturn: bool,
    /// Function never unwinds an exception.
    pub nounwind: bool,
}

/// A module-scoped global variable or constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalVar {
    /// Interned symbol name.
    pub name: Symbol,
    /// Storage type of the global object.
    pub ty: MirTypeId,
    /// Symbol linkage.
    pub linkage: Linkage,
    /// Whether the object is immutable (`const`).
    pub is_const: bool,
    /// Whether the object is thread-local (`_Thread_local`).
    pub thread_local: bool,
    /// Optional explicit alignment in bytes (power of two).
    pub align: Option<u32>,
    /// Optional static initializer (`None` for external declarations).
    pub init: Option<ConstValue>,
    /// Source declaration span.
    pub span: Span,
}

/// A function-scoped fixed stack allocation (`slot %sN: ty`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackSlot {
    /// Optional source name hint.
    pub name: Option<Symbol>,
    /// Allocated type.
    pub ty: MirTypeId,
    /// Optional explicit alignment in bytes.
    pub align: Option<u32>,
    /// Source declaration span.
    pub span: Span,
}

/// Where an SSA value is defined inside a [`MirFunction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueDef {
    /// Defined as parameter `index` of `block`.
    BlockParam {
        /// Defining basic block.
        block: BlockId,
        /// Parameter position inside `block.params`.
        index: usize,
    },
    /// Defined as the result of `inst`.
    Inst(InstId),
}

/// Metadata stored for each SSA [`ValueId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValueData {
    /// Canonical value type.
    pub ty: MirTypeId,
    /// Defining site.
    pub def: ValueDef,
}

/// Stored representation of one MIR instruction with its optional result and source span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstData {
    /// Operation and operands.
    pub kind: InstKind,
    /// SSA result value, or `None` for void instructions (`Store`, `Fence`, void `Call`, etc.).
    pub result: Option<ValueId>,
    /// Source span for diagnostics and debug provenance.
    pub span: Span,
}

impl InstData {
    pub(crate) fn with_result(&self, f: impl FnOnce(ValueId)) {
        if let Some(res) = self.result {
            f(res);
        }
    }
}

/// A basic block in a [`MirFunction`]'s control-flow graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicBlock {
    /// Optional label hint for textual dumps and raising.
    pub name: Option<Symbol>,
    /// Typed SSA block parameters (for the entry block, these are the function parameters).
    pub params: Vec<ValueId>,
    /// Ordered instructions executed sequentially before `terminator`.
    pub insts: Vec<InstId>,
    /// Control-flow terminator ending this block.
    pub terminator: Option<Terminator>,
    /// Source span associated with the block.
    pub span: Span,
}

impl BasicBlock {
    pub(crate) fn for_each_term_use(&self, f: impl FnMut(ValueId)) {
        if let Some(term) = &self.terminator {
            term.for_each_use(f);
        }
    }

    pub(crate) fn for_each_term_target_mut(
        &mut self,
        f: impl FnMut(&mut crate::inst::BlockTarget),
    ) {
        if let Some(term) = self.terminator.as_mut() {
            term.for_each_target_mut(f);
        }
    }

    pub(crate) fn for_each_successor(&self, mut f: impl FnMut(BlockId)) {
        if let Some(term) = &self.terminator {
            term.for_each_target(|t| f(t.block));
        }
    }
}

/// A function definition or external declaration in a [`MirModule`].
#[derive(Debug)]
pub struct MirFunction {
    /// Interned function name.
    pub name: Symbol,
    /// Signature type (must be [`MirType::Func`]).
    pub sig: MirTypeId,
    /// Linkage visibility.
    pub linkage: Linkage,
    /// Function attributes.
    pub attrs: FuncAttrs,
    /// Source declaration span.
    pub span: Span,
    /// Function-scoped stack slots.
    pub slots: Arena<StackSlot>,
    /// SSA values defined by block parameters or instructions.
    pub values: Arena<ValueData>,
    /// Instruction storage arena.
    pub insts: Arena<InstData>,
    /// Basic block storage arena.
    pub blocks: Arena<BasicBlock>,
    /// Entry block (`None` for external function declarations).
    pub entry: Option<BlockId>,
}

impl MirFunction {
    /// Creates an empty function declaration with no body blocks.
    #[must_use]
    pub fn new(name: Symbol, sig: MirTypeId, linkage: Linkage, span: Span) -> Self {
        Self {
            name,
            sig,
            linkage,
            attrs: FuncAttrs::default(),
            span,
            slots: Arena::new(),
            values: Arena::new(),
            insts: Arena::new(),
            blocks: Arena::new(),
            entry: None,
        }
    }

    /// Returns `true` if this function has no body (is an external declaration).
    #[must_use]
    pub const fn is_declaration(&self) -> bool {
        self.entry.is_none()
    }

    /// Returns the type of SSA value `val`.
    #[must_use]
    pub fn value_ty(&self, val: ValueId) -> MirTypeId {
        self.values.index(val).ty
    }

    /// Returns the [`ValueData`] for `val`.
    #[must_use]
    pub fn value(&self, val: ValueId) -> &ValueData {
        self.values.index(val)
    }

    /// Returns the [`InstData`] for `inst`.
    #[must_use]
    pub fn inst(&self, inst: InstId) -> &InstData {
        self.insts.index(inst)
    }

    /// Returns mutable [`InstData`] for `inst`.
    #[must_use]
    pub fn inst_mut(&mut self, inst: InstId) -> &mut InstData {
        self.insts.index_mut(inst)
    }

    /// Returns the [`BasicBlock`] for `block`.
    #[must_use]
    pub fn block(&self, block: BlockId) -> &BasicBlock {
        self.blocks.index(block)
    }

    /// Returns mutable [`BasicBlock`] for `block`.
    #[must_use]
    pub fn block_mut(&mut self, block: BlockId) -> &mut BasicBlock {
        self.blocks.index_mut(block)
    }

    /// Returns the [`StackSlot`] for `slot`.
    #[must_use]
    pub fn slot(&self, slot: StackSlotId) -> &StackSlot {
        self.slots.index(slot)
    }

    /// Allocates a new stack slot in this function.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the slot arena is full.
    pub fn add_slot(&mut self, slot: StackSlot) -> crate::Result<StackSlotId> {
        Ok(self.slots.alloc(slot)?)
    }

    /// Allocates an empty basic block in this function.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the block arena is full.
    pub fn add_block(&mut self, name: Option<Symbol>, span: Span) -> crate::Result<BlockId> {
        Ok(self.blocks.alloc(BasicBlock {
            name,
            params: Vec::new(),
            insts: Vec::new(),
            terminator: None,
            span,
        })?)
    }

    /// Appends a typed SSA parameter to `block` and returns its [`ValueId`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the value arena is full.
    pub fn add_block_param(&mut self, block: BlockId, ty: MirTypeId) -> crate::Result<ValueId> {
        let index = self.blocks.index(block).params.len();
        let val = self.values.alloc(ValueData {
            ty,
            def: ValueDef::BlockParam { block, index },
        })?;
        self.blocks.index_mut(block).params.push(val);
        Ok(val)
    }

    /// Appends an instruction to `block`, allocating a result [`ValueId`] when `result_ty` is
    /// `Some`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if an internal arena is full.
    pub fn append_inst(
        &mut self,
        block: BlockId,
        kind: InstKind,
        result_ty: Option<MirTypeId>,
        span: Span,
    ) -> crate::Result<(InstId, Option<ValueId>)> {
        let inst_id = self.insts.alloc(InstData {
            kind,
            result: None,
            span,
        })?;
        let val = if let Some(ty) = result_ty {
            let v = self.values.alloc(ValueData {
                ty,
                def: ValueDef::Inst(inst_id),
            })?;
            self.insts.index_mut(inst_id).result = Some(v);
            Some(v)
        } else {
            None
        };
        self.blocks.index_mut(block).insts.push(inst_id);
        Ok((inst_id, val))
    }

    /// Sets the terminator of `block`.
    pub fn set_terminator(&mut self, block: BlockId, terminator: Terminator) {
        self.blocks.index_mut(block).terminator = Some(terminator);
    }

    /// Replaces all operand uses of `old_val` with `new_val` across all instructions and
    /// terminators in this function.
    pub fn replace_all_uses(&mut self, old_val: ValueId, new_val: ValueId) {
        if old_val == new_val {
            return;
        }
        let mut map = HashMap::default();
        map.insert(old_val, new_val);
        self.replace_uses_map(&map);
    }

    /// Replaces every operand use matching a key in `map` with its mapped replacement value in a
    /// single linear pass over the function's instructions and terminators.
    pub fn replace_uses_map(&mut self, map: &HashMap<ValueId, ValueId>) {
        let _ = self.replace_uses_map_tracked(map);
    }

    /// Like [`replace_uses_map`](Self::replace_uses_map), returning `true` if at least one
    /// instruction or terminator operand actually changed.
    pub(crate) fn replace_uses_map_tracked(&mut self, map: &HashMap<ValueId, ValueId>) -> bool {
        if map.is_empty() {
            return false;
        }
        let mut changed = false;
        let Self { blocks, insts, .. } = self;
        for (_, bb) in blocks.iter() {
            for &iid in &bb.insts {
                insts.index_mut(iid).kind.for_each_use_mut(|v| {
                    if let Some(&rep) = map.get(v)
                        && *v != rep
                    {
                        *v = rep;
                        changed = true;
                    }
                });
            }
        }
        let block_ids: Vec<BlockId> = blocks.iter().map(|(id, _)| id).collect();
        for bid in block_ids {
            if let Some(term) = blocks.index_mut(bid).terminator.as_mut() {
                term.for_each_use_mut(|v| {
                    if let Some(&rep) = map.get(v)
                        && *v != rep
                    {
                        *v = rep;
                        changed = true;
                    }
                });
            }
        }
        changed
    }
}

/// Top-level container for one MIR translation unit.
#[derive(Debug)]
pub struct MirModule {
    interner: Interner,
    types: Arena<MirType>,
    type_intern: HashMap<MirType, MirTypeId>,
    globals: Arena<GlobalVar>,
    global_by_name: HashMap<Symbol, GlobalId>,
    functions: Arena<MirFunction>,
    func_by_name: HashMap<Symbol, FuncId>,
    data_layout: Option<DataLayout>,
    debug: MirDebugInfo,
}

impl MirModule {
    /// Creates an empty, target-neutral [`MirModule`] with no committed [`DataLayout`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            interner: Interner::new(),
            types: Arena::new(),
            type_intern: HashMap::default(),
            globals: Arena::new(),
            global_by_name: HashMap::default(),
            functions: Arena::new(),
            func_by_name: HashMap::default(),
            data_layout: None,
            debug: MirDebugInfo::new(),
        }
    }

    /// Creates an empty [`MirModule`] with an explicit [`DataLayout`].
    #[must_use]
    pub fn with_data_layout(layout: DataLayout) -> Self {
        let mut module = Self::new();
        module.data_layout = Some(layout);
        module
    }

    /// Returns the optional [`DataLayout`] attached to this module.
    #[must_use]
    pub const fn data_layout(&self) -> Option<DataLayout> {
        self.data_layout
    }

    /// Attaches or clears the module's optional [`DataLayout`].
    pub fn set_data_layout(&mut self, layout: Option<DataLayout>) {
        self.data_layout = layout;
    }

    /// Interns `text`, returning a reusable [`Symbol`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the interner is full.
    pub fn intern(&mut self, text: &str) -> crate::Result<Symbol> {
        Ok(self.interner.intern(text)?)
    }

    /// Resolves `symbol` back to its string slice.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if `symbol` is invalid.
    pub fn resolve(&self, symbol: Symbol) -> crate::Result<&str> {
        Ok(self.interner.resolve(symbol)?)
    }

    /// Returns a reference to the module's string interner.
    #[must_use]
    pub fn interner(&self) -> &Interner {
        &self.interner
    }

    /// Interns a canonical [`MirType`], deduplicating structurally identical types.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the type arena is full.
    pub fn intern_type(&mut self, ty: MirType) -> crate::Result<MirTypeId> {
        if let Some(&id) = self.type_intern.get(&ty) {
            return Ok(id);
        }
        let id = self.types.alloc(ty.clone())?;
        self.type_intern.insert(ty, id);
        Ok(id)
    }

    /// Convenience helper to intern `void`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the type arena is full.
    pub fn ty_void(&mut self) -> crate::Result<MirTypeId> {
        self.intern_type(MirType::Void)
    }

    /// Convenience helper to intern opaque `ptr`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the type arena is full.
    pub fn ty_ptr(&mut self) -> crate::Result<MirTypeId> {
        self.intern_type(MirType::Ptr)
    }

    /// Convenience helper to intern integer type `i<bits>`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the type arena is full.
    pub fn ty_int(&mut self, bits: IntBits) -> crate::Result<MirTypeId> {
        self.intern_type(MirType::Int(bits))
    }

    /// Convenience helper to intern `i1`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the type arena is full.
    pub fn ty_i1(&mut self) -> crate::Result<MirTypeId> {
        self.ty_int(IntBits::I1)
    }

    /// Convenience helper to intern `i32`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the type arena is full.
    pub fn ty_i32(&mut self) -> crate::Result<MirTypeId> {
        self.ty_int(IntBits::I32)
    }

    /// Convenience helper to intern `i64`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the type arena is full.
    pub fn ty_i64(&mut self) -> crate::Result<MirTypeId> {
        self.ty_int(IntBits::I64)
    }

    /// Convenience helper to intern a floating-point type.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the type arena is full.
    pub fn ty_float(&mut self, kind: FloatKind) -> crate::Result<MirTypeId> {
        self.intern_type(MirType::Float(kind))
    }

    /// Returns the [`MirType`] for `id`.
    #[must_use]
    pub fn ty(&self, id: MirTypeId) -> &MirType {
        self.types.index(id)
    }

    /// Returns `Some(&MirType)` if `id` is within bounds.
    #[must_use]
    pub fn get_ty(&self, id: MirTypeId) -> Option<&MirType> {
        self.types.get(id)
    }

    /// Returns `(param_count, ret, variadic)` for a function signature type (returns
    /// `(0, sig, false)` if not a [`MirType::Func`]).
    #[must_use]
    pub(crate) fn func_sig_info(&self, sig: MirTypeId) -> (usize, MirTypeId, bool) {
        match self.ty(sig) {
            MirType::Func {
                params,
                ret,
                variadic,
            } => (params.len(), *ret, *variadic),
            _ => (0, sig, false),
        }
    }

    #[must_use]
    pub(crate) fn func_sig_params(&self, sig: MirTypeId) -> &[MirTypeId] {
        match self.ty(sig) {
            MirType::Func { params, .. } => params,
            _ => &[],
        }
    }

    /// Iterates over all interned types in allocation order.
    pub fn types(&self) -> impl Iterator<Item = (MirTypeId, &MirType)> {
        self.types.iter()
    }

    /// Allocates a global variable in this module.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the globals arena is full.
    pub fn add_global(&mut self, global: GlobalVar) -> crate::Result<GlobalId> {
        let name = global.name;
        let id = self.globals.alloc(global)?;
        self.global_by_name.entry(name).or_insert(id);
        Ok(id)
    }

    /// Returns the [`GlobalVar`] for `id`.
    #[must_use]
    pub fn global(&self, id: GlobalId) -> &GlobalVar {
        self.globals.index(id)
    }

    /// Returns mutable [`GlobalVar`] for `id`.
    #[must_use]
    pub fn global_mut(&mut self, id: GlobalId) -> &mut GlobalVar {
        self.globals.index_mut(id)
    }

    /// Returns `Some(&GlobalVar)` if `id` is within bounds.
    #[must_use]
    pub fn get_global(&self, id: GlobalId) -> Option<&GlobalVar> {
        self.globals.get(id)
    }

    /// Iterates over all globals in allocation order.
    pub fn globals(&self) -> impl Iterator<Item = (GlobalId, &GlobalVar)> {
        self.globals.iter()
    }

    /// Looks up a global by name.
    #[must_use]
    pub fn find_global(&self, name: &str) -> Option<GlobalId> {
        let sym = self.interner.get(name)?;
        self.global_by_name
            .get(&sym)
            .copied()
            .filter(|&id| self.globals.index(id).name == sym)
            .or_else(|| {
                self.globals
                    .iter()
                    .find_map(|(id, g)| (g.name == sym).then_some(id))
            })
    }

    /// Allocates a function in this module.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the functions arena is full.
    pub fn add_func(&mut self, func: MirFunction) -> crate::Result<FuncId> {
        let name = func.name;
        let id = self.functions.alloc(func)?;
        self.func_by_name.entry(name).or_insert(id);
        Ok(id)
    }

    /// Returns the [`MirFunction`] for `id`.
    #[must_use]
    pub fn func(&self, id: FuncId) -> &MirFunction {
        self.functions.index(id)
    }

    /// Returns mutable [`MirFunction`] for `id`.
    #[must_use]
    pub fn func_mut(&mut self, id: FuncId) -> &mut MirFunction {
        self.functions.index_mut(id)
    }

    /// Returns `Some(&MirFunction)` if `id` is within bounds.
    #[must_use]
    pub fn get_func(&self, id: FuncId) -> Option<&MirFunction> {
        self.functions.get(id)
    }

    /// Iterates over all functions in allocation order.
    pub fn funcs(&self) -> impl Iterator<Item = (FuncId, &MirFunction)> {
        self.functions.iter()
    }

    /// Looks up a function by name.
    #[must_use]
    pub fn find_func(&self, name: &str) -> Option<FuncId> {
        let sym = self.interner.get(name)?;
        self.func_by_name
            .get(&sym)
            .copied()
            .filter(|&id| self.functions.index(id).name == sym)
            .or_else(|| {
                self.functions
                    .iter()
                    .find_map(|(id, f)| (f.name == sym).then_some(id))
            })
    }

    /// Returns the module's structured debug metadata.
    #[must_use]
    pub const fn debug(&self) -> &MirDebugInfo {
        &self.debug
    }

    /// Returns mutable access to the module's structured debug metadata.
    #[must_use]
    pub const fn debug_mut(&mut self) -> &mut MirDebugInfo {
        &mut self.debug
    }
}

impl Default for MirModule {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns a synthetic zero-length span (`FileId(0), 0..0`) for generated MIR constructs.
#[must_use]
pub const fn synthetic_span() -> Span {
    Span::point(FileId::from_raw(0), 0)
}

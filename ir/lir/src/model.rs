//! Arena-backed LIR module, globals, functions, basic blocks, and compilation stages.

use crate::alloc_prelude::*;
use crate::debug::LirDebugInfo;
use crate::frame::StackFrame;
use crate::inst::{
    Allocation, CallArg, LirDataItem, LirInstData, LirInstKind, LirTerm, LirType, VReg, VRegData,
};
use crate::target::{AbiLocation, LirTarget, RegRole};
use core::ops::{Index, IndexMut};
use stratum_arena::{Arena, Id, Interner, Symbol};
use stratum_diagnostics::{FileId, Span};
use stratum_mir::Linkage;
use stratum_utils::HashMap;

/// Identifies a [`LirGlobal`] within a [`LirModule`].
pub type LirGlobalId = Id<LirGlobal>;

/// Identifies a [`LirFunction`] within a [`LirModule`].
pub type LirFuncId = Id<LirFunction>;

/// Identifies a [`LirBlock`] within a [`LirFunction`].
pub type LirBlockId = Id<LirBlock>;

/// Identifies a [`LirInstData`] within a [`LirFunction`].
pub type LirInstId = Id<LirInstData>;

/// Progressive compilation stage of a [`LirModule`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LirStage {
    /// Target layout and calling-convention roles are committed, using unbounded virtual
    /// registers and `ParallelCopy` edge transfers.
    #[default]
    Virtual,
    /// Virtual registers have been mapped to physical registers or stack spill slots and
    /// `ParallelCopy` instructions have been lowered to sequential moves.
    Allocated,
    /// Stack frame slots have finalized concrete FP offsets and callee-saved register lists;
    /// ready for target ASM emission.
    Framed,
}

impl LirStage {
    /// Canonical textual spelling (`"virtual"`, `"allocated"`, or `"framed"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Virtual => "virtual",
            Self::Allocated => "allocated",
            Self::Framed => "framed",
        }
    }

    /// Parses a [`LirStage`] from its canonical spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "virtual" => Some(Self::Virtual),
            "allocated" => Some(Self::Allocated),
            "framed" => Some(Self::Framed),
            _ => None,
        }
    }
}

/// Target section placement for a static global object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LirSection {
    /// Read-only initialized data (`.rodata`).
    RoData,
    /// Writable initialized data (`.data`).
    Data,
    /// Zero-initialized writable data (`.bss`).
    Bss,
    /// Thread-local initialized data (`.tdata`).
    TData,
    /// Thread-local zero-initialized data (`.tbss`).
    TBss,
}

impl LirSection {
    /// Canonical textual spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RoData => "rodata",
            Self::Data => "data",
            Self::Bss => "bss",
            Self::TData => "tdata",
            Self::TBss => "tbss",
        }
    }

    /// Parses a section classification from its canonical spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "rodata" => Some(Self::RoData),
            "data" => Some(Self::Data),
            "bss" => Some(Self::Bss),
            "tdata" => Some(Self::TData),
            "tbss" => Some(Self::TBss),
            _ => None,
        }
    }
}

/// A layout-committed global variable or static constant in a [`LirModule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LirGlobal {
    /// Interned symbol name.
    pub name: Symbol,
    /// Symbol linkage visibility.
    pub linkage: Linkage,
    /// Section role (`.rodata`, `.data`, `.bss`, etc.).
    pub section: LirSection,
    /// Committed byte size of the global storage.
    pub size: u64,
    /// Committed power-of-two byte alignment (`>= 1`).
    pub align: u32,
    /// Byte-level initializer items (`None` for external declarations).
    pub items: Option<Vec<LirDataItem>>,
    /// Source declaration span.
    pub span: Span,
}

impl LirGlobal {
    /// Returns `true` if this global is an external declaration with no local definition.
    #[must_use]
    pub const fn is_declaration(&self) -> bool {
        self.items.is_none()
    }
}

/// Return descriptor for a [`LirFunction`] signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FuncRetSpec {
    /// Scalar machine type returned.
    pub ty: LirType,
    /// Committed ABI return location.
    pub loc: AbiLocation,
}

/// A basic block in a [`LirFunction`]'s control-flow graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LirBlock {
    /// Optional label hint for textual dumps and assembly labels.
    pub name: Option<Symbol>,
    /// Ordered instructions executed sequentially before `terminator`.
    pub insts: Vec<LirInstId>,
    /// Control-flow terminator ending this block.
    pub terminator: Option<LirTerm>,
    /// Source span associated with the block.
    pub span: Span,
}

/// A layout-committed, ABI-lowered function definition or declaration in a [`LirModule`].
#[derive(Debug)]
pub struct LirFunction {
    /// Interned function name.
    pub name: Symbol,
    /// Symbol linkage visibility.
    pub linkage: Linkage,
    /// Incoming scalar parameters with committed ABI locations (`vreg` is defined on entry).
    pub params: Vec<CallArg>,
    /// Return value signature specs (empty for `void`).
    pub returns: Vec<FuncRetSpec>,
    /// Whether this function accepts trailing variadic arguments.
    pub variadic: bool,
    /// Source declaration span.
    pub span: Span,
    /// Explicit stack frame slots and saved registers.
    pub frame: StackFrame,
    /// Virtual register metadata arena.
    pub vregs: Arena<VRegData>,
    /// Instruction storage arena.
    pub insts: Arena<LirInstData>,
    /// Basic block storage arena.
    pub blocks: Arena<LirBlock>,
    /// Entry block (`None` for external function declarations).
    pub entry: Option<LirBlockId>,
}

impl LirFunction {
    /// Creates an empty function declaration with no body blocks.
    #[must_use]
    pub fn new(name: Symbol, linkage: Linkage, span: Span) -> Self {
        Self {
            name,
            linkage,
            params: Vec::new(),
            returns: Vec::new(),
            variadic: false,
            span,
            frame: StackFrame::new(),
            vregs: Arena::new(),
            insts: Arena::new(),
            blocks: Arena::new(),
            entry: None,
        }
    }

    /// Returns `true` if this function has no body (external declaration).
    #[must_use]
    pub const fn is_declaration(&self) -> bool {
        self.entry.is_none()
    }

    /// Allocates a new virtual register with the given type and ABI role.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the vreg arena is full.
    pub fn add_vreg(&mut self, ty: LirType, role: RegRole) -> crate::Result<VReg> {
        Ok(self.vregs.alloc(VRegData {
            ty,
            class: ty.reg_class(),
            role,
            assigned: None,
        })?)
    }

    /// Allocates a new virtual register with an explicit physical allocation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the vreg arena is full.
    pub fn add_allocated_vreg(
        &mut self,
        ty: LirType,
        role: RegRole,
        assigned: Option<Allocation>,
    ) -> crate::Result<VReg> {
        Ok(self.vregs.alloc(VRegData {
            ty,
            class: ty.reg_class(),
            role,
            assigned,
        })?)
    }

    /// Returns the [`VRegData`] for `vreg`.
    #[must_use]
    pub fn vreg(&self, vreg: VReg) -> &VRegData {
        self.vregs.index(vreg)
    }

    /// Returns mutable [`VRegData`] for `vreg`.
    #[must_use]
    pub fn vreg_mut(&mut self, vreg: VReg) -> &mut VRegData {
        self.vregs.index_mut(vreg)
    }

    /// Returns `Some(&VRegData)` if `vreg` is within bounds.
    #[must_use]
    pub fn get_vreg(&self, vreg: VReg) -> Option<&VRegData> {
        self.vregs.get(vreg)
    }

    /// Allocates an empty basic block in this function.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the block arena is full.
    pub fn add_block(&mut self, name: Option<Symbol>, span: Span) -> crate::Result<LirBlockId> {
        Ok(self.blocks.alloc(LirBlock {
            name,
            insts: Vec::new(),
            terminator: None,
            span,
        })?)
    }

    /// Returns the [`LirBlock`] for `block`.
    #[must_use]
    pub fn block(&self, block: LirBlockId) -> &LirBlock {
        self.blocks.index(block)
    }

    /// Returns mutable [`LirBlock`] for `block`.
    #[must_use]
    pub fn block_mut(&mut self, block: LirBlockId) -> &mut LirBlock {
        self.blocks.index_mut(block)
    }

    /// Returns `Some(&LirBlock)` if `block` is within bounds.
    #[must_use]
    pub fn get_block(&self, block: LirBlockId) -> Option<&LirBlock> {
        self.blocks.get(block)
    }

    /// Allocates an instruction and appends it to `block`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the instruction arena is full.
    pub fn append_inst(
        &mut self,
        block: LirBlockId,
        kind: LirInstKind,
        span: Span,
    ) -> crate::Result<LirInstId> {
        let id = self.insts.alloc(LirInstData { kind, span })?;
        self.blocks.index_mut(block).insts.push(id);
        Ok(id)
    }

    /// Returns the [`LirInstData`] for `inst`.
    #[must_use]
    pub fn inst(&self, inst: LirInstId) -> &LirInstData {
        self.insts.index(inst)
    }

    /// Returns mutable [`LirInstData`] for `inst`.
    #[must_use]
    pub fn inst_mut(&mut self, inst: LirInstId) -> &mut LirInstData {
        self.insts.index_mut(inst)
    }

    /// Returns `Some(&LirInstData)` if `inst` is within bounds.
    #[must_use]
    pub fn get_inst(&self, inst: LirInstId) -> Option<&LirInstData> {
        self.insts.get(inst)
    }

    /// Sets the terminator of `block`.
    pub fn set_terminator(&mut self, block: LirBlockId, terminator: LirTerm) {
        self.blocks.index_mut(block).terminator = Some(terminator);
    }
}

/// Top-level container for one target-committed LIR translation unit.
#[derive(Debug)]
pub struct LirModule {
    interner: Interner,
    target: LirTarget,
    stage: LirStage,
    globals: Arena<LirGlobal>,
    global_by_name: HashMap<Symbol, LirGlobalId>,
    functions: Arena<LirFunction>,
    func_by_name: HashMap<Symbol, LirFuncId>,
    debug: LirDebugInfo,
}

impl LirModule {
    /// Creates an empty [`LirStage::Virtual`] module for `target`.
    #[must_use]
    pub fn new(target: LirTarget) -> Self {
        Self {
            interner: Interner::new(),
            target,
            stage: LirStage::Virtual,
            globals: Arena::new(),
            global_by_name: HashMap::default(),
            functions: Arena::new(),
            func_by_name: HashMap::default(),
            debug: LirDebugInfo::new(),
        }
    }

    /// Returns the committed [`LirTarget`] profile.
    #[must_use]
    pub const fn target(&self) -> LirTarget {
        self.target
    }

    /// Returns the module's current [`LirStage`].
    #[must_use]
    pub const fn stage(&self) -> LirStage {
        self.stage
    }

    /// Updates the module's [`LirStage`].
    pub fn set_stage(&mut self, stage: LirStage) {
        self.stage = stage;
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

    /// Returns a reference to the string interner.
    #[must_use]
    pub fn interner(&self) -> &Interner {
        &self.interner
    }

    /// Allocates a global variable in this module.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the globals arena is full.
    pub fn add_global(&mut self, global: LirGlobal) -> crate::Result<LirGlobalId> {
        let name = global.name;
        let id = self.globals.alloc(global)?;
        self.global_by_name.entry(name).or_insert(id);
        Ok(id)
    }

    /// Returns the [`LirGlobal`] for `id`.
    #[must_use]
    pub fn global(&self, id: LirGlobalId) -> &LirGlobal {
        self.globals.index(id)
    }

    /// Returns mutable [`LirGlobal`] for `id`.
    #[must_use]
    pub fn global_mut(&mut self, id: LirGlobalId) -> &mut LirGlobal {
        self.globals.index_mut(id)
    }

    /// Returns `Some(&LirGlobal)` if `id` is within bounds.
    #[must_use]
    pub fn get_global(&self, id: LirGlobalId) -> Option<&LirGlobal> {
        self.globals.get(id)
    }

    /// Iterates over all globals in allocation order.
    pub fn globals(&self) -> impl Iterator<Item = (LirGlobalId, &LirGlobal)> {
        self.globals.iter()
    }

    /// Looks up a global by name.
    #[must_use]
    pub fn find_global(&self, name: &str) -> Option<LirGlobalId> {
        let sym = self.interner.get(name)?;
        self.global_by_name.get(&sym).copied()
    }

    /// Allocates a function in this module.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the functions arena is full.
    pub fn add_func(&mut self, func: LirFunction) -> crate::Result<LirFuncId> {
        let name = func.name;
        let id = self.functions.alloc(func)?;
        self.func_by_name.entry(name).or_insert(id);
        Ok(id)
    }

    /// Returns the [`LirFunction`] for `id`.
    #[must_use]
    pub fn func(&self, id: LirFuncId) -> &LirFunction {
        self.functions.index(id)
    }

    /// Returns mutable [`LirFunction`] for `id`.
    #[must_use]
    pub fn func_mut(&mut self, id: LirFuncId) -> &mut LirFunction {
        self.functions.index_mut(id)
    }

    /// Returns `Some(&LirFunction)` if `id` is within bounds.
    #[must_use]
    pub fn get_func(&self, id: LirFuncId) -> Option<&LirFunction> {
        self.functions.get(id)
    }

    /// Iterates over all functions in allocation order.
    pub fn funcs(&self) -> impl Iterator<Item = (LirFuncId, &LirFunction)> {
        self.functions.iter()
    }

    /// Looks up a function by name.
    #[must_use]
    pub fn find_func(&self, name: &str) -> Option<LirFuncId> {
        let sym = self.interner.get(name)?;
        self.func_by_name.get(&sym).copied()
    }

    /// Returns the module's debug metadata.
    #[must_use]
    pub const fn debug(&self) -> &LirDebugInfo {
        &self.debug
    }

    /// Returns mutable access to the module's debug metadata.
    #[must_use]
    pub const fn debug_mut(&mut self) -> &mut LirDebugInfo {
        &mut self.debug
    }
}

/// Returns a synthetic zero-length span (`FileId(0), 0..0`).
#[must_use]
pub const fn synthetic_span() -> Span {
    Span::point(FileId::from_raw(0), 0)
}

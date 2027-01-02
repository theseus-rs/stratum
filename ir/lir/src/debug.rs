//! Source provenance and debug location tracking carried through LIR lowering and allocation.

use crate::alloc_prelude::*;
use crate::frame::FrameSlotId;
use crate::inst::VReg;
use crate::model::LirFuncId;
use crate::target::PhysReg;
use stratum_arena::{Arena, Id, Symbol};
use stratum_diagnostics::Span;

/// Identifies a [`LirDebugScope`] within [`LirDebugInfo`].
pub type LirScopeId = Id<LirDebugScope>;

/// Identifies a [`LirDebugVar`] within [`LirDebugInfo`].
pub type LirDebugVarId = Id<LirDebugVar>;

/// A lexical source scope preserved from MIR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LirDebugScope {
    /// Enclosing lexical scope, if any.
    pub parent: Option<LirScopeId>,
    /// Source span of the lexical scope.
    pub span: Span,
}

/// Source-level variable metadata preserved from MIR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LirDebugVar {
    /// Interned source identifier name.
    pub name: Symbol,
    /// Enclosing LIR function.
    pub func: LirFuncId,
    /// Enclosing lexical scope, if known.
    pub scope: Option<LirScopeId>,
    /// Declaration span.
    pub span: Span,
}

/// Machine-level storage location for a [`LirDebugVar`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LirDebugLocation {
    /// Resident in a committed stack frame slot.
    FrameSlot(FrameSlotId),
    /// Held in a virtual register (before allocation or when tracked virtually).
    VReg(VReg),
    /// Held in a concrete physical register after allocation.
    PhysReg(PhysReg),
    /// Resident at a concrete signed FP-relative byte offset after frame finalization.
    FrameOffset(i32),
}

/// Associates a source variable with its current LIR storage location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LirDebugBinding {
    /// Source variable metadata id.
    pub var: LirDebugVarId,
    /// Machine-level storage location.
    pub location: LirDebugLocation,
}

/// Structured debug tables owned by a [`LirModule`](crate::LirModule).
#[derive(Debug, Default)]
pub struct LirDebugInfo {
    scopes: Arena<LirDebugScope>,
    vars: Arena<LirDebugVar>,
    bindings: Vec<LirDebugBinding>,
}

impl LirDebugInfo {
    /// Creates an empty debug info table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no scopes, variables, or bindings are recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty() && self.vars.is_empty() && self.bindings.is_empty()
    }

    /// Allocates a lexical [`LirDebugScope`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the scope arena is full.
    pub fn add_scope(&mut self, scope: LirDebugScope) -> crate::Result<LirScopeId> {
        Ok(self.scopes.alloc(scope)?)
    }

    /// Returns the scope for `id`, if valid.
    #[must_use]
    pub fn scope(&self, id: LirScopeId) -> Option<&LirDebugScope> {
        self.scopes.get(id)
    }

    /// Iterates over all lexical scopes in allocation order.
    pub fn scopes(&self) -> impl Iterator<Item = (LirScopeId, &LirDebugScope)> {
        self.scopes.iter()
    }

    /// Allocates a source [`LirDebugVar`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the variable arena is full.
    pub fn add_var(&mut self, var: LirDebugVar) -> crate::Result<LirDebugVarId> {
        Ok(self.vars.alloc(var)?)
    }

    /// Returns the variable metadata for `id`, if valid.
    #[must_use]
    pub fn var(&self, id: LirDebugVarId) -> Option<&LirDebugVar> {
        self.vars.get(id)
    }

    /// Iterates over all source variables in allocation order.
    pub fn vars(&self) -> impl Iterator<Item = (LirDebugVarId, &LirDebugVar)> {
        self.vars.iter()
    }

    /// Records a binding from `var` to `location`.
    pub fn bind(&mut self, var: LirDebugVarId, location: LirDebugLocation) {
        self.bindings.push(LirDebugBinding { var, location });
    }

    /// Returns all recorded variable bindings.
    #[must_use]
    pub fn bindings(&self) -> &[LirDebugBinding] {
        &self.bindings
    }

    /// Returns mutable access to all recorded variable bindings (used by register allocation
    /// and frame finalization to refine `VReg` / `FrameSlot` locations into `PhysReg` /
    /// `FrameOffset`).
    #[must_use]
    pub fn bindings_mut(&mut self) -> &mut [LirDebugBinding] {
        &mut self.bindings
    }
}

//! Source provenance and structured debug metadata attached to a [`MirModule`](crate::MirModule).
//!
//! [`MirDebugInfo`] preserves lexical scopes, original variable names, and source-level type hints
//! (such as signedness and pointee types erased by signless MIR integers and opaque pointers).
//! Bindings track whether a source variable currently lives in a [`StackSlotId`] or has been
//! promoted to an SSA [`ValueId`] by `mem2reg` and subsequent optimizations.

use crate::alloc_prelude::*;
use crate::model::{FuncId, GlobalId, StackSlotId, ValueId};
use core::fmt;
use stratum_arena::{Arena, Id, Symbol};
use stratum_diagnostics::Span;
use stratum_utils::HashMap;

/// Identifies a [`DebugScope`] inside [`MirDebugInfo`].
pub type ScopeId = Id<DebugScope>;

/// Identifies a [`DebugVar`] inside [`MirDebugInfo`].
pub type DebugVarId = Id<DebugVar>;

/// A lexical source scope with an optional parent scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DebugScope {
    /// Enclosing lexical scope, if any.
    pub parent: Option<ScopeId>,
    /// Source span of the scope block or function.
    pub span: Span,
}

/// Source-level type hint preserved for `MIR -> HIR` raising and future debug-info emission.
pub enum SourceTypeHint {
    /// `void`
    Void,
    /// `bool`
    Bool,
    /// Signed integer of the given bit width.
    SignedInt(u8),
    /// Unsigned integer of the given bit width.
    UnsignedInt(u8),
    /// Floating-point scalar of the given bit width.
    Float(u32),
    /// Pointer to another source type.
    Pointer(Box<Self>),
    /// Array with optional length.
    Array {
        /// Element type hint.
        element: Box<Self>,
        /// Optional static length.
        length: Option<u64>,
    },
    /// Named or anonymous `struct` record.
    Struct(Option<Symbol>),
    /// Named or anonymous `union` record.
    Union(Option<Symbol>),
    /// Named or anonymous `enum`.
    Enum(Option<Symbol>),
    /// Function type hint.
    Func {
        /// Parameter type hints.
        params: Vec<Self>,
        /// Return type hint.
        ret: Box<Self>,
        /// Whether variadic.
        variadic: bool,
    },
}

impl Drop for SourceTypeHint {
    fn drop(&mut self) {
        let mut stack: Vec<Self> = Vec::new();
        let take_children = |node: &mut Self, stack: &mut Vec<Self>| match node {
            Self::Pointer(inner) => {
                stack.push(core::mem::replace(inner.as_mut(), Self::Void));
            }
            Self::Array { element, .. } => {
                stack.push(core::mem::replace(element.as_mut(), Self::Void));
            }
            Self::Func { params, ret, .. } => {
                stack.extend(core::mem::take(params));
                stack.push(core::mem::replace(ret.as_mut(), Self::Void));
            }
            _ => {}
        };
        take_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            take_children(&mut node, &mut stack);
        }
    }
}

impl Clone for SourceTypeHint {
    #[expect(
        clippy::too_many_lines,
        reason = "explicit-stack iterative clone avoids call-stack overflow on deeply nested hints"
    )]
    fn clone(&self) -> Self {
        enum Frame<'a> {
            Pointer,
            Array {
                length: Option<u64>,
            },
            FuncParam {
                params: &'a [SourceTypeHint],
                next_idx: usize,
                out: Vec<SourceTypeHint>,
                ret: &'a SourceTypeHint,
                variadic: bool,
            },
            FuncRet {
                params: Vec<SourceTypeHint>,
                variadic: bool,
            },
        }
        match self {
            Self::Void => return Self::Void,
            Self::Bool => return Self::Bool,
            Self::SignedInt(w) => return Self::SignedInt(*w),
            Self::UnsignedInt(w) => return Self::UnsignedInt(*w),
            Self::Float(w) => return Self::Float(*w),
            Self::Struct(s) => return Self::Struct(*s),
            Self::Union(s) => return Self::Union(*s),
            Self::Enum(s) => return Self::Enum(*s),
            Self::Pointer(_) | Self::Array { .. } | Self::Func { .. } => {}
        }
        let mut stack: Vec<Frame<'_>> = Vec::new();
        let mut cur = self;
        'outer: loop {
            let mut val = match cur {
                Self::Void => Self::Void,
                Self::Bool => Self::Bool,
                Self::SignedInt(w) => Self::SignedInt(*w),
                Self::UnsignedInt(w) => Self::UnsignedInt(*w),
                Self::Float(w) => Self::Float(*w),
                Self::Struct(s) => Self::Struct(*s),
                Self::Union(s) => Self::Union(*s),
                Self::Enum(s) => Self::Enum(*s),
                Self::Pointer(inner) => {
                    stack.push(Frame::Pointer);
                    cur = inner.as_ref();
                    continue;
                }
                Self::Array { element, length } => {
                    stack.push(Frame::Array { length: *length });
                    cur = element.as_ref();
                    continue;
                }
                Self::Func {
                    params,
                    ret,
                    variadic,
                } => {
                    if let Some(first) = params.first() {
                        stack.push(Frame::FuncParam {
                            params,
                            next_idx: 1,
                            out: Vec::with_capacity(params.len()),
                            ret: ret.as_ref(),
                            variadic: *variadic,
                        });
                        cur = first;
                        continue;
                    }
                    stack.push(Frame::FuncRet {
                        params: Vec::new(),
                        variadic: *variadic,
                    });
                    cur = ret.as_ref();
                    continue;
                }
            };
            while let Some(frame) = stack.pop() {
                match frame {
                    Frame::Pointer => {
                        val = Self::Pointer(Box::new(val));
                    }
                    Frame::Array { length } => {
                        val = Self::Array {
                            element: Box::new(val),
                            length,
                        };
                    }
                    Frame::FuncParam {
                        params,
                        next_idx,
                        mut out,
                        ret,
                        variadic,
                    } => {
                        out.push(val);
                        if let Some(next) = params.get(next_idx) {
                            stack.push(Frame::FuncParam {
                                params,
                                next_idx: next_idx + 1,
                                out,
                                ret,
                                variadic,
                            });
                            cur = next;
                            continue 'outer;
                        }
                        stack.push(Frame::FuncRet {
                            params: out,
                            variadic,
                        });
                        cur = ret;
                        continue 'outer;
                    }
                    Frame::FuncRet { params, variadic } => {
                        val = Self::Func {
                            params,
                            ret: Box::new(val),
                            variadic,
                        };
                    }
                }
            }
            return val;
        }
    }
}

impl PartialEq for SourceTypeHint {
    fn eq(&self, other: &Self) -> bool {
        let mut stack = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            match (a, b) {
                (Self::Void, Self::Void) | (Self::Bool, Self::Bool) => {}
                (Self::SignedInt(x), Self::SignedInt(y))
                | (Self::UnsignedInt(x), Self::UnsignedInt(y))
                    if x == y => {}
                (Self::Float(x), Self::Float(y)) if x == y => {}
                (Self::Struct(x), Self::Struct(y))
                | (Self::Union(x), Self::Union(y))
                | (Self::Enum(x), Self::Enum(y))
                    if x == y => {}
                (Self::Pointer(x), Self::Pointer(y)) => {
                    stack.push((x.as_ref(), y.as_ref()));
                }
                (
                    Self::Array {
                        element: ea,
                        length: la,
                    },
                    Self::Array {
                        element: eb,
                        length: lb,
                    },
                ) if la == lb => {
                    stack.push((ea.as_ref(), eb.as_ref()));
                }
                (
                    Self::Func {
                        params: pa,
                        ret: ra,
                        variadic: va,
                    },
                    Self::Func {
                        params: pb,
                        ret: rb,
                        variadic: vb,
                    },
                ) if va == vb && pa.len() == pb.len() => {
                    stack.push((ra.as_ref(), rb.as_ref()));
                    for (x, y) in pa.iter().zip(pb.iter()).rev() {
                        stack.push((x, y));
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

impl Eq for SourceTypeHint {}

impl fmt::Debug for SourceTypeHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        enum Dbg<'a> {
            Hint(&'a SourceTypeHint),
            Str(&'static str),
            ArrayTail(Option<u64>),
            FuncTail(bool),
        }
        let mut stack = vec![Dbg::Hint(self)];
        while let Some(item) = stack.pop() {
            match item {
                Dbg::Str(s) => f.write_str(s)?,
                Dbg::ArrayTail(len) => write!(f, ", length: {len:?} }}")?,
                Dbg::FuncTail(variadic) => write!(f, ", variadic: {variadic:?} }}")?,
                Dbg::Hint(h) => match h {
                    Self::Void => f.write_str("Void")?,
                    Self::Bool => f.write_str("Bool")?,
                    Self::SignedInt(w) => write!(f, "SignedInt({w:?})")?,
                    Self::UnsignedInt(w) => write!(f, "UnsignedInt({w:?})")?,
                    Self::Float(w) => write!(f, "Float({w:?})")?,
                    Self::Struct(s) => write!(f, "Struct({s:?})")?,
                    Self::Union(s) => write!(f, "Union({s:?})")?,
                    Self::Enum(s) => write!(f, "Enum({s:?})")?,
                    Self::Pointer(inner) => {
                        f.write_str("Pointer(")?;
                        stack.push(Dbg::Str(")"));
                        stack.push(Dbg::Hint(inner.as_ref()));
                    }
                    Self::Array { element, length } => {
                        f.write_str("Array { element: ")?;
                        stack.push(Dbg::ArrayTail(*length));
                        stack.push(Dbg::Hint(element.as_ref()));
                    }
                    Self::Func {
                        params,
                        ret,
                        variadic,
                    } => {
                        f.write_str("Func { params: [")?;
                        stack.push(Dbg::FuncTail(*variadic));
                        stack.push(Dbg::Hint(ret.as_ref()));
                        stack.push(Dbg::Str("], ret: "));
                        for (idx, param) in params.iter().enumerate().rev() {
                            stack.push(Dbg::Hint(param));
                            if idx > 0 {
                                stack.push(Dbg::Str(", "));
                            }
                        }
                    }
                },
            }
        }
        Ok(())
    }
}

/// A source-level variable declaration tracked by [`MirDebugInfo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugVar {
    /// Source identifier name (interned in the owning [`MirModule`](crate::MirModule)).
    pub name: Symbol,
    /// Enclosing function.
    pub func: FuncId,
    /// Enclosing lexical scope, if known.
    pub scope: Option<ScopeId>,
    /// Declaration span.
    pub span: Span,
    /// Optional source-level type hint.
    pub type_hint: Option<SourceTypeHint>,
}

/// Where a [`DebugVar`] currently resides in MIR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DebugLocation {
    /// Stored in a function stack slot.
    Slot(StackSlotId),
    /// Held in an SSA value (for example after `mem2reg`).
    Value(ValueId),
}

/// Associates a [`DebugVarId`] with a [`DebugLocation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DebugBinding {
    /// Source variable metadata entry.
    pub var: DebugVarId,
    /// Current MIR storage location.
    pub location: DebugLocation,
}

/// Structured debug and source-provenance tables owned by a [`MirModule`](crate::MirModule).
#[derive(Debug, Default)]
pub struct MirDebugInfo {
    scopes: Arena<DebugScope>,
    vars: Arena<DebugVar>,
    bindings: Vec<DebugBinding>,
    func_param_hints: HashMap<FuncId, Vec<Option<SourceTypeHint>>>,
    func_ret_hints: HashMap<FuncId, SourceTypeHint>,
    global_hints: HashMap<GlobalId, SourceTypeHint>,
}

impl MirDebugInfo {
    /// Creates an empty debug info table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no debug scopes, variables, bindings, or type hints are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
            && self.vars.is_empty()
            && self.bindings.is_empty()
            && self.func_param_hints.is_empty()
            && self.func_ret_hints.is_empty()
            && self.global_hints.is_empty()
    }

    /// Allocates a lexical [`DebugScope`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the scope arena is full.
    pub fn add_scope(&mut self, scope: DebugScope) -> crate::Result<ScopeId> {
        Ok(self.scopes.alloc(scope)?)
    }

    /// Returns the scope for `id`, if valid.
    #[must_use]
    pub fn scope(&self, id: ScopeId) -> Option<&DebugScope> {
        self.scopes.get(id)
    }

    /// Sets the parent scope of an existing scope `id`.
    pub(crate) fn set_scope_parent(&mut self, id: ScopeId, parent: ScopeId) {
        core::ops::IndexMut::index_mut(&mut self.scopes, id).parent = Some(parent);
    }

    /// Iterates over all lexical scopes in allocation order.
    pub fn scopes(&self) -> impl Iterator<Item = (ScopeId, &DebugScope)> {
        self.scopes.iter()
    }

    /// Allocates a source [`DebugVar`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the variable arena is full.
    pub fn add_var(&mut self, var: DebugVar) -> crate::Result<DebugVarId> {
        Ok(self.vars.alloc(var)?)
    }

    /// Returns the variable metadata for `id`, if valid.
    #[must_use]
    pub fn var(&self, id: DebugVarId) -> Option<&DebugVar> {
        self.vars.get(id)
    }

    /// Iterates over all source variables in allocation order.
    pub fn vars(&self) -> impl Iterator<Item = (DebugVarId, &DebugVar)> {
        self.vars.iter()
    }

    /// Records a binding from `var` to `location`.
    pub fn bind(&mut self, var: DebugVarId, location: DebugLocation) {
        self.bindings.push(DebugBinding { var, location });
    }

    /// Returns all recorded variable bindings.
    #[must_use]
    pub fn bindings(&self) -> &[DebugBinding] {
        &self.bindings
    }

    /// Replaces any bindings pointing to `slot` inside `func` with an SSA `value`.
    pub fn promote_slot(&mut self, func: FuncId, slot: StackSlotId, value: ValueId) {
        for binding in &mut self.bindings {
            if binding.location == DebugLocation::Slot(slot)
                && self.vars.get(binding.var).is_some_and(|v| v.func == func)
            {
                binding.location = DebugLocation::Value(value);
            }
        }
    }

    /// Remaps [`DebugLocation::Slot`] bindings inside `func` after dead stack slots are pruned,
    /// dropping any bindings whose slots were removed.
    pub(crate) fn remap_slots(&mut self, func: FuncId, remap: &HashMap<StackSlotId, StackSlotId>) {
        let vars = &self.vars;
        self.bindings.retain_mut(|binding| {
            let DebugLocation::Slot(old_slot) = binding.location else {
                return true;
            };
            if vars.get(binding.var).is_none_or(|v| v.func != func) {
                return true;
            }
            if let Some(&new_slot) = remap.get(&old_slot) {
                binding.location = DebugLocation::Slot(new_slot);
                true
            } else {
                false
            }
        });
    }

    /// Drops [`DebugLocation::Value`] bindings inside `func` whose referenced SSA values are not
    /// in `defined`.
    pub(crate) fn retain_defined_values(
        &mut self,
        func: FuncId,
        defined: &stratum_utils::HashSet<ValueId>,
    ) {
        let vars = &self.vars;
        self.bindings.retain(|binding| {
            let DebugLocation::Value(vid) = binding.location else {
                return true;
            };
            vars.get(binding.var).is_none_or(|v| v.func != func) || defined.contains(&vid)
        });
    }

    /// Updates bindings pointing to `old_val` inside `func` when SSA values are replaced.
    pub fn replace_value(&mut self, func: FuncId, old_val: ValueId, new_val: ValueId) {
        let mut map = HashMap::default();
        map.insert(old_val, new_val);
        self.replace_values_map(func, &map);
    }

    /// Updates bindings inside `func` for every `old_val -> new_val` entry in `map` in a single
    /// linear pass.
    pub fn replace_values_map(&mut self, func: FuncId, map: &HashMap<ValueId, ValueId>) {
        let _ = self.replace_values_map_tracked(func, map);
    }

    /// Like [`replace_values_map`](Self::replace_values_map), returning `true` if at least one
    /// debug binding location actually changed.
    pub(crate) fn replace_values_map_tracked(
        &mut self,
        func: FuncId,
        map: &HashMap<ValueId, ValueId>,
    ) -> bool {
        if map.is_empty() {
            return false;
        }
        let mut changed = false;
        for binding in &mut self.bindings {
            if let DebugLocation::Value(old_val) = binding.location
                && let Some(&new_val) = map.get(&old_val)
                && old_val != new_val
                && self.vars.get(binding.var).is_some_and(|v| v.func == func)
            {
                binding.location = DebugLocation::Value(new_val);
                changed = true;
            }
        }
        changed
    }

    /// Looks up the first [`DebugVar`] bound to `slot` in `func`.
    #[must_use]
    pub fn var_for_slot(&self, func: FuncId, slot: StackSlotId) -> Option<&DebugVar> {
        self.bindings.iter().find_map(|b| {
            if b.location == DebugLocation::Slot(slot) {
                self.vars.get(b.var).filter(|v| v.func == func)
            } else {
                None
            }
        })
    }

    /// Sets source-level parameter type hints for `func`.
    pub fn set_func_param_hints(&mut self, func: FuncId, hints: Vec<Option<SourceTypeHint>>) {
        self.func_param_hints.insert(func, hints);
    }

    /// Returns source-level parameter type hints for `func`, if recorded.
    #[must_use]
    pub fn func_param_hints(&self, func: FuncId) -> Option<&[Option<SourceTypeHint>]> {
        self.func_param_hints.get(&func).map(Vec::as_slice)
    }

    /// Sets a source-level return type hint for `func`.
    pub fn set_func_ret_hint(&mut self, func: FuncId, hint: SourceTypeHint) {
        self.func_ret_hints.insert(func, hint);
    }

    /// Returns the source-level return type hint for `func`, if recorded.
    #[must_use]
    pub fn func_ret_hint(&self, func: FuncId) -> Option<&SourceTypeHint> {
        self.func_ret_hints.get(&func)
    }

    /// Sets a source-level type hint for `global`.
    pub fn set_global_hint(&mut self, global: GlobalId, hint: SourceTypeHint) {
        self.global_hints.insert(global, hint);
    }

    /// Returns the source-level type hint for `global`, if recorded.
    #[must_use]
    pub fn global_hint(&self, global: GlobalId) -> Option<&SourceTypeHint> {
        self.global_hints.get(&global)
    }

    pub(crate) fn all_func_param_hints(
        &self,
    ) -> impl Iterator<Item = (FuncId, &[Option<SourceTypeHint>])> {
        self.func_param_hints
            .iter()
            .map(|(&fid, hints)| (fid, hints.as_slice()))
    }

    pub(crate) fn all_func_ret_hints(&self) -> impl Iterator<Item = (FuncId, &SourceTypeHint)> {
        self.func_ret_hints.iter().map(|(&fid, h)| (fid, h))
    }

    pub(crate) fn all_global_hints(&self) -> impl Iterator<Item = (GlobalId, &SourceTypeHint)> {
        self.global_hints.iter().map(|(&gid, h)| (gid, h))
    }
}

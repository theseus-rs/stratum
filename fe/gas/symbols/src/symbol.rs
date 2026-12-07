//! The GAS symbol record, its value state, and the handle that addresses it.

use crate::alloc_prelude::*;
use stratum_oir::{SymbolBinding, SymbolFlags, SymbolKind};

/// A small, `Copy` handle identifying a [`GasSymbol`] within a
/// [`SymbolTable`](crate::SymbolTable).
///
/// Handles are stable for the lifetime of the table they came from and must only be used
/// with that table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SymbolId(u32);

impl SymbolId {
    /// Wraps a raw index as a [`SymbolId`].
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw index backing this handle.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// The value/definition state of a GAS symbol.
///
/// This mirrors the ways GAS can assign a symbol a value, following the manual's
/// [`.set`](https://sourceware.org/binutils/docs/as/Set.html),
/// [`.equiv`](https://sourceware.org/binutils/docs/as/Equiv.html),
/// [`.eqv`](https://sourceware.org/binutils/docs/as/Eqv.html), and
/// [`.comm`](https://sourceware.org/binutils/docs/as/Comm.html) directives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolValue {
    /// The symbol has been referenced or declared but not defined (a forward reference or an
    /// `.extern` declaration).
    Undefined,
    /// A normal label: an `offset` into a named `section`.
    Label {
        /// The name of the section the label is defined in.
        section: String,
        /// The byte offset of the label within that section.
        offset: u64,
    },
    /// A re-definable `.set`/`.equ` alias to an offset within a section.
    SectionRelative {
        /// The name of the aliased section.
        section: String,
        /// The byte offset within the aliased section.
        offset: u64,
    },
    /// A re-definable `.set`/`.equ` whose expression depends on a forward or external symbol.
    ///
    /// The directive engine owns the deferred expression and resolves or substitutes it before
    /// projecting the table into neutral assembly. This state lets the table enforce normal
    /// `.set` redefinition rules without misclassifying the alias as an undefined external.
    Deferred {
        /// Whether the defining directive protects the alias from later redefinition.
        protected: bool,
        /// Whether the protected alias came from lazy `.eqv` rather than eager `.equiv`.
        lazy: bool,
    },
    /// An absolute value assigned with `.set`, `.equ`, or `=`. These assignments may be
    /// repeated, so an `Absolute` symbol can be redefined.
    Absolute(i128),
    /// An equate created with `.equiv` (eager) or `.eqv` (lazy). Equates are protected from
    /// later redefinition.
    Equate {
        /// The snapshot value (or opaque expression marker for a lazy `.eqv`).
        value: i128,
        /// Whether the equate is lazy (`.eqv`) rather than eager (`.equiv`).
        lazy: bool,
    },
    /// A protected `.equiv`/`.eqv` alias to an offset within a section.
    SectionEquate {
        /// The name of the aliased section.
        section: String,
        /// The byte offset within the aliased section.
        offset: u64,
        /// Whether the equate is lazy (`.eqv`) rather than eager (`.equiv`).
        lazy: bool,
    },
    /// A common symbol declared with `.comm` or `.lcomm`, reserving `size` bytes at the given
    /// `align`ment.
    Common {
        /// The requested size in bytes.
        size: u64,
        /// The requested alignment in bytes.
        align: u64,
    },
}

impl SymbolValue {
    /// Returns `true` when the value represents a real definition (anything other than
    /// [`SymbolValue::Undefined`]).
    #[must_use]
    pub const fn is_defined(&self) -> bool {
        !matches!(self, Self::Undefined)
    }

    /// Returns `true` when the value is [`SymbolValue::Common`].
    #[must_use]
    pub const fn is_common(&self) -> bool {
        matches!(self, Self::Common { .. })
    }

    /// Returns `true` for undefined or `.set`-style absolute/section-relative assignments, which
    /// GAS allows to be redefined.
    #[must_use]
    pub const fn is_redefinable(&self) -> bool {
        matches!(
            self,
            Self::Undefined
                | Self::Absolute(_)
                | Self::SectionRelative { .. }
                | Self::Deferred {
                    protected: false,
                    ..
                }
        )
    }
}

/// A single GAS symbol and everything the assembler tracks about it.
///
/// The [`binding`](GasSymbol::binding), [`kind`](GasSymbol::kind), and
/// [`flags`](GasSymbol::flags) fields reuse the same `stratum_oir` types that
/// [`AsmSymbol`](stratum_asm::AsmSymbol) is built from, so a record projects cleanly onto
/// the neutral assembly model (see [`SymbolTable::to_asm_symbol`](crate::SymbolTable::to_asm_symbol)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GasSymbol {
    name: String,
    value: SymbolValue,
    binding: SymbolBinding,
    kind: SymbolKind,
    flags: SymbolFlags,
    size: Option<u64>,
    declared_size: Option<u64>,
    section: Option<String>,
    external: bool,
    binding_declared: bool,
    referenced: bool,
}

impl GasSymbol {
    /// Creates an undefined symbol with default linkage. This is the placeholder a forward
    /// reference produces before any defining directive is seen.
    #[must_use]
    pub fn undefined(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: SymbolValue::Undefined,
            binding: SymbolBinding::Local,
            kind: SymbolKind::None,
            flags: SymbolFlags::none(),
            size: None,
            declared_size: None,
            section: None,
            external: false,
            binding_declared: false,
            referenced: false,
        }
    }

    /// The symbol's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The symbol's current value state.
    #[must_use]
    pub const fn value(&self) -> &SymbolValue {
        &self.value
    }

    /// The symbol's linkage binding.
    #[must_use]
    pub const fn binding(&self) -> SymbolBinding {
        self.binding
    }

    /// The symbol's entity kind.
    #[must_use]
    pub const fn kind(&self) -> SymbolKind {
        self.kind
    }

    /// The symbol's refining linkage flags.
    #[must_use]
    pub const fn flags(&self) -> SymbolFlags {
        self.flags
    }

    /// The symbol's size in bytes, if known.
    #[must_use]
    pub const fn size(&self) -> Option<u64> {
        self.size
    }

    /// The most recent size explicitly requested by `.size`, if any.
    #[must_use]
    pub const fn declared_size(&self) -> Option<u64> {
        self.declared_size
    }

    /// The name of the section the symbol is associated with, if any.
    #[must_use]
    pub fn section(&self) -> Option<&str> {
        self.section.as_deref()
    }

    /// Whether the symbol has a real definition (not merely referenced or declared).
    #[must_use]
    pub const fn is_defined(&self) -> bool {
        self.value.is_defined()
    }

    /// Whether the symbol is a common symbol.
    #[must_use]
    pub const fn is_common(&self) -> bool {
        self.value.is_common()
    }

    /// Whether the symbol has been explicitly declared external (via `.extern`).
    #[must_use]
    pub const fn is_external(&self) -> bool {
        self.external
    }

    /// Whether a binding directive explicitly selected this symbol's binding.
    #[must_use]
    pub const fn binding_declared(&self) -> bool {
        self.binding_declared
    }

    /// Whether an instruction or data expression actually references this symbol.
    #[must_use]
    pub const fn is_referenced(&self) -> bool {
        self.referenced
    }

    pub(crate) fn set_value(&mut self, value: SymbolValue) {
        if !matches!(value, SymbolValue::Undefined) {
            self.flags.undefined = false;
        }
        self.flags.common = value.is_common();
        self.value = value;
    }

    pub(crate) fn set_binding(&mut self, binding: SymbolBinding) {
        self.binding = binding;
    }

    pub(crate) fn force_declared_binding(&mut self, binding: SymbolBinding) {
        self.binding = binding;
        self.binding_declared = true;
    }

    pub(crate) fn declare_binding(&mut self, binding: SymbolBinding) {
        if (self.kind == SymbolKind::File && binding != SymbolBinding::Local)
            || (matches!(self.binding, SymbolBinding::Weak | SymbolBinding::Unique)
                && binding != self.binding)
        {
            self.binding_declared = true;
            return;
        }
        self.binding = binding;
        self.binding_declared = true;
    }

    pub(crate) fn set_kind(&mut self, kind: SymbolKind) {
        self.kind = kind;
    }

    pub(crate) fn set_flags(&mut self, flags: SymbolFlags) {
        self.flags = flags;
    }

    pub(crate) fn set_size_bytes(&mut self, size: u64) {
        self.size = Some(size);
    }

    pub(crate) fn set_declared_size_bytes(&mut self, size: u64) {
        self.size = Some(size);
        self.declared_size = Some(size);
    }

    pub(crate) fn set_section(&mut self, section: Option<String>) {
        self.section = section;
    }

    pub(crate) fn set_external(&mut self, external: bool) {
        self.external = external;
    }

    pub(crate) fn mark_referenced(&mut self) {
        self.referenced = true;
    }

    pub(crate) fn copied_as(&self, name: &str) -> Self {
        let mut alias = self.clone();
        alias.name = String::from(name);
        alias
    }
}

#[cfg(test)]
mod tests {
    use super::{GasSymbol, SymbolId, SymbolValue};
    use crate::alloc_prelude::*;
    use stratum_oir::{SymbolBinding, SymbolFlags, SymbolKind};

    #[test]
    fn symbol_id_round_trips_raw() {
        let id = SymbolId::from_raw(7);
        assert_eq!(id.raw(), 7);
        assert_eq!(id, SymbolId::from_raw(7));
        assert_ne!(id, SymbolId::from_raw(8));
    }

    #[test]
    fn value_classifies_undefined() {
        let value = SymbolValue::Undefined;
        assert!(!value.is_defined());
        assert!(!value.is_common());
        assert!(value.is_redefinable());
    }

    #[test]
    fn value_classifies_label() {
        let value = SymbolValue::Label {
            section: String::from(".text"),
            offset: 4,
        };
        assert!(value.is_defined());
        assert!(!value.is_common());
        assert!(!value.is_redefinable());
    }

    #[test]
    fn value_classifies_absolute() {
        let value = SymbolValue::Absolute(42);
        assert!(value.is_defined());
        assert!(!value.is_common());
        assert!(value.is_redefinable());
    }

    #[test]
    fn value_classifies_section_relative_alias() {
        let value = SymbolValue::SectionRelative {
            section: String::from(".text"),
            offset: 4,
        };
        assert!(value.is_defined());
        assert!(!value.is_common());
        assert!(value.is_redefinable());
    }

    #[test]
    fn value_classifies_equate() {
        let value = SymbolValue::Equate {
            value: 1,
            lazy: true,
        };
        assert!(value.is_defined());
        assert!(!value.is_common());
        assert!(!value.is_redefinable());
    }

    #[test]
    fn value_classifies_common() {
        let value = SymbolValue::Common { size: 8, align: 4 };
        assert!(value.is_defined());
        assert!(value.is_common());
        assert!(!value.is_redefinable());
    }

    #[test]
    fn undefined_symbol_has_defaults() {
        let sym = GasSymbol::undefined("foo");
        assert_eq!(sym.name(), "foo");
        assert_eq!(*sym.value(), SymbolValue::Undefined);
        assert_eq!(sym.binding(), SymbolBinding::Local);
        assert_eq!(sym.kind(), SymbolKind::None);
        assert_eq!(sym.flags(), SymbolFlags::none());
        assert_eq!(sym.size(), None);
        assert_eq!(sym.section(), None);
        assert!(!sym.is_defined());
        assert!(!sym.is_common());
        assert!(!sym.is_external());
        assert!(!sym.binding_declared());
        let mut sym = sym;
        sym.set_value(SymbolValue::Undefined);
        assert!(!sym.is_defined());
        sym.declare_binding(SymbolBinding::Weak);
        sym.declare_binding(SymbolBinding::Global);
        assert_eq!(sym.binding(), SymbolBinding::Weak);
        sym.declare_binding(SymbolBinding::Weak);
        assert_eq!(sym.binding(), SymbolBinding::Weak);
        sym.force_declared_binding(SymbolBinding::Unique);
        sym.declare_binding(SymbolBinding::Local);
        assert_eq!(sym.binding(), SymbolBinding::Unique);

        let mut file_sym = GasSymbol::undefined("unit.s");
        file_sym.set_kind(SymbolKind::File);
        file_sym.declare_binding(SymbolBinding::Local);
        assert_eq!(file_sym.binding(), SymbolBinding::Local);
        assert!(file_sym.binding_declared());
    }
}

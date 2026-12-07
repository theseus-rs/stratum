//! The GAS symbol table: name interning plus the directive-faithful state machine that
//! creates, defines, and refines symbols as a translation unit is scanned.
//!
//! [`SymbolTable`] interns symbol names to stable [`SymbolId`] handles, stores per-symbol
//! [`GasSymbol`] metadata and [`SymbolValue`] states, and projects resolved entries onto
//! [`AsmSymbol`] via [`SymbolTable::to_asm_symbol`].

use crate::alloc_prelude::*;
use crate::error::{Error, ErrorKind, Result};
use crate::symbol::{GasSymbol, SymbolId, SymbolValue};
use stratum_arena::Symbol;
use stratum_asm::AsmSymbol;
use stratum_oir::{SymbolBinding, SymbolFlags, SymbolKind, SymbolVisibility};

/// A hash map keyed by symbol name, using `stratum_utils::HashMap` for fast, deterministic hashing.
type NameMap = stratum_utils::HashMap<String, SymbolId>;

/// A table of [`GasSymbol`]s with O(1) lookup by name.
///
/// The table owns every symbol a GAS translation unit mentions. Names are interned so that
/// repeated references resolve to the same [`SymbolId`], and referencing an unknown name
/// auto-creates an [`SymbolValue::Undefined`] placeholder, modelling GAS forward references.
#[derive(Clone, Debug, Default)]
pub struct SymbolTable {
    symbols: Vec<GasSymbol>,
    by_name: NameMap,
}

impl SymbolTable {
    /// Creates an empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of symbols in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.symbols.len()
    }

    /// Whether the table holds no symbols.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// Returns the handle for `name` if it already exists, without creating one.
    #[must_use]
    pub fn lookup(&self, name: &str) -> Option<SymbolId> {
        self.by_name.get(name).copied()
    }

    /// Returns a shared reference to the symbol for `id`, if the handle is valid.
    #[must_use]
    pub fn get(&self, id: SymbolId) -> Option<&GasSymbol> {
        Self::index(id).and_then(|i| self.symbols.get(i))
    }

    /// Iterates over every symbol in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &GasSymbol> {
        self.symbols.iter()
    }

    /// Iterates over every symbol paired with its handle, in insertion order.
    pub fn entries(&self) -> impl Iterator<Item = (SymbolId, &GasSymbol)> {
        self.symbols.iter().enumerate().map(|(i, sym)| {
            (
                SymbolId::from_raw(u32::try_from(i).unwrap_or(u32::MAX)),
                sym,
            )
        })
    }

    /// Returns the handle for `name`, creating an [`SymbolValue::Undefined`] placeholder if
    /// the name has not been seen before.
    ///
    /// This is the operation a bare reference to a symbol performs, allowing forward
    /// references that a later definition fills in.
    pub fn reference(&mut self, name: &str) -> SymbolId {
        let id = self.ensure(name);
        self.get_mut(id).map_or(id, |symbol| {
            symbol.mark_referenced();
            id
        })
    }

    fn ensure(&mut self, name: &str) -> SymbolId {
        if let Some(id) = self.by_name.get(name) {
            return *id;
        }
        let id = SymbolId::from_raw(u32::try_from(self.symbols.len()).unwrap_or(u32::MAX));
        self.symbols.push(GasSymbol::undefined(name));
        self.by_name.insert(String::from(name), id);
        id
    }

    /// Defines `name` as a label at `offset` within `section`.
    ///
    /// Defining a symbol that already has a protected definition (a label or equate) is an error;
    /// a prior `.set`-style value or tentative global `.comm` declaration may be overridden.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` already has a protected definition.
    pub fn define_label(&mut self, name: &str, section: &str, offset: u64) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |sym| {
            let replaces_global_common = sym.is_common() && sym.section().is_none();
            if sym.is_defined() && !sym.value().is_redefinable() && !replaces_global_common {
                return Err(Error::new(ErrorKind::AlreadyDefined, sym.name()));
            }
            sym.set_value(SymbolValue::Label {
                section: String::from(section),
                offset,
            });
            if replaces_global_common {
                sym.set_size_bytes(sym.declared_size().unwrap_or(0));
            }
            sym.set_section(Some(String::from(section)));
            Ok(id)
        })
    }

    /// Assigns `name` the absolute `value`, as `.set`, `.equ`, or `=` do.
    ///
    /// The assignment may be repeated; an external flag set earlier is preserved.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` already has a protected definition
    /// (a label, an equate, or a common symbol).
    pub fn set(&mut self, name: &str, value: i128) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |sym| {
            if sym.is_defined() && !sym.value().is_redefinable() {
                return Err(Error::new(ErrorKind::AlreadyDefined, sym.name()));
            }
            sym.set_value(SymbolValue::Absolute(value));
            sym.set_section(None);
            Ok(id)
        })
    }

    /// Assigns `name` a re-definable section-relative value, as `.set name,label+offset` does.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` has a protected definition.
    pub fn set_section_relative(
        &mut self,
        name: &str,
        section: &str,
        offset: u64,
    ) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |symbol| {
            if symbol.is_defined() && !symbol.value().is_redefinable() {
                return Err(Error::new(ErrorKind::AlreadyDefined, symbol.name()));
            }
            symbol.set_value(SymbolValue::SectionRelative {
                section: String::from(section),
                offset,
            });
            symbol.set_section(Some(String::from(section)));
            Ok(id)
        })
    }

    /// Records a re-definable `.set`/`.equ` whose expression cannot be resolved until the end of
    /// the translation unit.
    ///
    /// The directive engine retains the actual expression and replaces this marker with an
    /// absolute or section-relative value when a forward definition becomes available. Aliases
    /// that ultimately target an external symbol are substituted at their use sites instead.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` already has a protected definition.
    pub fn set_deferred(&mut self, name: &str, protected: bool, lazy: bool) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |symbol| {
            if symbol.is_defined() && (protected || !symbol.value().is_redefinable()) {
                return Err(Error::new(ErrorKind::AlreadyDefined, symbol.name()));
            }
            symbol.set_value(SymbolValue::Deferred { protected, lazy });
            symbol.set_section(None);
            Ok(id)
        })
    }

    /// Replaces a deferred assignment with its resolved absolute value.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] unless `name` is currently deferred.
    pub fn resolve_deferred_absolute(&mut self, name: &str, value: i128) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |symbol| {
            let SymbolValue::Deferred { protected, lazy } = symbol.value() else {
                return Err(Error::new(ErrorKind::AlreadyDefined, symbol.name()));
            };
            let value = if *protected {
                SymbolValue::Equate { value, lazy: *lazy }
            } else {
                SymbolValue::Absolute(value)
            };
            symbol.set_value(value);
            symbol.set_section(None);
            Ok(id)
        })
    }

    /// Replaces a deferred assignment with its resolved section-relative value.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] unless `name` is currently deferred.
    pub fn resolve_deferred_section(
        &mut self,
        name: &str,
        section: &str,
        offset: u64,
    ) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |symbol| {
            let SymbolValue::Deferred { protected, lazy } = symbol.value() else {
                return Err(Error::new(ErrorKind::AlreadyDefined, symbol.name()));
            };
            let value = if *protected {
                SymbolValue::SectionEquate {
                    section: String::from(section),
                    offset,
                    lazy: *lazy,
                }
            } else {
                SymbolValue::SectionRelative {
                    section: String::from(section),
                    offset,
                }
            };
            symbol.set_value(value);
            symbol.set_section(Some(String::from(section)));
            Ok(id)
        })
    }

    /// Adds `delta` to a section-defined symbol's offset after subsection concatenation.
    ///
    /// Returns `None` when `name` is absent, is not defined relative to `section`, or its rebased
    /// offset would overflow. Labels and both re-definable and protected section aliases retain
    /// their original value class.
    pub fn rebase_section_value(&mut self, name: &str, section: &str, delta: u64) -> Option<()> {
        let id = self.lookup(name)?;
        let symbol = self.get_mut(id)?;
        let value = match symbol.value() {
            SymbolValue::Label {
                section: actual,
                offset,
            } if actual == section => SymbolValue::Label {
                section: actual.clone(),
                offset: offset.checked_add(delta)?,
            },
            SymbolValue::SectionRelative {
                section: actual,
                offset,
            } if actual == section => SymbolValue::SectionRelative {
                section: actual.clone(),
                offset: offset.checked_add(delta)?,
            },
            SymbolValue::SectionEquate {
                section: actual,
                offset,
                lazy,
            } if actual == section => SymbolValue::SectionEquate {
                section: actual.clone(),
                offset: offset.checked_add(delta)?,
                lazy: *lazy,
            },
            _ => return None,
        };
        symbol.set_value(value);
        Some(())
    }

    /// Replaces a section-defined symbol's offset while retaining its definition class.
    ///
    /// Returns `None` when `name` is absent or is not defined relative to `section`.
    pub fn set_section_value(&mut self, name: &str, section: &str, offset: u64) -> Option<()> {
        let id = self.lookup(name)?;
        let symbol = self.get_mut(id)?;
        let value = match symbol.value() {
            SymbolValue::Label {
                section: actual, ..
            } if actual == section => SymbolValue::Label {
                section: actual.clone(),
                offset,
            },
            SymbolValue::SectionRelative {
                section: actual, ..
            } if actual == section => SymbolValue::SectionRelative {
                section: actual.clone(),
                offset,
            },
            SymbolValue::SectionEquate {
                section: actual,
                lazy,
                ..
            } if actual == section => SymbolValue::SectionEquate {
                section: actual.clone(),
                offset,
                lazy: *lazy,
            },
            _ => return None,
        };
        symbol.set_value(value);
        Some(())
    }

    /// Replaces an assignment symbol with an absolute value while preserving whether it is a
    /// redefinable `.set` or a protected `.equiv`/`.eqv`.
    ///
    /// This is used after final subsection layout, when an expression that was provisionally
    /// section-relative can fold to an absolute difference at its rebased coordinates.
    pub fn update_assignment_absolute(&mut self, name: &str, value: i128) -> Option<()> {
        let id = self.lookup(name)?;
        let symbol = self.get_mut(id)?;
        let value = match symbol.value() {
            SymbolValue::Absolute(_) | SymbolValue::SectionRelative { .. } => {
                SymbolValue::Absolute(value)
            }
            SymbolValue::Equate { lazy, .. } | SymbolValue::SectionEquate { lazy, .. } => {
                SymbolValue::Equate { value, lazy: *lazy }
            }
            SymbolValue::Undefined
            | SymbolValue::Label { .. }
            | SymbolValue::Deferred { .. }
            | SymbolValue::Common { .. } => return None,
        };
        symbol.set_value(value);
        symbol.set_section(None);
        Some(())
    }

    /// Replaces an assignment symbol with a section-relative value while preserving whether it
    /// is a redefinable `.set` or a protected `.equiv`/`.eqv`.
    pub fn update_assignment_section(
        &mut self,
        name: &str,
        section: &str,
        offset: u64,
    ) -> Option<()> {
        let id = self.lookup(name)?;
        let symbol = self.get_mut(id)?;
        let value = match symbol.value() {
            SymbolValue::Absolute(_) | SymbolValue::SectionRelative { .. } => {
                SymbolValue::SectionRelative {
                    section: String::from(section),
                    offset,
                }
            }
            SymbolValue::Equate { lazy, .. } | SymbolValue::SectionEquate { lazy, .. } => {
                SymbolValue::SectionEquate {
                    section: String::from(section),
                    offset,
                    lazy: *lazy,
                }
            }
            SymbolValue::Undefined
            | SymbolValue::Label { .. }
            | SymbolValue::Deferred { .. }
            | SymbolValue::Common { .. } => return None,
        };
        symbol.set_value(value);
        symbol.set_section(Some(String::from(section)));
        Some(())
    }

    /// Assigns `name` the absolute `value`, as `.equ` does. This is a synonym for
    /// [`SymbolTable::set`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] under the same conditions as
    /// [`SymbolTable::set`].
    pub fn equ(&mut self, name: &str, value: i128) -> Result<SymbolId> {
        self.set(name, value)
    }

    /// Defines `name` as an eager equate (`.equiv`), protected from later redefinition.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` is already defined. A symbol that
    /// has only been referenced is considered undefined and may be equated.
    pub fn equiv(&mut self, name: &str, value: i128) -> Result<SymbolId> {
        self.equate(name, value, false)
    }

    /// Defines `name` as a lazy equate (`.eqv`): the `value` is stored as an opaque marker
    /// that GAS would re-snapshot on each use. Protected from later redefinition.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` is already defined.
    pub fn eqv(&mut self, name: &str, value: i128) -> Result<SymbolId> {
        self.equate(name, value, true)
    }

    /// Defines `name` as a protected section-relative `.equiv` alias.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` is already defined.
    pub fn equiv_section(&mut self, name: &str, section: &str, offset: u64) -> Result<SymbolId> {
        self.section_equate(name, section, offset, false)
    }

    /// Defines `name` as a protected section-relative lazy `.eqv` alias.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` is already defined.
    pub fn eqv_section(&mut self, name: &str, section: &str, offset: u64) -> Result<SymbolId> {
        self.section_equate(name, section, offset, true)
    }

    fn equate(&mut self, name: &str, value: i128, lazy: bool) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |sym| {
            if sym.is_defined() {
                return Err(Error::new(ErrorKind::AlreadyDefined, sym.name()));
            }
            sym.set_value(SymbolValue::Equate { value, lazy });
            Ok(id)
        })
    }

    fn section_equate(
        &mut self,
        name: &str,
        section: &str,
        offset: u64,
        lazy: bool,
    ) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |symbol| {
            if symbol.is_defined() {
                return Err(Error::new(ErrorKind::AlreadyDefined, symbol.name()));
            }
            symbol.set_value(SymbolValue::SectionEquate {
                section: String::from(section),
                offset,
                lazy,
            });
            symbol.set_section(Some(String::from(section)));
            Ok(id)
        })
    }

    /// Marks `name` as having global binding (`.global`/`.globl`), forward-declaring it if
    /// necessary.
    pub fn global(&mut self, name: &str) -> SymbolId {
        self.bind(name, SymbolBinding::Global)
    }

    /// Gives `name` the ELF GNU-unique binding selected by
    /// `.type name,@gnu_unique_object`.
    pub fn unique(&mut self, name: &str) -> SymbolId {
        let id = self.ensure(name);
        self.get_mut(id).map_or(id, |symbol| {
            symbol.force_declared_binding(SymbolBinding::Unique);
            id
        })
    }

    /// Marks `name` as having weak binding (`.weak`), forward-declaring it if necessary.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` is already a common symbol. GNU `as`
    /// does not permit a symbol to be both weak and common.
    pub fn weak(&mut self, name: &str) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |symbol| {
            if symbol.value().is_common() {
                return Err(Error::new(ErrorKind::AlreadyDefined, symbol.name()));
            }
            symbol.declare_binding(SymbolBinding::Weak);
            Ok(id)
        })
    }

    /// Marks `name` as having local binding (`.local`), forward-declaring it if necessary.
    pub fn local(&mut self, name: &str) -> SymbolId {
        if let Some(id) = self.lookup(name)
            && self.get(id).is_some_and(GasSymbol::is_common)
        {
            return id;
        }
        self.bind(name, SymbolBinding::Local)
    }

    fn bind(&mut self, name: &str, binding: SymbolBinding) -> SymbolId {
        let id = self.ensure(name);
        self.get_mut(id).map_or(id, |sym| {
            sym.declare_binding(binding);
            id
        })
    }

    /// Declares `name` external (`.extern`): an undefined symbol resolved at link time.
    pub fn extern_(&mut self, name: &str) -> SymbolId {
        let id = self.ensure(name);
        if let Some(sym) = self.get_mut(id) {
            sym.set_external(true);
            let mut flags = sym.flags();
            flags.undefined = matches!(sym.value(), SymbolValue::Undefined);
            sym.set_flags(flags);
        }
        id
    }

    /// Refines a symbol referenced by an ELF TLS relocation to `STT_TLS`.
    ///
    /// An explicit object type is compatible and is promoted. Function/section types and common
    /// definitions are incompatible with a TLS address relocation.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] for an incompatible explicit type or common symbol.
    pub fn promote_tls_reference(&mut self, name: &str) -> Result<SymbolId> {
        let id = self.reference(name);
        self.get_mut(id).map_or(Ok(id), |symbol| {
            if symbol.is_common()
                || matches!(symbol.kind(), SymbolKind::Function | SymbolKind::Section)
            {
                return Err(Error::new(ErrorKind::AlreadyDefined, symbol.name()));
            }
            symbol.set_kind(SymbolKind::Tls);
            Ok(id)
        })
    }

    /// Declares `name` a common symbol (`.comm`) of `size` bytes at `align`ment.
    ///
    /// Common symbols have global binding. Repeated declarations retain the first size and use
    /// the alignment selected by the latest declaration.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` already has a non-common definition.
    pub fn comm(&mut self, name: &str, size: u64, align: u64) -> Result<SymbolId> {
        let binding = self
            .lookup(name)
            .and_then(|id| self.get(id))
            .filter(|symbol| symbol.binding_declared())
            .map_or(SymbolBinding::Global, GasSymbol::binding);
        if binding == SymbolBinding::Weak {
            return Err(Error::new(ErrorKind::AlreadyDefined, name));
        }
        self.common(name, size, align, binding, None)
    }

    /// Adds the local absolute `STT_FILE` marker emitted by `.file "name"`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] if `name` already denotes another entity.
    pub fn file(&mut self, name: &str) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |symbol| {
            if symbol.kind() == SymbolKind::File
                && matches!(symbol.value(), SymbolValue::Absolute(0))
            {
                return Ok(id);
            }
            if symbol.is_defined() {
                return Err(Error::new(ErrorKind::AlreadyDefined, symbol.name()));
            }
            symbol.set_value(SymbolValue::Absolute(0));
            symbol.force_declared_binding(SymbolBinding::Local);
            symbol.set_kind(SymbolKind::File);
            symbol.set_flags(SymbolFlags::none());
            symbol.set_size_bytes(0);
            symbol.set_section(None);
            Ok(id)
        })
    }

    /// Declares `name` a local common symbol (`.lcomm`) of `size` bytes at `align`ment,
    /// reserved in `section` (typically `.bss`).
    ///
    /// Local common symbols have local binding. Repeated declarations merge by taking the
    /// largest size and alignment.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when `name` already has a non-common definition.
    pub fn lcomm(&mut self, name: &str, size: u64, align: u64, section: &str) -> Result<SymbolId> {
        self.common(
            name,
            size,
            align,
            SymbolBinding::Local,
            Some(String::from(section)),
        )
    }

    fn common(
        &mut self,
        name: &str,
        size: u64,
        align: u64,
        binding: SymbolBinding,
        section: Option<String>,
    ) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |sym| {
            let (new_size, new_align) = match sym.value() {
                SymbolValue::Undefined
                | SymbolValue::Absolute(_)
                | SymbolValue::SectionRelative { .. }
                | SymbolValue::Deferred {
                    protected: false, ..
                } => (size, align),
                SymbolValue::Common { size: old_size, .. } => (*old_size, align),
                SymbolValue::Label { .. }
                | SymbolValue::Deferred {
                    protected: true, ..
                }
                | SymbolValue::Equate { .. }
                | SymbolValue::SectionEquate { .. } => {
                    return Err(Error::new(ErrorKind::AlreadyDefined, sym.name()));
                }
            };
            if matches!(sym.kind(), SymbolKind::Function | SymbolKind::Section) {
                return Err(Error::new(ErrorKind::AlreadyDefined, sym.name()));
            }
            sym.set_value(SymbolValue::Common {
                size: new_size,
                align: new_align,
            });
            sym.set_binding(binding);
            if sym.kind() == SymbolKind::None {
                sym.set_kind(SymbolKind::Object);
            }
            sym.set_size_bytes(new_size);
            sym.set_section(section);
            Ok(id)
        })
    }

    /// Materializes an undefined or common declaration as a BSS-backed object while preserving
    /// its already-selected binding and compatible TLS kind.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] for non-common definitions or incompatible kinds.
    pub fn define_bss_object(
        &mut self,
        name: &str,
        section: &str,
        offset: u64,
        size: u64,
    ) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |symbol| {
            if !matches!(
                symbol.value(),
                SymbolValue::Undefined | SymbolValue::Common { .. }
            ) || matches!(symbol.kind(), SymbolKind::Function | SymbolKind::Section)
            {
                return Err(Error::new(ErrorKind::AlreadyDefined, symbol.name()));
            }
            if symbol.kind() == SymbolKind::None {
                symbol.set_kind(SymbolKind::Object);
            }
            symbol.set_value(SymbolValue::Label {
                section: String::from(section),
                offset,
            });
            symbol.set_section(Some(String::from(section)));
            symbol.set_size_bytes(size);
            Ok(id)
        })
    }

    /// Records the `size` in bytes of `name` (`.size`), forward-declaring it if necessary.
    pub fn set_size(&mut self, name: &str, size: u64) -> SymbolId {
        let id = self.ensure(name);
        self.get_mut(id).map_or(id, |sym| {
            sym.set_declared_size_bytes(size);
            id
        })
    }

    /// Records the entity `kind` of `name` (`.type`), forward-declaring it if necessary.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] when a common symbol is assigned a non-object type.
    pub fn set_type(&mut self, name: &str, kind: SymbolKind) -> Result<SymbolId> {
        let id = self.ensure(name);
        self.get_mut(id).map_or(Ok(id), |symbol| {
            if symbol.is_common() && !matches!(kind, SymbolKind::Object | SymbolKind::Tls) {
                return Err(Error::new(ErrorKind::AlreadyDefined, symbol.name()));
            }
            symbol.set_kind(kind);
            Ok(id)
        })
    }

    /// Records the linkage `visibility` of `name` (`.hidden`/`.protected`/`.internal`),
    /// forward-declaring it if necessary.
    pub fn set_visibility(&mut self, name: &str, visibility: SymbolVisibility) -> SymbolId {
        let id = self.ensure(name);
        self.get_mut(id).map_or(id, |sym| {
            let mut flags = sym.flags();
            flags.visibility = visibility;
            sym.set_flags(flags);
            id
        })
    }

    /// Records a processor-specific ELF symbol type while retaining the neutral symbol kind.
    ///
    /// Target assemblers use this for ABI symbol classes such as `STT_PARISC_MILLI`, which do
    /// not have a portable [`SymbolKind`] equivalent.
    pub fn set_elf_type(&mut self, name: &str, elf_type: u8) -> SymbolId {
        let id = self.ensure(name);
        self.get_mut(id).map_or(id, |sym| {
            let mut flags = sym.flags();
            flags.elf_type = Some(elf_type);
            sym.set_flags(flags);
            id
        })
    }

    /// Copies GNU `.set alias,target` entity metadata after both symbols have resolved.
    ///
    /// A concrete target type is inherited unless the alias has an explicit type of its own.
    /// An explicit alias size always wins; otherwise the target size is inherited. Binding and
    /// visibility deliberately remain alias-local.
    pub fn inherit_set_metadata(
        &mut self,
        alias: &str,
        target: &str,
        preserve_alias_kind: bool,
    ) -> bool {
        if alias == target {
            return false;
        }
        let Some((target_kind, target_size, target_defined)) = self
            .lookup(target)
            .and_then(|id| self.get(id))
            .map(|symbol| (symbol.kind(), symbol.size(), symbol.is_defined()))
        else {
            return false;
        };
        if !target_defined {
            return false;
        }
        let Some(alias_id) = self.lookup(alias) else {
            return false;
        };
        let Some(symbol) = self.get_mut(alias_id) else {
            return false;
        };
        let kind_changed = if !preserve_alias_kind
            && target_kind != SymbolKind::None
            && symbol.kind() != target_kind
        {
            symbol.set_kind(target_kind);
            true
        } else {
            false
        };
        let size_changed = if symbol.size().is_none()
            && let Some(size) = target_size
        {
            symbol.set_size_bytes(size);
            true
        } else {
            false
        };
        kind_changed || size_changed
    }

    /// Copies a source symbol's complete value and ELF metadata to a differently named alias.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::AlreadyDefined`] if either the source is absent or the destination
    /// name already exists. This is the atomic operation used by GAS `.symver` lowering.
    pub fn copy_alias(&mut self, source: &str, destination: &str) -> Result<SymbolId> {
        let source = self
            .lookup(source)
            .and_then(|id| self.get(id))
            .cloned()
            .ok_or_else(|| Error::new(ErrorKind::AlreadyDefined, source))?;
        if self.lookup(destination).is_some() {
            return Err(Error::new(ErrorKind::AlreadyDefined, destination));
        }
        let id = SymbolId::from_raw(u32::try_from(self.symbols.len()).unwrap_or(u32::MAX));
        self.symbols.push(source.copied_as(destination));
        self.by_name.insert(String::from(destination), id);
        Ok(id)
    }

    /// Gives an otherwise-undeclared undefined symbol the weak binding induced by `.weakref`.
    ///
    /// Explicit local/global/weak declarations and concrete definitions are preserved.
    pub fn weaken_undefined_if_undeclared(&mut self, name: &str) -> bool {
        let id = self.ensure(name);
        let Some(symbol) = self.get_mut(id) else {
            return false;
        };
        if !matches!(symbol.value(), SymbolValue::Undefined) || symbol.binding_declared() {
            return false;
        }
        symbol.force_declared_binding(SymbolBinding::Weak);
        true
    }

    /// Projects the symbol for `id` onto a neutral [`AsmSymbol`], interning its name through
    /// `intern`.
    ///
    /// This is a best-effort projection used to demonstrate that the GAS model aligns with
    /// the assembly model: the section association is dropped (no section arena is available
    /// here) and absolute values use their low 64-bit two's-complement representation.
    ///
    /// Returns `None` when `id` is not a valid handle into this table.
    #[must_use]
    pub fn to_asm_symbol(
        &self,
        id: SymbolId,
        intern: &mut dyn FnMut(&str) -> Symbol,
    ) -> Option<AsmSymbol> {
        let sym = self.get(id)?;
        let undefined = matches!(sym.value(), SymbolValue::Undefined);
        let has_metadata = sym.kind() != SymbolKind::None
            || sym.size().is_some()
            || sym.flags().visibility != SymbolVisibility::Default;
        let declaration_only = undefined
            && !sym.is_referenced()
            && (sym.binding() == SymbolBinding::Weak
                || (!has_metadata && !sym.binding_declared() && sym.is_external()));
        if declaration_only {
            return None;
        }
        let offset = match sym.value() {
            SymbolValue::Label { offset, .. }
            | SymbolValue::SectionRelative { offset, .. }
            | SymbolValue::SectionEquate { offset, .. } => *offset,
            SymbolValue::Absolute(value) | SymbolValue::Equate { value, .. } => low_u64(*value),
            SymbolValue::Common { align, .. } => *align,
            SymbolValue::Undefined | SymbolValue::Deferred { .. } => 0,
        };
        let size = match sym.value() {
            SymbolValue::Common { size, .. } => *size,
            _ => sym.size().unwrap_or(0),
        };
        let mut flags = sym.flags();
        flags.undefined = undefined;
        flags.common = sym.value().is_common();
        flags.signed_absolute = matches!(
            sym.value(),
            SymbolValue::Absolute(value) | SymbolValue::Equate { value, .. } if *value < 0
        );
        Some(AsmSymbol {
            name: intern(sym.name()),
            section: None,
            offset,
            size,
            kind: sym.kind(),
            binding: if undefined && sym.binding() == SymbolBinding::Local {
                SymbolBinding::Global
            } else {
                sym.binding()
            },
            flags,
        })
    }

    fn index(id: SymbolId) -> Option<usize> {
        usize::try_from(id.raw()).ok()
    }

    fn get_mut(&mut self, id: SymbolId) -> Option<&mut GasSymbol> {
        Self::index(id).and_then(|i| self.symbols.get_mut(i))
    }
}

/// Returns the low 64 bits of an absolute integer in two's-complement form.
fn low_u64(value: i128) -> u64 {
    let bytes = value.to_le_bytes();
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

#[cfg(test)]
mod tests {
    use super::SymbolTable;
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::symbol::{SymbolId, SymbolValue};
    use stratum_arena::Interner;
    use stratum_oir::{SymbolBinding, SymbolKind, SymbolVisibility};

    #[test]
    fn empty_table_is_empty() {
        let table = SymbolTable::new();
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);
        assert_eq!(table.lookup("missing"), None);
        assert_eq!(table.iter().count(), 0);
        assert_eq!(table.entries().count(), 0);
    }

    #[test]
    fn reference_creates_then_reuses() {
        let mut table = SymbolTable::new();
        let a = table.reference("foo");
        let b = table.reference("foo");
        assert_eq!(a, b);
        assert_eq!(table.len(), 1);
        assert!(!table.is_empty());
        assert_eq!(table.lookup("foo"), Some(a));
        let sym = table.get(a).unwrap();
        assert!(!sym.is_defined());
    }

    #[test]
    fn file_symbol_is_local_absolute_and_idempotent() {
        let mut table = SymbolTable::new();
        let id = table.file("hello.c").unwrap();
        assert_eq!(table.file("hello.c").unwrap(), id);
        table.global("hello.c");
        let symbol = table.get(id).unwrap();
        assert_eq!(symbol.kind(), SymbolKind::File);
        assert_eq!(symbol.binding(), SymbolBinding::Local);
        assert_eq!(symbol.value(), &SymbolValue::Absolute(0));
        assert_eq!(symbol.size(), Some(0));

        table.set("conflict", 1).unwrap();
        assert_eq!(
            table.file("conflict").unwrap_err().kind,
            ErrorKind::AlreadyDefined
        );
    }

    #[test]
    fn get_rejects_invalid_handle() {
        let table = SymbolTable::new();
        assert!(table.get(SymbolId::from_raw(99)).is_none());
    }

    #[test]
    fn entries_pairs_ids_with_symbols() {
        let mut table = SymbolTable::new();
        let a = table.reference("a");
        let b = table.reference("b");
        let collected: Vec<SymbolId> = table.entries().map(|(id, _)| id).collect();
        assert_eq!(collected, [a, b]);
        let names: Vec<&str> = table.iter().map(super::GasSymbol::name).collect();
        assert_eq!(names, ["a", "b"]);
    }

    #[test]
    fn define_label_sets_section_and_offset() {
        let mut table = SymbolTable::new();
        let id = table.define_label("start", ".text", 16).unwrap();
        let sym = table.get(id).unwrap();
        assert_eq!(
            *sym.value(),
            SymbolValue::Label {
                section: String::from(".text"),
                offset: 16,
            }
        );
        assert_eq!(sym.section(), Some(".text"));
        assert!(sym.is_defined());
    }

    #[test]
    fn redefining_label_is_error() {
        let mut table = SymbolTable::new();
        table.define_label("dup", ".text", 0).unwrap();
        let err = table.define_label("dup", ".text", 8).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AlreadyDefined);
        assert_eq!(err.name, "dup");
    }

    #[test]
    fn label_supersedes_global_common_but_not_local_common() {
        let mut table = SymbolTable::new();
        table.comm("tentative", 8, 8).unwrap();
        let id = table.define_label("tentative", ".data", 4).unwrap();
        let symbol = table.get(id).unwrap();
        assert_eq!(symbol.binding(), SymbolBinding::Global);
        assert_eq!(symbol.kind(), SymbolKind::Object);
        assert_eq!(symbol.size(), Some(0));
        assert_eq!(
            symbol.value(),
            &SymbolValue::Label {
                section: String::from(".data"),
                offset: 4,
            }
        );

        table.set_size("sized", 4);
        table.comm("sized", 8, 8).unwrap();
        let sized = table.define_label("sized", ".data", 8).unwrap();
        assert_eq!(table.get(sized).unwrap().size(), Some(4));

        table.lcomm("local", 8, 8, ".bss").unwrap();
        assert!(table.define_label("local", ".data", 0).is_err());
    }

    #[test]
    fn label_may_override_set_symbol() {
        let mut table = SymbolTable::new();
        table.set("v", 3).unwrap();
        let id = table.define_label("v", ".data", 2).unwrap();
        assert!(matches!(
            table.get(id).unwrap().value(),
            SymbolValue::Label { .. }
        ));
    }

    #[test]
    fn set_creates_and_redefines_absolute() {
        let mut table = SymbolTable::new();
        let id = table.set("k", 1).unwrap();
        assert_eq!(*table.get(id).unwrap().value(), SymbolValue::Absolute(1));
        table.set("k", 2).unwrap();
        assert_eq!(*table.get(id).unwrap().value(), SymbolValue::Absolute(2));
    }

    #[test]
    fn set_section_relative_creates_and_redefines_alias() {
        let mut table = SymbolTable::new();
        let id = table.set_section_relative("alias", ".text", 4).unwrap();
        assert_eq!(
            table.get(id).unwrap().value(),
            &SymbolValue::SectionRelative {
                section: String::from(".text"),
                offset: 4,
            }
        );
        assert_eq!(table.get(id).unwrap().section(), Some(".text"));
        table.set_section_relative("alias", ".data", 8).unwrap();
        assert_eq!(
            table.get(id).unwrap().value(),
            &SymbolValue::SectionRelative {
                section: String::from(".data"),
                offset: 8,
            }
        );
        table.set("alias", 9).unwrap();
        assert_eq!(table.get(id).unwrap().value(), &SymbolValue::Absolute(9));
        assert_eq!(table.get(id).unwrap().section(), None);
    }

    #[test]
    fn deferred_protected_assignments_reject_any_prior_definition() {
        let mut table = SymbolTable::new();
        table.set("set", 1).unwrap();
        let error = table.set_deferred("set", true, false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::AlreadyDefined);

        table.set_deferred("open", false, false).unwrap();
        table.set_deferred("open", false, false).unwrap();
        let error = table.set_deferred("open", true, true).unwrap_err();
        assert_eq!(error.kind, ErrorKind::AlreadyDefined);
    }

    #[test]
    fn section_values_rebase_without_changing_their_definition_class() {
        let mut table = SymbolTable::new();
        let label = table.define_label("label", ".text", 1).unwrap();
        let alias = table.set_section_relative("alias", ".text", 2).unwrap();
        let equate = table.equiv_section("equate", ".text", 3).unwrap();

        assert_eq!(table.rebase_section_value("label", ".text", 10), Some(()));
        assert_eq!(table.rebase_section_value("alias", ".text", 10), Some(()));
        assert_eq!(table.rebase_section_value("equate", ".text", 10), Some(()));
        assert_eq!(
            table.get(label).unwrap().value(),
            &SymbolValue::Label {
                section: String::from(".text"),
                offset: 11,
            }
        );
        assert_eq!(
            table.get(alias).unwrap().value(),
            &SymbolValue::SectionRelative {
                section: String::from(".text"),
                offset: 12,
            }
        );
        assert_eq!(
            table.get(equate).unwrap().value(),
            &SymbolValue::SectionEquate {
                section: String::from(".text"),
                offset: 13,
                lazy: false,
            }
        );
        assert_eq!(table.set_section_value("label", ".text", 21), Some(()));
        assert_eq!(table.set_section_value("alias", ".text", 22), Some(()));
        assert_eq!(table.set_section_value("equate", ".text", 23), Some(()));
        assert!(matches!(
            table.get(label).unwrap().value(),
            SymbolValue::Label { offset: 21, .. }
        ));
        assert!(matches!(
            table.get(alias).unwrap().value(),
            SymbolValue::SectionRelative { offset: 22, .. }
        ));
        assert!(matches!(
            table.get(equate).unwrap().value(),
            SymbolValue::SectionEquate { offset: 23, .. }
        ));

        assert_eq!(table.rebase_section_value("missing", ".text", 1), None);
        assert_eq!(table.set_section_value("missing", ".text", 1), None);
        assert_eq!(table.rebase_section_value("label", ".data", 1), None);
        table.set("absolute", 1).unwrap();
        assert_eq!(table.rebase_section_value("absolute", ".text", 1), None);
        table
            .set_section_relative("overflow", ".text", u64::MAX)
            .unwrap();
        assert_eq!(table.rebase_section_value("overflow", ".text", 1), None);
    }

    #[test]
    fn equ_is_a_set_synonym() {
        let mut table = SymbolTable::new();
        let id = table.equ("e", 9).unwrap();
        assert_eq!(*table.get(id).unwrap().value(), SymbolValue::Absolute(9));
    }

    #[test]
    fn set_on_protected_label_is_error() {
        let mut table = SymbolTable::new();
        table.define_label("lbl", ".text", 0).unwrap();
        let err = table.set("lbl", 5).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AlreadyDefined);
    }

    #[test]
    fn set_preserves_external_flag() {
        let mut table = SymbolTable::new();
        table.extern_("x");
        let id = table.set("x", 7).unwrap();
        let sym = table.get(id).unwrap();
        assert!(sym.is_external());
        assert!(!sym.flags().undefined);
        assert!(!sym.flags().common);
        assert_eq!(*sym.value(), SymbolValue::Absolute(7));
    }

    #[test]
    fn extern_and_definition_order_preserves_definition_flags() {
        let mut label = SymbolTable::new();
        label.extern_("label");
        let label_id = label.define_label("label", ".text", 0).unwrap();
        label.extern_("label");
        let label = label.get(label_id).unwrap();
        assert!(label.is_external());
        assert!(!label.flags().undefined);
        assert!(!label.flags().common);

        let mut equate = SymbolTable::new();
        equate.extern_("equate");
        let equate_id = equate.equiv("equate", 7).unwrap();
        equate.extern_("equate");
        let equate = equate.get(equate_id).unwrap();
        assert!(equate.is_external());
        assert!(!equate.flags().undefined);
        assert!(!equate.flags().common);

        let mut common = SymbolTable::new();
        common.extern_("common");
        let common_id = common.comm("common", 4, 4).unwrap();
        common.extern_("common");
        let common = common.get(common_id).unwrap();
        assert!(common.is_external());
        assert!(!common.flags().undefined);
        assert!(common.flags().common);
    }

    #[test]
    fn equiv_defines_eager_equate() {
        let mut table = SymbolTable::new();
        let id = table.equiv("q", 11).unwrap();
        assert_eq!(
            *table.get(id).unwrap().value(),
            SymbolValue::Equate {
                value: 11,
                lazy: false,
            }
        );
    }

    #[test]
    fn equiv_on_referenced_symbol_is_allowed() {
        let mut table = SymbolTable::new();
        table.reference("fwd");
        let id = table.equiv("fwd", 1).unwrap();
        assert!(table.get(id).unwrap().is_defined());
    }

    #[test]
    fn equiv_on_defined_symbol_is_error() {
        let mut table = SymbolTable::new();
        table.equiv("once", 1).unwrap();
        let err = table.equiv("once", 2).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AlreadyDefined);
    }

    #[test]
    fn eqv_defines_lazy_equate() {
        let mut table = SymbolTable::new();
        let id = table.eqv("z", 5).unwrap();
        assert_eq!(
            *table.get(id).unwrap().value(),
            SymbolValue::Equate {
                value: 5,
                lazy: true,
            }
        );
        assert!(table.eqv("z", 6).is_err());
    }

    #[test]
    fn binding_directives_set_binding_and_forward_declare() {
        let mut table = SymbolTable::new();
        let g = table.global("g");
        assert_eq!(table.get(g).unwrap().binding(), SymbolBinding::Global);
        let w = table.weak("w").unwrap();
        assert_eq!(table.get(w).unwrap().binding(), SymbolBinding::Weak);
        let l = table.local("l");
        assert_eq!(table.get(l).unwrap().binding(), SymbolBinding::Local);
        assert!(!table.get(g).unwrap().is_defined());
        assert!(table.get(g).unwrap().binding_declared());
        assert!(table.get(w).unwrap().binding_declared());
        assert!(table.get(l).unwrap().binding_declared());
    }

    #[test]
    fn extern_marks_external_without_forcing_binding() {
        let mut table = SymbolTable::new();
        let id = table.extern_("ext");
        let sym = table.get(id).unwrap();
        assert!(sym.is_external());
        assert!(sym.flags().undefined);
        assert_eq!(sym.binding(), SymbolBinding::Local);
        assert!(!sym.binding_declared());
        assert!(!sym.is_defined());
    }

    #[test]
    fn extern_tolerates_a_stale_name_index() {
        let mut table = SymbolTable::new();
        table
            .by_name
            .insert(String::from("stale"), SymbolId::from_raw(99));
        assert_eq!(table.extern_("stale"), SymbolId::from_raw(99));
        assert!(table.is_empty());
    }

    #[test]
    fn comm_declares_global_common() {
        let mut table = SymbolTable::new();
        let id = table.comm("buf", 8, 4).unwrap();
        let sym = table.get(id).unwrap();
        assert_eq!(*sym.value(), SymbolValue::Common { size: 8, align: 4 });
        assert_eq!(sym.binding(), SymbolBinding::Global);
        assert_eq!(sym.kind(), SymbolKind::Object);
        assert_eq!(sym.size(), Some(8));
        assert!(sym.is_common());
        assert_eq!(sym.section(), None);
        assert!(!sym.binding_declared());
    }

    #[test]
    fn weak_and_common_reject_both_declaration_orders() {
        let mut table = SymbolTable::new();
        table.weak("weak_first").unwrap();
        assert!(table.comm("weak_first", 8, 4).is_err());
        table.comm("common_first", 8, 4).unwrap();
        assert!(table.weak("common_first").is_err());
    }

    #[test]
    fn comm_preserves_explicit_local_binding() {
        let mut table = SymbolTable::new();
        table.local("local");
        let local = table.comm("local", 8, 4).unwrap();
        assert_eq!(table.get(local).unwrap().binding(), SymbolBinding::Local);
        assert!(table.get(local).unwrap().binding_declared());
    }

    #[test]
    fn repeated_comm_retains_first_size_and_largest_align() {
        let mut table = SymbolTable::new();
        table.comm("buf", 8, 4).unwrap();
        let id = table.comm("buf", 16, 8).unwrap();
        assert_eq!(
            *table.get(id).unwrap().value(),
            SymbolValue::Common { size: 8, align: 8 }
        );
    }

    #[test]
    fn common_ignores_later_local_and_rejects_function_type() {
        let mut table = SymbolTable::new();
        let id = table.comm("buf", 8, 4).unwrap();
        assert_eq!(table.local("buf"), id);
        assert_eq!(table.get(id).unwrap().binding(), SymbolBinding::Global);
        assert!(table.set_type("buf", SymbolKind::Function).is_err());
        assert_eq!(table.set_type("buf", SymbolKind::Object).unwrap(), id);

        let section_typed = table.reference("section_typed");
        assert_eq!(
            table
                .set_type("section_typed", SymbolKind::Section)
                .unwrap(),
            section_typed
        );
        assert_eq!(
            table.comm("section_typed", 1, 1).unwrap_err().kind,
            ErrorKind::AlreadyDefined
        );
    }

    #[test]
    fn comm_on_defined_symbol_is_error() {
        let mut table = SymbolTable::new();
        table.define_label("d", ".text", 0).unwrap();
        let err = table.comm("d", 4, 1).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AlreadyDefined);
    }

    #[test]
    fn common_supersedes_set_values_but_not_protected_equates() {
        let mut table = SymbolTable::new();
        table.set("absolute", 1).unwrap();
        let absolute = table.comm("absolute", 8, 8).unwrap();
        assert_eq!(
            table.get(absolute).unwrap().value(),
            &SymbolValue::Common { size: 8, align: 8 }
        );

        table.set_deferred("deferred", false, false).unwrap();
        assert!(table.comm("deferred", 4, 4).is_ok());
        table.equiv("protected", 1).unwrap();
        assert!(table.comm("protected", 4, 4).is_err());
    }

    #[test]
    fn lcomm_declares_local_common_in_section() {
        let mut table = SymbolTable::new();
        let id = table.lcomm("tmp", 12, 8, ".bss").unwrap();
        let sym = table.get(id).unwrap();
        assert_eq!(*sym.value(), SymbolValue::Common { size: 12, align: 8 });
        assert_eq!(sym.binding(), SymbolBinding::Local);
        assert_eq!(sym.section(), Some(".bss"));
    }

    #[test]
    fn lcomm_merges_and_keeps_local() {
        let mut table = SymbolTable::new();
        table.lcomm("tmp", 4, 2, ".bss").unwrap();
        let id = table.lcomm("tmp", 2, 16, ".bss").unwrap();
        let sym = table.get(id).unwrap();
        assert_eq!(*sym.value(), SymbolValue::Common { size: 4, align: 16 });
        assert_eq!(sym.binding(), SymbolBinding::Local);
    }

    #[test]
    fn lcomm_on_equate_is_error() {
        let mut table = SymbolTable::new();
        table.equiv("e", 1).unwrap();
        assert!(table.lcomm("e", 4, 1, ".bss").is_err());
    }

    #[test]
    fn set_size_type_visibility_refine_symbol() {
        let mut table = SymbolTable::new();
        let id = table.set_size("s", 24);
        assert_eq!(table.get(id).unwrap().size(), Some(24));
        table.set_type("s", SymbolKind::Function).unwrap();
        assert_eq!(table.get(id).unwrap().kind(), SymbolKind::Function);
        table.set_visibility("s", SymbolVisibility::Hidden);
        assert_eq!(
            table.get(id).unwrap().flags().visibility,
            SymbolVisibility::Hidden
        );
    }

    #[test]
    fn tls_references_promote_object_kinds_and_reject_incompatible_kinds() {
        let mut table = SymbolTable::new();
        let plain = table.promote_tls_reference("plain").unwrap();
        assert_eq!(table.get(plain).unwrap().kind(), SymbolKind::Tls);

        table.set_type("object", SymbolKind::Object).unwrap();
        let object = table.promote_tls_reference("object").unwrap();
        assert_eq!(table.get(object).unwrap().kind(), SymbolKind::Tls);
        assert_eq!(table.promote_tls_reference("object").unwrap(), object);

        table.set_type("function", SymbolKind::Function).unwrap();
        assert!(table.promote_tls_reference("function").is_err());
        table.set_type("section", SymbolKind::Section).unwrap();
        assert!(table.promote_tls_reference("section").is_err());
        table.comm("common", 4, 4).unwrap();
        assert!(table.promote_tls_reference("common").is_err());
    }

    #[test]
    fn projection_omits_declaration_only_extern_and_weak_symbols() {
        let mut table = SymbolTable::new();
        let external = table.extern_("external");
        let weak = table.weak("weak").unwrap();
        let weak_typed = table.weak("weak_typed").unwrap();
        table.set_type("weak_typed", SymbolKind::Object).unwrap();
        let local = table.local("local");
        let typed = table.set_type("typed", SymbolKind::Object).unwrap();
        let sized = table.set_size("sized", 4);
        let hidden = table.set_visibility("hidden", SymbolVisibility::Hidden);
        let mut interner = Interner::new();
        let mut intern = |name: &str| interner.intern(name).unwrap();

        assert!(table.to_asm_symbol(external, &mut intern).is_none());
        assert!(table.to_asm_symbol(weak, &mut intern).is_none());
        assert!(table.to_asm_symbol(weak_typed, &mut intern).is_none());
        assert_eq!(
            table.to_asm_symbol(local, &mut intern).unwrap().binding,
            SymbolBinding::Global
        );
        assert_eq!(table.reference("weak_typed"), weak_typed);
        assert_eq!(
            table
                .to_asm_symbol(weak_typed, &mut intern)
                .unwrap()
                .binding,
            SymbolBinding::Weak
        );
        for symbol in [typed, sized, hidden] {
            let projected = table.to_asm_symbol(symbol, &mut intern).unwrap();
            assert_eq!(projected.binding, SymbolBinding::Global);
            assert!(projected.flags.undefined);
        }
    }

    #[test]
    fn set_metadata_inheritance_preserves_alias_overrides() {
        let mut table = SymbolTable::new();
        table.define_label("target", ".text", 0).unwrap();
        table.set_type("target", SymbolKind::Function).unwrap();
        table.set_size("target", 11);
        table.set_section_relative("alias", ".text", 0).unwrap();
        table.set_type("alias", SymbolKind::Object).unwrap();
        assert!(table.inherit_set_metadata("alias", "target", true));
        let alias = table.get(table.lookup("alias").unwrap()).unwrap();
        assert_eq!(alias.kind(), SymbolKind::Object);
        assert_eq!(alias.size(), Some(11));

        table.set_size("alias", 7);
        assert!(!table.inherit_set_metadata("alias", "target", true));
        let alias = table.get(table.lookup("alias").unwrap()).unwrap();
        assert_eq!(alias.kind(), SymbolKind::Object);
        assert_eq!(alias.size(), Some(7));

        table.set_section_relative("inherited", ".text", 0).unwrap();
        assert!(table.inherit_set_metadata("inherited", "target", false));
        let inherited = table.get(table.lookup("inherited").unwrap()).unwrap();
        assert_eq!(inherited.kind(), SymbolKind::Function);
        assert_eq!(inherited.size(), Some(11));
        assert!(!table.inherit_set_metadata("alias", "missing", false));
        assert!(!table.inherit_set_metadata("alias", "alias", false));
    }

    #[test]
    fn metadata_inheritance_and_weakening_reject_missing_or_stale_entries() {
        let mut table = SymbolTable::new();
        table.reference("undefined_target");
        table.reference("alias");
        assert!(!table.inherit_set_metadata("alias", "undefined_target", false));

        table.define_label("target", ".text", 0).unwrap();
        assert!(!table.inherit_set_metadata("missing_alias", "target", false));

        let stale = SymbolId::from_raw(u32::MAX);
        table.by_name.insert(String::from("stale_alias"), stale);
        assert!(!table.inherit_set_metadata("stale_alias", "target", false));

        table.by_name.insert(String::from("stale_weak"), stale);
        assert!(!table.weaken_undefined_if_undeclared("stale_weak"));
    }

    #[test]
    fn projects_label_onto_asm_symbol() {
        let mut table = SymbolTable::new();
        let id = table.define_label("fn", ".text", 32).unwrap();
        table.set_type("fn", SymbolKind::Function).unwrap();
        table.set_size("fn", 10);
        table.global("fn");
        let mut interner = Interner::new();
        let expected = interner.intern("fn").unwrap();
        let asm = {
            let mut f = |s: &str| interner.intern(s).unwrap();
            table.to_asm_symbol(id, &mut f).unwrap()
        };
        assert_eq!(asm.name, expected);
        assert_eq!(asm.section, None);
        assert_eq!(asm.offset, 32);
        assert_eq!(asm.size, 10);
        assert_eq!(asm.kind, SymbolKind::Function);
        assert_eq!(asm.binding, SymbolBinding::Global);
    }

    #[test]
    fn projects_absolute_and_equate_values() {
        let mut table = SymbolTable::new();
        let abs = table.set("a", 100).unwrap();
        let eqv = table.equiv("q", 7).unwrap();
        let neg = table.set("n", -3).unwrap();
        let high = table.set("high", i128::from(u64::MAX)).unwrap();
        let mut interner = Interner::new();
        let mut f = |s: &str| interner.intern(s).unwrap();
        assert_eq!(table.to_asm_symbol(abs, &mut f).unwrap().offset, 100);
        assert_eq!(table.to_asm_symbol(eqv, &mut f).unwrap().offset, 7);
        let negative = table.to_asm_symbol(neg, &mut f).unwrap();
        assert_eq!(negative.offset, u64::MAX - 2);
        assert!(negative.flags.signed_absolute);
        let high_unsigned = table.to_asm_symbol(high, &mut f).unwrap();
        assert_eq!(high_unsigned.offset, u64::MAX);
        assert!(!high_unsigned.flags.signed_absolute);
    }

    #[test]
    fn projects_common_size_and_undefined() {
        let mut table = SymbolTable::new();
        let common = table.comm("c", 64, 8).unwrap();
        let undef = table.reference("u");
        let mut interner = Interner::new();
        let mut f = |s: &str| interner.intern(s).unwrap();
        let common_asm = table.to_asm_symbol(common, &mut f).unwrap();
        assert_eq!(common_asm.offset, 8);
        assert_eq!(common_asm.size, 64);
        assert_eq!(common_asm.kind, SymbolKind::Object);
        assert!(!common_asm.flags.undefined);
        assert!(common_asm.flags.common);
        let undef_asm = table.to_asm_symbol(undef, &mut f).unwrap();
        assert_eq!(undef_asm.offset, 0);
        assert_eq!(undef_asm.size, 0);
        assert!(undef_asm.flags.undefined);
        assert!(!undef_asm.flags.common);
    }

    #[test]
    fn projection_rejects_invalid_handle() {
        let mut table = SymbolTable::new();
        let valid = table.set("ok", 1).unwrap();
        let mut interner = Interner::new();
        let mut f = |s: &str| interner.intern(s).unwrap();
        assert!(table.to_asm_symbol(valid, &mut f).is_some());
        assert!(table.to_asm_symbol(SymbolId::from_raw(5), &mut f).is_none());
    }

    #[test]
    fn deferred_and_section_equate_transitions_cover_each_definition_class() {
        let mut table = SymbolTable::new();

        let absolute = table.set_deferred("absolute", false, false).unwrap();
        assert_eq!(
            table.resolve_deferred_absolute("absolute", 11).unwrap(),
            absolute
        );
        assert_eq!(
            table.get(absolute).unwrap().value(),
            &SymbolValue::Absolute(11)
        );

        let eager = table.set_deferred("eager", true, false).unwrap();
        table.resolve_deferred_absolute("eager", 12).unwrap();
        assert_eq!(
            table.get(eager).unwrap().value(),
            &SymbolValue::Equate {
                value: 12,
                lazy: false,
            }
        );

        let lazy = table.set_deferred("lazy", true, true).unwrap();
        table.resolve_deferred_absolute("lazy", 13).unwrap();
        assert_eq!(
            table.get(lazy).unwrap().value(),
            &SymbolValue::Equate {
                value: 13,
                lazy: true,
            }
        );
        assert_eq!(
            table
                .resolve_deferred_absolute("absolute", 14)
                .unwrap_err()
                .kind,
            ErrorKind::AlreadyDefined
        );

        let relative = table.set_deferred("relative", false, false).unwrap();
        table
            .resolve_deferred_section("relative", ".text", 21)
            .unwrap();
        assert_eq!(
            table.get(relative).unwrap().value(),
            &SymbolValue::SectionRelative {
                section: String::from(".text"),
                offset: 21,
            }
        );

        let protected = table.set_deferred("protected", true, true).unwrap();
        table
            .resolve_deferred_section("protected", ".data", 22)
            .unwrap();
        assert_eq!(
            table.get(protected).unwrap().value(),
            &SymbolValue::SectionEquate {
                section: String::from(".data"),
                offset: 22,
                lazy: true,
            }
        );
        assert_eq!(
            table
                .resolve_deferred_section("relative", ".data", 23)
                .unwrap_err()
                .kind,
            ErrorKind::AlreadyDefined
        );

        let mut interner = Interner::new();
        let mut intern = |name: &str| interner.intern(name).unwrap();
        assert_eq!(
            table.to_asm_symbol(relative, &mut intern).unwrap().offset,
            21
        );
        assert_eq!(
            table.to_asm_symbol(protected, &mut intern).unwrap().offset,
            22
        );

        let lazy_section = table.eqv_section("lazy_section", ".bss", 31).unwrap();
        assert_eq!(
            table.get(lazy_section).unwrap().value(),
            &SymbolValue::SectionEquate {
                section: String::from(".bss"),
                offset: 31,
                lazy: true,
            }
        );
        assert_eq!(
            table
                .eqv_section("lazy_section", ".bss", 32)
                .unwrap_err()
                .kind,
            ErrorKind::AlreadyDefined
        );
    }

    #[test]
    fn protected_and_mismatched_section_updates_are_rejected() {
        let mut table = SymbolTable::new();
        table.equiv_section("protected", ".text", 1).unwrap();
        assert_eq!(
            table
                .set_section_relative("protected", ".text", 2)
                .unwrap_err()
                .kind,
            ErrorKind::AlreadyDefined
        );

        table.set_section_relative("relative", ".text", 3).unwrap();
        assert_eq!(table.set_section_value("relative", ".data", 4), None);
        table.set("absolute", 5).unwrap();
        assert_eq!(table.set_section_value("absolute", ".text", 6), None);
    }

    #[test]
    fn final_layout_updates_preserve_assignment_definition_classes() {
        let mut table = SymbolTable::new();

        let redefinable = table.set("redefinable", 1).unwrap();
        assert_eq!(
            table.update_assignment_section("redefinable", ".text", 2),
            Some(())
        );
        assert_eq!(
            table.get(redefinable).unwrap().value(),
            &SymbolValue::SectionRelative {
                section: String::from(".text"),
                offset: 2,
            }
        );
        assert_eq!(table.update_assignment_absolute("redefinable", 3), Some(()));
        assert_eq!(
            table.get(redefinable).unwrap().value(),
            &SymbolValue::Absolute(3)
        );

        let protected = table.equiv_section("protected", ".data", 4).unwrap();
        assert_eq!(table.update_assignment_absolute("protected", 5), Some(()));
        assert_eq!(
            table.get(protected).unwrap().value(),
            &SymbolValue::Equate {
                value: 5,
                lazy: false,
            }
        );
        assert_eq!(
            table.update_assignment_section("protected", ".bss", 6),
            Some(())
        );
        assert_eq!(
            table.get(protected).unwrap().value(),
            &SymbolValue::SectionEquate {
                section: String::from(".bss"),
                offset: 6,
                lazy: false,
            }
        );

        table.reference("undefined");
        table.define_label("label", ".text", 0).unwrap();
        table.set_deferred("deferred", false, false).unwrap();
        table.comm("common", 1, 1).unwrap();
        for name in ["missing", "undefined", "label", "deferred", "common"] {
            assert_eq!(table.update_assignment_absolute(name, 7), None, "{name}");
            assert_eq!(
                table.update_assignment_section(name, ".text", 7),
                None,
                "{name}"
            );
        }

        table
            .by_name
            .insert(String::from("stale"), SymbolId::from_raw(u32::MAX));
        assert_eq!(table.update_assignment_absolute("stale", 8), None);
        assert_eq!(table.update_assignment_section("stale", ".text", 8), None);
    }

    #[test]
    fn copy_alias_preserves_complete_symbol_metadata_and_rejects_collisions() {
        let mut table = SymbolTable::new();
        let source = table.define_label("source", ".text", 7).unwrap();
        table.global("source");
        table.set_type("source", SymbolKind::Function).unwrap();
        table.set_size("source", 9);
        table.set_visibility("source", SymbolVisibility::Hidden);
        let alias = table.copy_alias("source", "alias@V1").unwrap();
        let source = table.get(source).unwrap();
        let alias = table.get(alias).unwrap();
        assert_eq!(alias.value(), source.value());
        assert_eq!(alias.section(), source.section());
        assert_eq!(alias.binding(), source.binding());
        assert_eq!(alias.kind(), source.kind());
        assert_eq!(alias.size(), source.size());
        assert_eq!(alias.flags(), source.flags());
        assert_eq!(alias.name(), "alias@V1");
        assert_eq!(
            table.copy_alias("source", "alias@V1").unwrap_err().kind,
            ErrorKind::AlreadyDefined
        );
        assert_eq!(
            table.copy_alias("missing", "new").unwrap_err().kind,
            ErrorKind::AlreadyDefined
        );
    }

    #[test]
    fn weakref_only_weakens_undeclared_undefined_targets() {
        let mut table = SymbolTable::new();
        assert!(table.weaken_undefined_if_undeclared("target"));
        let target = table.lookup("target").and_then(|id| table.get(id)).unwrap();
        assert_eq!(target.binding(), SymbolBinding::Weak);
        assert!(!table.weaken_undefined_if_undeclared("target"));

        table.global("global");
        assert!(!table.weaken_undefined_if_undeclared("global"));
        table.define_label("defined", ".text", 0).unwrap();
        assert!(!table.weaken_undefined_if_undeclared("defined"));
    }

    #[test]
    fn define_bss_object_and_set_elf_type_update_symbol_metadata() {
        let mut table = SymbolTable::new();
        let bss = table.define_bss_object("buf", ".bss", 16, 32).unwrap();
        let sym = table.get(bss).unwrap();
        assert_eq!(sym.kind(), SymbolKind::Object);
        assert_eq!(sym.section(), Some(".bss"));
        assert_eq!(sym.size(), Some(32));
        assert_eq!(
            *sym.value(),
            SymbolValue::Label {
                section: String::from(".bss"),
                offset: 16,
            }
        );

        // Redefining an already-defined BSS object fails.
        assert_eq!(
            table
                .define_bss_object("buf", ".bss", 48, 8)
                .unwrap_err()
                .kind,
            ErrorKind::AlreadyDefined
        );

        // Upgrading a common symbol and preserving an existing TLS kind succeed.
        table.comm("tls_buf", 8, 8).unwrap();
        table.set_type("tls_buf", SymbolKind::Tls).unwrap();
        let tls = table.define_bss_object("tls_buf", ".tbss", 0, 8).unwrap();
        assert_eq!(table.get(tls).unwrap().kind(), SymbolKind::Tls);

        // A symbol typed as Function cannot become a BSS object.
        table.set_type("func_sym", SymbolKind::Function).unwrap();
        assert_eq!(
            table
                .define_bss_object("func_sym", ".bss", 0, 4)
                .unwrap_err()
                .kind,
            ErrorKind::AlreadyDefined
        );

        // Processor-specific ELF type is stored on the symbol flags.
        let milli = table.set_elf_type("$$divI", 13);
        assert_eq!(table.get(milli).unwrap().flags().elf_type, Some(13));
    }

    #[test]
    fn unique_local_deferred_section_mismatches_and_metadata_inheritance_edges() {
        let mut table = SymbolTable::new();

        // unique() assigns GNU-unique binding and marks it declared.
        let uid = table.unique("uniq_sym");
        let uniq = table.get(uid).unwrap();
        assert_eq!(uniq.binding(), SymbolBinding::Unique);
        assert!(uniq.binding_declared());

        // local() on an existing non-common symbol declares Local binding.
        let lbl = table.define_label("lbl", ".text", 4).unwrap();
        assert_eq!(table.local("lbl"), lbl);
        assert_eq!(table.get(lbl).unwrap().binding(), SymbolBinding::Local);

        // Unprotected set_deferred rejects non-redefinable definitions (like labels).
        let err = table.set_deferred("lbl", false, false).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AlreadyDefined);

        // rebase_section_value and set_section_value return None on section mismatch.
        table.set_section_relative("rel", ".text", 8).unwrap();
        table.set_deferred("seq", true, false).unwrap();
        table.resolve_deferred_section("seq", ".text", 12).unwrap();
        assert_eq!(table.rebase_section_value("rel", ".data", 4), None);
        assert_eq!(table.rebase_section_value("seq", ".data", 4), None);
        assert_eq!(table.set_section_value("lbl", ".data", 16), None);
        assert_eq!(table.set_section_value("seq", ".data", 16), None);

        // inherit_set_metadata covers untyped/unsized targets and already-matching kinds.
        table.define_label("plain_target", ".text", 0).unwrap();
        table
            .set_section_relative("plain_alias", ".text", 0)
            .unwrap();
        assert!(!table.inherit_set_metadata("plain_alias", "plain_target", false));

        table.define_label("fn_target", ".text", 4).unwrap();
        table.set_type("fn_target", SymbolKind::Function).unwrap();
        table.set_section_relative("fn_alias", ".text", 4).unwrap();
        table.set_type("fn_alias", SymbolKind::Function).unwrap();
        assert!(!table.inherit_set_metadata("fn_alias", "fn_target", false));
    }
}

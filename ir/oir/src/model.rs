//! The format-neutral object model: modules, sections, symbols, and relocations.

use crate::alloc_prelude::*;
use crate::debug::DebugInfo;
use crate::error::Result;
use crate::linkage::{Export, Import};
use crate::reloc::Relocation;
use crate::target::{BinaryFormat, TargetSpec};
use core::ops::{Index, IndexMut};
use stratum_arena::{Arena, Id, Interner, Symbol};

/// Identifies a [`Section`] within an [`ObjectModule`].
pub type SectionId = Id<Section>;

/// Identifies a [`SymbolEntry`] within an [`ObjectModule`].
pub type SymbolId = Id<SymbolEntry>;

/// Identifies a [`Relocation`] within an [`ObjectModule`].
pub type RelocationId = Id<Relocation>;

/// Whether a module is a relocatable object or a loadable image.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    /// A linkable object whose section addresses and relocation offsets are section-relative.
    Relocatable,
    /// A fully linked executable image.
    #[default]
    Executable,
    /// A shared-library image.
    Shared,
    /// A process core image.
    Core,
}

/// Format-private facts attached to a neutral object module.
///
/// These facts are intentionally part of the module instead of a codec-side cache: if a reader
/// learns a source-format fact that has no lossless generic projection, the fact must travel with
/// the module until a writer can either preserve it or reject an inconsistent edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatFacts {
    /// ELF facts that do not fit the generic section model.
    Elf(ElfFacts),
    /// WebAssembly binary-module facts.
    Wasm(WasmFacts),
}

impl FormatFacts {
    fn wasm_mut_or_replace(&mut self) -> &mut WasmFacts {
        match self {
            Self::Wasm(facts) => facts,
            facts @ Self::Elf(_) => {
                *facts = Self::Wasm(WasmFacts::new());
                facts.wasm_mut_or_replace()
            }
        }
    }
}

/// ELF facts that cannot be reconstructed from the generic OIR tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElfFacts {
    /// Exact processor-specific flags from the ELF file header (`e_flags`).
    ///
    /// The interpretation is selected by the module target architecture. Keeping the raw value
    /// here is necessary because ARM, MIPS, and RISC-V all use this field for ABI and ISA state
    /// that cannot be reconstructed from generic OIR facts.
    pub header_flags: u32,
    /// Explicit section-header types keyed by their projected OIR sections.
    ///
    /// Sections absent from this list use the canonical type implied by their generic section
    /// kind (`SHT_NOBITS` for BSS and `SHT_PROGBITS` otherwise).
    pub section_types: Vec<ElfSectionTypeFact>,
    /// ELF merge/string entry metadata keyed by projected OIR sections.
    pub section_attributes: Vec<ElfSectionAttributesFact>,
    /// ELF section groups, including their physical group section and logical members.
    pub section_groups: Vec<ElfSectionGroupFact>,
}

impl ElfFacts {
    /// Creates an empty ELF fact table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            header_flags: 0,
            section_types: Vec::new(),
            section_attributes: Vec::new(),
            section_groups: Vec::new(),
        }
    }
}

/// One explicit ELF section-header type attached to a projected OIR section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfSectionTypeFact {
    /// OIR section carrying the bytes and generic flags.
    pub section: SectionId,
    /// Exact ELF `sh_type` value.
    pub section_type: u32,
}

/// ELF section-header attributes that have no generic OIR projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the booleans preserve independent ELF sh_flags without inventing lossy state combinations"
)]
pub struct ElfSectionAttributesFact {
    /// OIR section carrying the entries.
    pub section: SectionId,
    /// Fixed-size entries may be merged by the linker (`SHF_MERGE`).
    pub merge: bool,
    /// Entries are NUL-terminated strings (`SHF_STRINGS`).
    pub strings: bool,
    /// Exact ELF `sh_entsize` value.
    pub entry_size: u64,
    /// Section named by `sh_link` when `SHF_LINK_ORDER` is present.
    pub link_order: Option<SectionId>,
    /// Section named by the section header's `sh_info` field.
    pub info_link: Option<SectionId>,
    /// Section named by the ordinary section-header `sh_link` field.
    pub link: Option<SectionId>,
    /// Exact scalar section-header `sh_info` value.
    pub info: u32,
    /// Exclude this section from ordinary linked outputs (`SHF_EXCLUDE`).
    pub exclude: bool,
    /// Retain this section during garbage collection (`SHF_GNU_RETAIN`).
    pub retain: bool,
    /// Place this section in the x86-64 large code model (`SHF_X86_64_LARGE`).
    pub large: bool,
    /// Exact architecture-specific `sh_flags` bits whose meaning depends on the ELF machine.
    ///
    /// This preserves flags such as `SHF_ARM_PURECODE`, `SHF_HEX_GPREL`, and the MIPS
    /// processor-mask flags without conflating their overlapping bit assignments.
    pub processor_flags: u64,
}

/// One ELF `SHT_GROUP` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSectionGroupFact {
    /// Projected physical `SHT_GROUP` section carrying the group words.
    pub section: SectionId,
    /// Symbol whose table index is stored in the group header's `sh_info` field.
    pub signature: SymbolId,
    /// Projected sections named by the group payload, in payload order.
    pub members: Vec<SectionId>,
    /// Whether the group carries the standard `GRP_COMDAT` flag.
    pub comdat: bool,
}

/// WebAssembly facts that do not fit the generic section/symbol/linkage model losslessly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WasmFacts {
    /// Standard and custom sections in their original module order.
    pub sections: Vec<WasmSection>,
    /// The explicit entry function index, when one was declared by a start section or `_start`
    /// export. Absence is meaningful and must not be replaced with a guessed function index.
    pub entry: Option<u64>,
}

impl WasmFacts {
    /// Creates an empty fact table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sections: Vec::new(),
            entry: None,
        }
    }
}

/// A raw WebAssembly section payload with enough identity to emit it unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmSection {
    /// WebAssembly section id.
    pub id: u8,
    /// Interned display name used by the generic section projection.
    pub name: Symbol,
    /// The exact section payload bytes, excluding the section id and encoded payload length.
    pub payload: Vec<u8>,
}

/// The broad role of a section, abstracting over the per-format section/segment zoo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SectionKind {
    /// Executable machine code (`.text`, `__text`, Wasm code).
    Text,
    /// Initialized, writable data (`.data`, `__data`).
    Data,
    /// Initialized, read-only data (`.rodata`, `__const`).
    ReadOnlyData,
    /// Zero-initialized data occupying no file space (`.bss`, `__bss`).
    Bss,
    /// Debug information carried verbatim (`.debug_*`, `__debug_*`, Wasm custom).
    Debug,
    /// Anything Stratum does not classify; preserved for round-tripping.
    Other,
}

/// Memory permissions and loader attributes requested for a section at load time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "three permissions plus the orthogonal TLS loader attribute are the complete flag set"
)]
pub struct SectionFlags {
    /// Readable at run time.
    pub read: bool,
    /// Writable at run time.
    pub write: bool,
    /// Executable at run time.
    pub execute: bool,
    /// The section contributes to the ELF thread-local storage template.
    ///
    /// Other formats may leave this false until their TLS section model is represented in OIR.
    pub tls: bool,
}

impl SectionFlags {
    /// No load-time permissions or TLS attributes.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            read: false,
            write: false,
            execute: false,
            tls: false,
        }
    }

    /// `r-x` permissions for code.
    #[must_use]
    pub const fn code() -> Self {
        Self {
            read: true,
            write: false,
            execute: true,
            tls: false,
        }
    }

    /// `rw-` permissions for writable data.
    #[must_use]
    pub const fn data() -> Self {
        Self {
            read: true,
            write: true,
            execute: false,
            tls: false,
        }
    }

    /// `r--` permissions for read-only data.
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            read: true,
            write: false,
            execute: false,
            tls: false,
        }
    }

    /// Marks this section as part of a thread-local storage template.
    #[must_use]
    pub const fn with_tls(mut self) -> Self {
        self.tls = true;
        self
    }
}

/// A contiguous, named region of an image with a load address and bytes.
#[derive(Debug, Clone)]
pub struct Section {
    /// Interned section name.
    pub name: Symbol,
    /// Classified role.
    pub kind: SectionKind,
    /// Virtual address the section is mapped at (`0` if not mapped).
    pub address: u64,
    /// Required alignment in bytes (a power of two, or `0`/`1` for none).
    pub align: u64,
    /// Load-time permissions.
    pub flags: SectionFlags,
    /// File contents. For [`Bss`](SectionKind::Bss) this is empty and [`size`](Self::size)
    /// gives the run-time footprint.
    pub data: Vec<u8>,
    /// Run-time size in bytes (defaults to `data.len()`; larger for `.bss`).
    pub size: u64,
}

impl Section {
    /// The number of bytes this section occupies in the file image (its `data` length).
    #[must_use]
    pub fn file_size(&self) -> u64 {
        u64::try_from(self.data.len()).unwrap_or(0)
    }

    /// The number of bytes this section occupies in memory at run time.
    ///
    /// For [`Bss`](SectionKind::Bss) this exceeds [`file_size`](Self::file_size); the gap is
    /// zero-filled by the loader.
    #[must_use]
    pub const fn vm_size(&self) -> u64 {
        self.size
    }
}

/// A loader-visible grouping of sections, mirroring a Mach-O segment or an ELF program header.
///
/// Segments are an optional overlay on the section list; codecs that do not model segments simply
/// leave the table empty.
#[derive(Debug, Clone)]
pub struct Segment {
    /// Interned segment name (e.g. `__TEXT`).
    pub name: Symbol,
    /// Virtual address the segment is mapped at.
    pub address: u64,
    /// Run-time size of the mapping in bytes.
    pub vm_size: u64,
    /// Load-time permissions for the whole mapping.
    pub flags: SectionFlags,
    /// Sections contained in this segment, in load order.
    pub sections: Vec<SectionId>,
}

/// Loader metadata for an ELF thread-local storage template.
///
/// File offsets are intentionally omitted because writers recompute them when laying out a new
/// image. The virtual base is retained separately from TLS section addresses because ABI padding
/// may place the start of the template before its first section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TlsTemplate {
    /// Virtual address corresponding to TLS template offset zero.
    pub address: u64,
    /// Number of initialized template bytes present in the file image.
    pub file_size: u64,
    /// Total initialized-plus-zero-filled template size in memory.
    pub memory_size: u64,
    /// Required TLS template alignment.
    pub align: u64,
}

/// The kind of program entity a symbol names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SymbolKind {
    /// A function / code entry point.
    Function,
    /// An ELF GNU indirect function whose address is selected by a resolver.
    IndirectFunction,
    /// A data object.
    Object,
    /// An ELF common symbol explicitly carrying the `STT_COMMON` type.
    Common,
    /// An ELF source-file marker (`STT_FILE`).
    File,
    /// A section itself.
    Section,
    /// A thread-local storage object whose value is an offset in the TLS template.
    Tls,
    /// An unspecified or absolute symbol.
    None,
}

/// The linkage visibility of a symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SymbolBinding {
    /// Visible only within the module.
    Local,
    /// Visible to other modules.
    Global,
    /// Global but overridable.
    Weak,
    /// An ELF GNU-unique definition shared process-wide across loaded objects.
    Unique,
}

/// The ELF-style visibility of a symbol.
///
/// Object formats without an equivalent visibility class preserve [`Default`](Self::Default).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SymbolVisibility {
    /// Normal symbol lookup and interposition rules apply.
    #[default]
    Default,
    /// The symbol is processor-specific and unavailable outside the defining component.
    Internal,
    /// The symbol is unavailable to other components.
    Hidden,
    /// References from within the defining component bind to this definition.
    Protected,
}

/// Linkage attributes refining how a symbol participates in loading and resolution.
#[expect(
    clippy::struct_excessive_bools,
    reason = "the neutral model exposes five independent symbol attributes"
)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SymbolFlags {
    /// The symbol is referenced but not defined in this module (an external/undefined symbol).
    pub undefined: bool,
    /// The symbol is imported from another image (e.g. a PE/Mach-O dynamic import).
    pub imported: bool,
    /// The symbol is exported for other images to bind against.
    pub exported: bool,
    /// The symbol is a tentative/common definition whose value carries its required alignment.
    pub common: bool,
    /// A sectionless absolute value originated as a negative integer and its low 64 bits must be
    /// interpreted as signed two's-complement during assembly expression evaluation.
    ///
    /// Object writers serialize the same low 64 bits regardless of this metadata. Object readers
    /// leave it clear because binary symbol tables do not record the source integer's signedness.
    pub signed_absolute: bool,
    /// Exact ELF `st_info` type override when the processor ABI defines a symbol kind that the
    /// neutral [`SymbolKind`] enum cannot express (for example `STT_SPARC_REGISTER`).
    ///
    /// This must be `None` for non-ELF objects. ELF writers validate that the low four-bit value
    /// is meaningful for the selected target before emitting it.
    pub elf_type: Option<u8>,
    /// Processor-specific upper bits of ELF `st_other`.
    ///
    /// The low two visibility bits remain represented by [`SymbolVisibility`], so this value must
    /// have those bits clear. This must be zero for non-ELF objects.
    pub elf_other: u8,
    /// The symbol's object-format visibility class.
    pub visibility: SymbolVisibility,
}

impl SymbolFlags {
    /// No special attributes (a plain, locally-defined symbol).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            undefined: false,
            imported: false,
            exported: false,
            common: false,
            signed_absolute: false,
            elf_type: None,
            elf_other: 0,
            visibility: SymbolVisibility::Default,
        }
    }

    /// Marks a symbol that is referenced but not defined in this object.
    #[must_use]
    pub const fn undefined() -> Self {
        Self {
            undefined: true,
            imported: false,
            exported: false,
            common: false,
            signed_absolute: false,
            elf_type: None,
            elf_other: 0,
            visibility: SymbolVisibility::Default,
        }
    }

    /// Marks a symbol that is defined here and visible to other images.
    #[must_use]
    pub const fn exported() -> Self {
        Self {
            undefined: false,
            imported: false,
            exported: true,
            common: false,
            signed_absolute: false,
            elf_type: None,
            elf_other: 0,
            visibility: SymbolVisibility::Default,
        }
    }

    /// Marks an undefined symbol imported from another image.
    #[must_use]
    pub const fn imported() -> Self {
        Self {
            undefined: true,
            imported: true,
            exported: false,
            common: false,
            signed_absolute: false,
            elf_type: None,
            elf_other: 0,
            visibility: SymbolVisibility::Default,
        }
    }

    /// Marks a tentative/common definition whose size is allocated by the linker.
    #[must_use]
    pub const fn common() -> Self {
        Self {
            undefined: false,
            imported: false,
            exported: false,
            common: true,
            signed_absolute: false,
            elf_type: None,
            elf_other: 0,
            visibility: SymbolVisibility::Default,
        }
    }
}

/// A named address within the image.
#[derive(Debug, Clone)]
pub struct SymbolEntry {
    /// Interned symbol name.
    pub name: Symbol,
    /// Address or offset value.
    ///
    /// For a section-defined symbol this is a virtual address in loadable ELF and Mach-O images,
    /// and a section-relative offset in relocatable objects, PE/COFF images, and WebAssembly. ELF
    /// [`Tls`](SymbolKind::Tls) symbols are the exception: their value is always an offset from the
    /// image's [`TlsTemplate`] base. Symbols without a section retain their format-defined absolute
    /// value.
    pub value: u64,
    /// Size of the entity in bytes (`0` when unknown or not applicable).
    pub size: u64,
    /// Section the symbol is defined in, if any.
    pub section: Option<SectionId>,
    /// Entity kind.
    pub kind: SymbolKind,
    /// Linkage visibility.
    pub binding: SymbolBinding,
    /// Refining linkage attributes.
    pub flags: SymbolFlags,
}

/// A format-neutral relocatable object or linked executable image.
///
/// `ObjectModule` is the binary-end analogue of `HirContext`: the single value an
/// [`OirBridge`](crate::OirBridge) reads into and writes out of. [`Section`]s, [`SymbolEntry`]s,
/// and [`Relocation`]s live in flat arenas addressed by [`SectionId`], [`SymbolId`], and
/// [`RelocationId`], alongside optional loader [`Segment`]s, dynamic [`Import`]/[`Export`]
/// tables, [`DebugInfo`], and lossless [`FormatFacts`]. Use [`ObjectModule::dump`] to produce a
/// deterministic textual snapshot for round-trip verification.
#[derive(Debug)]
pub struct ObjectModule {
    interner: Interner,
    target: TargetSpec,
    format: BinaryFormat,
    kind: ObjectKind,
    entry: Option<u64>,
    tls_template: Option<TlsTemplate>,
    sections: Arena<Section>,
    symbols: Arena<SymbolEntry>,
    relocations: Arena<Relocation>,
    relocation_widths: Vec<Option<u8>>,
    relocation_pc_relative: Vec<Option<bool>>,
    relocation_explicit_addend: Vec<Option<bool>>,
    segments: Vec<Segment>,
    imports: Vec<Import>,
    exports: Vec<Export>,
    debug: DebugInfo,
    format_facts: Option<FormatFacts>,
}

impl ObjectModule {
    /// Creates an empty module for `format` on `target`.
    #[must_use]
    pub fn new(format: BinaryFormat, target: TargetSpec) -> Self {
        Self {
            interner: Interner::new(),
            target,
            format,
            kind: ObjectKind::Executable,
            entry: None,
            tls_template: None,
            sections: Arena::new(),
            symbols: Arena::new(),
            relocations: Arena::new(),
            relocation_widths: Vec::new(),
            relocation_pc_relative: Vec::new(),
            relocation_explicit_addend: Vec::new(),
            segments: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            debug: DebugInfo::new(),
            format_facts: None,
        }
    }

    /// The container format.
    #[must_use]
    pub fn format(&self) -> BinaryFormat {
        self.format
    }

    /// The module's link/load kind.
    #[must_use]
    pub const fn kind(&self) -> ObjectKind {
        self.kind
    }

    /// Sets the module's link/load kind.
    pub fn set_kind(&mut self, kind: ObjectKind) {
        self.kind = kind;
    }

    /// The target description.
    #[must_use]
    pub fn target(&self) -> TargetSpec {
        self.target
    }

    /// The entry-point virtual address, PE relative virtual address, or Wasm function index.
    #[must_use]
    pub fn entry(&self) -> Option<u64> {
        self.entry
    }

    /// Sets the entry point.
    pub fn set_entry(&mut self, entry: u64) {
        self.entry = Some(entry);
    }

    /// The ELF TLS template metadata, when the image defines one.
    #[must_use]
    pub const fn tls_template(&self) -> Option<TlsTemplate> {
        self.tls_template
    }

    /// Records ELF TLS template metadata for lossless object/assembly translation.
    pub fn set_tls_template(&mut self, template: TlsTemplate) {
        self.tls_template = Some(template);
    }

    /// Interns `text`, returning a reusable [`Symbol`].
    ///
    /// # Errors
    ///
    /// Returns an error if the interner is full.
    pub fn intern(&mut self, text: &str) -> Result<Symbol> {
        Ok(self.interner.intern(text)?)
    }

    /// Resolves a [`Symbol`] back to its string.
    ///
    /// # Errors
    ///
    /// Returns an error if `symbol` was not produced by this module.
    pub fn resolve(&self, symbol: Symbol) -> Result<&str> {
        Ok(self.interner.resolve(symbol)?)
    }

    /// The shared interner, mainly for dumping.
    #[must_use]
    pub fn interner(&self) -> &Interner {
        &self.interner
    }

    /// Appends a section and returns its id.
    ///
    /// # Errors
    ///
    /// Returns an error if the section arena is full.
    pub fn add_section(&mut self, section: Section) -> Result<SectionId> {
        Ok(self.sections.alloc(section)?)
    }

    /// Appends a symbol and returns its id.
    ///
    /// # Errors
    ///
    /// Returns an error if the symbol arena is full.
    pub fn add_symbol(&mut self, symbol: SymbolEntry) -> Result<SymbolId> {
        Ok(self.symbols.alloc(symbol)?)
    }

    /// Returns the section for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this module.
    #[must_use]
    pub fn section(&self, id: SectionId) -> &Section {
        self.sections.index(id)
    }

    /// Returns the section for `id`, or `None` when the id is not owned by this module.
    #[must_use]
    pub fn get_section(&self, id: SectionId) -> Option<&Section> {
        self.sections.get(id)
    }

    /// Returns mutable access to the section for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this module.
    #[must_use]
    pub fn section_mut(&mut self, id: SectionId) -> &mut Section {
        self.sections.index_mut(id)
    }

    /// Returns the symbol for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this module.
    #[must_use]
    pub fn symbol(&self, id: SymbolId) -> &SymbolEntry {
        self.symbols.index(id)
    }

    /// Returns the symbol for `id`, or `None` when the id is not owned by this module.
    #[must_use]
    pub fn get_symbol(&self, id: SymbolId) -> Option<&SymbolEntry> {
        self.symbols.get(id)
    }

    /// Iterates over `(SectionId, &Section)` pairs in allocation order.
    pub fn sections(&self) -> impl Iterator<Item = (SectionId, &Section)> {
        self.sections.iter()
    }

    /// Iterates over `(SymbolId, &SymbolEntry)` pairs in allocation order.
    pub fn symbols(&self) -> impl Iterator<Item = (SymbolId, &SymbolEntry)> {
        self.symbols.iter()
    }

    /// The number of sections.
    #[must_use]
    pub fn section_count(&self) -> usize {
        self.sections.len()
    }

    /// The number of symbols.
    #[must_use]
    pub fn symbol_count(&self) -> usize {
        self.symbols.len()
    }

    /// Appends a relocation and returns its id.
    ///
    /// # Errors
    ///
    /// Returns an error if the relocation arena is full.
    pub fn add_relocation(&mut self, relocation: Relocation) -> Result<RelocationId> {
        let width = relocation.kind.field_width();
        self.add_relocation_inner(relocation, width, None)
    }

    /// Appends a relocation while preserving its encoded field width.
    ///
    /// Format-specific relocation kinds do not carry a neutral width in [`crate::RelocKind`]. Readers
    /// should use this method when the source format records that width separately so raising the
    /// object to assembly does not have to guess.
    ///
    /// # Errors
    ///
    /// Returns an error if `width` is zero, conflicts with a neutral relocation kind, or the
    /// relocation arena is full.
    pub fn add_relocation_with_width(
        &mut self,
        relocation: Relocation,
        width: u8,
    ) -> Result<RelocationId> {
        if width == 0 {
            return Err(crate::Error::ValueOutOfRange("relocation width"));
        }
        if relocation
            .kind
            .field_width()
            .is_some_and(|expected| expected != width)
        {
            return Err(crate::Error::Malformed(
                "relocation width does not match kind",
            ));
        }
        self.add_relocation_inner(relocation, Some(width), None)
    }

    /// Appends a format-specific relocation while preserving its encoded field metadata.
    ///
    /// Neutral relocation kinds carry their arithmetic in [`crate::RelocKind`] itself. A
    /// [`crate::RelocKind::Other`] value only carries the source format's raw type number, so
    /// readers use this method when the format records PC-relative arithmetic separately.
    ///
    /// # Errors
    ///
    /// Returns an error if `relocation` is not format-specific, `width` is zero, or the
    /// relocation arena is full.
    pub fn add_format_relocation(
        &mut self,
        relocation: Relocation,
        width: u8,
        pc_relative: bool,
    ) -> Result<RelocationId> {
        if !matches!(relocation.kind, crate::RelocKind::Other(_)) {
            return Err(crate::Error::Malformed(
                "format relocation metadata requires an Other kind",
            ));
        }
        if width == 0 {
            return Err(crate::Error::ValueOutOfRange("relocation width"));
        }
        self.add_relocation_inner(relocation, Some(width), Some(pc_relative))
    }

    fn add_relocation_inner(
        &mut self,
        relocation: Relocation,
        width: Option<u8>,
        pc_relative: Option<bool>,
    ) -> Result<RelocationId> {
        let section = self
            .sections
            .get(relocation.section)
            .ok_or(crate::Error::Malformed(
                "relocation references missing section",
            ))?;
        if self.symbols.get(relocation.symbol).is_none() {
            return Err(crate::Error::Malformed(
                "relocation references missing symbol",
            ));
        }
        if let Some(width) = width {
            let end = relocation
                .offset
                .checked_add(u64::from(width))
                .ok_or(crate::Error::ValueOutOfRange("relocation field end"))?;
            if end > section.vm_size() {
                return Err(crate::Error::Malformed(
                    "relocation field exceeds section extent",
                ));
            }
        }
        let id = self.relocations.alloc(relocation)?;
        self.relocation_widths.push(width);
        self.relocation_pc_relative.push(pc_relative);
        self.relocation_explicit_addend.push(None);
        Ok(id)
    }

    /// Iterates over `(RelocationId, &Relocation)` pairs in allocation order.
    pub fn relocations(&self) -> impl Iterator<Item = (RelocationId, &Relocation)> {
        self.relocations.iter()
    }

    /// Returns the encoded field width for `relocation`, when it is known.
    #[must_use]
    pub fn relocation_width(&self, relocation: RelocationId) -> Option<u8> {
        self.relocation_widths
            .get(relocation.index())
            .copied()
            .flatten()
    }

    /// Returns the separately encoded PC-relative bit for a format-specific relocation.
    #[must_use]
    pub fn relocation_pc_relative(&self, relocation: RelocationId) -> Option<bool> {
        self.relocation_pc_relative
            .get(relocation.index())
            .copied()
            .flatten()
    }

    /// Records whether the source relocation stored its addend explicitly in the relocation
    /// record (`true`) or implicitly in the relocated field (`false`).
    ///
    /// For `false`, the implicit value belongs in the target section bytes and the neutral
    /// [`Relocation::addend`] must be zero. Object writers reject an inconsistent nonzero addend
    /// rather than silently discarding it.
    ///
    /// # Errors
    ///
    /// Returns an error if `relocation` does not belong to this module.
    pub fn set_relocation_explicit_addend(
        &mut self,
        relocation: RelocationId,
        value: bool,
    ) -> Result<()> {
        let record = self
            .relocations
            .get(relocation)
            .ok_or(crate::Error::Malformed(
                "relocation metadata references missing relocation",
            ))?;
        if !value && record.addend != 0 {
            return Err(crate::Error::Malformed(
                "implicit relocation has a nonzero neutral addend",
            ));
        }
        let slot = self
            .relocation_explicit_addend
            .get_mut(relocation.index())
            .ok_or(crate::Error::Malformed(
                "relocation metadata references missing relocation",
            ))?;
        *slot = Some(value);
        Ok(())
    }

    /// Returns whether the source relocation stored an explicit addend, when that fact was
    /// recorded.
    #[must_use]
    pub fn relocation_explicit_addend(&self, relocation: RelocationId) -> Option<bool> {
        self.relocation_explicit_addend
            .get(relocation.index())
            .copied()
            .flatten()
    }

    /// The number of relocations.
    #[must_use]
    pub fn relocation_count(&self) -> usize {
        self.relocations.len()
    }

    /// Appends a segment grouping.
    pub fn add_segment(&mut self, segment: Segment) {
        self.segments.push(segment);
    }

    /// The segment groupings, in declaration order.
    #[must_use]
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Records a dynamic import.
    pub fn add_import(&mut self, import: Import) {
        self.imports.push(import);
    }

    /// The dynamic imports, in declaration order.
    #[must_use]
    pub fn imports(&self) -> &[Import] {
        &self.imports
    }

    /// Records a dynamic export.
    pub fn add_export(&mut self, export: Export) {
        self.exports.push(export);
    }

    /// The dynamic exports, in declaration order.
    #[must_use]
    pub fn exports(&self) -> &[Export] {
        &self.exports
    }

    /// Shared access to the module's debug information.
    #[must_use]
    pub fn debug(&self) -> &DebugInfo {
        &self.debug
    }

    /// Mutable access to the module's debug information.
    pub fn debug_mut(&mut self) -> &mut DebugInfo {
        &mut self.debug
    }

    /// Format-private facts attached to this module, if any.
    #[must_use]
    pub const fn format_facts(&self) -> Option<&FormatFacts> {
        self.format_facts.as_ref()
    }

    /// Replaces the module's format-private facts.
    pub fn set_format_facts(&mut self, facts: FormatFacts) {
        self.format_facts = Some(facts);
    }

    /// WebAssembly-specific facts, if this module carries them.
    #[must_use]
    pub fn wasm(&self) -> Option<&WasmFacts> {
        match &self.format_facts {
            Some(FormatFacts::Wasm(facts)) => Some(facts),
            Some(FormatFacts::Elf(_)) | None => None,
        }
    }

    /// ELF-specific facts, if this module carries them.
    #[must_use]
    pub fn elf(&self) -> Option<&ElfFacts> {
        match &self.format_facts {
            Some(FormatFacts::Elf(facts)) => Some(facts),
            Some(FormatFacts::Wasm(_)) | None => None,
        }
    }

    /// Mutable WebAssembly-specific facts, creating an empty table when needed and replacing
    /// format facts that belong to a different container.
    pub fn wasm_mut(&mut self) -> &mut WasmFacts {
        self.format_facts
            .get_or_insert_with(|| FormatFacts::Wasm(WasmFacts::new()))
            .wasm_mut_or_replace()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ElfFacts, ElfSectionTypeFact, FormatFacts, ObjectKind, ObjectModule, Section, SectionFlags,
        SectionKind, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind, TlsTemplate, WasmFacts,
        WasmSection,
    };
    use crate::alloc_prelude::*;
    use crate::target::{BinaryFormat, TargetSpec};
    use crate::{RelocKind, Relocation};

    fn text_section(name: stratum_arena::Symbol, bytes: Vec<u8>) -> Section {
        let size = u64::try_from(bytes.len()).unwrap_or(0);
        Section {
            name,
            kind: SectionKind::Text,
            address: 0x1000,
            align: 16,
            flags: SectionFlags::code(),
            data: bytes,
            size,
        }
    }

    #[test]
    fn builds_sections_and_symbols() {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        module.set_entry(0x1000);
        let tls_template = TlsTemplate {
            address: 0x3000,
            file_size: 4,
            memory_size: 8,
            align: 8,
        };
        module.set_tls_template(tls_template);
        let name = module.intern(".text").unwrap();
        let sec = module
            .add_section(text_section(name, vec![0x90, 0x90]))
            .unwrap();
        assert_eq!(module.section(sec).file_size(), 2);
        assert_eq!(module.section(sec).vm_size(), 2);
        let sym_name = module.intern("_start").unwrap();
        let sym = module
            .add_symbol(SymbolEntry {
                name: sym_name,
                value: 0x1000,
                size: 2,
                section: Some(sec),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::exported(),
            })
            .unwrap();

        assert_eq!(module.format(), BinaryFormat::Elf);
        assert_eq!(module.entry(), Some(0x1000));
        assert_eq!(module.tls_template(), Some(tls_template));
        assert_eq!(module.section_count(), 1);
        assert_eq!(module.symbol_count(), 1);
        assert_eq!(module.relocation_count(), 0);
        assert_eq!(module.section(sec).data, vec![0x90, 0x90]);
        module.section_mut(sec).align = 32;
        assert_eq!(module.section(sec).align, 32);
        assert_eq!(module.get_section(sec).unwrap().align, 32);
        assert!(module.get_section(super::SectionId::from_raw(99)).is_none());
        assert_eq!(module.symbol(sym).kind, SymbolKind::Function);
        assert_eq!(module.get_symbol(sym).unwrap().kind, SymbolKind::Function);
        assert!(module.get_symbol(super::SymbolId::from_raw(99)).is_none());
        assert_eq!(module.resolve(module.section(sec).name).unwrap(), ".text");
    }

    #[test]
    fn interner_accessor_resolves_symbols() {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        assert_eq!(module.kind(), ObjectKind::Executable);
        module.set_kind(ObjectKind::Relocatable);
        assert_eq!(module.kind(), ObjectKind::Relocatable);
        let name = module.intern(".rodata").unwrap();
        assert_eq!(module.interner().resolve(name).unwrap(), ".rodata");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one fixture covers neutral and format-specific relocation metadata invariants"
    )]
    fn relocation_width_metadata_is_derived_or_preserved_explicitly() {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let section_name = module.intern(".data").unwrap();
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Data,
                address: 0,
                align: 8,
                flags: SectionFlags::data(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let symbol_name = module.intern("symbol").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let known = module
            .add_relocation(Relocation {
                section,
                offset: 0,
                symbol,
                kind: RelocKind::Absolute64,
                addend: 0,
            })
            .unwrap();
        assert_eq!(module.relocation_width(known), Some(8));
        assert_eq!(module.relocation_explicit_addend(known), None);
        module.set_relocation_explicit_addend(known, true).unwrap();
        assert_eq!(module.relocation_explicit_addend(known), Some(true));

        let unknown = module
            .add_relocation(Relocation {
                section,
                offset: 0,
                symbol,
                kind: RelocKind::Other(12),
                addend: 0,
            })
            .unwrap();
        assert_eq!(module.relocation_width(unknown), None);

        let explicit = module
            .add_relocation_with_width(
                Relocation {
                    section,
                    offset: 0,
                    symbol,
                    kind: RelocKind::Other(12),
                    addend: 0,
                },
                2,
            )
            .unwrap();
        assert_eq!(module.relocation_width(explicit), Some(2));
        assert_eq!(module.relocation_pc_relative(explicit), None);
        let format_specific = module
            .add_format_relocation(
                Relocation {
                    section,
                    offset: 0,
                    symbol,
                    kind: RelocKind::Other(7),
                    addend: 0,
                },
                1,
                true,
            )
            .unwrap();
        assert_eq!(module.relocation_width(format_specific), Some(1));
        assert_eq!(module.relocation_pc_relative(format_specific), Some(true));
        module
            .set_relocation_explicit_addend(format_specific, false)
            .unwrap();
        assert_eq!(
            module.relocation_explicit_addend(format_specific),
            Some(false)
        );
        let nonzero = module
            .add_relocation(Relocation {
                section,
                offset: 0,
                symbol,
                kind: RelocKind::Absolute32,
                addend: 1,
            })
            .unwrap();
        assert!(
            module
                .set_relocation_explicit_addend(nonzero, false)
                .is_err()
        );
        let dump = module.dump();
        assert!(dump.contains("kind=abs64 width=8 explicit_addend=true addend=0"));
        assert!(dump.contains("kind=other(0xc) width=unknown"));
        assert!(dump.contains("kind=other(0xc) width=2"));
        assert!(dump.contains("kind=other(0x7) width=1 pcrel=true explicit_addend=false addend=0"));
        assert!(
            module
                .set_relocation_explicit_addend(super::RelocationId::from_raw(99), true)
                .is_err()
        );
        assert_eq!(
            module.relocation_explicit_addend(super::RelocationId::from_raw(99)),
            None
        );
        assert!(
            module
                .add_relocation_with_width(
                    Relocation {
                        section: super::SectionId::from_raw(0),
                        offset: 0,
                        symbol: super::SymbolId::from_raw(0),
                        kind: RelocKind::Absolute32,
                        addend: 0,
                    },
                    8,
                )
                .is_err()
        );
        assert!(
            module
                .add_format_relocation(
                    Relocation {
                        section: super::SectionId::from_raw(0),
                        offset: 0,
                        symbol: super::SymbolId::from_raw(0),
                        kind: RelocKind::Absolute32,
                        addend: 0,
                    },
                    4,
                    true,
                )
                .is_err()
        );
        assert!(
            module
                .add_format_relocation(
                    Relocation {
                        section: super::SectionId::from_raw(0),
                        offset: 0,
                        symbol: super::SymbolId::from_raw(0),
                        kind: RelocKind::Other(1),
                        addend: 0,
                    },
                    0,
                    false,
                )
                .is_err()
        );
        assert!(
            module
                .add_relocation_with_width(
                    Relocation {
                        section: super::SectionId::from_raw(0),
                        offset: 0,
                        symbol: super::SymbolId::from_raw(0),
                        kind: RelocKind::Other(1),
                        addend: 0,
                    },
                    0,
                )
                .is_err()
        );
        for relocation in [
            Relocation {
                section: super::SectionId::from_raw(99),
                offset: 0,
                symbol,
                kind: RelocKind::Absolute32,
                addend: 0,
            },
            Relocation {
                section,
                offset: 0,
                symbol: super::SymbolId::from_raw(99),
                kind: RelocKind::Absolute32,
                addend: 0,
            },
            Relocation {
                section,
                offset: 5,
                symbol,
                kind: RelocKind::Absolute32,
                addend: 0,
            },
            Relocation {
                section,
                offset: u64::MAX,
                symbol,
                kind: RelocKind::Absolute32,
                addend: 0,
            },
        ] {
            assert!(module.add_relocation(relocation).is_err());
        }

        let bss_name = module.intern(".bss").unwrap();
        let bss = module
            .add_section(Section {
                name: bss_name,
                kind: SectionKind::Bss,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 8,
            })
            .unwrap();
        let bss_relocation = module
            .add_relocation(Relocation {
                section: bss,
                offset: 0,
                symbol,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        assert_eq!(module.relocation_width(bss_relocation), Some(4));
        assert!(
            module
                .add_relocation(Relocation {
                    section: bss,
                    offset: 5,
                    symbol,
                    kind: RelocKind::Absolute32,
                    addend: 0,
                })
                .is_err()
        );
    }

    #[test]
    fn flag_presets() {
        assert_eq!(
            SectionFlags::none(),
            SectionFlags {
                read: false,
                write: false,
                execute: false,
                tls: false,
            }
        );
        assert!(SectionFlags::code().execute);
        assert!(!SectionFlags::code().write);
        assert!(SectionFlags::data().write);
        assert!(!SectionFlags::read_only().write);
        assert!(SectionFlags::read_only().with_tls().tls);
        assert_eq!(SymbolFlags::none(), SymbolFlags::default());
        assert!(SymbolFlags::exported().exported);
        assert!(SymbolFlags::undefined().undefined);
        assert!(!SymbolFlags::undefined().imported);
        assert!(SymbolFlags::imported().undefined);
        assert!(SymbolFlags::imported().imported);
        assert!(!SymbolFlags::imported().exported);
        assert!(SymbolFlags::common().common);
        assert!(!SymbolFlags::common().undefined);
    }

    #[test]
    fn format_facts_and_wasm_accessors_round_trip() {
        let mut module = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
        assert!(module.format_facts().is_none());
        assert!(module.wasm().is_none());

        let name = module.intern("wasm.custom.name").unwrap();
        module.set_format_facts(FormatFacts::Wasm(WasmFacts {
            sections: vec![WasmSection {
                id: 0,
                name,
                payload: vec![1, 2, 3],
            }],
            entry: Some(1),
        }));
        assert!(matches!(module.format_facts(), Some(FormatFacts::Wasm(_))));
        assert_eq!(module.wasm().and_then(|facts| facts.entry), Some(1));

        module.wasm_mut().entry = Some(2);
        assert_eq!(module.wasm().and_then(|facts| facts.entry), Some(2));

        let mut empty = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
        empty.wasm_mut().entry = Some(3);
        assert_eq!(empty.wasm().and_then(|facts| facts.entry), Some(3));
    }

    #[test]
    fn elf_format_facts_retain_explicit_section_types() {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = module.intern(".note.gnu.property").unwrap();
        let section = module
            .add_section(Section {
                name,
                kind: SectionKind::ReadOnlyData,
                address: 0,
                align: 8,
                flags: SectionFlags::read_only(),
                data: vec![0; 16],
                size: 16,
            })
            .unwrap();
        module.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section,
                section_type: 7,
            }],
            ..ElfFacts::default()
        }));

        let facts = module.elf().unwrap();
        let section_type = facts.section_types.first().unwrap();
        assert_eq!(section_type.section, section);
        assert_eq!(section_type.section_type, 7);
        assert!(module.wasm().is_none());
        assert_eq!(ElfFacts::new(), ElfFacts::default());

        module.wasm_mut().entry = Some(4);
        assert!(module.elf().is_none());
        assert_eq!(module.wasm().and_then(|facts| facts.entry), Some(4));
    }
}

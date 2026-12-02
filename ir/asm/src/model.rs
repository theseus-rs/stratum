//! The neutral assembly model: target facts, sections, symbols, items, and fixups.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::expr::Expr;
use crate::target::AsmTarget;
use core::ops::{Index, IndexMut};
use stratum_arena::{Arena, Id, Interner, Symbol};
use stratum_diagnostics::Span;
use stratum_oir::{
    DebugInfo, ObjectKind, RelocKind, SectionFlags, SectionKind, SymbolBinding, SymbolFlags,
    SymbolKind, TargetSpec, TlsTemplate,
};

/// Identifies an [`AsmSection`] within an [`AsmModule`].
pub type AsmSectionId = Id<AsmSection>;

/// Identifies an [`AsmItem`] within an [`AsmModule`].
pub type AsmItemId = Id<AsmItem>;

/// Identifies an [`AsmSymbol`] within an [`AsmModule`].
pub type AsmSymbolId = Id<AsmSymbol>;

/// Identifies a [`Fixup`] within an [`AsmModule`].
pub type FixupId = Id<Fixup>;

/// Address assignment policy for an assembly section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressPolicy {
    /// The section address is selected by the object writer or linker.
    Relocatable,
    /// The section requests a fixed load address.
    Fixed(u64),
}

/// ELF section-header type requested by a GAS `.section` directive.
///
/// The neutral [`SectionKind`] remains the portable classification used by the rest of Stratum;
/// this enum preserves ELF spellings whose link-time semantics cannot be reconstructed from that
/// classification alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ElfSectionType {
    /// Ordinary file-backed bytes (`SHT_PROGBITS`).
    ProgBits,
    /// Virtual zero-filled storage (`SHT_NOBITS`).
    NoBits,
    /// ELF note records (`SHT_NOTE`).
    Note,
    /// System V symbol hash table (`SHT_HASH`).
    Hash,
    /// Dynamic-linker entries (`SHT_DYNAMIC`).
    Dynamic,
    /// String table retained as an ordinary projected section (`SHT_STRTAB`).
    StrTab,
    /// Dynamic symbol table retained as an opaque projected section (`SHT_DYNSYM`).
    DynSym,
    /// GNU symbol hash table (`SHT_GNU_HASH`).
    GnuHash,
    /// Constructor pointer array (`SHT_INIT_ARRAY`).
    InitArray,
    /// Destructor pointer array (`SHT_FINI_ARRAY`).
    FiniArray,
    /// Pre-constructor pointer array (`SHT_PREINIT_ARRAY`).
    PreInitArray,
    /// LLVM address-significance table (`SHT_LLVM_ADDRSIG`).
    LlvmAddrsig,
    /// x86-64 unwind payload (`SHT_X86_64_UNWIND`).
    X8664Unwind,
    /// Generic GNU attributes (`SHT_GNU_ATTRIBUTES`).
    GnuAttributes,
    /// Target processor attributes (`SHT_*_ATTRIBUTES`, raw `0x7000_0003`).
    ProcessorAttributes,
    /// MIPS register-usage information (`SHT_MIPS_REGINFO`).
    MipsRegInfo,
    /// MIPS ABI flags (`SHT_MIPS_ABIFLAGS`).
    MipsAbiFlags,
    /// MIPS options records (`SHT_MIPS_OPTIONS`).
    MipsOptions,
    /// MIPS DWARF/debug payload (`SHT_MIPS_DWARF`).
    MipsDwarf,
    /// IA-64 unwind table entries (`SHT_IA_64_UNWIND`).
    Ia64Unwind,
    /// Arm exception index table entries (`SHT_ARM_EXIDX`).
    ArmExidx,
    /// PA-RISC unwind table entries (`SHT_PARISC_UNWIND`).
    PaRiscUnwind,
}

/// One ELF COMDAT/section-group membership declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ElfSectionGroup {
    /// Signature symbol naming the group.
    pub signature: Symbol,
    /// Whether duplicate groups are discarded by the linker (`GRP_COMDAT`).
    pub comdat: bool,
}

/// ELF-only section attributes preserved by the assembly IR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "these independent bits mirror ELF sh_flags values accepted by GAS"
)]
pub struct ElfSectionAttributes {
    /// Explicit section-header type, when one was written.
    pub section_type: Option<ElfSectionType>,
    /// Merge duplicate fixed-size entries (`SHF_MERGE`).
    pub merge: bool,
    /// Entries are NUL-terminated strings (`SHF_STRINGS`).
    pub strings: bool,
    /// Link-order this section after another section (`SHF_LINK_ORDER`).
    pub link_order: Option<Symbol>,
    /// Section referenced by the ELF section header's `sh_info` field.
    pub info_link: Option<Symbol>,
    /// Section referenced by the ELF section header's ordinary `sh_link` field.
    pub link: Option<Symbol>,
    /// Exact scalar ELF section-header `sh_info` value.
    pub info: u32,
    /// Exclude the section from linked outputs (`SHF_EXCLUDE`).
    pub exclude: bool,
    /// Retain the section during garbage collection (`SHF_GNU_RETAIN`).
    pub retain: bool,
    /// Mark an x86-64 large code-model section (`SHF_X86_64_LARGE`).
    pub large: bool,
    /// Raw processor-specific `sh_flags` bits whose meaning depends on the target.
    ///
    /// Keeping these bits target-neutral avoids conflating overlapping values such as
    /// `SHF_ARM_PURECODE`, `SHF_MIPS_MERGE`, and `SHF_X86_64_LARGE`.
    pub processor_flags: u64,
    /// Fixed entry size used by merge/string/array sections.
    pub entsize: u64,
    /// Optional ELF section-group membership.
    pub group: Option<ElfSectionGroup>,
}

/// A section of ordered assembly items.
#[derive(Debug, Clone)]
pub struct AsmSection {
    /// Interned section name.
    pub name: Symbol,
    /// Classified section role.
    pub kind: SectionKind,
    /// Required alignment in bytes.
    pub align: u64,
    /// Load-time permissions requested by the section.
    pub flags: SectionFlags,
    /// ELF-specific attributes retained for GAS-compatible object emission.
    pub elf: ElfSectionAttributes,
    /// Address assignment policy.
    pub address: AddressPolicy,
    /// Ordered item ids in this section.
    pub items: Vec<AsmItemId>,
}

/// A loader-visible segment overlay retained while translating linked object images.
#[derive(Debug, Clone)]
pub struct AsmSegment {
    /// Interned format-specific segment name (for example, `PT_LOAD`).
    pub name: Symbol,
    /// Virtual address of the segment.
    pub address: u64,
    /// Run-time size of the segment in bytes.
    pub vm_size: u64,
    /// Loader permissions and target-neutral flags.
    pub flags: SectionFlags,
    /// Assembly sections covered by the segment, in load order.
    pub sections: Vec<AsmSectionId>,
}

impl AsmSection {
    /// Creates an empty section.
    #[must_use]
    pub fn new(name: Symbol, kind: SectionKind, align: u64, flags: SectionFlags) -> Self {
        Self {
            name,
            kind,
            align,
            flags,
            elf: ElfSectionAttributes::default(),
            address: AddressPolicy::Relocatable,
            items: Vec::new(),
        }
    }
}

/// A named assembly symbol.
#[derive(Debug, Clone)]
pub struct AsmSymbol {
    /// Interned symbol name.
    pub name: Symbol,
    /// Defining section, if any.
    pub section: Option<AsmSectionId>,
    /// Byte offset within the section, or an absolute value when no section is set.
    pub offset: u64,
    /// Size of the entity in bytes.
    pub size: u64,
    /// Entity kind.
    pub kind: SymbolKind,
    /// Linkage visibility.
    pub binding: SymbolBinding,
    /// Refining linkage attributes.
    pub flags: SymbolFlags,
}

impl AsmSymbol {
    /// Returns the numeric value of a defined absolute symbol for expression evaluation.
    ///
    /// GAS records negative absolute values in an unsigned ELF symbol field using their low 64
    /// bits. [`SymbolFlags::signed_absolute`] distinguishes those values from ordinary unsigned
    /// constants whose high bit is set.
    #[must_use]
    pub fn absolute_value(&self) -> Option<i128> {
        if self.section.is_some() || self.flags.undefined || self.flags.common {
            return None;
        }
        let value = i128::from(self.offset);
        if self.flags.signed_absolute {
            Some(value - (1_i128 << 64))
        } else {
            Some(value)
        }
    }
}

/// One ordered item inside an assembly section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsmItem {
    /// Label definition by symbol id.
    Label(AsmSymbolId),
    /// Target instruction.
    Instruction(Instruction),
    /// Data directive.
    Data(Data),
    /// Alignment directive.
    Align(Align),
    /// Target-neutral directive.
    Directive(Directive),
    /// File/line marker for debug provenance.
    FileLine(FileLine),
    /// Bytes that could not be decoded into a supported instruction.
    OpaqueBytes(Vec<u8>),
}

/// A target instruction in canonical Stratum assembly form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    /// Opcode id from generated per-ISA tables.
    pub opcode: u32,
    /// Interned canonical mnemonic.
    pub mnemonic: Symbol,
    /// Feature predicates required by this instruction form.
    pub features: Vec<Symbol>,
    /// Ordered operands.
    pub operands: Vec<Operand>,
    /// Optional original or selected encoding.
    pub encoding: Option<InstructionEncoding>,
}

impl Instruction {
    /// Creates an instruction without operands or encoding.
    #[must_use]
    pub fn new(opcode: u32, mnemonic: Symbol) -> Self {
        Self {
            opcode,
            mnemonic,
            features: Vec::new(),
            operands: Vec::new(),
            encoding: None,
        }
    }
}

/// Recorded instruction encoding bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstructionEncoding {
    /// Encoded bytes.
    pub bytes: Vec<u8>,
    /// Whether the byte sequence is the canonical encoding selected by Stratum.
    pub canonical: bool,
}

/// A structured assembly operand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operand {
    /// Register operand.
    Register(Register),
    /// Immediate expression.
    Immediate(Expr),
    /// Non-immediate expression operand.
    Expression(Expr),
    /// Memory addressing operand.
    Memory(MemoryOperand),
    /// Vector lane selector.
    VectorLane(u8),
    /// Predicate operand.
    Predicate(Symbol),
    /// Mask operand.
    Mask(Symbol),
    /// Condition-code operand.
    ConditionCode(Symbol),
    /// Target-specific structured operand.
    TargetSpecific {
        /// Operand kind name from generated target data.
        kind: Symbol,
        /// Nested operand fields.
        fields: Vec<Self>,
    },
    /// Opaque operand preserved for lossless inspection.
    Opaque(Symbol),
}

/// A register operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Register {
    /// Canonical register name.
    pub name: Symbol,
    /// Optional register class name.
    pub class: Option<Symbol>,
    /// Optional architectural register number.
    pub index: Option<u16>,
}

/// A target-neutral memory operand shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryOperand {
    /// Base register.
    pub base: Option<Register>,
    /// Index register.
    pub index: Option<Register>,
    /// Scale applied to the index register.
    pub scale: u8,
    /// Displacement expression.
    pub displacement: Option<Expr>,
}

impl MemoryOperand {
    /// Creates an empty memory operand with scale 1.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            base: None,
            index: None,
            scale: 1,
            displacement: None,
        }
    }
}

impl Default for MemoryOperand {
    fn default() -> Self {
        Self::new()
    }
}

/// Data emitted into a section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Data {
    /// Ordered data values.
    pub values: Vec<DataValue>,
}

impl Data {
    /// Creates a single byte-vector data item.
    #[must_use]
    pub fn bytes(bytes: Vec<u8>) -> Self {
        Self {
            values: vec![DataValue::Bytes(bytes)],
        }
    }
}

/// One data directive value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataValue {
    /// Raw bytes.
    Bytes(Vec<u8>),
    /// Fixed-width integer expression.
    Integer {
        /// Value expression.
        value: Expr,
        /// Width in bytes.
        width: u8,
    },
    /// Zero-fill byte count.
    ZeroFill(u64),
}

/// Alignment directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Align {
    /// Requested alignment in bytes.
    pub bytes: u64,
    /// Fill byte, when specified.
    pub fill: Option<u8>,
}

/// A target-neutral directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    /// Directive name.
    pub name: Symbol,
    /// Directive arguments as expressions.
    pub args: Vec<Expr>,
}

/// File/line marker for debug provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileLine {
    /// Source file id in the diagnostics source map.
    pub file: u32,
    /// One-based line number.
    pub line: u32,
    /// One-based column number, or zero if unknown.
    pub column: u32,
}

/// A request to patch instruction or data bytes after symbol layout is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixup {
    /// Section whose bytes are patched.
    pub section: AsmSectionId,
    /// Item that owns the bytes.
    pub item: AsmItemId,
    /// Byte offset within the item.
    pub offset: u64,
    /// Width of the patched field in bytes.
    pub width: u8,
    /// Target expression.
    pub target: Expr,
    /// Neutral relocation kind when one is known.
    pub kind: RelocKind,
    /// Constant addend.
    pub addend: i64,
}

/// A target-aware, object-format-neutral assembly module.
///
/// `AsmModule` owns arena-allocated [`AsmSection`]s, [`AsmItem`]s, [`AsmSymbol`]s, and [`Fixup`]s
/// along with a string [`Interner`], parallel item [`Span`]s, optional loader [`AsmSegment`]
/// overlays, ELF side-table identities, and [`DebugInfo`].
///
/// Modules are translated to and from [`stratum_oir::ObjectModule`] via [`AsmBridge`](crate::AsmBridge)
/// (typically [`ObjectLowering`](crate::ObjectLowering) paired with a [`TargetBackend`](crate::TargetBackend)),
/// and can be serialized and reparsed deterministically with [`AsmModule::dump`] and
/// [`parse_dump`](crate::parse_dump).
#[derive(Debug)]
pub struct AsmModule {
    interner: Interner,
    target: AsmTarget,
    object_kind: ObjectKind,
    entry: Option<u64>,
    tls_template: Option<TlsTemplate>,
    elf_header_flags: u32,
    elf_header_flags_explicit: bool,
    sections: Arena<AsmSection>,
    elf_link_order_sections: Vec<Option<AsmSectionId>>,
    elf_info_link_sections: Vec<Option<AsmSectionId>>,
    elf_link_sections: Vec<Option<AsmSectionId>>,
    elf_group_signature_symbols: Vec<Option<AsmSymbolId>>,
    elf_group_signature_owned: Vec<bool>,
    segments: Vec<AsmSegment>,
    items: Arena<AsmItem>,
    symbols: Arena<AsmSymbol>,
    fixups: Arena<Fixup>,
    fixup_symbols: Vec<Option<AsmSymbolId>>,
    fixup_pc_relative: Vec<Option<bool>>,
    fixup_explicit_addend: Vec<Option<bool>>,
    spans: Vec<Span>,
    debug: DebugInfo,
}

#[derive(Clone, Copy, Debug)]
enum ElfSectionIdentityKind {
    LinkOrder,
    InfoLink,
    Link,
}

impl AsmModule {
    /// Creates an empty module for `target`.
    #[must_use]
    pub fn new(target: AsmTarget) -> Self {
        Self {
            interner: Interner::new(),
            target,
            object_kind: ObjectKind::Relocatable,
            entry: None,
            tls_template: None,
            elf_header_flags: 0,
            elf_header_flags_explicit: false,
            sections: Arena::new(),
            elf_link_order_sections: Vec::new(),
            elf_info_link_sections: Vec::new(),
            elf_link_sections: Vec::new(),
            elf_group_signature_symbols: Vec::new(),
            elf_group_signature_owned: Vec::new(),
            segments: Vec::new(),
            items: Arena::new(),
            symbols: Arena::new(),
            fixups: Arena::new(),
            fixup_symbols: Vec::new(),
            fixup_pc_relative: Vec::new(),
            fixup_explicit_addend: Vec::new(),
            spans: Vec::new(),
            debug: DebugInfo::new(),
        }
    }

    /// Creates an empty module from existing OIR target facts.
    #[must_use]
    pub fn from_target_spec(spec: TargetSpec) -> Self {
        Self::new(AsmTarget::from_spec(spec))
    }

    /// Assembly target facts.
    #[must_use]
    pub const fn target(&self) -> &AsmTarget {
        &self.target
    }

    /// Mutable assembly target facts.
    pub fn target_mut(&mut self) -> &mut AsmTarget {
        &mut self.target
    }

    /// The kind of object image this assembly module represents.
    #[must_use]
    pub const fn object_kind(&self) -> ObjectKind {
        self.object_kind
    }

    /// Sets the kind of object image this assembly module represents.
    pub fn set_object_kind(&mut self, kind: ObjectKind) {
        self.object_kind = kind;
    }

    /// The entry point inherited from or intended for an object image.
    #[must_use]
    pub const fn entry(&self) -> Option<u64> {
        self.entry
    }

    /// Sets the entry point.
    pub fn set_entry(&mut self, entry: u64) {
        self.entry = Some(entry);
    }

    /// The ELF TLS template metadata inherited from or intended for an object image.
    #[must_use]
    pub const fn tls_template(&self) -> Option<TlsTemplate> {
        self.tls_template
    }

    /// Records ELF TLS template metadata.
    pub fn set_tls_template(&mut self, template: TlsTemplate) {
        self.tls_template = Some(template);
    }

    /// Exact processor-specific ELF file-header flags intended for object emission.
    #[must_use]
    pub const fn elf_header_flags(&self) -> u32 {
        self.elf_header_flags
    }

    /// Whether the ELF header flags were explicitly supplied rather than left for target-default
    /// projection during object lowering.
    #[must_use]
    pub const fn has_explicit_elf_header_flags(&self) -> bool {
        self.elf_header_flags_explicit
    }

    /// Records exact processor-specific ELF file-header flags.
    pub fn set_elf_header_flags(&mut self, flags: u32) {
        self.elf_header_flags = flags;
        self.elf_header_flags_explicit = true;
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
    pub fn add_section(&mut self, section: AsmSection) -> Result<AsmSectionId> {
        let id = self.sections.alloc(section)?;
        self.elf_link_order_sections.push(None);
        self.elf_info_link_sections.push(None);
        self.elf_link_sections.push(None);
        self.elf_group_signature_symbols.push(None);
        self.elf_group_signature_owned.push(false);
        Ok(id)
    }

    /// Records the exact section identity associated with an ELF `SHF_LINK_ORDER` name.
    ///
    /// The textual name remains in [`ElfSectionAttributes::link_order`] for canonical assembly
    /// output; this side identity disambiguates objects containing repeated section names.
    ///
    /// # Errors
    ///
    /// Returns an error if `section` or `target` does not belong to this module.
    pub fn set_elf_link_order_section(
        &mut self,
        section: AsmSectionId,
        target: Option<AsmSectionId>,
    ) -> Result<()> {
        self.set_elf_section_identity(section, target, ElfSectionIdentityKind::LinkOrder)
    }

    /// Returns the exact `SHF_LINK_ORDER` target retained for `section`, when present.
    #[must_use]
    pub fn elf_link_order_section(&self, section: AsmSectionId) -> Option<AsmSectionId> {
        self.elf_link_order_sections
            .get(section.index())
            .copied()
            .flatten()
    }

    /// Records the exact section identity associated with an ELF `sh_info` section name.
    ///
    /// # Errors
    ///
    /// Returns an error if `section` or `target` does not belong to this module.
    pub fn set_elf_info_link_section(
        &mut self,
        section: AsmSectionId,
        target: Option<AsmSectionId>,
    ) -> Result<()> {
        self.set_elf_section_identity(section, target, ElfSectionIdentityKind::InfoLink)
    }

    /// Returns the exact `sh_info` section target retained for `section`, when present.
    #[must_use]
    pub fn elf_info_link_section(&self, section: AsmSectionId) -> Option<AsmSectionId> {
        self.elf_info_link_sections
            .get(section.index())
            .copied()
            .flatten()
    }

    /// Records the exact section identity associated with an ELF `sh_link` section name.
    ///
    /// # Errors
    ///
    /// Returns an error if `section` or `target` does not belong to this module.
    pub fn set_elf_link_section(
        &mut self,
        section: AsmSectionId,
        target: Option<AsmSectionId>,
    ) -> Result<()> {
        self.set_elf_section_identity(section, target, ElfSectionIdentityKind::Link)
    }

    /// Returns the exact `sh_link` section target retained for `section`, when present.
    #[must_use]
    pub fn elf_link_section(&self, section: AsmSectionId) -> Option<AsmSectionId> {
        self.elf_link_sections
            .get(section.index())
            .copied()
            .flatten()
    }

    /// Records the exact symbol identity used as an ELF section-group signature.
    ///
    /// # Errors
    ///
    /// Returns an error if `section` or `signature` does not belong to this module.
    pub fn set_elf_group_signature_symbol(
        &mut self,
        section: AsmSectionId,
        signature: Option<AsmSymbolId>,
    ) -> Result<()> {
        let owner = self.sections.get(section).ok_or(Error::UnknownSection)?;
        if let Some(signature) = signature {
            let symbol = self.symbols.get(signature).ok_or(Error::UnknownSymbol)?;
            let expected = owner
                .elf
                .group
                .ok_or(Error::Malformed("group signature identity without group"))?
                .signature;
            if symbol.name != expected {
                return Err(Error::Malformed("ELF group identity/name mismatch"));
            }
        }
        if signature.is_none() && self.elf_group_signature_owned(section) {
            return Err(Error::Malformed(
                "owned ELF group signature requires exact symbol identity",
            ));
        }
        let slot = self
            .elf_group_signature_symbols
            .get_mut(section.index())
            .ok_or(Error::UnknownSection)?;
        *slot = signature;
        Ok(())
    }

    /// Returns the exact group-signature symbol retained for `section`, when present.
    #[must_use]
    pub fn elf_group_signature_symbol(&self, section: AsmSectionId) -> Option<AsmSymbolId> {
        self.elf_group_signature_symbols
            .get(section.index())
            .copied()
            .flatten()
    }

    /// Records whether an exact ELF group signature is defined in the projected group section.
    ///
    /// # Errors
    ///
    /// Returns an error if `section` does not belong to this module.
    pub fn set_elf_group_signature_owned(
        &mut self,
        section: AsmSectionId,
        owned: bool,
    ) -> Result<()> {
        if self.sections.get(section).is_none() {
            return Err(Error::UnknownSection);
        }
        if owned && self.elf_group_signature_symbol(section).is_none() {
            return Err(Error::Malformed(
                "owned ELF group signature requires exact symbol identity",
            ));
        }
        let slot = self
            .elf_group_signature_owned
            .get_mut(section.index())
            .ok_or(Error::UnknownSection)?;
        *slot = owned;
        Ok(())
    }

    /// Returns whether the exact group signature for `section` belongs to its ELF group section.
    #[must_use]
    pub fn elf_group_signature_owned(&self, section: AsmSectionId) -> bool {
        self.elf_group_signature_owned
            .get(section.index())
            .copied()
            .unwrap_or(false)
    }

    fn set_elf_section_identity(
        &mut self,
        section: AsmSectionId,
        target: Option<AsmSectionId>,
        kind: ElfSectionIdentityKind,
    ) -> Result<()> {
        if self.sections.get(section).is_none()
            || target.is_some_and(|target| self.sections.get(target).is_none())
        {
            return Err(Error::UnknownSection);
        }
        let identities = match kind {
            ElfSectionIdentityKind::LinkOrder => &mut self.elf_link_order_sections,
            ElfSectionIdentityKind::InfoLink => &mut self.elf_info_link_sections,
            ElfSectionIdentityKind::Link => &mut self.elf_link_sections,
        };
        let slot = identities
            .get_mut(section.index())
            .ok_or(Error::UnknownSection)?;
        *slot = target;
        Ok(())
    }

    /// Appends a loader segment overlay.
    pub fn add_segment(&mut self, segment: AsmSegment) {
        self.segments.push(segment);
    }

    /// Returns loader segment overlays in declaration order.
    #[must_use]
    pub fn segments(&self) -> &[AsmSegment] {
        &self.segments
    }

    /// Returns the section for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this module.
    #[must_use]
    pub fn section(&self, id: AsmSectionId) -> &AsmSection {
        self.sections.index(id)
    }

    /// Returns the section for `id`, or `None` if `id` does not belong to this module.
    #[must_use]
    #[inline(never)]
    pub fn get_section(&self, id: AsmSectionId) -> Option<&AsmSection> {
        self.sections.get(id)
    }

    /// Iterates over `(AsmSectionId, &AsmSection)` pairs in allocation order.
    pub fn sections(&self) -> impl Iterator<Item = (AsmSectionId, &AsmSection)> {
        self.sections.iter()
    }

    /// The number of sections.
    #[must_use]
    pub fn section_count(&self) -> usize {
        self.sections.len()
    }

    /// Appends a section item and returns its id.
    ///
    /// # Errors
    ///
    /// Returns an error if the section id is unknown or the item arena is full.
    pub fn add_item(
        &mut self,
        section: AsmSectionId,
        item: AsmItem,
        span: Span,
    ) -> Result<AsmItemId> {
        let section = self
            .sections
            .get_mut(section)
            .ok_or(Error::UnknownSection)?;
        let item_id = self.items.alloc(item)?;
        self.spans.push(span);
        section.items.push(item_id);
        Ok(item_id)
    }

    /// Returns the item for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this module.
    #[must_use]
    pub fn item(&self, id: AsmItemId) -> &AsmItem {
        self.items.index(id)
    }

    /// Returns the item for `id`, or `None` if `id` does not belong to this module.
    #[must_use]
    pub fn get_item(&self, id: AsmItemId) -> Option<&AsmItem> {
        self.items.get(id)
    }

    /// Returns mutable access to the item for `id`, or `None` if it does not belong to this
    /// module.
    #[must_use]
    pub fn get_item_mut(&mut self, id: AsmItemId) -> Option<&mut AsmItem> {
        self.items.get_mut(id)
    }

    /// Returns the source span for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this module.
    #[must_use]
    pub fn span(&self, id: AsmItemId) -> Span {
        *self.spans.index(id.index())
    }

    /// Iterates over `(AsmItemId, &AsmItem)` pairs in allocation order.
    pub fn items(&self) -> impl Iterator<Item = (AsmItemId, &AsmItem)> {
        self.items.iter()
    }

    /// The number of items.
    #[must_use]
    pub fn item_count(&self) -> usize {
        self.items.len()
    }

    /// Appends a symbol and returns its id.
    ///
    /// # Errors
    ///
    /// Returns an error if the symbol arena is full.
    pub fn add_symbol(&mut self, symbol: AsmSymbol) -> Result<AsmSymbolId> {
        Ok(self.symbols.alloc(symbol)?)
    }

    /// Returns the symbol for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this module.
    #[must_use]
    pub fn symbol(&self, id: AsmSymbolId) -> &AsmSymbol {
        self.symbols.index(id)
    }

    /// Returns the symbol for `id`, or `None` if `id` does not belong to this module.
    #[must_use]
    #[inline(never)]
    pub fn get_symbol(&self, id: AsmSymbolId) -> Option<&AsmSymbol> {
        self.symbols.get(id)
    }

    /// Returns mutable access to the symbol for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this module.
    #[must_use]
    pub fn symbol_mut(&mut self, id: AsmSymbolId) -> &mut AsmSymbol {
        self.symbols.index_mut(id)
    }

    /// Iterates over `(AsmSymbolId, &AsmSymbol)` pairs in allocation order.
    pub fn symbols(&self) -> impl Iterator<Item = (AsmSymbolId, &AsmSymbol)> {
        self.symbols.iter()
    }

    /// The number of symbols.
    #[must_use]
    pub fn symbol_count(&self) -> usize {
        self.symbols.len()
    }

    /// Appends a fixup and returns its id.
    ///
    /// # Errors
    ///
    /// Returns an error if referenced section/item ids are unknown or the fixup arena is full.
    pub fn add_fixup(&mut self, fixup: Fixup) -> Result<FixupId> {
        self.add_fixup_inner(fixup, None)
    }

    /// Appends a fixup that targets an exact symbol-table entry.
    ///
    /// The display expression in [`Fixup::target`] is retained, while `symbol` records identity
    /// independently of its spelling. This is required for object files that contain duplicate
    /// or unnamed symbols. Consumers that do not need identity can continue using [`add_fixup`](Self::add_fixup).
    ///
    /// # Errors
    ///
    /// Returns an error if the section, item, or symbol id is unknown, or if the fixup arena is
    /// full.
    pub fn add_fixup_for_symbol(&mut self, fixup: Fixup, symbol: AsmSymbolId) -> Result<FixupId> {
        if self.symbols.get(symbol).is_none() {
            return Err(Error::UnknownSymbol);
        }
        self.add_fixup_inner(fixup, Some(symbol))
    }

    fn add_fixup_inner(&mut self, fixup: Fixup, symbol: Option<AsmSymbolId>) -> Result<FixupId> {
        if self.sections.get(fixup.section).is_none() {
            return Err(Error::UnknownSection);
        }
        if self.items.get(fixup.item).is_none() {
            return Err(Error::UnknownItem);
        }
        let id = self.fixups.alloc(fixup)?;
        self.fixup_symbols.push(symbol);
        self.fixup_pc_relative.push(None);
        self.fixup_explicit_addend.push(None);
        Ok(id)
    }

    /// Iterates over `(FixupId, &Fixup)` pairs in allocation order.
    pub fn fixups(&self) -> impl Iterator<Item = (FixupId, &Fixup)> {
        self.fixups.iter()
    }

    /// Returns mutable access to the fixup for `id`, or `None` if it does not belong to this
    /// module.
    #[must_use]
    pub fn get_fixup_mut(&mut self, id: FixupId) -> Option<&mut Fixup> {
        self.fixups.get_mut(id)
    }

    /// Retains only the fixups selected by `keep`, preserving their source order and metadata.
    ///
    /// Fixup ids are dense arena indices, so removing an entry can renumber later fixups. Callers
    /// must not retain ids across this operation.
    ///
    /// # Errors
    ///
    /// Returns an arena-capacity error if the compacted fixup arena cannot be allocated.
    pub fn retain_fixups(&mut self, mut keep: impl FnMut(FixupId, &Fixup) -> bool) -> Result<()> {
        let mut retained = Arena::with_capacity(self.fixups.len());
        let mut symbols = Vec::with_capacity(self.fixup_symbols.len());
        let mut pc_relative = Vec::with_capacity(self.fixup_pc_relative.len());
        let mut explicit_addend = Vec::with_capacity(self.fixup_explicit_addend.len());
        for (id, fixup) in &self.fixups {
            if !keep(id, fixup) {
                continue;
            }
            retained.alloc(fixup.clone())?;
            symbols.push(self.fixup_symbols.get(id.index()).copied().flatten());
            pc_relative.push(self.fixup_pc_relative.get(id.index()).copied().flatten());
            explicit_addend.push(
                self.fixup_explicit_addend
                    .get(id.index())
                    .copied()
                    .flatten(),
            );
        }
        self.fixups = retained;
        self.fixup_symbols = symbols;
        self.fixup_pc_relative = pc_relative;
        self.fixup_explicit_addend = explicit_addend;
        Ok(())
    }

    /// Returns the exact symbol-table entry associated with `fixup`, when one was recorded.
    ///
    /// Name-based fixups created through [`add_fixup`](Self::add_fixup) return `None`.
    #[must_use]
    pub fn fixup_symbol(&self, fixup: FixupId) -> Option<AsmSymbolId> {
        self.fixup_symbols.get(fixup.index()).copied().flatten()
    }

    /// Records the separately encoded PC-relative bit for a format-specific fixup.
    ///
    /// # Errors
    ///
    /// Returns an error if `fixup` is unknown or does not use [`RelocKind::Other`].
    pub fn set_fixup_pc_relative(&mut self, fixup: FixupId, value: bool) -> Result<()> {
        if !matches!(
            self.fixups.get(fixup).map(|item| item.kind),
            Some(RelocKind::Other(_))
        ) {
            return Err(Error::Malformed(
                "format fixup metadata requires an Other kind",
            ));
        }
        let slot = self
            .fixup_pc_relative
            .get_mut(fixup.index())
            .ok_or(Error::UnknownItem)?;
        *slot = Some(value);
        Ok(())
    }

    /// Returns the separately encoded PC-relative bit for a format-specific fixup.
    #[must_use]
    pub fn fixup_pc_relative(&self, fixup: FixupId) -> Option<bool> {
        self.fixup_pc_relative.get(fixup.index()).copied().flatten()
    }

    /// Records whether the source object stored the fixup addend explicitly in its relocation
    /// record (`true`) or implicitly in the patched field (`false`).
    ///
    /// For `false`, lowering stores the effective [`Fixup::addend`] in the relocated field and
    /// emits a zero addend in the neutral relocation. A field that already contains the same
    /// implicit value is preserved; a conflicting nonzero field is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error if `fixup` does not belong to this module.
    pub fn set_fixup_explicit_addend(&mut self, fixup: FixupId, value: bool) -> Result<()> {
        let slot = self
            .fixup_explicit_addend
            .get_mut(fixup.index())
            .ok_or(Error::UnknownItem)?;
        *slot = Some(value);
        Ok(())
    }

    /// Returns whether the source object stored an explicit addend, when that fact was recorded.
    #[must_use]
    pub fn fixup_explicit_addend(&self, fixup: FixupId) -> Option<bool> {
        self.fixup_explicit_addend
            .get(fixup.index())
            .copied()
            .flatten()
    }

    /// The number of fixups.
    #[must_use]
    pub fn fixup_count(&self) -> usize {
        self.fixups.len()
    }

    /// Shared access to debug information.
    #[must_use]
    pub fn debug(&self) -> &DebugInfo {
        &self.debug
    }

    /// Mutable access to debug information.
    pub fn debug_mut(&mut self) -> &mut DebugInfo {
        &mut self.debug
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Align, AsmItem, AsmModule, AsmSection, AsmSymbol, Data, Fixup, Instruction, MemoryOperand,
        Operand, Register,
    };
    use crate::alloc_prelude::*;
    use crate::expr::Expr;
    use stratum_diagnostics::{SourceMap, Span};
    use stratum_oir::{
        RelocKind, SectionFlags, SectionKind, SymbolBinding, SymbolFlags, SymbolKind, TargetSpec,
    };

    fn span() -> Span {
        let mut map = SourceMap::new();
        let file = map.add_root("t.s", "nop").unwrap();
        Span::new(file, 0, 3)
    }

    #[test]
    fn absolute_symbol_signedness_is_explicit_and_size_independent() {
        let mut signed_flags = SymbolFlags::none();
        signed_flags.signed_absolute = true;
        let signed = AsmSymbol {
            name: stratum_arena::Symbol::default(),
            section: None,
            offset: u64::MAX - 1,
            size: 7,
            kind: SymbolKind::Object,
            binding: SymbolBinding::Local,
            flags: signed_flags,
        };
        assert_eq!(signed.absolute_value(), Some(-2));

        let unsigned = AsmSymbol {
            flags: SymbolFlags::none(),
            ..signed
        };
        assert_eq!(unsigned.absolute_value(), Some(i128::from(u64::MAX - 1)));

        let mut undefined = signed.clone();
        undefined.flags.undefined = true;
        assert_eq!(undefined.absolute_value(), None);
        let mut common = signed.clone();
        common.flags.common = true;
        assert_eq!(common.absolute_value(), None);
        let mut section_defined = signed;
        section_defined.section = Some(super::AsmSectionId::from_raw(0));
        assert_eq!(section_defined.absolute_value(), None);
    }

    #[test]
    fn builds_sections_items_symbols_and_fixups() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        assert!(module.interner().is_empty());
        assert_eq!(module.debug().lines(), []);
        assert_eq!(module.debug_mut().lines(), []);
        let text_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                16,
                SectionFlags::code(),
            ))
            .unwrap();
        let start_name = module.intern("_start").unwrap();
        let symbol = module
            .add_symbol(AsmSymbol {
                name: start_name,
                section: Some(section),
                offset: 0,
                size: 1,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::exported(),
            })
            .unwrap();
        let nop = module.intern("nop").unwrap();
        let item = module
            .add_item(
                section,
                AsmItem::Instruction(Instruction::new(0, nop)),
                span(),
            )
            .unwrap();
        let fixup = module
            .add_fixup_for_symbol(
                Fixup {
                    section,
                    item,
                    offset: 0,
                    width: 4,
                    target: Expr::Symbol(start_name),
                    kind: RelocKind::Relative32,
                    addend: -4,
                },
                symbol,
            )
            .unwrap();

        assert_eq!(module.section_count(), 1);
        assert_eq!(module.item_count(), 1);
        assert_eq!(module.symbol_count(), 1);
        assert_eq!(module.fixup_count(), 1);
        assert_eq!(
            module.resolve(module.section(section).name).unwrap(),
            ".text"
        );
        assert!(
            core::hint::black_box(&module)
                .get_section(core::hint::black_box(section))
                .is_some()
        );
        assert_eq!(module.symbol(symbol).offset, 0);
        assert!(
            core::hint::black_box(&module)
                .get_symbol(core::hint::black_box(symbol))
                .is_some()
        );
        assert_eq!(module.fixups().next().map(|(id, _)| id), Some(fixup));
        assert_eq!(module.fixup_symbol(fixup), Some(symbol));
        assert_eq!(module.fixup_explicit_addend(fixup), None);
        module.set_fixup_explicit_addend(fixup, false).unwrap();
        assert_eq!(module.fixup_explicit_addend(fixup), Some(false));
        assert!(module.set_fixup_pc_relative(fixup, true).is_err());
        assert!(
            module
                .set_fixup_explicit_addend(super::FixupId::from_raw(99), true)
                .is_err()
        );
        assert_eq!(
            module.fixup_explicit_addend(super::FixupId::from_raw(99)),
            None
        );
    }

    #[test]
    fn fixups_can_be_mutated_and_compacted_with_metadata() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let item = module
            .add_item(text, AsmItem::OpaqueBytes(vec![0; 8]), span())
            .unwrap();
        let target_name = module.intern("target").unwrap();
        let target = module
            .add_symbol(AsmSymbol {
                name: target_name,
                section: Some(text),
                offset: 4,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let removed = module
            .add_fixup(Fixup {
                section: text,
                item,
                offset: 0,
                width: 4,
                target: Expr::Symbol(target_name),
                kind: RelocKind::Relative32,
                addend: -4,
            })
            .unwrap();
        let retained = module
            .add_fixup_for_symbol(
                Fixup {
                    section: text,
                    item,
                    offset: 4,
                    width: 4,
                    target: Expr::Symbol(target_name),
                    kind: RelocKind::Other(17),
                    addend: 0,
                },
                target,
            )
            .unwrap();
        module.set_fixup_pc_relative(retained, true).unwrap();
        module.set_fixup_explicit_addend(retained, true).unwrap();
        module.get_fixup_mut(retained).unwrap().addend = 8;

        module.retain_fixups(|id, _| id != removed).unwrap();

        assert_eq!(module.fixup_count(), 1);
        let (compacted, fixup) = module.fixups().next().unwrap();
        assert_eq!(fixup.addend, 8);
        assert_eq!(module.fixup_symbol(compacted), Some(target));
        assert_eq!(module.fixup_pc_relative(compacted), Some(true));
        assert_eq!(module.fixup_explicit_addend(compacted), Some(true));
        assert!(module.get_fixup_mut(super::FixupId::from_raw(99)).is_none());
    }

    #[test]
    fn items_preserve_section_order_and_spans() {
        let mut module = AsmModule::from_target_spec(TargetSpec::aarch64());
        let text_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        let align = module
            .add_item(
                section,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: None,
                }),
                span(),
            )
            .unwrap();
        let bytes = module
            .add_item(
                section,
                AsmItem::Data(Data::bytes(vec![0, 1, 2, 3])),
                span(),
            )
            .unwrap();

        assert_eq!(module.section(section).items, vec![align, bytes]);
        assert_eq!(module.span(align).start(), 0);
        assert!(matches!(module.item(bytes), AsmItem::Data(_)));
        assert!(module.get_item(bytes).is_some());
        for id in [align, bytes] {
            if let Some(AsmItem::Data(data)) = module.get_item_mut(id) {
                data.values.push(super::DataValue::Integer {
                    value: Expr::Integer(4),
                    width: 1,
                });
            }
        }
        assert_eq!(
            module.item(bytes),
            &AsmItem::Data(Data {
                values: vec![
                    super::DataValue::Bytes(vec![0, 1, 2, 3]),
                    super::DataValue::Integer {
                        value: Expr::Integer(4),
                        width: 1,
                    },
                ],
            })
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the rejection matrix exercises every unknown reference and exact ELF identity invariant"
    )]
    fn rejects_items_and_fixups_for_unknown_references() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let bad_section = super::AsmSectionId::from_raw(99);
        assert!(
            module
                .add_item(bad_section, AsmItem::OpaqueBytes(vec![0]), span())
                .is_err()
        );

        let text_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let bad_item = super::AsmItemId::from_raw(42);
        let bad_symbol = super::AsmSymbolId::from_raw(42);
        assert!(
            module
                .set_elf_link_order_section(bad_section, Some(section))
                .is_err()
        );
        assert!(
            module
                .set_elf_info_link_section(section, Some(bad_section))
                .is_err()
        );
        assert!(
            module
                .set_elf_link_section(section, Some(bad_section))
                .is_err()
        );
        assert!(
            module
                .set_elf_group_signature_symbol(section, Some(bad_symbol))
                .is_err()
        );
        assert!(module.set_elf_group_signature_owned(section, true).is_err());
        assert!(
            module
                .set_elf_group_signature_owned(bad_section, true)
                .is_err()
        );
        assert_eq!(module.elf_link_order_section(bad_section), None);
        assert_eq!(module.elf_group_signature_symbol(bad_section), None);
        assert!(!module.elf_group_signature_owned(bad_section));
        assert!(
            module
                .add_fixup_for_symbol(
                    Fixup {
                        section,
                        item: bad_item,
                        offset: 0,
                        width: 1,
                        target: Expr::Integer(0),
                        kind: RelocKind::Absolute32,
                        addend: 0,
                    },
                    bad_symbol,
                )
                .is_err()
        );
        assert!(
            module
                .add_fixup(Fixup {
                    section,
                    item: bad_item,
                    offset: 0,
                    width: 1,
                    target: Expr::Integer(0),
                    kind: RelocKind::Absolute32,
                    addend: 0,
                })
                .is_err()
        );
        assert!(
            module
                .add_fixup(Fixup {
                    section: bad_section,
                    item: bad_item,
                    offset: 0,
                    width: 1,
                    target: Expr::Integer(0),
                    kind: RelocKind::Absolute32,
                    addend: 0,
                })
                .is_err()
        );

        let group_name = module.intern("group").unwrap();
        let other_name = module.intern("other").unwrap();
        let mut grouped = AsmSection::new(
            module.intern(".grouped").unwrap(),
            SectionKind::Data,
            1,
            SectionFlags::data(),
        );
        grouped.elf.group = Some(super::ElfSectionGroup {
            signature: group_name,
            comdat: true,
        });
        let grouped = module.add_section(grouped).unwrap();
        let other = module
            .add_symbol(AsmSymbol {
                name: other_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(
            module
                .set_elf_group_signature_symbol(grouped, Some(other))
                .is_err()
        );
        let signature = module
            .add_symbol(AsmSymbol {
                name: group_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .set_elf_group_signature_symbol(grouped, Some(signature))
            .unwrap();
        module
            .set_elf_group_signature_symbol(grouped, None)
            .unwrap();
        assert_eq!(module.elf_group_signature_symbol(grouped), None);
        module
            .set_elf_group_signature_symbol(grouped, Some(signature))
            .unwrap();
        module.set_elf_group_signature_owned(grouped, true).unwrap();
        assert!(
            module
                .set_elf_group_signature_symbol(grouped, None)
                .is_err()
        );
    }

    #[test]
    fn structured_operands_are_available() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        assert_eq!(MemoryOperand::default().scale, 1);
        assert_eq!(Data::bytes(vec![1, 2]).values.len(), 1);
        let rax = module.intern("rax").unwrap();
        let reg_class = module.intern("gpr64").unwrap();
        let reg = Register {
            name: rax,
            class: Some(reg_class),
            index: Some(0),
        };
        let operand = Operand::Register(reg);
        assert!(matches!(
            operand,
            Operand::Register(Register { index: Some(0), .. })
        ));
    }
}

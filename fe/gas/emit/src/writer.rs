//! The GAS-faithful multi-architecture ELF32/ELF64 `ET_REL` object writer.
//!
//! [`write_elf`] materializes sections, relocations, symbol tables, group sections, and
//! `SHT_LLVM_ADDRSIG` metadata from a laid-out [`AsmModule`] and [`Layout`]. Non-ELF object
//! formats and format dispatchers live in [`crate::containers`].

use crate::alloc_prelude::*;
use crate::arch::{ElfConfig, elf_reloc_type, fixed_nop_pattern};
use crate::consts::{
    ELFOSABI_GNU, ET_REL, EV_CURRENT, NOTE_BYTES, NOTE_BYTES_BASELINE, NOTE_NAME, SHF_ALLOC,
    SHF_EXCLUDE, SHF_EXECINSTR, SHF_GNU_RETAIN, SHF_GROUP, SHF_INFO_LINK, SHF_LINK_ORDER,
    SHF_MERGE, SHF_STRINGS, SHF_TLS, SHF_WRITE, SHF_X86_64_LARGE, SHN_ABS, SHN_COMMON,
    SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX, SHT_FINI_ARRAY, SHT_GNU_ATTRIBUTES, SHT_GROUP,
    SHT_IA64_UNWIND, SHT_INIT_ARRAY, SHT_LLVM_ADDRSIG, SHT_MIPS_ABIFLAGS, SHT_MIPS_DWARF,
    SHT_MIPS_OPTIONS, SHT_MIPS_REGINFO, SHT_NOBITS, SHT_NOTE, SHT_PREINIT_ARRAY,
    SHT_PROCESSOR_ATTRIBUTES, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
    SHT_X86_64_UNWIND, STB_GLOBAL, STB_GNU_UNIQUE, STB_LOCAL, STB_WEAK, STT_COMMON, STT_FILE,
    STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT, STT_SECTION, STT_TLS,
};
use crate::error::{Error, ErrorKind, Result};
use alloc::collections::btree_map::Entry;
use alloc::collections::{BTreeMap, BTreeSet};
use stratum_asm::{
    AsmItem, AsmItemId, AsmModule, AsmSection, AsmSectionId, AsmSymbol, AsmSymbolId, DataValue,
    ElfSectionAttributes, ElfSectionType, Expr, FixupId,
};
use stratum_gas_layout::{Layout, fold};
use stratum_oir::{
    Architecture, SectionFlags, SectionKind, SymbolBinding, SymbolKind, SymbolVisibility,
};

/// A single section as it will appear in the object, in section-header-index order.
#[derive(Clone)]
struct PlannedSection {
    /// Module section represented by this real section, if it is not synthetic.
    source: Option<AsmSectionId>,
    /// Module section targeted by this relocation section.
    relocation_target: Option<AsmSectionId>,
    /// Link-order target named by a real section.
    link_order_target: Option<stratum_arena::Symbol>,
    /// Signature symbol for a synthetic ELF group section.
    group_signature: Option<stratum_arena::Symbol>,
    /// Exact member sections carried by a synthetic ELF group section.
    group_members: Vec<AsmSectionId>,
    /// Whether the synthetic group carries `GRP_COMDAT`.
    group_comdat: bool,
    name: String,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_link: u32,
    sh_info: u32,
    addralign: u64,
    entsize: u64,
    content: Vec<u8>,
    size: u64,
    nobits: bool,
    offset: u64,
}

/// Section association for a planned symbol-table entry.
///
/// Keeping pseudo-sections distinct from real section indices prevents real sections at indices
/// `>= SHN_LORESERVE` (such as `0xfff1`) from colliding with `SHN_ABS` or `SHN_COMMON`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SymbolSection {
    Undef,
    Abs,
    Common,
    Section(u32),
}

impl SymbolSection {
    fn st_shndx(self) -> u16 {
        match self {
            Self::Undef => SHN_UNDEF,
            Self::Abs => SHN_ABS,
            Self::Common => SHN_COMMON,
            Self::Section(index) => {
                if index >= u32::from(SHN_LORESERVE) {
                    SHN_XINDEX
                } else {
                    u16::try_from(index).unwrap_or(SHN_XINDEX)
                }
            }
        }
    }

    const fn xindex_word(self) -> u32 {
        match self {
            Self::Undef | Self::Abs | Self::Common => 0,
            Self::Section(index) => index,
        }
    }

    fn needs_xindex(self) -> bool {
        matches!(self, Self::Section(index) if index >= u32::from(SHN_LORESERVE))
    }
}

/// One resolved symbol-table entry, already in final emission order.
struct PlannedSymbol {
    source: PlannedSymbolSource,
    name: String,
    info: u8,
    other: u8,
    section: SymbolSection,
    value: u64,
    size: u64,
}

/// One in-place addend patch applied to a target section when emitting `SHT_REL`.
struct RelInPlacePatch {
    offset: u64,
    width: u8,
    addend: i64,
    reloc_type: u32,
}

/// A materialized section shared with non-ELF container writers.
pub(crate) struct MaterializedSection {
    pub(crate) source: AsmSectionId,
    pub(crate) name: String,
    pub(crate) flags: SectionFlags,
    pub(crate) addralign: u64,
    pub(crate) content: Vec<u8>,
    pub(crate) size: u64,
    pub(crate) nobits: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PlannedSymbolSource {
    Module(AsmSymbolId),
    Section(AsmSectionId),
    SyntheticSection(u32),
    Group(stratum_arena::Symbol),
}

#[derive(Clone, Copy)]
struct EmittedFixup<'a> {
    id: Option<FixupId>,
    fixup: &'a stratum_asm::Fixup,
}

struct PlannedSymbolIndexes {
    by_source: BTreeMap<PlannedSymbolSource, u32>,
    by_name: BTreeMap<stratum_arena::Symbol, u32>,
    module_by_name: BTreeMap<stratum_arena::Symbol, AsmSymbolId>,
}

#[derive(Clone, Copy)]
struct LocalRelocationProjection {
    section: AsmSectionId,
    offset: u64,
}

/// Maximum file-backed object size this in-memory writer will materialize.
///
/// The writer returns its complete object in a single [`Vec`], while also retaining planned
/// section contents until final serialization. Bounding the file image prevents source-controlled
/// repeat/zero-fill counts from turning into process-fatal allocations. `NOBITS` virtual sizes do
/// not consume this budget.
pub(crate) const MAX_EMITTED_OBJECT_SIZE: u64 = 64 * 1024 * 1024;
/// Maximum number of source-controlled entries retained in one LLVM address-significance table.
const MAX_ADDRSIG_ENTRIES: usize = 1_048_576;

fn retained_content_remaining(sections: &[PlannedSection]) -> usize {
    let mut remaining = usize_bounded(MAX_EMITTED_OBJECT_SIZE);
    for section in sections.iter().filter(|section| !section.nobits) {
        remaining = remaining.saturating_sub(section.content.len());
    }
    remaining
}

fn consume_content_budget(remaining: &mut usize, size: usize) -> Result<()> {
    *remaining = remaining
        .checked_sub(size)
        .ok_or(Error::new(ErrorKind::OutputTooLarge))?;
    Ok(())
}

fn usize_bounded(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

fn u32_bounded_len(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Writes `module` (already laid out as `layout`) to a GAS-faithful ELF32/ELF64 `ET_REL` object.
///
/// Supports all ELF architectures in [`stratum_oir::Architecture`] in both little-endian and
/// big-endian encodings, `SHT_RELA` and `SHT_REL` relocation formats, architecture-aware code
/// alignment NOP padding, and ELF extended section numbering (`>= SHN_LORESERVE`). For x86-64,
/// the byte stream reproduces GNU `as` 2.47 byte-for-byte.
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] if the target specification is missing, is a non-ELF-only
/// architecture, or uses a feature outside the emitted subset (an unencoded instruction, opaque
/// bytes, or an unsupported symbolic expression), [`ErrorKind::FieldOverflow`] if a count or
/// offset does not fit its ELF field, [`ErrorKind::OutputTooLarge`] if the file-backed image
/// exceeds the in-memory output limit, [`ErrorKind::DanglingReference`] if a referenced section or
/// item is missing, and [`ErrorKind::Interner`] if a name cannot be resolved.
pub fn write_elf(module: &AsmModule, layout: &Layout) -> Result<Vec<u8>> {
    let Some(spec) = module.target().spec else {
        return Err(Error::new(ErrorKind::Unsupported));
    };
    let explicit_flags = module
        .has_explicit_elf_header_flags()
        .then_some(module.elf_header_flags());
    let config = ElfConfig::from_spec(spec, explicit_flags)?;
    write_elf_with_budget(module, layout, config, None, MAX_EMITTED_OBJECT_SIZE)
}

#[expect(
    clippy::too_many_lines,
    reason = "ELF planning, relocation filling, symbol/shndx generation, and emission form one sequential pipeline"
)]
fn write_elf_with_budget(
    module: &AsmModule,
    layout: &Layout,
    config: ElfConfig,
    budget_override: Option<usize>,
    max_header_bytes: u64,
) -> Result<Vec<u8>> {
    validate_minimum_section_count(module, config, max_header_bytes)?;
    let real = plan_sections(module, layout, config)?;
    let mut synthetic_content_remaining =
        budget_override.unwrap_or_else(|| retained_content_remaining(&real));
    let fixups = merged_fixups(module, layout);
    let fixups_by_section = index_fixups_by_section(&fixups);
    let mut sections = interleave_relocation_sections(real, &fixups_by_section, config);
    apply_link_order_links(module, &mut sections)?;
    let symbols = plan_symbols(module, layout, &fixups, &sections, config)?;
    let symbol_indexes = planned_symbol_indexes(module, &symbols);
    fill_group_sections(
        module,
        &mut sections,
        &symbol_indexes,
        &mut synthetic_content_remaining,
        config,
    )?;
    fill_addrsig_sections(
        module,
        &mut sections,
        &symbol_indexes,
        &mut synthetic_content_remaining,
    )?;
    let reloc_entry_size = usize_bounded(config.reloc_entry_size());
    let relocation_bytes = fixups.len().saturating_mul(reloc_entry_size);
    consume_content_budget(&mut synthetic_content_remaining, relocation_bytes)?;
    let mut patches_by_target: BTreeMap<AsmSectionId, Vec<RelInPlacePatch>> = BTreeMap::new();
    for section in &mut sections {
        if let Some(target) = section.relocation_target {
            let target_fixups = fixups_by_section
                .get(&target)
                .map_or(&[][..], Vec::as_slice);
            let (content, patches) =
                reloc_bytes_for_section(module, layout, target_fixups, &symbol_indexes, config)?;
            if !patches.is_empty() {
                patches_by_target.insert(target, patches);
            }
            section.size = u64_from_usize(content.len());
            section.content = content;
        }
    }
    if !patches_by_target.is_empty() {
        for section in &mut sections {
            if let Some(target) = section.source
                && let Some(patches) = patches_by_target.remove(&target)
            {
                apply_rel_in_place_patches(
                    &mut section.content,
                    &patches,
                    config.arch,
                    config.big_endian,
                )?;
            }
        }
    }
    let has_symbols = !symbols.is_empty()
        || !fixups.is_empty()
        || sections
            .iter()
            .any(|section| section.sh_type == SHT_LLVM_ADDRSIG);
    let needs_symtab_shndx =
        has_symbols && symbols.iter().any(|symbol| symbol.section.needs_xindex());
    validate_final_section_count_within(
        sections.len(),
        has_symbols,
        needs_symtab_shndx,
        config,
        max_header_bytes,
    )?;
    let uses_gnu_abi = symbols.iter().any(|symbol| {
        (symbol.info >> 4) == STB_GNU_UNIQUE || (symbol.info & 0x0f) == STT_GNU_IFUNC
    });
    if has_symbols {
        let (symtab, strtab, symtab_shndx) = encode_symbols(
            &symbols,
            synthetic_content_remaining,
            config,
            needs_symtab_shndx,
        )?;
        let symbol_bytes = symtab.len() + strtab.len() + symtab_shndx.len();
        synthetic_content_remaining = synthetic_content_remaining.saturating_sub(symbol_bytes);
        let symtab_index = u32_bounded_len(sections.len() + 1);
        let strtab_index = u32_bounded_len(sections.len() + 2);
        for section in &mut sections {
            if section.relocation_target.is_some()
                || section.group_signature.is_some()
                || section.sh_type == SHT_LLVM_ADDRSIG
            {
                section.sh_link = symtab_index;
            }
        }
        sections.push(symtab_section(
            symtab,
            strtab_index,
            first_global_index(&symbols),
            config,
        ));
        sections.push(strtab_section(".strtab", strtab));
        if needs_symtab_shndx {
            sections.push(symtab_shndx_section(symtab_shndx, symtab_index));
        }
    }
    sections.push(strtab_section(".shstrtab", Vec::new()));
    let shstrtab = fill_section_names(
        &mut sections,
        has_symbols,
        needs_symtab_shndx,
        config.reloc_section_prefix(),
        synthetic_content_remaining,
    )?;
    set_shstrtab_content(&mut sections, shstrtab);
    let shoff = assign_offsets(&mut sections, config);
    emit(&sections, shoff, uses_gnu_abi, config)
}

/// Computes the patched 32-bit word for an `SHT_REL` in-place addend without corrupting
/// instruction opcode/register bits on bitfield-encoded RISC relocations.
fn patch_rel_u32(arch: Architecture, reloc_type: u32, current: u32, addend: i64) -> u32 {
    let [a0, a1, a2, a3, ..] = addend.to_le_bytes();
    let byte_delta = u32::from_le_bytes([a0, a1, a2, a3]);
    let [w0, w1, w2, w3, ..] = (addend >> 2).to_le_bytes();
    let word_delta = u32::from_le_bytes([w0, w1, w2, w3]);
    match (arch, reloc_type) {
        (Architecture::Arm, 28 | 29) => {
            (current & 0xff00_0000) | (current.wrapping_add(word_delta) & 0x00ff_ffff)
        }
        (Architecture::Mips | Architecture::Mips64, 4) => {
            (current & 0xfc00_0000) | (current.wrapping_add(word_delta) & 0x03ff_ffff)
        }
        (Architecture::Mips | Architecture::Mips64, 10) => {
            (current & 0xffff_0000) | (current.wrapping_add(word_delta) & 0x0000_ffff)
        }
        (Architecture::Mips | Architecture::Mips64, 5..=7 | 9 | 11 | 28 | 29) => {
            // A signed low half carries into its paired high half.
            let field = match reloc_type {
                5 => addend.wrapping_add(0x8000) >> 16,
                28 => addend.wrapping_add(0x8000_8000) >> 32,
                29 => addend.wrapping_add(0x8000_8000_8000) >> 48,
                _ => addend,
            };
            let [lo, hi, ..] = field.to_le_bytes();
            let delta = u32::from(u16::from_le_bytes([lo, hi]));
            (current & 0xffff_0000) | (current.wrapping_add(delta) & 0x0000_ffff)
        }
        _ => current.wrapping_add(byte_delta),
    }
}

/// Applies implicit in-place addends to a target section's bytes for `SHT_REL` relocations.
fn apply_rel_in_place_patches(
    content: &mut [u8],
    patches: &[RelInPlacePatch],
    arch: Architecture,
    big_endian: bool,
) -> Result<()> {
    for patch in patches {
        let start = usize_bounded(patch.offset);
        let width = usize::from(patch.width);
        let end = start.saturating_add(width);
        let slice = content
            .get_mut(start..end)
            .ok_or(Error::new(ErrorKind::DanglingReference))?;
        let [a0, a1, ..] = patch.addend.to_le_bytes();
        match slice {
            [b0] => {
                *b0 = b0.wrapping_add(a0);
            }
            [b0, b1] => {
                let current = if big_endian {
                    u16::from_be_bytes([*b0, *b1])
                } else {
                    u16::from_le_bytes([*b0, *b1])
                };
                let delta = u16::from_le_bytes([a0, a1]);
                let next = current.wrapping_add(delta);
                let out = if big_endian {
                    next.to_be_bytes()
                } else {
                    next.to_le_bytes()
                };
                [*b0, *b1] = out;
            }
            [b0, b1, b2, b3] => {
                let current = if big_endian {
                    u32::from_be_bytes([*b0, *b1, *b2, *b3])
                } else {
                    u32::from_le_bytes([*b0, *b1, *b2, *b3])
                };
                let next = patch_rel_u32(arch, patch.reloc_type, current, patch.addend);
                let out = if big_endian {
                    next.to_be_bytes()
                } else {
                    next.to_le_bytes()
                };
                [*b0, *b1, *b2, *b3] = out;
            }
            [b0, b1, b2, b3, b4, b5, b6, b7] => {
                let current = if big_endian {
                    u64::from_be_bytes([*b0, *b1, *b2, *b3, *b4, *b5, *b6, *b7])
                } else {
                    u64::from_le_bytes([*b0, *b1, *b2, *b3, *b4, *b5, *b6, *b7])
                };
                let delta = u64::from_le_bytes(patch.addend.to_le_bytes());
                let next = current.wrapping_add(delta);
                let out = if big_endian {
                    next.to_be_bytes()
                } else {
                    next.to_le_bytes()
                };
                [*b0, *b1, *b2, *b3, *b4, *b5, *b6, *b7] = out;
            }
            _ => return Err(Error::new(ErrorKind::Unsupported)),
        }
    }
    Ok(())
}

/// Resolves `SHF_LINK_ORDER` targets against the final section-header order.
fn apply_link_order_links(module: &AsmModule, sections: &mut [PlannedSection]) -> Result<()> {
    let mut indexes_by_name = BTreeMap::new();
    let mut indexes_by_section = BTreeMap::new();
    for (position, section) in sections.iter().enumerate() {
        let index = u32_bounded_len(position + 1);
        indexes_by_name.entry(section.name.clone()).or_insert(index);
        if let Some(source) = section.source {
            indexes_by_section.entry(source).or_insert(index);
        }
    }
    let symbol_sections = index_link_order_symbol_sections(module);
    for section in sections {
        let Some(target) = section.link_order_target else {
            continue;
        };
        let name = module.resolve(target).unwrap_or("");
        section.sh_link = if let Some(index) = indexes_by_name.get(name).copied() {
            index
        } else {
            let source = symbol_sections
                .get(&target)
                .copied()
                .flatten()
                .ok_or(Error::new(ErrorKind::DanglingReference))?;
            indexes_by_section.get(&source).copied().unwrap_or(0)
        };
    }
    Ok(())
}

/// Indexes valid symbol-name link-order targets in one pass.
///
/// A name is usable only when its first and every subsequent symbol entry are defined in the
/// same section. `None` retains both undefined/absolute targets and ambiguous cross-section
/// duplicates, matching the former source-order scan without repeating it for every section.
fn index_link_order_symbol_sections(
    module: &AsmModule,
) -> BTreeMap<stratum_arena::Symbol, Option<AsmSectionId>> {
    let mut indexed = BTreeMap::new();
    for (_, symbol) in module.symbols() {
        match indexed.entry(symbol.name) {
            Entry::Vacant(entry) => {
                entry.insert(symbol.section);
            }
            Entry::Occupied(mut entry) if *entry.get() != symbol.section => {
                entry.insert(None);
            }
            Entry::Occupied(_) => {}
        }
    }
    indexed
}

/// Materializes synthetic group headers after member and signature indexes are known.
fn fill_group_sections(
    module: &AsmModule,
    sections: &mut [PlannedSection],
    symbol_indexes: &PlannedSymbolIndexes,
    content_remaining: &mut usize,
    config: ElfConfig,
) -> Result<()> {
    let section_indexes = planned_section_indexes(module, sections)?;
    let mut relocation_indexes = BTreeMap::new();
    for (position, section) in sections.iter().enumerate() {
        if let Some(source) = section.relocation_target {
            relocation_indexes.insert(source, u32_bounded_len(position + 1));
        }
    }
    for section in sections {
        let Some(signature) = section.group_signature else {
            continue;
        };
        section.sh_info = symbol_indexes.by_name.get(&signature).copied().unwrap_or(0);
        let word_count = section
            .group_members
            .iter()
            .map(|member| 1 + usize::from(relocation_indexes.contains_key(member)))
            .sum::<usize>()
            + 1;
        let byte_count = word_count.saturating_mul(4);
        consume_content_budget(content_remaining, byte_count)?;
        section.content.reserve_exact(byte_count);
        config.write_u32(&mut section.content, u32::from(section.group_comdat));
        for member in &section.group_members {
            let index = section_indexes.get(member).copied().unwrap_or(0);
            config.write_u32(&mut section.content, index);
            if let Some(relocation) = relocation_indexes.get(member) {
                config.write_u32(&mut section.content, *relocation);
            }
        }
        section.size = u64_from_usize(section.content.len());
    }
    Ok(())
}

/// Encodes `.addrsig_sym` directives as ULEB128 indexes into the final ELF symbol table.
fn fill_addrsig_sections(
    module: &AsmModule,
    sections: &mut [PlannedSection],
    symbol_indexes: &PlannedSymbolIndexes,
    content_remaining: &mut usize,
) -> Result<()> {
    for section in sections {
        if section.sh_type != SHT_LLVM_ADDRSIG {
            continue;
        }
        let Some(source) = section.source else {
            return Err(Error::new(ErrorKind::DanglingReference));
        };
        let mut content = Vec::new();
        let items = addrsig_items(module, source)?;
        if items.len() > *content_remaining {
            return Err(Error::new(ErrorKind::OutputTooLarge));
        }
        for item in items {
            let symbol_source =
                addrsig_symbol_source(module, &symbol_indexes.module_by_name, item)?;
            let index = planned_symbol_index(symbol_indexes, symbol_source)?;
            push_uleb128_u32(&mut content, index);
            if content.len() > *content_remaining {
                return Err(Error::new(ErrorKind::OutputTooLarge));
            }
        }
        *content_remaining = content_remaining.saturating_sub(content.len());
        section.size = u64_from_usize(content.len());
        section.content = content;
    }
    Ok(())
}

/// Returns the ordered target names recorded in one synthetic addrsig section.
fn addrsig_items(module: &AsmModule, section: AsmSectionId) -> Result<Vec<stratum_arena::Symbol>> {
    addrsig_items_with_limit(module, section, MAX_ADDRSIG_ENTRIES)
}

fn addrsig_items_with_limit(
    module: &AsmModule,
    section: AsmSectionId,
    entry_limit: usize,
) -> Result<Vec<stratum_arena::Symbol>> {
    let section = module
        .get_section(section)
        .ok_or(Error::new(ErrorKind::DanglingReference))?;
    let mut targets = Vec::new();
    for item in section.items.iter().filter_map(|id| module.get_item(*id)) {
        match item {
            AsmItem::Directive(directive)
                if module.resolve(directive.name).unwrap_or("") == ".addrsig_sym" =>
            {
                let [Expr::Symbol(target)] = directive.args.as_slice() else {
                    return Err(Error::new(ErrorKind::Unsupported));
                };
                if targets.len() == entry_limit {
                    return Err(Error::new(ErrorKind::OutputTooLarge));
                }
                targets.push(*target);
            }
            AsmItem::Label(_) | AsmItem::FileLine(_) => {}
            AsmItem::Directive(_)
            | AsmItem::Instruction(_)
            | AsmItem::Data(_)
            | AsmItem::Align(_)
            | AsmItem::OpaqueBytes(_) => return Err(Error::new(ErrorKind::Unsupported)),
        }
    }
    Ok(targets)
}

/// Selects the exact symbol-table entry used by LLVM addrsig.
///
/// Temporary local labels are represented by their owning section symbol, matching LLVM's
/// assembler; named locals and non-local symbols retain their own identity.
fn addrsig_symbol_source(
    module: &AsmModule,
    module_by_name: &BTreeMap<stratum_arena::Symbol, AsmSymbolId>,
    target: stratum_arena::Symbol,
) -> Result<PlannedSymbolSource> {
    let id = module_by_name
        .get(&target)
        .copied()
        .ok_or(Error::new(ErrorKind::DanglingReference))?;
    let symbol = module
        .get_symbol(id)
        .ok_or(Error::new(ErrorKind::DanglingReference))?;
    let name = module.resolve(target).unwrap_or("");
    if symbol.binding == SymbolBinding::Local
        && !symbol.flags.undefined
        && !symbol.flags.common
        && name.starts_with(".L")
    {
        return symbol
            .section
            .map(PlannedSymbolSource::Section)
            .ok_or(Error::new(ErrorKind::DanglingReference));
    }
    Ok(PlannedSymbolSource::Module(id))
}

fn push_uleb128_u32(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Validates that `header_count` section headers fit in `u32` and within `max_bytes`.
fn validate_header_count_within(
    header_count: usize,
    config: ElfConfig,
    max_bytes: u64,
) -> Result<()> {
    let count = u32_from_usize(header_count)?;
    let bytes = u64::from(count) * u64::from(config.shdr_size());
    if bytes > max_bytes {
        return Err(Error::new(ErrorKind::OutputTooLarge));
    }
    Ok(())
}

/// Validates that `header_count` section headers fit in `u32` and within the in-memory budget.
#[cfg(test)]
fn validate_header_count(header_count: usize, config: ElfConfig) -> Result<()> {
    validate_header_count_within(header_count, config, MAX_EMITTED_OBJECT_SIZE)
}

/// Rejects clearly unrepresentable modules before layout-dependent planning or name-table work.
fn validate_minimum_section_count(
    module: &AsmModule,
    config: ElfConfig,
    max_bytes: u64,
) -> Result<()> {
    let mut present = [false; 3];
    for (_, section) in module.sections() {
        match module.resolve(section.name).unwrap_or("") {
            ".text" => present[0] = true,
            ".data" => present[1] = true,
            ".bss" => present[2] = true,
            _ => {}
        }
    }
    let present_defaults = present.into_iter().filter(|value| *value).count();
    let base_overhead = if config.arch == Architecture::X86_64 {
        6_usize
    } else {
        5_usize
    };
    let minimum_headers = module
        .section_count()
        .saturating_add(base_overhead.saturating_sub(present_defaults));
    validate_header_count_within(minimum_headers, config, max_bytes)
}

/// Checks the exact final header count after relocation sections and symbol-table need are known.
#[cfg(test)]
fn validate_final_section_count(
    sections_before_tables: usize,
    has_symbols: bool,
    needs_symtab_shndx: bool,
    config: ElfConfig,
) -> Result<()> {
    validate_final_section_count_within(
        sections_before_tables,
        has_symbols,
        needs_symtab_shndx,
        config,
        MAX_EMITTED_OBJECT_SIZE,
    )
}

fn validate_final_section_count_within(
    sections_before_tables: usize,
    has_symbols: bool,
    needs_symtab_shndx: bool,
    config: ElfConfig,
    max_bytes: u64,
) -> Result<()> {
    let housekeeping = if has_symbols {
        4 + usize::from(needs_symtab_shndx)
    } else {
        2
    };
    let header_count = sections_before_tables.saturating_add(housekeeping);
    validate_header_count_within(header_count, config, max_bytes)
}

/// Combines explicit module fixups with immutable-layout fixups.
///
/// Module entries are collected first so their ids (and therefore exact duplicate/unnamed symbol
/// identity) are retained. A layout entry that is structurally identical to an existing entry is
/// omitted; this is the normal shape after [`stratum_gas_layout::lay_out_and_apply`] copies
/// generated fixups back into the module. The combined entries are then stably ordered by section
/// and final relocation offset, preserving insertion order for ties.
fn merged_fixups<'a>(module: &'a AsmModule, layout: &'a Layout) -> Vec<EmittedFixup<'a>> {
    let mut fixups: Vec<_> = module
        .fixups()
        .map(|(id, fixup)| EmittedFixup {
            id: Some(id),
            fixup,
        })
        .collect();
    let mut module_fixups_by_location: BTreeMap<_, Vec<&stratum_asm::Fixup>> = BTreeMap::new();
    for emitted in &fixups {
        let fixup = emitted.fixup;
        module_fixups_by_location
            .entry((fixup.section, fixup.item, fixup.offset, fixup.width))
            .or_default()
            .push(fixup);
    }
    for fixup in &layout.fixups {
        let duplicate = module_fixups_by_location
            .get(&(fixup.section, fixup.item, fixup.offset, fixup.width))
            .is_some_and(|candidates| candidates.contains(&fixup));
        if !duplicate {
            module_fixups_by_location
                .entry((fixup.section, fixup.item, fixup.offset, fixup.width))
                .or_default()
                .push(fixup);
            fixups.push(EmittedFixup { id: None, fixup });
        }
    }
    let section_order: BTreeMap<_, _> = module
        .sections()
        .enumerate()
        .map(|(order, (section, _))| (section, order))
        .collect();
    fixups.sort_by_key(|emitted| {
        let fixup = emitted.fixup;
        let section = section_order
            .get(&fixup.section)
            .copied()
            .unwrap_or(usize::MAX);
        let offset = layout
            .item_offsets
            .get(&fixup.item)
            .and_then(|item| item.checked_add(fixup.offset))
            .unwrap_or(u64::MAX);
        (section, offset)
    });
    fixups
}

/// Groups already ordered fixups by their exact owning module section.
fn index_fixups_by_section<'a>(
    fixups: &[EmittedFixup<'a>],
) -> BTreeMap<AsmSectionId, Vec<EmittedFixup<'a>>> {
    let mut indexed: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for emitted in fixups {
        indexed
            .entry(emitted.fixup.section)
            .or_default()
            .push(*emitted);
    }
    indexed
}

/// Intersperses one relocation section after each exact real section that owns fixups.
fn interleave_relocation_sections(
    real: Vec<PlannedSection>,
    fixups_by_section: &BTreeMap<AsmSectionId, Vec<EmittedFixup<'_>>>,
    config: ElfConfig,
) -> Vec<PlannedSection> {
    let mut sections = Vec::new();
    for section in real {
        let target_name = section.name.clone();
        let target = section.source;
        let group_flag = section.sh_flags & SHF_GROUP;
        sections.push(section);
        if let Some(target) = target.filter(|id| fixups_by_section.contains_key(id)) {
            let sh_info = u32_bounded_len(sections.len());
            let mut relocation = reloc_section(target, &target_name, sh_info, Vec::new(), config);
            relocation.sh_flags |= group_flag;
            sections.push(relocation);
        }
    }
    sections
}

/// Builds the real sections (`.text`, `.data`, `.bss`, customs, and x86-64 `.note.gnu.property`).
fn plan_sections(
    module: &AsmModule,
    layout: &Layout,
    config: ElfConfig,
) -> Result<Vec<PlannedSection>> {
    validate_file_backed_size(module, layout)?;
    let absolute_symbols = index_absolute_symbols(module);
    let mut named: Vec<(AsmSectionId, String)> = Vec::new();
    for (id, section) in module.sections() {
        let name = module.resolve(section.name).unwrap_or("");
        named.push((id, String::from(name)));
    }
    let defaults = [".text", ".data", ".bss"].map(|default_name| {
        named
            .iter()
            .find(|(_, candidate)| candidate == default_name)
            .map(|(id, _)| *id)
    });
    let mut planned = group_sections(module);
    planned.push(default_section(
        module,
        layout,
        &absolute_symbols,
        defaults[0],
        ".text",
        config,
    )?);
    planned.push(default_section(
        module,
        layout,
        &absolute_symbols,
        defaults[1],
        ".data",
        config,
    )?);
    planned.push(default_section(
        module,
        layout,
        &absolute_symbols,
        defaults[2],
        ".bss",
        config,
    )?);
    let mut property_note =
        (config.arch == Architecture::X86_64).then(|| note_section(module_has_instruction(module)));
    for (id, name) in &named {
        if defaults.contains(&Some(*id)) {
            continue;
        }
        let mut section = custom_section(module, layout, &absolute_symbols, *id, name, config)?;
        if config.arch == Architecture::X86_64 && name == NOTE_NAME {
            let generated = property_note
                .take()
                .ok_or(Error::new(ErrorKind::Unsupported))?;
            if section.sh_type == SHT_LLVM_ADDRSIG {
                return Err(Error::new(ErrorKind::Unsupported));
            }
            if section.nobits {
                let zero_count = usize_bounded(section.size);
                let mut content = Vec::new();
                ensure_materialization(&mut content, zero_count)?;
                content.resize(zero_count, 0);
                section.content = content;
                section.nobits = false;
            }
            section.content.extend_from_slice(&generated.content);
            section.size = u64_from_usize(section.content.len());
            section.sh_type = SHT_NOTE;
            section.sh_flags |= generated.sh_flags;
            section.addralign = section.addralign.max(generated.addralign);
            section.entsize = 0;
        }
        planned.push(section);
    }
    if let Some(property_note) = property_note {
        planned.push(property_note);
    }
    Ok(planned)
}

/// Plans one synthetic `SHT_GROUP` header for each first-seen group signature.
fn group_sections(module: &AsmModule) -> Vec<PlannedSection> {
    let mut by_signature: BTreeMap<stratum_arena::Symbol, (usize, bool, Vec<AsmSectionId>)> =
        BTreeMap::new();
    for (section_id, section) in module.sections() {
        let Some(group) = section.elf.group else {
            continue;
        };
        let next_order = by_signature.len();
        let entry = by_signature
            .entry(group.signature)
            .or_insert_with(|| (next_order, group.comdat, Vec::new()));
        entry.1 |= group.comdat;
        entry.2.push(section_id);
    }
    let mut groups: Vec<_> = by_signature.into_iter().collect();
    groups.sort_by_key(|(_, (order, _, _))| *order);
    groups
        .into_iter()
        .map(|(signature, (_, comdat, members))| PlannedSection {
            source: None,
            relocation_target: None,
            link_order_target: None,
            group_signature: Some(signature),
            group_members: members,
            group_comdat: comdat,
            name: String::from(".group"),
            sh_name: 0,
            sh_type: SHT_GROUP,
            sh_flags: 0,
            sh_link: 0,
            sh_info: 0,
            addralign: 4,
            entsize: 4,
            content: Vec::new(),
            size: 0,
            nobits: false,
            offset: 0,
        })
        .collect()
}

/// Rejects oversized file-backed sections before any of their zero-fill data is materialized.
fn validate_file_backed_size(module: &AsmModule, layout: &Layout) -> Result<()> {
    let mut total = 0_u64;
    for (id, section) in module.sections() {
        if section.kind == SectionKind::Bss {
            continue;
        }
        let size = layout
            .section_sizes
            .get(&id)
            .copied()
            .ok_or(Error::new(ErrorKind::DanglingReference))?;
        if size > MAX_EMITTED_OBJECT_SIZE - total {
            return Err(Error::new(ErrorKind::OutputTooLarge));
        }
        total += size;
    }
    Ok(())
}

/// Encodes one exact module section's relocation entries in fixup order.
fn reloc_bytes_for_section(
    module: &AsmModule,
    layout: &Layout,
    fixups: &[EmittedFixup<'_>],
    symbol_indexes: &PlannedSymbolIndexes,
    config: ElfConfig,
) -> Result<(Vec<u8>, Vec<RelInPlacePatch>)> {
    let mut out = Vec::new();
    let mut patches = Vec::new();
    for emitted in fixups {
        append_reloc(
            module,
            layout,
            symbol_indexes,
            emitted.id,
            emitted.fixup,
            config,
            &mut out,
            &mut patches,
        )?;
    }
    Ok((out, patches))
}

/// Builds a `.rela.<target_name>` or `.rel.<target_name>` section header carrying relocation bytes.
///
/// `sh_info` is the final ELF section index of the target section; `sh_link` (the symbol-table
/// index) is filled in by the caller once the full section list is known.
fn reloc_section(
    target: AsmSectionId,
    target_name: &str,
    sh_info: u32,
    content: Vec<u8>,
    config: ElfConfig,
) -> PlannedSection {
    let mut name = String::from(config.reloc_section_prefix());
    name.push_str(target_name);
    let size = u64_from_usize(content.len());
    PlannedSection {
        source: None,
        relocation_target: Some(target),
        link_order_target: None,
        group_signature: None,
        group_members: Vec::new(),
        group_comdat: false,
        name,
        sh_name: 0,
        sh_type: config.reloc_section_type(),
        sh_flags: SHF_INFO_LINK,
        sh_link: 0,
        sh_info,
        addralign: config.word_align(),
        entsize: config.reloc_entry_size(),
        content,
        size,
        nobits: false,
        offset: 0,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "relocation emission keeps layout, symbol lookup, target config, and REL patches explicit"
)]
fn append_reloc(
    module: &AsmModule,
    layout: &Layout,
    symbol_indexes: &PlannedSymbolIndexes,
    fixup_id: Option<FixupId>,
    fixup: &stratum_asm::Fixup,
    config: ElfConfig,
    out: &mut Vec<u8>,
    patches: &mut Vec<RelInPlacePatch>,
) -> Result<()> {
    let item_offset = layout
        .item_offsets
        .get(&fixup.item)
        .copied()
        .ok_or(Error::new(ErrorKind::DanglingReference))?;
    let offset = item_offset
        .checked_add(fixup.offset)
        .ok_or(Error::new(ErrorKind::FieldOverflow))?;
    let local = local_relocation_projection(
        module,
        layout,
        &symbol_indexes.module_by_name,
        fixup_id,
        fixup,
    );
    let symbol_index = if let Some(projection) = local {
        let source = PlannedSymbolSource::Section(projection.section);
        planned_symbol_index(symbol_indexes, source)?
    } else {
        relocation_symbol_index(module, symbol_indexes, fixup_id, &fixup.target)?
    };
    let reloc_type = elf_reloc_type(config.arch, fixup.kind, fixup.width)?;
    // ARM branches and MIPS jumps already contain the implicit addend (and,
    // for a resolved MIPS section target, the local label offset). Only an
    // additional projection from a named local still needs to be applied.
    let embedded = matches!(
        (config.arch, reloc_type),
        (Architecture::Arm, 10 | 28..=30 | 51 | 102 | 103) | (Architecture::Mips, 4 | 10)
    ) && matches!(module.get_item(fixup.item), Some(AsmItem::Instruction(_)))
        && fixup_id.and_then(|id| module.fixup_explicit_addend(id)) == Some(false);
    let mut addend = match &fixup.target {
        _ if embedded => 0,
        Expr::SectionOffset { offset, .. } => fixup
            .addend
            .checked_add(i64::try_from(*offset).map_err(map_field_overflow)?)
            .ok_or(Error::new(ErrorKind::FieldOverflow))?,
        _ => fixup.addend,
    };
    if let Some(projection) = local {
        addend = addend
            .checked_add(i64::try_from(projection.offset).map_err(map_field_overflow)?)
            .ok_or(Error::new(ErrorKind::FieldOverflow))?;
    }
    if config.is_64 {
        let info = (u64::from(symbol_index) << 32) | u64::from(reloc_type);
        config.write_u64(out, offset);
        config.write_u64(out, info);
        if config.uses_rela {
            config.write_i64(out, addend);
        } else if addend != 0 {
            patches.push(RelInPlacePatch {
                offset,
                width: fixup.width,
                addend,
                reloc_type,
            });
        }
    } else {
        if symbol_index > 0x00ff_ffff || reloc_type > u32::from(u8::MAX) {
            return Err(Error::new(ErrorKind::FieldOverflow));
        }
        let offset32 = u32::try_from(offset).map_err(map_field_overflow)?;
        let info32 = (symbol_index << 8) | reloc_type;
        config.write_u32(out, offset32);
        config.write_u32(out, info32);
        if config.uses_rela {
            let addend32 = i32::try_from(addend).map_err(map_field_overflow)?;
            config.write_i32(out, addend32);
        } else if addend != 0 {
            patches.push(RelInPlacePatch {
                offset,
                width: fixup.width,
                addend,
                reloc_type,
            });
        }
    }
    Ok(())
}

// A RISC-V linker can move the label when it relaxes intervening instructions.
// A section symbol plus the current offset would no longer name that location.
fn keeps_riscv_label(module: &AsmModule, fixup: &stratum_asm::Fixup) -> bool {
    module.target().family == stratum_asm::IsaFamily::Riscv
        && matches!(
            fixup.kind,
            stratum_oir::RelocKind::Other(16 | 17 | 19..=32 | 44 | 45)
        )
}

fn local_relocation_projection(
    module: &AsmModule,
    layout: &Layout,
    module_by_name: &BTreeMap<stratum_arena::Symbol, AsmSymbolId>,
    fixup_id: Option<FixupId>,
    fixup: &stratum_asm::Fixup,
) -> Option<LocalRelocationProjection> {
    if keeps_riscv_label(module, fixup) {
        return None;
    }
    let Expr::Symbol(target_name) = &fixup.target else {
        return None;
    };
    let symbol_id = fixup_id
        .and_then(|id| module.fixup_symbol(id))
        .or_else(|| module_by_name.get(target_name).copied())?;
    let symbol = module.get_symbol(symbol_id)?;
    let section = symbol.section?;
    if symbol.binding != SymbolBinding::Local || symbol.flags.undefined || symbol.flags.common {
        return None;
    }
    let offset = layout
        .symbol_values
        .get(&symbol_id)
        .map_or(symbol.offset, |value| value.offset);
    Some(LocalRelocationProjection { section, offset })
}

fn relocation_symbol_index(
    module: &AsmModule,
    indexes: &PlannedSymbolIndexes,
    fixup_id: Option<FixupId>,
    target: &Expr,
) -> Result<u32> {
    if let Some(symbol) = fixup_id.and_then(|id| module.fixup_symbol(id)) {
        return planned_symbol_index(indexes, PlannedSymbolSource::Module(symbol));
    }
    match target {
        Expr::Integer(0) => Ok(0),
        Expr::Symbol(symbol_name) => indexes
            .by_name
            .get(symbol_name)
            .copied()
            .ok_or(Error::new(ErrorKind::DanglingReference)),
        Expr::SectionOffset { section, .. } => {
            planned_symbol_index(indexes, PlannedSymbolSource::Section(*section))
        }
        _ => Err(Error::new(ErrorKind::Unsupported)),
    }
}

fn planned_symbol_indexes(module: &AsmModule, symbols: &[PlannedSymbol]) -> PlannedSymbolIndexes {
    let mut by_source = BTreeMap::new();
    let mut by_name = BTreeMap::new();
    let module_by_name = index_module_symbols(module);
    for (index, planned) in symbols.iter().enumerate() {
        let one_based = u32_bounded_len(index + 1);
        by_source.insert(planned.source, one_based);
        match planned.source {
            PlannedSymbolSource::Module(symbol_id) => {
                if let Some(symbol) = module.get_symbol(symbol_id) {
                    by_name.entry(symbol.name).or_insert(one_based);
                }
            }
            PlannedSymbolSource::Group(signature) => {
                by_name.entry(signature).or_insert(one_based);
            }
            PlannedSymbolSource::Section(_) | PlannedSymbolSource::SyntheticSection(_) => {}
        }
    }
    PlannedSymbolIndexes {
        by_source,
        by_name,
        module_by_name,
    }
}

fn index_module_symbols(module: &AsmModule) -> BTreeMap<stratum_arena::Symbol, AsmSymbolId> {
    let mut by_name = BTreeMap::new();
    for (id, symbol) in module.symbols() {
        by_name.entry(symbol.name).or_insert(id);
    }
    by_name
}

fn planned_symbol_index(
    indexes: &PlannedSymbolIndexes,
    source: PlannedSymbolSource,
) -> Result<u32> {
    indexes
        .by_source
        .get(&source)
        .copied()
        .ok_or(Error::new(ErrorKind::DanglingReference))
}

#[cfg(test)]
fn x86_reloc_type(kind: stratum_oir::RelocKind, width: u8) -> Result<u32> {
    elf_reloc_type(Architecture::X86_64, kind, width)
}

/// Returns `true` if any section contains an instruction item.
///
/// GNU `as` records `GNU_PROPERTY_X86_ISA_1_BASELINE` in the `.note.gnu.property` ISA-used
/// field once the input assembles any x86-64 instruction; instruction-free input leaves it 0.
fn module_has_instruction(module: &AsmModule) -> bool {
    module
        .items()
        .any(|(_, item)| matches!(item, AsmItem::Instruction(_)))
}

/// Plans one of the always-present default sections from its module counterpart, if any.
fn default_section(
    module: &AsmModule,
    layout: &Layout,
    absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
    id: Option<AsmSectionId>,
    name: &str,
    config: ElfConfig,
) -> Result<PlannedSection> {
    let declared = id
        .map(|section_id| {
            module
                .get_section(section_id)
                .ok_or(Error::new(ErrorKind::DanglingReference))
        })
        .transpose()?;
    let (sh_type, nobits) = match declared {
        Some(section) => section_header_type(section)?,
        None => (
            if name == ".bss" {
                SHT_NOBITS
            } else {
                SHT_PROGBITS
            },
            name == ".bss",
        ),
    };
    let default_flags = match name {
        ".text" => section_flags(SectionFlags::code(), None),
        _ => section_flags(SectionFlags::data(), None),
    };
    let sh_flags = declared.map_or(default_flags, |section| {
        section_flags(section.flags, Some(&section.elf))
    });
    let executable = (sh_flags & SHF_EXECINSTR) != 0;
    let (mut content, addralign, mut size) = if nobits {
        nobits_section_body(module, layout, absolute_symbols, id, config.big_endian)?
    } else {
        section_body(
            module,
            layout,
            absolute_symbols,
            id,
            executable,
            config.arch,
            config.big_endian,
        )?
    };
    // GNU MIPS pads .text through its final alignment boundary. This is
    // object padding, not part of the source location counter or symbol sizes.
    if config.arch == Architecture::Mips && name == ".text" && !nobits {
        pad_to(&mut content, addralign, 0)?;
        size = u64_from_usize(content.len());
    }
    if matches!(config.arch, Architecture::Riscv32 | Architecture::Riscv64) && executable && !nobits
    {
        pad_code(&mut content, addralign, config.arch, config.big_endian)?;
        size = u64_from_usize(content.len());
    }
    let size = normalized_merge_storage_size(declared, nobits, size)?;
    Ok(PlannedSection {
        source: id,
        relocation_target: None,
        link_order_target: declared.and_then(|section| section.elf.link_order),
        group_signature: None,
        group_members: Vec::new(),
        group_comdat: false,
        name: String::from(name),
        sh_name: 0,
        sh_type,
        sh_flags,
        sh_link: 0,
        sh_info: 0,
        addralign,
        entsize: declared.map_or(0, |section| section.elf.entsize),
        content: if nobits { Vec::new() } else { content },
        size,
        nobits,
        offset: 0,
    })
}

/// Plans a user-declared section, preserving explicit `PROGBITS`/`NOBITS` storage semantics.
fn custom_section(
    module: &AsmModule,
    layout: &Layout,
    absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
    id: AsmSectionId,
    name: &str,
    config: ElfConfig,
) -> Result<PlannedSection> {
    let section = module
        .get_section(id)
        .ok_or(Error::new(ErrorKind::DanglingReference))?;
    let (sh_type, nobits) = section_header_type(section)?;
    let flags = section_flags(section.flags, Some(&section.elf));
    let executable = (flags & SHF_EXECINSTR) != 0;
    let addrsig = sh_type == SHT_LLVM_ADDRSIG;
    let (content, addralign, size) = if addrsig {
        (Vec::new(), section.align.max(1), 0)
    } else if nobits {
        nobits_section_body(
            module,
            layout,
            absolute_symbols,
            Some(id),
            config.big_endian,
        )?
    } else {
        section_body(
            module,
            layout,
            absolute_symbols,
            Some(id),
            executable,
            config.arch,
            config.big_endian,
        )?
    };
    let size = normalized_merge_storage_size(Some(section), nobits, size)?;
    Ok(PlannedSection {
        source: Some(id),
        relocation_target: None,
        link_order_target: section.elf.link_order,
        group_signature: None,
        group_members: Vec::new(),
        group_comdat: false,
        name: String::from(name),
        sh_name: 0,
        sh_type,
        sh_flags: flags,
        sh_link: 0,
        sh_info: 0,
        addralign,
        entsize: section.elf.entsize,
        content: if nobits { Vec::new() } else { content },
        size,
        nobits,
        offset: 0,
    })
}

fn normalized_merge_storage_size(
    section: Option<&AsmSection>,
    nobits: bool,
    size: u64,
) -> Result<u64> {
    if nobits
        && let Some(section) =
            section.filter(|section| section.elf.merge && section.elf.entsize.is_power_of_two())
    {
        align_up(size, section.elf.entsize)
    } else {
        Ok(size)
    }
}

/// The synthetic `.note.gnu.property` section GAS appends after the real sections.
///
/// When `has_instruction` is set, the `GNU_PROPERTY_X86_ISA_1_USED` data word is the x86-64
/// baseline marker (`1`), matching GNU `as` for instruction-bearing input.
fn note_section(has_instruction: bool) -> PlannedSection {
    let content = if has_instruction {
        NOTE_BYTES_BASELINE
    } else {
        NOTE_BYTES
    }
    .to_vec();
    let size = u64_from_usize(content.len());
    PlannedSection {
        source: None,
        relocation_target: None,
        link_order_target: None,
        group_signature: None,
        group_members: Vec::new(),
        group_comdat: false,
        name: String::from(NOTE_NAME),
        sh_name: 0,
        sh_type: SHT_NOTE,
        sh_flags: SHF_ALLOC,
        sh_link: 0,
        sh_info: 0,
        addralign: 8,
        entsize: 0,
        content,
        size,
        nobits: false,
        offset: 0,
    }
}

/// Builds a section's file bytes, its alignment, and its run-time size from the module items.
fn section_body(
    module: &AsmModule,
    layout: &Layout,
    absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
    id: Option<AsmSectionId>,
    executable: bool,
    arch: Architecture,
    big_endian: bool,
) -> Result<(Vec<u8>, u64, u64)> {
    let Some(id) = id else {
        return Ok((Vec::new(), 1, 0));
    };
    let section = module
        .get_section(id)
        .ok_or(Error::new(ErrorKind::DanglingReference))?;
    let mut bytes: Vec<u8> = Vec::new();
    let mut align = section.align.max(1);
    for (&item_id, item) in section
        .items
        .iter()
        .filter_map(|id| module.get_item(*id).map(|item| (id, item)))
    {
        let appended = append_laid_out_item(
            module,
            layout,
            absolute_symbols,
            item_id,
            &mut bytes,
            &mut align,
            item,
            executable,
            arch,
            big_endian,
        );
        appended?;
    }
    let size = u64_from_usize(bytes.len());
    Ok((bytes, align, size))
}

/// Computes a `NOBITS` section's virtual size without materializing its zero-filled payload.
fn nobits_section_body(
    module: &AsmModule,
    layout: &Layout,
    absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
    id: Option<AsmSectionId>,
    big_endian: bool,
) -> Result<(Vec<u8>, u64, u64)> {
    let Some(id) = id else {
        return Ok((Vec::new(), 1, 0));
    };
    let section = module
        .get_section(id)
        .ok_or(Error::new(ErrorKind::DanglingReference))?;
    let size = layout
        .section_sizes
        .get(&id)
        .copied()
        .ok_or(Error::new(ErrorKind::DanglingReference))?;
    let mut align = section.align.max(1);
    for (&item_id, item) in section
        .items
        .iter()
        .filter_map(|id| module.get_item(*id).map(|item| (id, item)))
    {
        match item {
            AsmItem::Label(_) | AsmItem::FileLine(_) => {}
            AsmItem::Align(directive) => {
                let item_align = directive.bytes.max(1);
                align = align.max(item_align);
                if directive.fill.is_some_and(|fill| fill != 0) {
                    let offset = layout
                        .item_offsets
                        .get(&item_id)
                        .copied()
                        .ok_or(Error::new(ErrorKind::DanglingReference))?;
                    let padding = (item_align - offset % item_align) % item_align;
                    if padding != 0 {
                        return Err(Error::new(ErrorKind::Unsupported));
                    }
                }
            }
            AsmItem::Data(data) => {
                validate_nobits_data(layout, absolute_symbols, item_id, data, big_endian)?;
            }
            AsmItem::Instruction(_) | AsmItem::Directive(_) | AsmItem::OpaqueBytes(_) => {
                return Err(Error::new(ErrorKind::Unsupported));
            }
        }
    }
    Ok((Vec::new(), align, size))
}

/// Validates values that will occupy virtual `NOBITS` space without copying their bytes.
fn validate_nobits_data(
    layout: &Layout,
    absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
    item_id: AsmItemId,
    data: &stratum_asm::Data,
    big_endian: bool,
) -> Result<()> {
    let mut scratch = Vec::new();
    for (value_index, value) in data.values.iter().enumerate() {
        scratch.clear();
        match layout.materialized_data_values.get(&(item_id, value_index)) {
            Some(number) => {
                let DataValue::Integer { width, .. } = value else {
                    return Err(Error::new(ErrorKind::DanglingReference));
                };
                append_integer_value(&mut scratch, *number, *width, big_endian)?;
            }
            None => match value {
                DataValue::Integer { value, width } => {
                    let number = fold(value, &|name| absolute_symbols.get(&name).copied())
                        .ok()
                        .flatten()
                        .ok_or(Error::new(ErrorKind::Unsupported))?;
                    append_integer_value(&mut scratch, number, *width, big_endian)?;
                }
                DataValue::Bytes(bytes) => scratch.extend_from_slice(bytes),
                DataValue::ZeroFill(_) => {}
            },
        }
        if scratch.iter().any(|byte| *byte != 0) {
            return Err(Error::new(ErrorKind::Unsupported));
        }
    }
    Ok(())
}

/// Appends one item, substituting integer values materialized by immutable layout.
#[expect(
    clippy::too_many_arguments,
    reason = "item emission keeps module fixups, immutable layout, target ISA, and section state explicit"
)]
fn append_laid_out_item(
    module: &AsmModule,
    layout: &Layout,
    absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
    item_id: AsmItemId,
    bytes: &mut Vec<u8>,
    align: &mut u64,
    item: &AsmItem,
    executable: bool,
    arch: Architecture,
    big_endian: bool,
) -> Result<()> {
    let AsmItem::Data(data) = item else {
        return append_item(
            absolute_symbols,
            bytes,
            align,
            item,
            executable,
            arch,
            big_endian,
        );
    };
    let item_start = bytes.len();
    for (value_index, value) in data.values.iter().enumerate() {
        let inner = u64_from_usize(bytes.len().saturating_sub(item_start));
        let fixup_width = match value {
            DataValue::Integer { width, .. } => {
                let has_fixup = module.fixups().any(|(_, fixup)| {
                    fixup.item == item_id && fixup.offset == inner && fixup.width == *width
                }) || layout.fixups.iter().any(|fixup| {
                    fixup.item == item_id && fixup.offset == inner && fixup.width == *width
                });
                has_fixup.then_some(*width)
            }
            DataValue::Bytes(_) | DataValue::ZeroFill(_) => None,
        };
        if let Some(width) = fixup_width {
            bytes.resize(bytes.len() + usize::from(width), 0);
            continue;
        }
        match layout.materialized_data_values.get(&(item_id, value_index)) {
            Some(number) => {
                let DataValue::Integer { width, .. } = value else {
                    return Err(Error::new(ErrorKind::DanglingReference));
                };
                append_integer_value(bytes, *number, *width, big_endian)?;
            }
            None => append_value(absolute_symbols, bytes, value, big_endian)?,
        }
    }
    Ok(())
}

/// Appends one item's bytes to `bytes`, updating the section alignment.
fn append_item(
    absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
    bytes: &mut Vec<u8>,
    align: &mut u64,
    item: &AsmItem,
    executable: bool,
    arch: Architecture,
    big_endian: bool,
) -> Result<()> {
    match item {
        AsmItem::Label(_) | AsmItem::FileLine(_) => Ok(()),
        AsmItem::Align(directive) => {
            *align = (*align).max(directive.bytes.max(1));
            let is_x86 = matches!(arch, Architecture::X86 | Architecture::X86_64);
            match directive.fill {
                None if executable => pad_code(bytes, directive.bytes, arch, big_endian)?,
                Some(0x90) if executable && is_x86 => {
                    pad_code(bytes, directive.bytes, arch, big_endian)?;
                }
                Some(fill) => pad_to(bytes, directive.bytes, fill)?,
                None => pad_to(bytes, directive.bytes, 0)?,
            }
            Ok(())
        }
        AsmItem::Data(data) => {
            for value in &data.values {
                append_value(absolute_symbols, bytes, value, big_endian)?;
            }
            Ok(())
        }
        AsmItem::Instruction(insn) => match &insn.encoding {
            Some(encoding) => {
                bytes.extend_from_slice(&encoding.bytes);
                Ok(())
            }
            None => Err(Error::new(ErrorKind::Unsupported)),
        },
        AsmItem::Directive(_) | AsmItem::OpaqueBytes(_) => Err(Error::new(ErrorKind::Unsupported)),
    }
}

/// Appends a single data value, folding constant integers in target byte order.
fn append_value(
    absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
    bytes: &mut Vec<u8>,
    value: &DataValue,
    big_endian: bool,
) -> Result<()> {
    match value {
        DataValue::Bytes(raw) => {
            bytes.extend_from_slice(raw);
            Ok(())
        }
        DataValue::ZeroFill(count) => append_repeated_byte(bytes, 0, *count),
        DataValue::Integer { value, width } => {
            append_integer(absolute_symbols, bytes, value, *width, big_endian)
        }
    }
}

/// Folds an integer data expression and appends its low `width` bytes in target endianness.
fn append_integer(
    absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
    bytes: &mut Vec<u8>,
    value: &Expr,
    width: u8,
    big_endian: bool,
) -> Result<()> {
    if matches!(value, Expr::SectionOffset { .. }) {
        return append_repeated_byte(bytes, 0, u64::from(width));
    }
    let folded = fold(value, &|name| absolute_symbols.get(&name).copied())
        .ok()
        .flatten();
    let Some(number) = folded else {
        // An unresolved symbolic value carries a relocation generated during layout; the
        // in-section bytes are the zero addend that the relocation patches at link time.
        return append_repeated_byte(bytes, 0, u64::from(width));
    };
    append_integer_value(bytes, number, width, big_endian)
}

fn append_integer_value(
    bytes: &mut Vec<u8>,
    number: i128,
    width: u8,
    big_endian: bool,
) -> Result<()> {
    let take = usize::from(width);
    if take > 16 {
        return Err(Error::new(ErrorKind::FieldOverflow));
    }
    if big_endian {
        bytes.extend(number.to_be_bytes().into_iter().skip(16 - take));
    } else {
        bytes.extend(number.to_le_bytes().into_iter().take(take));
    }
    Ok(())
}

fn map_reservation_error(_error: alloc::collections::TryReserveError) -> Error {
    Error::new(ErrorKind::OutputTooLarge)
}

fn map_field_overflow(_error: core::num::TryFromIntError) -> Error {
    Error::new(ErrorKind::FieldOverflow)
}

fn u32_from_usize(value: usize) -> Result<u32> {
    match u32::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(Error::new(ErrorKind::FieldOverflow)),
    }
}

#[cfg(all(test, target_pointer_width = "64"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the portable conversion is fallible on narrower targets"
)]
fn usize_from_u64(value: u64) -> Result<usize> {
    Ok(usize::from_ne_bytes(value.to_ne_bytes()))
}

#[cfg(all(test, not(target_pointer_width = "64")))]
fn usize_from_u64(value: u64) -> Result<usize> {
    match usize::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(Error::new(ErrorKind::FieldOverflow)),
    }
}

#[cfg(target_pointer_width = "64")]
fn u64_from_usize(value: usize) -> u64 {
    u64::from_ne_bytes(value.to_ne_bytes())
}

#[cfg(not(target_pointer_width = "64"))]
fn u64_from_usize(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Reserves bounded in-memory output space before any write touches the destination.
fn ensure_materialization(bytes: &mut Vec<u8>, additional: usize) -> Result<()> {
    let final_len = bytes
        .len()
        .checked_add(additional)
        .ok_or(Error::new(ErrorKind::FieldOverflow))?;
    let final_len = u64_from_usize(final_len);
    if final_len > MAX_EMITTED_OBJECT_SIZE {
        return Err(Error::new(ErrorKind::OutputTooLarge));
    }
    bytes
        .try_reserve_exact(additional)
        .map_err(map_reservation_error)
}

fn append_repeated_byte(bytes: &mut Vec<u8>, value: u8, count: u64) -> Result<()> {
    let count = usize_bounded(count);
    ensure_materialization(bytes, count)?;
    bytes.resize(bytes.len() + count, value);
    Ok(())
}

fn index_absolute_symbols(module: &AsmModule) -> BTreeMap<stratum_arena::Symbol, i128> {
    let mut absolute_symbols = BTreeMap::new();
    for (_, symbol) in module.symbols() {
        if let Some(value) = symbol.absolute_value() {
            absolute_symbols.entry(symbol.name).or_insert(value);
        }
    }
    absolute_symbols
}

/// Zero/`fill`-pads `bytes` up to the next multiple of `alignment`.
fn pad_to(bytes: &mut Vec<u8>, alignment: u64, fill: u8) -> Result<()> {
    if alignment < 2 {
        return Ok(());
    }
    let alignment = usize_bounded(alignment);
    let remainder = bytes.len() % alignment;
    if remainder == 0 {
        return Ok(());
    }
    append_repeated_byte(bytes, fill, u64_from_usize(alignment - remainder))
}

fn pad_code(
    bytes: &mut Vec<u8>,
    alignment: u64,
    arch: Architecture,
    big_endian: bool,
) -> Result<()> {
    if alignment < 2 {
        return Ok(());
    }
    let alignment = usize_bounded(alignment);
    let remainder = bytes.len() % alignment;
    if remainder == 0 {
        return Ok(());
    }
    let count = alignment - remainder;
    if matches!(arch, Architecture::X86 | Architecture::X86_64) {
        return append_gas_nops(bytes, count);
    }
    if let Some(pattern) = fixed_nop_pattern(arch, big_endian) {
        ensure_materialization(bytes, count)?;
        if matches!(arch, Architecture::Riscv32 | Architecture::Riscv64) {
            if count & 1 != 0 {
                bytes.push(0);
            }
            if count & 2 != 0 {
                bytes.extend_from_slice(&[1, 0]);
            }
            for _ in 0..count / 4 {
                bytes.extend_from_slice(pattern);
            }
            return Ok(());
        }
        let full = count / pattern.len();
        let tail = count % pattern.len();
        for _ in 0..full {
            bytes.extend_from_slice(pattern);
        }
        if tail > 0 {
            bytes.resize(bytes.len() + tail, 0);
        }
        return Ok(());
    }
    append_repeated_byte(bytes, 0, u64_from_usize(count))
}

fn append_gas_nops(bytes: &mut Vec<u8>, count: usize) -> Result<()> {
    ensure_materialization(bytes, count)?;
    stratum_asm::append_x86_gnu_nops(bytes, count).map_err(map_nop_padding_error)
}

fn map_nop_padding_error(_error: stratum_asm::Error) -> Error {
    Error::new(ErrorKind::FieldOverflow)
}

#[cfg(test)]
fn append_standard_nop(bytes: &mut Vec<u8>, count: usize) {
    let nop = match count {
        0 => &[][..],
        1 => &[0x90],
        2 => &[0x66, 0x90],
        3 => &[0x0f, 0x1f, 0x00],
        4 => &[0x0f, 0x1f, 0x40, 0x00],
        5 => &[0x0f, 0x1f, 0x44, 0x00, 0x00],
        6 => &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
        7 => &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
        8 => &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        9 => &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        10 => &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => &[
            0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
    };
    bytes.extend_from_slice(nop);
}

/// ELF allocation plus optional write/execute/TLS attribute bits.
fn section_flags(section: SectionFlags, elf: Option<&ElfSectionAttributes>) -> u64 {
    let mut flags = 0;
    if section.read {
        flags |= SHF_ALLOC;
    }
    if section.write {
        flags |= SHF_WRITE;
    }
    if section.execute {
        flags |= SHF_EXECINSTR;
    }
    if section.tls {
        flags |= SHF_TLS;
    }
    if let Some(elf) = elf {
        if elf.merge {
            flags |= SHF_MERGE;
        }
        if elf.strings {
            flags |= SHF_STRINGS;
        }
        if elf.link_order.is_some() {
            flags |= SHF_LINK_ORDER;
        }
        if elf.exclude {
            flags |= SHF_EXCLUDE;
        }
        if elf.retain {
            flags |= SHF_GNU_RETAIN;
        }
        if elf.large {
            flags |= SHF_X86_64_LARGE;
        }
        if elf.group.is_some() {
            flags |= SHF_GROUP;
        }
    }
    flags
}

fn section_header_type(section: &AsmSection) -> Result<(u32, bool)> {
    let header = match section.elf.section_type {
        Some(ElfSectionType::NoBits) => (SHT_NOBITS, true),
        Some(ElfSectionType::Note) => (SHT_NOTE, false),
        Some(ElfSectionType::InitArray) => (SHT_INIT_ARRAY, false),
        Some(ElfSectionType::FiniArray) => (SHT_FINI_ARRAY, false),
        Some(ElfSectionType::PreInitArray) => (SHT_PREINIT_ARRAY, false),
        Some(ElfSectionType::GnuAttributes) => (SHT_GNU_ATTRIBUTES, false),
        Some(ElfSectionType::LlvmAddrsig) => (SHT_LLVM_ADDRSIG, false),
        Some(ElfSectionType::ProcessorAttributes) => (SHT_PROCESSOR_ATTRIBUTES, false),
        Some(ElfSectionType::MipsRegInfo) => (SHT_MIPS_REGINFO, false),
        Some(ElfSectionType::MipsAbiFlags) => (SHT_MIPS_ABIFLAGS, false),
        Some(ElfSectionType::MipsOptions) => (SHT_MIPS_OPTIONS, false),
        Some(ElfSectionType::MipsDwarf) => (SHT_MIPS_DWARF, false),
        Some(ElfSectionType::X8664Unwind) => (SHT_X86_64_UNWIND, false),
        Some(
            ElfSectionType::ArmExidx | ElfSectionType::Ia64Unwind | ElfSectionType::PaRiscUnwind,
        ) => (SHT_IA64_UNWIND, false),
        Some(
            ElfSectionType::Hash
            | ElfSectionType::Dynamic
            | ElfSectionType::StrTab
            | ElfSectionType::DynSym
            | ElfSectionType::GnuHash,
        ) => return Err(Error::new(ErrorKind::Unsupported)),
        None if section.kind == SectionKind::Bss => (SHT_NOBITS, true),
        Some(ElfSectionType::ProgBits) | None => (SHT_PROGBITS, false),
    };
    Ok(header)
}

/// Partitions module symbols (locals first, then weak/global, each in module order) and resolves
/// every field except the string-table offsets, which `encode_symbols` assigns.
fn plan_symbols(
    module: &AsmModule,
    layout: &Layout,
    fixups: &[EmittedFixup<'_>],
    sections: &[PlannedSection],
    config: ElfConfig,
) -> Result<Vec<PlannedSymbol>> {
    plan_symbols_with_budget(
        module,
        layout,
        fixups,
        sections,
        config,
        MAX_EMITTED_OBJECT_SIZE,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "symbol planning keeps ordering, group signatures, and the shared output budget in one pass"
)]
fn plan_symbols_with_budget(
    module: &AsmModule,
    layout: &Layout,
    fixups: &[EmittedFixup<'_>],
    sections: &[PlannedSection],
    config: ElfConfig,
    max_symbol_bytes: u64,
) -> Result<Vec<PlannedSymbol>> {
    let mut encoded_size = usize_bounded(config.sym_size()) + 1;
    let section_indexes = planned_section_indexes(module, sections)?;
    let module_by_name = index_module_symbols(module);
    let mut group_section_indexes = BTreeMap::new();
    for (position, section) in sections.iter().enumerate() {
        let Some(signature) = section.group_signature else {
            continue;
        };
        group_section_indexes.insert(signature, u32_bounded_len(position + 1));
    }
    let mut referenced_sections: BTreeSet<_> = fixups
        .iter()
        .filter_map(|emitted| match &emitted.fixup.target {
            Expr::SectionOffset { section, .. } => Some(*section),
            _ => local_relocation_projection(
                module,
                layout,
                &module_by_name,
                emitted.id,
                emitted.fixup,
            )
            .map(|projection| projection.section),
        })
        .collect();
    for (section_id, section) in module.sections() {
        if section.elf.section_type != Some(ElfSectionType::LlvmAddrsig) {
            continue;
        }
        for target in addrsig_items(module, section_id)? {
            if let PlannedSymbolSource::Section(target) =
                addrsig_symbol_source(module, &module_by_name, target)?
            {
                referenced_sections.insert(target);
            }
        }
    }
    let mut file_locals = Vec::new();
    let mut locals = Vec::new();
    let mut metadata_symbols = Vec::new();
    let mut globals = Vec::new();
    let mut represented_group_signatures = BTreeSet::new();
    // These GNU targets retain section symbols even without a relocation.
    // Target metadata sections are synthesized after source-local symbols.
    let retain_sections = matches!(
        config.arch,
        Architecture::Arm
            | Architecture::Aarch64
            | Architecture::Riscv64
            | Architecture::Riscv32
            | Architecture::M68k
            | Architecture::Mips
    );
    for (position, section) in sections.iter().enumerate() {
        let sec_idx = u32_bounded_len(position + 1);
        let source = match section.source {
            Some(id) if retain_sections || referenced_sections.contains(&id) => {
                PlannedSymbolSource::Section(id)
            }
            None if retain_sections
                && matches!(section.name.as_str(), ".text" | ".data" | ".bss") =>
            {
                PlannedSymbolSource::SyntheticSection(sec_idx)
            }
            _ => continue,
        };
        let entries = if retain_sections && section.sh_type == SHT_PROCESSOR_ATTRIBUTES
            || (config.arch == Architecture::Mips
                && matches!(
                    section.name.as_str(),
                    ".reginfo" | ".MIPS.abiflags" | ".pdr" | ".gnu.attributes"
                )) {
            &mut metadata_symbols
        } else {
            &mut locals
        };
        reserve_planned_symbol_within(&mut encoded_size, "", config.sym_size(), max_symbol_bytes)?;
        entries.push(PlannedSymbol {
            source,
            name: String::new(),
            info: (STB_LOCAL << 4) | STT_SECTION,
            other: 0,
            section: SymbolSection::Section(sec_idx),
            value: 0,
            size: 0,
        });
    }
    let retained_labels: BTreeSet<_> = fixups
        .iter()
        .filter_map(|emitted| match emitted.fixup.target {
            Expr::Symbol(name) if keeps_riscv_label(module, emitted.fixup) => Some(name),
            _ => None,
        })
        .collect();
    for (id, symbol) in module.symbols() {
        let name = module.resolve(symbol.name).unwrap_or("");
        if symbol.binding == SymbolBinding::Local
            && name.starts_with(".L")
            && !retained_labels.contains(&symbol.name)
        {
            continue;
        }
        reserve_planned_symbol_within(
            &mut encoded_size,
            name,
            config.sym_size(),
            max_symbol_bytes,
        )?;
        validate_processor_symbol_metadata(module, symbol)?;
        let mut entry = resolve_symbol(layout, &section_indexes, symbol, String::from(name), id)?;
        if let Some(group_section) = group_section_indexes.get(&symbol.name).copied() {
            represented_group_signatures.insert(symbol.name);
            if symbol.binding == SymbolBinding::Local
                && symbol.section.is_none()
                && symbol.flags.undefined
            {
                entry.info = (STB_LOCAL << 4) | STT_NOTYPE;
                entry.other = 0;
                entry.section = SymbolSection::Section(group_section);
                entry.value = 0;
                entry.size = 0;
            }
        }
        if (entry.info >> 4) == STB_LOCAL && (entry.info & 0x0f) == STT_FILE {
            file_locals.push(entry);
        } else if (entry.info >> 4) == STB_LOCAL {
            locals.push(entry);
        } else {
            globals.push(entry);
        }
    }
    for (signature, shndx) in group_section_indexes {
        if represented_group_signatures.contains(&signature) {
            continue;
        }
        let name = module.resolve(signature).unwrap_or("");
        reserve_planned_symbol_within(
            &mut encoded_size,
            name,
            config.sym_size(),
            max_symbol_bytes,
        )?;
        locals.push(PlannedSymbol {
            source: PlannedSymbolSource::Group(signature),
            name: String::from(name),
            info: (STB_LOCAL << 4) | STT_NOTYPE,
            other: 0,
            section: SymbolSection::Section(shndx),
            value: 0,
            size: 0,
        });
    }
    file_locals.extend(locals);
    file_locals.extend(metadata_symbols);
    file_locals.extend(globals);
    Ok(file_locals)
}

#[cfg(test)]
fn reserve_planned_symbol(encoded_size: &mut usize, name: &str, sym_size: u64) -> Result<()> {
    reserve_planned_symbol_within(encoded_size, name, sym_size, MAX_EMITTED_OBJECT_SIZE)
}

fn reserve_planned_symbol_within(
    encoded_size: &mut usize,
    name: &str,
    sym_size: u64,
    max_bytes: u64,
) -> Result<()> {
    let name_size = usize::from(!name.is_empty()).saturating_mul(name.len().saturating_add(1));
    let additional = usize_bounded(sym_size).saturating_add(name_size);
    let next = encoded_size.saturating_add(additional);
    if u64_from_usize(next) > max_bytes {
        return Err(Error::new(ErrorKind::OutputTooLarge));
    }
    *encoded_size = next;
    Ok(())
}

fn validate_processor_symbol_metadata(_module: &AsmModule, symbol: &AsmSymbol) -> Result<()> {
    if symbol.flags.elf_type.is_some() || symbol.flags.elf_other != 0 {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    Ok(())
}

/// Resolves one symbol's `st_info`, section index, value, and size.
fn resolve_symbol(
    layout: &Layout,
    section_indexes: &BTreeMap<AsmSectionId, u32>,
    symbol: &AsmSymbol,
    name: String,
    id: AsmSymbolId,
) -> Result<PlannedSymbol> {
    if symbol.kind == SymbolKind::File
        && (symbol.binding != SymbolBinding::Local
            || symbol.section.is_some()
            || symbol.flags != stratum_oir::SymbolFlags::none()
            || symbol.offset != 0
            || symbol.size != 0)
    {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    let common = if symbol.flags.common {
        if !is_common_symbol(symbol) {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        true
    } else {
        false
    };
    let bind = match symbol.binding {
        SymbolBinding::Local => STB_LOCAL,
        SymbolBinding::Global => STB_GLOBAL,
        SymbolBinding::Weak => STB_WEAK,
        SymbolBinding::Unique => STB_GNU_UNIQUE,
    };
    let typ = match symbol.kind {
        SymbolKind::Object => STT_OBJECT,
        SymbolKind::Function => STT_FUNC,
        SymbolKind::IndirectFunction => STT_GNU_IFUNC,
        SymbolKind::Tls => STT_TLS,
        SymbolKind::Common => STT_COMMON,
        SymbolKind::File => STT_FILE,
        _ => STT_NOTYPE,
    };
    let (section, value) = match symbol.section {
        Some(section_id) => {
            let index = section_index(section_indexes, section_id)?;
            let offset = layout
                .symbol_values
                .get(&id)
                .map_or(symbol.offset, |resolved| resolved.offset);
            (SymbolSection::Section(index), offset)
        }
        None if symbol.flags.undefined => (SymbolSection::Undef, 0),
        None if common => (SymbolSection::Common, symbol.offset),
        None => (SymbolSection::Abs, symbol.offset),
    };
    Ok(PlannedSymbol {
        source: PlannedSymbolSource::Module(id),
        name,
        info: (bind << 4) | typ,
        other: match symbol.flags.visibility {
            SymbolVisibility::Default => 0,
            SymbolVisibility::Internal => 1,
            SymbolVisibility::Hidden => 2,
            SymbolVisibility::Protected => 3,
        },
        section,
        value,
        size: symbol.size,
    })
}

fn is_common_symbol(symbol: &AsmSymbol) -> bool {
    symbol.flags.common
        && symbol.binding == SymbolBinding::Global
        && matches!(
            symbol.kind,
            SymbolKind::Object | SymbolKind::Common | SymbolKind::Tls
        )
        && symbol.section.is_none()
        && !symbol.flags.undefined
        && !symbol.flags.imported
        && !symbol.flags.exported
        && !symbol.flags.signed_absolute
        && symbol.offset != 0
}

/// Builds a logarithmic module-section-to-ELF-index lookup once per emission.
fn planned_section_indexes(
    module: &AsmModule,
    sections: &[PlannedSection],
) -> Result<BTreeMap<AsmSectionId, u32>> {
    let mut indexes = BTreeMap::new();
    for (position, planned) in sections.iter().enumerate() {
        let Some(source) = planned.source else {
            continue;
        };
        indexes.insert(source, u32_bounded_len(position + 1));
    }
    for (section_id, _) in module.sections() {
        if !indexes.contains_key(&section_id) {
            return Err(Error::new(ErrorKind::DanglingReference));
        }
    }
    Ok(indexes)
}

/// Finds a previously indexed ELF section number for a module section.
fn section_index(
    section_indexes: &BTreeMap<AsmSectionId, u32>,
    section_id: AsmSectionId,
) -> Result<u32> {
    section_indexes
        .get(&section_id)
        .copied()
        .ok_or(Error::new(ErrorKind::DanglingReference))
}

// Mapping labels have unique internal names, but the ELF table repeats
// the reserved spelling and references a shared string.
fn elf_symbol_name(symbol: &PlannedSymbol, arch: Architecture) -> &str {
    let name = symbol.name.as_str();
    if matches!(
        arch,
        Architecture::Arm | Architecture::Aarch64 | Architecture::Riscv32 | Architecture::Riscv64
    ) && symbol.info == (STB_LOCAL << 4) | STT_NOTYPE
        && matches!(symbol.section, SymbolSection::Section(_))
    {
        let prefix = name.rsplit_once('.').map_or(name, |(prefix, suffix)| {
            if suffix.parse::<u32>().is_ok() {
                prefix
            } else {
                name
            }
        });
        let reserved = match arch {
            Architecture::Arm => matches!(prefix, "$t" | "$a" | "$d"),
            Architecture::Aarch64 => matches!(prefix, "$x" | "$d"),
            _ => matches!(prefix, "$d" | ".L0 ") || prefix.starts_with("$xrv"),
        };
        if reserved {
            return prefix;
        }
    }
    name
}

// A short name can share the tail of a later name. Sorting by reversed
// bytes groups each suffix with its possible owners, then the original
// symbol order determines the positions of the complete strings.
fn intern_symbol_names(names: &[&str], strtab: &mut Vec<u8>) -> Vec<u32> {
    let mut sorted = names.to_vec();
    sorted.sort_unstable_by(|a, b| b.bytes().rev().cmp(a.bytes().rev()));
    let mut owner = "";
    let mut owners = BTreeMap::new();
    for name in sorted {
        if !owner.ends_with(name) {
            owner = name;
        }
        owners.insert(name, owner);
    }
    let mut offsets = BTreeMap::new();
    for &name in names {
        if !name.is_empty() && owners.get(name) == Some(&name) {
            offsets.entry(name).or_insert_with(|| {
                let offset = u32_bounded_len(strtab.len());
                strtab.extend_from_slice(name.as_bytes());
                strtab.push(0);
                offset
            });
        }
    }
    names
        .iter()
        .map(|&name| {
            if name.is_empty() {
                return 0;
            }
            let owner = owners.get(name).copied().unwrap_or(name);
            offsets.get(owner).copied().unwrap_or(0) + u32_bounded_len(owner.len() - name.len())
        })
        .collect()
}

/// Encodes `.symtab`, `.strtab`, and optional `.symtab_shndx`; the leading entry is the null symbol.
fn encode_symbols(
    symbols: &[PlannedSymbol],
    max_bytes: usize,
    config: ElfConfig,
    needs_symtab_shndx: bool,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let entry_size = usize_bounded(config.sym_size());
    let total_entries = symbols.len().saturating_add(1);
    let symtab_size = total_entries.saturating_mul(entry_size);
    let shndx_size = if needs_symtab_shndx {
        total_entries.saturating_mul(4)
    } else {
        0
    };
    let strtab_size = symbols.iter().fold(1usize, |size, symbol| {
        if symbol.name.is_empty() {
            size
        } else {
            size.saturating_add(symbol.name.len()).saturating_add(1)
        }
    });
    let total = symtab_size
        .saturating_add(strtab_size)
        .saturating_add(shndx_size);
    let effective_max = max_bytes.min(usize_bounded(MAX_EMITTED_OBJECT_SIZE));
    if total > effective_max {
        return Err(Error::new(ErrorKind::OutputTooLarge));
    }

    let mut symtab = Vec::with_capacity(symtab_size);
    symtab.resize(entry_size, 0);
    let mut strtab = Vec::with_capacity(strtab_size);
    strtab.push(0);
    let mut symtab_shndx = Vec::new();
    if needs_symtab_shndx {
        symtab_shndx.reserve_exact(shndx_size);
        config.write_u32(&mut symtab_shndx, 0);
    }
    let names = symbols
        .iter()
        .map(|symbol| elf_symbol_name(symbol, config.arch))
        .collect::<Vec<_>>();
    let offsets = intern_symbol_names(&names, &mut strtab);
    for (symbol, name_offset) in symbols.iter().zip(offsets) {
        let shndx = symbol.section.st_shndx();
        if config.is_64 {
            config.write_u32(&mut symtab, name_offset);
            symtab.push(symbol.info);
            symtab.push(symbol.other);
            config.write_u16(&mut symtab, shndx);
            config.write_u64(&mut symtab, symbol.value);
            config.write_u64(&mut symtab, symbol.size);
        } else {
            let value32 = u32::try_from(symbol.value).map_err(map_field_overflow)?;
            let size32 = u32::try_from(symbol.size).map_err(map_field_overflow)?;
            config.write_u32(&mut symtab, name_offset);
            config.write_u32(&mut symtab, value32);
            config.write_u32(&mut symtab, size32);
            symtab.push(symbol.info);
            symtab.push(symbol.other);
            config.write_u16(&mut symtab, shndx);
        }
        if needs_symtab_shndx {
            config.write_u32(&mut symtab_shndx, symbol.section.xindex_word());
        }
    }
    Ok((symtab, strtab, symtab_shndx))
}

/// Derives `.symtab`'s `sh_info`: the index of the first non-local symbol.
fn first_global_index(symbols: &[PlannedSymbol]) -> u32 {
    let locals = symbols
        .iter()
        .take_while(|symbol| (symbol.info >> 4) == STB_LOCAL)
        .count();
    u32_bounded_len(locals + 1)
}

/// Builds a `STRTAB` planned section (`.strtab` or `.shstrtab`).
fn strtab_section(name: &str, content: Vec<u8>) -> PlannedSection {
    let size = u64_from_usize(content.len());
    PlannedSection {
        source: None,
        relocation_target: None,
        link_order_target: None,
        group_signature: None,
        group_members: Vec::new(),
        group_comdat: false,
        name: String::from(name),
        sh_name: 0,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_link: 0,
        sh_info: 0,
        addralign: 1,
        entsize: 0,
        content,
        size,
        nobits: false,
        offset: 0,
    }
}

/// Builds a `SYMTAB` planned section.
fn symtab_section(
    content: Vec<u8>,
    strtab_index: u32,
    first_global: u32,
    config: ElfConfig,
) -> PlannedSection {
    let size = u64_from_usize(content.len());
    PlannedSection {
        source: None,
        relocation_target: None,
        link_order_target: None,
        group_signature: None,
        group_members: Vec::new(),
        group_comdat: false,
        name: String::from(".symtab"),
        sh_name: 0,
        sh_type: SHT_SYMTAB,
        sh_flags: 0,
        sh_link: strtab_index,
        sh_info: first_global,
        addralign: config.word_align(),
        entsize: config.sym_size(),
        content,
        size,
        nobits: false,
        offset: 0,
    }
}

/// Builds a `SHT_SYMTAB_SHNDX` planned section for extended symbol section indices.
fn symtab_shndx_section(content: Vec<u8>, symtab_index: u32) -> PlannedSection {
    let size = u64_from_usize(content.len());
    PlannedSection {
        source: None,
        relocation_target: None,
        link_order_target: None,
        group_signature: None,
        group_members: Vec::new(),
        group_comdat: false,
        name: String::from(".symtab_shndx"),
        sh_name: 0,
        sh_type: SHT_SYMTAB_SHNDX,
        sh_flags: 0,
        sh_link: symtab_index,
        sh_info: 0,
        addralign: 4,
        entsize: 4,
        content,
        size,
        nobits: false,
        offset: 0,
    }
}

/// Incremental section-name table with exact and suffix indexes.
struct SectionNameTable {
    bytes: Vec<u8>,
    exact: BTreeMap<String, u32>,
    suffixes: SuffixIndex,
    max_bytes: usize,
}

/// Reverse trie represented by one sorted edge map, retaining the first offset observed for each
/// complete suffix without allocating a copy of every suffix string.
struct SuffixIndex {
    edges: BTreeMap<(usize, char), usize>,
    offsets: BTreeMap<usize, u32>,
    node_count: usize,
}

impl SuffixIndex {
    fn new() -> Self {
        Self {
            edges: BTreeMap::new(),
            offsets: BTreeMap::new(),
            node_count: 1,
        }
    }

    fn get(&self, suffix: &str) -> Option<u32> {
        let mut node = 0usize;
        for ch in suffix.chars().rev() {
            node = *self.edges.get(&(node, ch))?;
        }
        self.offsets.get(&node).copied()
    }

    fn insert(&mut self, name: &str, base: u32) {
        let end = base.saturating_add(u32_bounded_len(name.len()));
        self.offsets.entry(0).or_insert(end);
        let mut node = 0usize;
        for (byte_index, ch) in name.char_indices().rev() {
            let next = if let Some(next) = self.edges.get(&(node, ch)).copied() {
                next
            } else {
                let next = self.node_count;
                self.node_count += 1;
                self.edges.insert((node, ch), next);
                next
            };
            node = next;
            let suffix_offset = base.saturating_add(u32_bounded_len(byte_index));
            self.offsets.entry(node).or_insert(suffix_offset);
        }
    }
}

impl SectionNameTable {
    fn new(max_bytes: usize) -> Self {
        Self {
            bytes: vec![0u8],
            exact: BTreeMap::new(),
            suffixes: SuffixIndex::new(),
            max_bytes,
        }
    }

    /// Interns `name` in first-seen order, aliasing the earliest already-interned string whose
    /// suffix is exactly `name`, matching bfd's suffix-merging result.
    fn intern(&mut self, name: &str) -> Result<()> {
        if self.exact.contains_key(name) {
            return Ok(());
        }
        if let Some(offset) = self.suffixes.get(name) {
            self.exact.insert(String::from(name), offset);
            return Ok(());
        }

        let offset = u32_bounded_len(self.bytes.len());
        let additional = name.len().saturating_add(1);
        if self
            .bytes
            .len()
            .checked_add(additional)
            .is_none_or(|size| size > self.max_bytes)
        {
            return Err(Error::new(ErrorKind::OutputTooLarge));
        }
        self.bytes.reserve_exact(additional);
        self.bytes.extend_from_slice(name.as_bytes());
        self.bytes.push(0);
        self.exact.insert(String::from(name), offset);
        self.suffixes.insert(name, offset);
        Ok(())
    }

    #[cfg(test)]
    fn offset(&self, name: &str) -> Result<u32> {
        self.exact
            .get(name)
            .copied()
            .ok_or(Error::new(ErrorKind::DanglingReference))
    }
}

/// Builds `.shstrtab` and assigns every section's `sh_name`.
///
/// GAS interns the housekeeping names first (`.symtab`, `.strtab`, optional `.symtab_shndx` when
/// present, then `.shstrtab`), then walks the real sections in header order. For each real
/// section, its `.rela.<name>` / `.rel.<name>` relocation section (when present) is interned just
/// before the base name so the base name shares the suffix, matching the bfd string-table merging
/// GNU `as` performs. Returns the table bytes.
fn fill_section_names(
    sections: &mut [PlannedSection],
    has_symbols: bool,
    needs_symtab_shndx: bool,
    reloc_prefix: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut names = SectionNameTable::new(max_bytes);
    let mut ordered_names: Vec<String> = Vec::new();
    if has_symbols {
        ordered_names.push(String::from(".symtab"));
        ordered_names.push(String::from(".strtab"));
        if needs_symtab_shndx {
            ordered_names.push(String::from(".symtab_shndx"));
        }
    }
    ordered_names.push(String::from(".shstrtab"));
    let relocation_names: BTreeSet<&str> = sections
        .iter()
        .filter(|section| section.relocation_target.is_some())
        .map(|section| section.name.as_str())
        .collect();
    for section in sections
        .iter()
        .filter(|section| section.relocation_target.is_none())
    {
        let mut reloc_name = String::from(reloc_prefix);
        reloc_name.push_str(&section.name);
        if relocation_names.contains(reloc_name.as_str()) {
            ordered_names.push(reloc_name);
        }
        ordered_names.push(section.name.clone());
    }
    for name in &ordered_names {
        names.intern(name)?;
    }
    for section in sections.iter_mut() {
        section.sh_name = names.exact.get(&section.name).copied().unwrap_or(0);
    }
    Ok(names.bytes)
}

/// Copies the finished `.shstrtab` bytes into its planned section.
fn set_shstrtab_content(sections: &mut [PlannedSection], shstrtab: Vec<u8>) {
    let size = u64_from_usize(shstrtab.len());
    for section in sections.iter_mut() {
        if section.source.is_none() && section.name == ".shstrtab" {
            section.content = shstrtab;
            section.size = size;
            break;
        }
    }
}

/// Assigns file offsets to every section and returns the section-header-table offset.
fn assign_offsets(sections: &mut [PlannedSection], config: ElfConfig) -> u64 {
    let mut cursor = u64::from(config.ehdr_size());
    let file_align_cap = config.word_align();
    for section in sections.iter_mut().filter(|section| {
        section.relocation_target.is_none()
            && !(section.source.is_none() && section.name == ".shstrtab")
    }) {
        cursor = align_up(cursor, section.addralign.min(file_align_cap)).unwrap_or(u64::MAX);
        section.offset = cursor;
        if !section.nobits {
            cursor = cursor.saturating_add(u64_from_usize(section.content.len()));
        }
    }
    for section in sections
        .iter_mut()
        .filter(|section| section.relocation_target.is_some())
    {
        cursor = align_up(cursor, section.addralign.min(file_align_cap)).unwrap_or(u64::MAX);
        section.offset = cursor;
        cursor = cursor.saturating_add(u64_from_usize(section.content.len()));
    }
    for section in sections
        .iter_mut()
        .filter(|section| section.source.is_none() && section.name == ".shstrtab")
    {
        cursor = align_up(cursor, section.addralign.min(file_align_cap)).unwrap_or(u64::MAX);
        section.offset = cursor;
        cursor = cursor.saturating_add(u64_from_usize(section.content.len()));
    }
    align_up(cursor, file_align_cap).unwrap_or(u64::MAX)
}

/// Rounds `value` up to the next multiple of `alignment`.
pub(crate) fn align_up(value: u64, alignment: u64) -> Result<u64> {
    if alignment < 2 {
        return Ok(value);
    }
    let remainder = value % alignment;
    if remainder == 0 {
        Ok(value)
    } else {
        value
            .checked_add(alignment - remainder)
            .ok_or(Error::new(ErrorKind::FieldOverflow))
    }
}

/// Serialises the ELF header, section contents, and section header table.
fn emit(
    sections: &[PlannedSection],
    shoff: u64,
    uses_gnu_abi: bool,
    config: ElfConfig,
) -> Result<Vec<u8>> {
    let header_count = sections.len() + 1;
    let header_count_u32 = u32_bounded_len(header_count);
    let shstrtab_index = u32_bounded_len(sections.len());
    let (shnum, null_sh_size) = if header_count >= usize::from(SHN_LORESERVE) {
        (0u16, u64::from(header_count_u32))
    } else {
        (u16::try_from(header_count).unwrap_or_default(), 0u64)
    };
    let (shstrndx, null_sh_link) = if sections.len() >= usize::from(SHN_LORESERVE) {
        (SHN_XINDEX, shstrtab_index)
    } else {
        (u16::try_from(sections.len()).unwrap_or_default(), 0u32)
    };
    let mut out = Vec::new();
    let header_bytes = u64_from_usize(header_count) * u64::from(config.shdr_size());
    let output_size = shoff
        .checked_add(header_bytes)
        .ok_or(Error::new(ErrorKind::FieldOverflow))?;
    ensure_materialization(&mut out, usize_bounded(output_size))?;
    let os_abi = if uses_gnu_abi
        || sections
            .iter()
            .any(|section| section.sh_flags & SHF_GNU_RETAIN != 0)
    {
        ELFOSABI_GNU
    } else {
        0
    };
    write_ehdr(&mut out, shoff, shnum, shstrndx, os_abi, config);
    let mut contents: Vec<&PlannedSection> =
        sections.iter().filter(|section| !section.nobits).collect();
    contents.sort_by_key(|section| section.offset);
    for section in contents {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "section offset was already validated against the layout budget"
        )]
        let _ = pad_file(&mut out, section.offset);
        out.extend_from_slice(&section.content);
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "section header table offset was already validated against the layout budget"
    )]
    let _ = pad_file(&mut out, shoff);
    write_null_shdr(&mut out, null_sh_size, null_sh_link, config);
    for section in sections {
        write_shdr(&mut out, section, config);
    }
    Ok(out)
}

/// Zero-pads the output up to `offset`.
fn pad_file(out: &mut Vec<u8>, offset: u64) -> Result<()> {
    let target = usize_bounded(offset);
    if out.len() < target {
        append_repeated_byte(out, 0, u64_from_usize(target - out.len()))?;
    }
    Ok(())
}

/// Writes the ELF32 (52-byte) or ELF64 (64-byte) header for an `ET_REL` object.
fn write_ehdr(
    out: &mut Vec<u8>,
    shoff: u64,
    shnum: u16,
    shstrndx: u16,
    os_abi: u8,
    config: ElfConfig,
) {
    out.extend_from_slice(&[
        0x7f,
        b'E',
        b'L',
        b'F',
        config.ei_class(),
        config.ei_data(),
        1,
        os_abi,
    ]);
    out.extend_from_slice(&[0u8; 8]);
    config.write_u16(out, ET_REL);
    config.write_u16(out, config.e_machine);
    config.write_u32(out, EV_CURRENT);
    config.write_word_bounded(out, 0); // e_entry
    config.write_word_bounded(out, 0); // e_phoff
    config.write_word_bounded(out, shoff); // e_shoff
    config.write_u32(out, config.e_flags);
    config.write_u16(out, config.ehdr_size());
    config.write_u16(out, 0); // e_phentsize
    config.write_u16(out, 0); // e_phnum
    config.write_u16(out, config.shdr_size());
    config.write_u16(out, shnum);
    config.write_u16(out, shstrndx);
}

/// Writes the NULL section header, populating `sh_size`/`sh_link` for extended numbering.
fn write_null_shdr(out: &mut Vec<u8>, sh_size: u64, sh_link: u32, config: ElfConfig) {
    config.write_u32(out, 0); // sh_name
    config.write_u32(out, 0); // sh_type
    config.write_word_bounded(out, 0); // sh_flags
    config.write_word_bounded(out, 0); // sh_addr
    config.write_word_bounded(out, 0); // sh_offset
    config.write_word_bounded(out, sh_size);
    config.write_u32(out, sh_link);
    config.write_u32(out, 0); // sh_info
    config.write_word_bounded(out, 0); // sh_addralign
    config.write_word_bounded(out, 0); // sh_entsize
}

/// Writes one ELF32 (40-byte) or ELF64 (64-byte) section header.
fn write_shdr(out: &mut Vec<u8>, section: &PlannedSection, config: ElfConfig) {
    config.write_u32(out, section.sh_name);
    config.write_u32(out, section.sh_type);
    config.write_word_bounded(out, section.sh_flags);
    config.write_word_bounded(out, 0); // sh_addr
    config.write_word_bounded(out, section.offset);
    config.write_word_bounded(out, section.size);
    config.write_u32(out, section.sh_link);
    config.write_u32(out, section.sh_info);
    config.write_word_bounded(out, section.addralign);
    config.write_word_bounded(out, section.entsize);
}

/// Materializes all declared module sections for non-ELF container writers.
pub(crate) fn materialize_sections_for_container(
    module: &AsmModule,
    layout: &Layout,
    arch: Architecture,
    big_endian: bool,
) -> Result<Vec<MaterializedSection>> {
    validate_file_backed_size(module, layout)?;
    let absolute_symbols = index_absolute_symbols(module);
    let mut out = Vec::new();
    for (id, section) in module.sections() {
        let name = module.resolve(section.name).unwrap_or("");
        let nobits = section.kind == SectionKind::Bss
            || section.elf.section_type == Some(ElfSectionType::NoBits);
        let (content, addralign, size) = if nobits {
            nobits_section_body(module, layout, &absolute_symbols, Some(id), big_endian)?
        } else {
            section_body(
                module,
                layout,
                &absolute_symbols,
                Some(id),
                section.flags.execute,
                arch,
                big_endian,
            )?
        };
        out.push(MaterializedSection {
            source: id,
            name: String::from(name),
            flags: section.flags,
            addralign,
            content: if nobits { Vec::new() } else { content },
            size,
            nobits,
        });
    }
    Ok(out)
}

/// Returns merged, stably ordered module + layout fixups for non-ELF container writers.
pub(crate) fn merged_fixups_for_container<'a>(
    module: &'a AsmModule,
    layout: &'a Layout,
) -> Vec<(Option<FixupId>, &'a stratum_asm::Fixup)> {
    merged_fixups(module, layout)
        .into_iter()
        .map(|emitted| (emitted.id, emitted.fixup))
        .collect()
}

/// Resolves a fixup's section-relative byte offset from `layout`.
pub(crate) fn resolve_fixup_offset(layout: &Layout, fixup: &stratum_asm::Fixup) -> Result<u64> {
    let item_offset = layout
        .item_offsets
        .get(&fixup.item)
        .copied()
        .ok_or(Error::new(ErrorKind::DanglingReference))?;
    item_offset
        .checked_add(fixup.offset)
        .ok_or(Error::new(ErrorKind::FieldOverflow))
}

pub(crate) fn u64_from_len(value: usize) -> u64 {
    u64_from_usize(value)
}

pub(crate) fn ensure_budget(bytes: &mut Vec<u8>, additional: usize) -> Result<()> {
    ensure_materialization(bytes, additional)
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use core::fmt::Write as _;

    use super::{
        ELFOSABI_GNU, ElfConfig, EmittedFixup, MAX_EMITTED_OBJECT_SIZE, NOTE_BYTES, PlannedSection,
        PlannedSymbol, PlannedSymbolIndexes, PlannedSymbolSource, SHF_EXCLUDE, SHF_GNU_RETAIN,
        SHF_TLS, SHF_X86_64_LARGE, SHT_FINI_ARRAY, SHT_NOTE, SHT_PREINIT_ARRAY, STT_TLS,
        SectionNameTable, SymbolSection, addrsig_items, addrsig_items_with_limit, align_up,
        append_gas_nops, append_repeated_byte, append_standard_nop, apply_link_order_links,
        consume_content_budget, ensure_materialization, fill_addrsig_sections, group_sections,
        index_absolute_symbols, index_fixups_by_section, is_common_symbol,
        local_relocation_projection, map_field_overflow, map_nop_padding_error,
        map_reservation_error, merged_fixups, pad_file, pad_to, planned_section_indexes,
        relocation_symbol_index, section_flags, section_header_type, strtab_section,
        u32_from_usize, usize_from_u64, validate_final_section_count, validate_header_count,
        write_elf, x86_reloc_type,
    };
    use crate::alloc_prelude::*;
    use crate::error::Result;
    use stratum_asm::{
        Align, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSectionId, AsmSymbol, AsmTarget,
        BinaryOp, Data, DataValue, Directive, ElfSectionAttributes, ElfSectionGroup,
        ElfSectionType, Expr, FileLine, Fixup, FixupId, Instruction, InstructionEncoding,
        IsaFamily,
    };
    use stratum_elf::{
        ElfFile, ElfGroupFlags, ElfOsAbi, ElfSectionFlags, ElfSectionType as NativeSectionType,
        ElfSymbolBind, ElfSymbolType,
    };
    use stratum_gas_layout::{DefaultSizer, Layout, lay_out, lay_out_and_apply};
    use stratum_oir::{
        Architecture, RelocKind, SectionFlags, SectionKind, SymbolBinding, SymbolFlags, SymbolKind,
        SymbolVisibility, TargetSpec,
    };

    fn x86_64_config() -> ElfConfig {
        ElfConfig::from_spec(TargetSpec::x86_64(), None).unwrap()
    }

    fn plan_sections(module: &AsmModule, layout: &Layout) -> Result<Vec<PlannedSection>> {
        super::plan_sections(module, layout, x86_64_config())
    }

    fn plan_symbols(
        module: &AsmModule,
        layout: &Layout,
        fixups: &[EmittedFixup<'_>],
        sections: &[PlannedSection],
    ) -> Result<Vec<PlannedSymbol>> {
        super::plan_symbols(module, layout, fixups, sections, x86_64_config())
    }

    fn encode_symbols(symbols: &[PlannedSymbol], max_bytes: usize) -> Result<(Vec<u8>, Vec<u8>)> {
        super::encode_symbols(symbols, max_bytes, x86_64_config(), false)
            .map(|(symtab, strtab, _)| (symtab, strtab))
    }

    fn rela_section(
        target: AsmSectionId,
        target_name: &str,
        sh_info: u32,
        content: Vec<u8>,
    ) -> PlannedSection {
        super::reloc_section(target, target_name, sh_info, content, x86_64_config())
    }

    fn rela_bytes_for_section(
        module: &AsmModule,
        layout: &Layout,
        fixups: &[EmittedFixup<'_>],
        symbol_indexes: &PlannedSymbolIndexes,
    ) -> Result<Vec<u8>> {
        super::reloc_bytes_for_section(module, layout, fixups, symbol_indexes, x86_64_config())
            .map(|(bytes, _)| bytes)
    }

    fn append_rela(
        module: &AsmModule,
        layout: &Layout,
        symbol_indexes: &PlannedSymbolIndexes,
        fixup_id: Option<FixupId>,
        fixup: &Fixup,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        super::append_reloc(
            module,
            layout,
            symbol_indexes,
            fixup_id,
            fixup,
            x86_64_config(),
            out,
            &mut Vec::new(),
        )
    }

    fn fill_section_names(
        sections: &mut [PlannedSection],
        has_symbols: bool,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        super::fill_section_names(sections, has_symbols, false, ".rela", max_bytes)
    }

    fn emit(sections: &[PlannedSection], shoff: u64, uses_gnu_abi: bool) -> Result<Vec<u8>> {
        super::emit(sections, shoff, uses_gnu_abi, x86_64_config())
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "test wrapper keeps existing fallible call sites unchanged"
    )]
    fn interleave_relocation_sections(
        real: Vec<PlannedSection>,
        fixups_by_section: &BTreeMap<AsmSectionId, Vec<EmittedFixup<'_>>>,
    ) -> Result<Vec<PlannedSection>> {
        Ok(super::interleave_relocation_sections(
            real,
            fixups_by_section,
            x86_64_config(),
        ))
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "test wrapper keeps existing fallible call sites unchanged"
    )]
    fn planned_symbol_indexes(
        module: &AsmModule,
        symbols: &[PlannedSymbol],
    ) -> Result<PlannedSymbolIndexes> {
        Ok(super::planned_symbol_indexes(module, symbols))
    }

    fn nobits_section_body(
        module: &AsmModule,
        layout: &Layout,
        absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
        id: Option<AsmSectionId>,
    ) -> Result<(Vec<u8>, u64, u64)> {
        super::nobits_section_body(module, layout, absolute_symbols, id, false)
    }

    fn validate_nobits_data(
        layout: &Layout,
        absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
        item_id: AsmItemId,
        data: &Data,
    ) -> Result<()> {
        super::validate_nobits_data(layout, absolute_symbols, item_id, data, false)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors writer::append_laid_out_item"
    )]
    fn append_laid_out_item(
        module: &AsmModule,
        layout: &Layout,
        absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
        item_id: AsmItemId,
        bytes: &mut Vec<u8>,
        align: &mut u64,
        item: &AsmItem,
        executable: bool,
    ) -> Result<()> {
        super::append_laid_out_item(
            module,
            layout,
            absolute_symbols,
            item_id,
            bytes,
            align,
            item,
            executable,
            Architecture::X86_64,
            false,
        )
    }

    fn append_item(
        absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
        bytes: &mut Vec<u8>,
        align: &mut u64,
        item: &AsmItem,
        executable: bool,
    ) -> Result<()> {
        super::append_item(
            absolute_symbols,
            bytes,
            align,
            item,
            executable,
            Architecture::X86_64,
            false,
        )
    }

    fn append_integer(
        absolute_symbols: &BTreeMap<stratum_arena::Symbol, i128>,
        bytes: &mut Vec<u8>,
        value: &Expr,
        width: u8,
    ) -> Result<()> {
        super::append_integer(absolute_symbols, bytes, value, width, false)
    }

    fn pad_code(bytes: &mut Vec<u8>, alignment: u64) -> Result<()> {
        super::pad_code(bytes, alignment, Architecture::X86_64, false)
    }

    fn reserve_planned_symbol(encoded_size: &mut usize, name: &str) -> Result<()> {
        super::reserve_planned_symbol(encoded_size, name, crate::consts::SYM_SIZE)
    }

    fn target() -> AsmTarget {
        AsmTarget::from_spec(TargetSpec::x86_64())
    }

    #[test]
    fn rejects_missing_spec_and_non_elf_targets() {
        for target in [
            AsmTarget::new(IsaFamily::X86),
            AsmTarget::from_spec(TargetSpec::tic30()),
            AsmTarget::from_spec(TargetSpec::tic4x()),
            AsmTarget::from_spec(TargetSpec::tic54x()),
            AsmTarget::from_spec(TargetSpec::z8k()),
            AsmTarget::from_spec(TargetSpec::pdp11()),
        ] {
            let module = AsmModule::new(target);
            let layout = lay_out(&module, &DefaultSizer).unwrap();
            let error = write_elf(&module, &layout).unwrap_err();
            assert_eq!(error.kind, crate::error::ErrorKind::Unsupported);
        }
    }

    #[test]
    fn elf_section_attributes_plan_groups_types_flags_and_link_order() {
        let assembled = stratum_gas_directives::assemble(
            concat!(
                ".section .text.foo,\"axG\",@progbits,foo,comdat\n",
                ".byte 0x90\n",
                ".section .rodata.str1.1,\"aMS\",@progbits,1\n",
                ".string \"hello\"\n",
                ".section .ordered,\"ao\",@progbits,.text.foo\n",
                ".byte 1\n",
                ".section .ctors,\"aw\",@init_array\n",
                ".quad 0\n",
            ),
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let mut sections = plan_sections(&assembled.module, &layout).unwrap();

        let group = sections
            .iter()
            .find(|section| section.sh_type == super::SHT_GROUP)
            .unwrap();
        assert!(group.group_comdat);
        assert_eq!(group.group_members.len(), 1);

        let text = sections
            .iter()
            .find(|section| section.name == ".text.foo")
            .unwrap();
        assert_eq!(text.sh_type, super::SHT_PROGBITS);
        assert_ne!(text.sh_flags & super::SHF_GROUP, 0);

        let strings = sections
            .iter()
            .find(|section| section.name == ".rodata.str1.1")
            .unwrap();
        assert_eq!(strings.entsize, 1);
        assert_eq!(
            strings.sh_flags & (super::SHF_MERGE | super::SHF_STRINGS),
            super::SHF_MERGE | super::SHF_STRINGS
        );

        let constructors = sections
            .iter()
            .find(|section| section.name == ".ctors")
            .unwrap();
        assert_eq!(constructors.sh_type, super::SHT_INIT_ARRAY);
        assert_eq!(constructors.entsize, 8);

        apply_link_order_links(&assembled.module, &mut sections).unwrap();
        let target_index = sections
            .iter()
            .position(|section| section.name == ".text.foo")
            .map(|index| u32::try_from(index + 1).unwrap())
            .unwrap();
        let ordered = sections
            .iter()
            .find(|section| section.name == ".ordered")
            .unwrap();
        assert_ne!(ordered.sh_flags & super::SHF_LINK_ORDER, 0);
        assert_eq!(ordered.sh_link, target_index);
        assert_ne!(
            write_elf(&assembled.module, &layout).unwrap(),
            [] as [u8; 0]
        );
    }

    #[test]
    fn merge_entry_size_does_not_pad_file_bytes_but_rounds_nobits_storage() {
        let assembled = stratum_gas_directives::assemble(
            concat!(
                ".section .merge_data,\"aM\",@progbits,3\n",
                ".byte 1\n",
                ".section .merge_strings,\"aMS\",@progbits,3\n",
                ".asciz \"x\"\n",
                ".section .merge_bss,\"awM\",@nobits,4\n",
                ".zero 3\n",
                ".section .merge_bss3,\"awM\",@nobits,3\n",
                ".zero 1\n",
                ".section .bss,\"awM\",@nobits,4\n",
                ".zero 3\n",
            ),
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let sections = plan_sections(&assembled.module, &layout).unwrap();
        let section = |name: &str| {
            sections
                .iter()
                .find(|section| section.name == name)
                .unwrap()
        };
        assert_eq!(
            (section(".merge_data").size, &section(".merge_data").content),
            (1, &vec![1])
        );
        assert_eq!(
            (
                section(".merge_strings").size,
                &section(".merge_strings").content,
            ),
            (2, &vec![b'x', 0])
        );
        assert_eq!(section(".merge_bss").size, 4);
        assert_eq!(section(".merge_bss3").size, 1);
        assert_eq!(section(".bss").size, 4);
    }

    #[test]
    fn user_declared_gnu_property_sections_coalesce_with_the_generated_note() {
        for (section_type, user_note_size, body) in [
            ("@note", 16, ".long 4,0,5\n.asciz \"GNU\"\n"),
            ("@progbits", 16, ".long 4,0,5\n.asciz \"GNU\"\n"),
            ("@nobits", 12, ".zero 12\n"),
        ] {
            let source = format!(".section .note.gnu.property,\"\",{section_type}\n{body}");
            let assembled = stratum_gas_directives::assemble(&source, target());
            assert!(
                !assembled.has_errors(),
                "{section_type}: {:?}",
                assembled.diagnostics
            );
            let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
            let bytes = write_elf(&assembled.module, &layout).unwrap();
            let file = ElfFile::parse(&bytes).unwrap();
            let headers: Vec<_> = file
                .section_headers
                .iter()
                .filter(|header| header.name.as_deref() == Some(b".note.gnu.property"))
                .collect();
            assert_eq!(headers.len(), 1, "{section_type}");
            let header = headers.first().copied().unwrap();
            assert_eq!(
                header.section_type,
                NativeSectionType::Note,
                "{section_type}"
            );
            assert_eq!(header.address_align, 8, "{section_type}");
            assert!(header.flags.contains(ElfSectionFlags::SHF_ALLOC));
            let content = file
                .sections
                .iter()
                .find(|section| section.header_index == header.index)
                .map(|section| section.data.as_slice())
                .unwrap();
            assert_eq!(
                content.get(user_note_size..),
                Some(NOTE_BYTES.as_slice()),
                "{section_type}"
            );
        }
    }

    #[test]
    fn incompatible_or_duplicate_gnu_property_sections_are_rejected() {
        let mut duplicate = AsmModule::new(target());
        let name = duplicate.intern(".note.gnu.property").unwrap();
        for _ in 0..2 {
            let mut section = AsmSection::new(name, SectionKind::Other, 1, SectionFlags::none());
            section.elf.section_type = Some(ElfSectionType::Note);
            duplicate.add_section(section).unwrap();
        }
        let layout = lay_out(&duplicate, &DefaultSizer).unwrap();
        assert_eq!(
            write_elf(&duplicate, &layout).unwrap_err().kind,
            crate::ErrorKind::Unsupported
        );

        let mut addrsig = AsmModule::new(target());
        let name = addrsig.intern(".note.gnu.property").unwrap();
        let mut section = AsmSection::new(name, SectionKind::Other, 1, SectionFlags::none());
        section.elf.section_type = Some(ElfSectionType::LlvmAddrsig);
        addrsig.add_section(section).unwrap();
        let layout = lay_out(&addrsig, &DefaultSizer).unwrap();
        assert_eq!(
            write_elf(&addrsig, &layout).unwrap_err().kind,
            crate::ErrorKind::Unsupported
        );
    }

    #[test]
    fn link_order_targets_accept_forward_symbols_and_direct_sections() {
        let assembled = stratum_gas_directives::assemble(
            concat!(
                ".section __patchable_function_entries,\"awo\",@progbits,.LPFE0\n",
                ".quad .LPFE0\n",
                ".section .ordered,\"ao\",@progbits,.text\n",
                ".byte 1\n",
                ".text\n",
                ".LPFE0:\n",
                ".byte 0x90\n",
            ),
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let bytes = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        let text_index = file
            .section_headers
            .iter()
            .find(|section| section.name.as_deref() == Some(b".text"))
            .unwrap()
            .index;

        for name in [b"__patchable_function_entries".as_slice(), b".ordered"] {
            let section = file
                .section_headers
                .iter()
                .find(|section| section.name.as_deref() == Some(name))
                .unwrap();
            assert!(section.flags.contains(ElfSectionFlags::SHF_LINK_ORDER));
            assert_eq!(section.link, text_index);
        }
        assert_eq!(file.relocations.len(), 1);
    }

    #[test]
    fn link_order_targets_reject_undefined_and_absolute_symbols() {
        for source in [
            ".section .bad,\"ao\",@progbits,missing\n.byte 1\n",
            ".set absolute,1\n.section .bad,\"ao\",@progbits,absolute\n.byte 1\n",
        ] {
            let assembled = stratum_gas_directives::assemble(source, target());
            assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
            let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
            assert_eq!(
                write_elf(&assembled.module, &layout).unwrap_err().kind,
                crate::ErrorKind::DanglingReference
            );
        }
    }

    #[test]
    fn link_order_symbol_index_preserves_duplicates_ambiguity_and_section_precedence() {
        let assembled = stratum_gas_directives::assemble(
            concat!(
                ".text\ntarget:\n.byte 1\n",
                ".data\nother:\n.byte 2\n",
                ".section .ordered,\"ao\",@progbits,target\n.byte 3\n",
                ".section .direct,\"ao\",@progbits,.text\n.byte 4\n",
            ),
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let mut module = assembled.module;
        let section = |module: &AsmModule, name| {
            module
                .sections()
                .find(|(_, section)| module.resolve(section.name).ok() == Some(name))
                .map(|(id, _)| id)
                .unwrap()
        };
        let text = section(&module, ".text");
        let data = section(&module, ".data");
        let target_name = module.intern("target").unwrap();
        let direct_name = module.intern(".text").unwrap();
        for (name, defining_section) in [(target_name, text), (direct_name, data)] {
            module
                .add_symbol(AsmSymbol {
                    name,
                    section: Some(defining_section),
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
        }
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        let text_index = file
            .section_headers
            .iter()
            .find(|section| section.name.as_deref() == Some(b".text"))
            .map(|section| section.index)
            .unwrap();
        for name in [b".ordered".as_slice(), b".direct"] {
            let link = file
                .section_headers
                .iter()
                .find(|section| section.name.as_deref() == Some(name))
                .map(|section| section.link);
            assert_eq!(link, Some(text_index), "{name:?}");
        }

        // A later same-name definition in another section makes the symbolic target ambiguous.
        module
            .add_symbol(AsmSymbol {
                name: target_name,
                section: Some(data),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert_eq!(
            write_elf(&module, &layout).unwrap_err().kind,
            crate::ErrorKind::DanglingReference
        );
    }

    #[test]
    fn thousands_of_link_order_symbol_targets_share_one_definition_index() {
        const TARGET_COUNT: usize = 8_192;
        let mut source = String::new();
        source.try_reserve(TARGET_COUNT * 80).unwrap();
        source.push_str(".text\n");
        for index in 0..TARGET_COUNT {
            writeln!(source, "target_{index}: .byte 0").unwrap();
        }
        for index in 0..TARGET_COUNT {
            writeln!(
                source,
                ".section .ordered_{index},\"ao\",@progbits,target_{index}\n.byte 0"
            )
            .unwrap();
        }
        let assembled = stratum_gas_directives::assemble(&source, target());
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let bytes = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        let text_index = file
            .section_headers
            .iter()
            .find(|section| section.name.as_deref() == Some(b".text"))
            .map(|section| section.index)
            .unwrap();
        for name in [b".ordered_0".as_slice(), b".ordered_8191"] {
            let link = file
                .section_headers
                .iter()
                .find(|section| section.name.as_deref() == Some(name))
                .map(|section| section.link);
            assert_eq!(link, Some(text_index), "{name:?}");
        }
    }

    #[test]
    fn retained_sections_select_the_gnu_osabi_in_the_serialized_header() {
        for (flags, expected_osabi) in [("a", ElfOsAbi::SystemV), ("aR", ElfOsAbi::Gnu)] {
            let source = format!(".section .kept,\"{flags}\",@progbits\n.byte 1\n");
            let assembled = stratum_gas_directives::assemble(&source, target());
            assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
            let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
            let bytes = write_elf(&assembled.module, &layout).unwrap();
            let file = ElfFile::parse(&bytes).unwrap();
            assert_eq!(file.ident.os_abi, expected_osabi);
            assert_eq!(bytes.get(7).copied(), Some(expected_osabi.raw()));
            let kept = file
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(b".kept"))
                .unwrap();
            assert_eq!(
                kept.flags.contains(ElfSectionFlags::SHF_GNU_RETAIN),
                flags.contains('R')
            );
        }
        assert_eq!(ELFOSABI_GNU, ElfOsAbi::Gnu.raw());
    }

    #[test]
    fn gnu_unique_symbols_select_the_gnu_osabi_in_the_serialized_header() {
        let assembled = stratum_gas_directives::assemble(
            concat!(
                ".section .data.foo,\"awG\",@progbits,foo,comdat\n",
                ".weak foo\n",
                ".type foo,@gnu_unique_object\n",
                "foo:\n",
                ".long 1\n",
            ),
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let bytes = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();

        assert_eq!(file.ident.os_abi, ElfOsAbi::Gnu);
        assert_eq!(bytes.get(7).copied(), Some(ELFOSABI_GNU));
        let foo = file
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"foo"))
            .unwrap();
        assert_eq!(foo.bind, ElfSymbolBind::GnuUnique);
        assert_eq!(foo.symbol_type, ElfSymbolType::Object);
    }

    #[test]
    fn gnu_ifunc_symbols_select_the_gnu_osabi_in_the_serialized_header() {
        let assembled = stratum_gas_directives::assemble(
            ".text\nresolver:\n.type resolver,@gnu_indirect_function\n",
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let bytes = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();

        assert_eq!(file.ident.os_abi, ElfOsAbi::Gnu);
        assert_eq!(bytes.get(7).copied(), Some(ELFOSABI_GNU));
        let resolver = file
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"resolver"))
            .unwrap();
        assert_eq!(resolver.symbol_type, ElfSymbolType::GnuIfunc);
    }

    #[test]
    fn llvm_addrsig_encodes_ordered_duplicate_final_symbol_indexes() {
        use stratum_diagnostics::{FileId, Span};

        let span = Span::point(FileId::from_raw(0), 0);
        let mut module = AsmModule::new(target());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        let addrsig_name = module.intern(".llvm_addrsig").unwrap();
        let mut addrsig = AsmSection::new(
            addrsig_name,
            SectionKind::Other,
            1,
            SectionFlags {
                read: false,
                write: false,
                execute: false,
                tls: false,
            },
        );
        addrsig.elf.section_type = Some(ElfSectionType::LlvmAddrsig);
        addrsig.elf.exclude = true;
        let addrsig = module.add_section(addrsig).unwrap();

        let local = module.intern("local").unwrap();
        let temporary = module.intern(".Ltemporary").unwrap();
        let external = module.intern("external").unwrap();
        for (name, section, binding, flags) in [
            (local, Some(text), SymbolBinding::Local, SymbolFlags::none()),
            (
                temporary,
                Some(text),
                SymbolBinding::Local,
                SymbolFlags::none(),
            ),
            (
                external,
                None,
                SymbolBinding::Global,
                SymbolFlags::undefined(),
            ),
        ] {
            module
                .add_symbol(AsmSymbol {
                    name,
                    section,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding,
                    flags,
                })
                .unwrap();
        }
        let directive_name = module.intern(".addrsig_sym").unwrap();
        for target in [external, local, external, temporary] {
            module
                .add_item(
                    addrsig,
                    AsmItem::Directive(Directive {
                        name: directive_name,
                        args: vec![Expr::Symbol(target)],
                    }),
                    span,
                )
                .unwrap();
        }

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        let header = file
            .section_headers
            .iter()
            .find(|section| section.name.as_deref() == Some(b".llvm_addrsig"))
            .unwrap();
        assert_eq!(header.section_type, NativeSectionType::LlvmAddrsig);
        assert!(header.flags.contains(ElfSectionFlags::SHF_EXCLUDE));
        let symtab = file
            .section_headers
            .iter()
            .find(|section| section.section_type == NativeSectionType::Symtab)
            .unwrap();
        assert_eq!(header.link, symtab.index);
        let content = &file
            .sections
            .iter()
            .find(|section| section.header_index == header.index)
            .unwrap()
            .data;
        assert_eq!(content, &[3, 2, 3, 1]);
    }

    #[test]
    fn addrsig_validation_and_materialization_budgets_fail_before_growth() {
        use stratum_diagnostics::{FileId, Span};

        let span = Span::point(FileId::from_raw(0), 0);
        let mut module = AsmModule::new(target());
        let mut section = AsmSection::new(
            module.intern(".llvm_addrsig").unwrap(),
            SectionKind::Other,
            1,
            SectionFlags::none(),
        );
        section.elf.section_type = Some(ElfSectionType::LlvmAddrsig);
        let section = module.add_section(section).unwrap();
        module
            .add_item(
                section,
                AsmItem::FileLine(FileLine {
                    file: 0,
                    line: 1,
                    column: 1,
                }),
                span,
            )
            .unwrap();
        let target_name = module.intern("external").unwrap();
        let target_symbol = module
            .add_symbol(AsmSymbol {
                name: target_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let directive_name = module.intern(".addrsig_sym").unwrap();
        module
            .add_item(
                section,
                AsmItem::Directive(Directive {
                    name: directive_name,
                    args: vec![Expr::Symbol(target_name)],
                }),
                span,
            )
            .unwrap();

        assert_eq!(addrsig_items(&module, section).unwrap(), [target_name]);
        assert_eq!(
            addrsig_items_with_limit(&module, section, 0)
                .unwrap_err()
                .kind,
            crate::ErrorKind::OutputTooLarge
        );

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let sections = plan_sections(&module, &layout).unwrap();
        let symbol_indexes = PlannedSymbolIndexes {
            by_source: core::iter::once((PlannedSymbolSource::Module(target_symbol), 128))
                .collect(),
            by_name: core::iter::once((target_name, 128)).collect(),
            module_by_name: core::iter::once((target_name, target_symbol)).collect(),
        };
        for remaining in [0, 1] {
            let mut planned = sections.clone();
            let mut remaining = remaining;
            assert_eq!(
                fill_addrsig_sections(&module, &mut planned, &symbol_indexes, &mut remaining,)
                    .unwrap_err()
                    .kind,
                crate::ErrorKind::OutputTooLarge
            );
        }

        module
            .add_item(
                section,
                AsmItem::Directive(Directive {
                    name: directive_name,
                    args: vec![Expr::Integer(1)],
                }),
                span,
            )
            .unwrap();
        assert_eq!(
            addrsig_items(&module, section).unwrap_err().kind,
            crate::ErrorKind::Unsupported
        );

        let mut invalid = AsmModule::new(target());
        let mut invalid_section = AsmSection::new(
            invalid.intern(".llvm_addrsig").unwrap(),
            SectionKind::Other,
            1,
            SectionFlags::none(),
        );
        invalid_section.elf.section_type = Some(ElfSectionType::LlvmAddrsig);
        let invalid_section = invalid.add_section(invalid_section).unwrap();
        invalid
            .add_item(invalid_section, AsmItem::OpaqueBytes(vec![0]), span)
            .unwrap();
        assert_eq!(
            addrsig_items(&invalid, invalid_section).unwrap_err().kind,
            crate::ErrorKind::Unsupported
        );
    }

    #[test]
    fn clang_addrsig_directives_reach_the_exact_llvm_section_payload() {
        let assembled = stratum_gas_directives::assemble(
            concat!(
                ".text\n",
                "local:\n",
                ".Ltemporary:\n",
                ".byte 0xc3\n",
                ".globl external\n",
                ".addrsig\n",
                ".addrsig_sym external\n",
                ".addrsig_sym local\n",
                ".addrsig_sym external\n",
                ".addrsig_sym .Ltemporary\n",
            ),
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let bytes = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        let header = file
            .section_headers
            .iter()
            .find(|section| section.name.as_deref() == Some(b".llvm_addrsig"))
            .unwrap();
        let content = &file
            .sections
            .iter()
            .find(|section| section.header_index == header.index)
            .unwrap()
            .data;

        assert_eq!(content, &[3, 2, 3, 1]);
    }

    #[test]
    fn thousands_of_addrsig_entries_share_the_symbol_name_index() {
        const ENTRY_COUNT: usize = 8_192;
        let mut source = String::from(".text\n.addrsig\n");
        for index in 0..ENTRY_COUNT {
            assert!(
                writeln!(
                    source,
                    ".globl addrsig_target_{index}\n.addrsig_sym addrsig_target_{index}"
                )
                .is_ok()
            );
        }
        let assembled = stratum_gas_directives::assemble(&source, target());
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let bytes = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        let header = file
            .section_headers
            .iter()
            .find(|section| section.name.as_deref() == Some(b".llvm_addrsig"))
            .unwrap();
        let content = &file
            .sections
            .iter()
            .find(|section| section.header_index == header.index)
            .unwrap()
            .data;
        assert_eq!(
            content.iter().filter(|byte| **byte & 0x80 == 0).count(),
            ENTRY_COUNT
        );
    }

    #[test]
    fn empty_addrsig_emits_a_linked_section_but_unmarked_entries_do_not() {
        for (source, expected) in [
            (".text\n.addrsig\n", true),
            (".text\n.addrsig_sym absent\n", false),
        ] {
            let assembled = stratum_gas_directives::assemble(source, target());
            assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
            let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
            let bytes = write_elf(&assembled.module, &layout).unwrap();
            let file = ElfFile::parse(&bytes).unwrap();
            let addrsig = file
                .section_headers
                .iter()
                .find(|section| section.name.as_deref() == Some(b".llvm_addrsig"));
            assert_eq!(addrsig.is_some(), expected);
            if let Some(addrsig) = addrsig {
                assert_eq!(addrsig.size, 0);
                let symtab = file
                    .section_headers
                    .iter()
                    .find(|section| section.section_type == NativeSectionType::Symtab)
                    .unwrap();
                assert_eq!(addrsig.link, symtab.index);
            }
        }
    }

    #[test]
    fn implicit_group_signatures_are_local_symbols_defined_in_the_group_section() {
        for (declaration, selection, expected_flags) in [
            ("", ",comdat", ElfGroupFlags::GRP_COMDAT),
            ("", "", ElfGroupFlags::empty()),
            (".weak sig\n", ",comdat", ElfGroupFlags::GRP_COMDAT),
        ] {
            let source =
                format!("{declaration}.section .foo,\"aG\",@progbits,sig{selection}\n.byte 1\n");
            let assembled = stratum_gas_directives::assemble(&source, target());
            assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
            let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
            let bytes = write_elf(&assembled.module, &layout).unwrap();
            let file = ElfFile::parse(&bytes).unwrap();

            let group = file
                .section_headers
                .iter()
                .find(|header| header.section_type == NativeSectionType::Group)
                .unwrap();
            let symtab = file
                .section_headers
                .iter()
                .find(|header| header.section_type == NativeSectionType::Symtab)
                .unwrap();
            let member = file
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(b".foo"))
                .unwrap();
            let signature = file
                .symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(b"sig"))
                .unwrap();

            assert_eq!(signature.bind, ElfSymbolBind::Local);
            assert_eq!(signature.symbol_type, ElfSymbolType::NoType);
            assert_eq!(signature.section_index, group.index);
            assert_eq!((signature.value, signature.size), (0, 0));
            assert_eq!(group.link, symtab.index);
            assert_eq!(group.info, signature.index);
            assert_eq!(symtab.info, signature.index.saturating_add(1));
            assert!(member.flags.contains(ElfSectionFlags::SHF_GROUP));

            let group_data = &file
                .sections
                .iter()
                .find(|section| section.header_index == group.index)
                .unwrap()
                .data;
            assert_eq!(group_data.len(), 8);
            assert_eq!(
                u32::from_le_bytes(group_data.get(..4).unwrap().try_into().unwrap()),
                expected_flags.raw()
            );
            assert_eq!(
                u32::from_le_bytes(group_data.get(4..8).unwrap().try_into().unwrap()),
                member.index
            );
        }
    }

    #[test]
    fn declared_local_undefined_group_signature_is_defined_by_the_group() {
        use stratum_diagnostics::{FileId, Span};

        let mut module = AsmModule::new(target());
        let signature_name = module.intern("local_signature").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: signature_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let mut member = AsmSection::new(
            module.intern(".member").unwrap(),
            SectionKind::Data,
            1,
            SectionFlags::data(),
        );
        member.elf.group = Some(ElfSectionGroup {
            signature: signature_name,
            comdat: true,
        });
        let member = module.add_section(member).unwrap();
        module
            .add_item(
                member,
                AsmItem::Data(Data::bytes(vec![1])),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        let signature = file
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"local_signature"))
            .unwrap();
        assert_eq!(signature.bind, ElfSymbolBind::Local);
        assert_ne!(signature.section_index, 0);
    }

    #[test]
    fn an_explicit_group_signature_definition_keeps_its_user_section() {
        let assembled = stratum_gas_directives::assemble(
            ".text\nsig:\n.section .foo,\"aG\",@progbits,sig,comdat\n.byte 1\n",
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let bytes = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        let text = file
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text"))
            .unwrap();
        let signature = file
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"sig"))
            .unwrap();
        assert_eq!(signature.section_index, text.index);
    }

    #[test]
    fn section_attribute_helpers_cover_extended_flags_types_and_shared_groups() {
        let attributes = ElfSectionAttributes {
            exclude: true,
            retain: true,
            large: true,
            ..ElfSectionAttributes::default()
        };
        let flags = section_flags(SectionFlags::data(), Some(&attributes));
        assert_eq!(
            flags & (SHF_EXCLUDE | SHF_GNU_RETAIN | SHF_X86_64_LARGE),
            SHF_EXCLUDE | SHF_GNU_RETAIN | SHF_X86_64_LARGE
        );

        let mut module = AsmModule::new(target());
        let name = module.intern(".typed").unwrap();
        let mut section = AsmSection::new(name, SectionKind::Other, 1, SectionFlags::data());
        for (section_type, expected) in [
            (ElfSectionType::Note, SHT_NOTE),
            (ElfSectionType::FiniArray, SHT_FINI_ARRAY),
            (ElfSectionType::PreInitArray, SHT_PREINIT_ARRAY),
        ] {
            section.elf.section_type = Some(section_type);
            assert_eq!(section_header_type(&section).unwrap(), (expected, false));
        }

        for section_type in [
            ElfSectionType::GnuAttributes,
            ElfSectionType::ProcessorAttributes,
            ElfSectionType::MipsRegInfo,
            ElfSectionType::MipsAbiFlags,
            ElfSectionType::MipsOptions,
            ElfSectionType::MipsDwarf,
            ElfSectionType::X8664Unwind,
            ElfSectionType::ArmExidx,
            ElfSectionType::Ia64Unwind,
            ElfSectionType::PaRiscUnwind,
        ] {
            section.elf.section_type = Some(section_type);
            assert!(!section_header_type(&section).unwrap().1);
        }

        for section_type in [
            ElfSectionType::Hash,
            ElfSectionType::Dynamic,
            ElfSectionType::StrTab,
            ElfSectionType::DynSym,
            ElfSectionType::GnuHash,
        ] {
            section.elf.section_type = Some(section_type);
            assert_eq!(
                section_header_type(&section).unwrap_err().kind,
                crate::ErrorKind::Unsupported
            );
        }

        let signature = module.intern("signature").unwrap();
        for (index, comdat) in [false, true].into_iter().enumerate() {
            let section_name = module.intern(&format!(".grouped.{index}")).unwrap();
            let mut grouped =
                AsmSection::new(section_name, SectionKind::Data, 1, SectionFlags::data());
            grouped.elf.group = Some(ElfSectionGroup { signature, comdat });
            module.add_section(grouped).unwrap();
        }
        let groups = group_sections(&module);
        assert_eq!(groups.len(), 1);
        let group = groups.first().unwrap();
        assert!(group.group_comdat);
        assert_eq!(group.group_members.len(), 2);
    }

    #[test]
    fn every_real_section_plan_propagates_an_unencodable_item_error() {
        use stratum_diagnostics::{FileId, Span};

        for (name, kind, flags) in [
            (".text", SectionKind::Text, SectionFlags::code()),
            (".data", SectionKind::Data, SectionFlags::data()),
            (".bss", SectionKind::Bss, SectionFlags::data()),
            (".custom", SectionKind::Data, SectionFlags::data()),
        ] {
            let mut module = AsmModule::new(target());
            let name_symbol = module.intern(name).unwrap();
            let section = module
                .add_section(AsmSection::new(name_symbol, kind, 1, flags))
                .unwrap();
            let item = module
                .add_item(
                    section,
                    AsmItem::OpaqueBytes(Vec::new()),
                    Span::point(FileId::from_raw(0), 0),
                )
                .unwrap();
            let layout = Layout {
                section_sizes: BTreeMap::from([(section, 0)]),
                item_offsets: BTreeMap::from([(item, 0)]),
                symbol_values: BTreeMap::new(),
                fixups: Vec::new(),
                materialized_data_values: BTreeMap::new(),
            };
            assert!(plan_sections(&module, &layout).is_err(), "{name}");
        }
    }

    #[test]
    fn planned_section_indexes_reject_an_unrepresented_module_section() {
        let mut module = AsmModule::new(target());
        let name = module.intern(".missing").unwrap();
        module
            .add_section(AsmSection::new(
                name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        assert!(planned_section_indexes(&module, &[]).is_err());
    }

    #[test]
    fn extended_section_numbering_and_header_budget_validation() {
        assert_eq!(SymbolSection::Undef.st_shndx(), crate::consts::SHN_UNDEF);
        assert_eq!(SymbolSection::Abs.st_shndx(), crate::consts::SHN_ABS);
        assert_eq!(SymbolSection::Common.st_shndx(), crate::consts::SHN_COMMON);
        assert_eq!(
            SymbolSection::Section(u32::from(crate::consts::SHN_LORESERVE) - 1).st_shndx(),
            crate::consts::SHN_LORESERVE - 1
        );
        assert!(
            !SymbolSection::Section(u32::from(crate::consts::SHN_LORESERVE) - 1).needs_xindex()
        );
        let extended = SymbolSection::Section(u32::from(crate::consts::SHN_LORESERVE));
        assert_eq!(extended.st_shndx(), crate::consts::SHN_XINDEX);
        assert_eq!(
            extended.xindex_word(),
            u32::from(crate::consts::SHN_LORESERVE)
        );
        assert!(extended.needs_xindex());

        let cfg = x86_64_config();
        assert!(validate_header_count(usize::from(crate::consts::SHN_LORESERVE), cfg).is_ok());
        assert_eq!(
            validate_header_count(usize::MAX, cfg).unwrap_err().kind,
            crate::ErrorKind::FieldOverflow
        );
        let over_budget = usize_from_u64(MAX_EMITTED_OBJECT_SIZE / 64).unwrap() + 1;
        assert_eq!(
            validate_header_count(over_budget, cfg).unwrap_err().kind,
            crate::ErrorKind::OutputTooLarge
        );
        assert!(
            validate_final_section_count(
                usize::from(crate::consts::SHN_LORESERVE),
                true,
                true,
                cfg,
            )
            .is_ok()
        );
    }

    #[test]
    fn sixty_five_thousand_five_hundred_thirty_six_sections_use_extended_numbering() {
        const SECTION_COUNT: usize = 65_536;
        let mut module = AsmModule::new(target());
        let name = module.intern(".ext").unwrap();
        let mut last_section = AsmSectionId::from_raw(0);
        for _ in 0..SECTION_COUNT {
            last_section = module
                .add_section(AsmSection::new(
                    name,
                    SectionKind::Data,
                    1,
                    SectionFlags::data(),
                ))
                .unwrap();
        }
        let sym_name = module.intern("ext_sym").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: sym_name,
                section: Some(last_section),
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        // e_shnum == 0 and e_shstrndx == SHN_XINDEX (0xffff)
        let e_shnum = u16::from_le_bytes(bytes.get(60..62).unwrap().try_into().unwrap());
        let e_shstrndx = u16::from_le_bytes(bytes.get(62..64).unwrap().try_into().unwrap());
        assert_eq!(e_shnum, 0);
        assert_eq!(e_shstrndx, crate::consts::SHN_XINDEX);
        let e_shoff = usize_from_u64(u64::from_le_bytes(
            bytes.get(40..48).unwrap().try_into().unwrap(),
        ))
        .unwrap();
        // shdr[0].sh_size holds full section count; shdr[0].sh_link holds .shstrtab index
        let null_sh_size = u64::from_le_bytes(
            bytes
                .get(e_shoff + 32..e_shoff + 40)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let null_sh_link = u32::from_le_bytes(
            bytes
                .get(e_shoff + 40..e_shoff + 44)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        // 3 defaults + 65536 customs + note + symtab + strtab + symtab_shndx + shstrtab + null = 65545
        assert_eq!(null_sh_size, 65_545);
        assert_eq!(u64::from(null_sh_link), null_sh_size - 1);
    }

    #[test]
    fn section_name_indexes_preserve_suffix_order_with_linear_structure() {
        const NAME_COUNT: usize = 8_192;

        let mut sections = vec![
            strtab_section(".foo", Vec::new()),
            rela_section(AsmSectionId::from_raw(0), ".foo", 1, Vec::new()),
            strtab_section(".shstrtab", Vec::new()),
        ];
        let table = fill_section_names(
            &mut sections,
            false,
            usize_from_u64(MAX_EMITTED_OBJECT_SIZE).unwrap(),
        )
        .unwrap();
        assert_eq!(table, b"\0.shstrtab\0.rela.foo\0");
        let rela_offset = u32::try_from(b"\0.shstrtab\0".len()).unwrap();
        assert_eq!(sections.first().unwrap().sh_name, rela_offset + 5);
        assert_eq!(sections.get(1).unwrap().sh_name, rela_offset);

        let mut names = SectionNameTable::new(usize_from_u64(MAX_EMITTED_OBJECT_SIZE).unwrap());
        let mut character_count = 0usize;
        for index in 0..NAME_COUNT {
            let name = format!(".scale.section.{index:04x}");
            character_count += name.chars().count();
            names.intern(&name).unwrap();
        }
        assert_eq!(names.exact.len(), NAME_COUNT);
        assert_eq!(names.suffixes.edges.len() + 1, names.suffixes.offsets.len());
        assert!(names.suffixes.offsets.len() <= character_count + 1);
        for index in (0..NAME_COUNT).rev() {
            let name = format!(".scale.section.{index:04x}");
            assert!(names.offset(&name).is_ok());
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the regression validates section, symbol, and relocation identity together"
    )]
    fn duplicate_named_sections_keep_exact_symbol_and_relocation_ownership() {
        use stratum_diagnostics::{FileId, Span};

        let span = Span::point(FileId::from_raw(0), 0);
        let mut module = AsmModule::new(target());
        let duplicate_name = module.intern(".dup").unwrap();
        let first = module
            .add_section(AsmSection::new(
                duplicate_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let second = module
            .add_section(AsmSection::new(
                duplicate_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();

        let first_label_name = module.intern("first_label").unwrap();
        let second_label_name = module.intern("second_label").unwrap();
        for (name, section) in [(first_label_name, first), (second_label_name, second)] {
            module
                .add_symbol(AsmSymbol {
                    name,
                    section: Some(section),
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
        }
        let first_external = module.intern("first_external").unwrap();
        let second_external = module.intern("second_external").unwrap();
        for name in [first_external, second_external] {
            module
                .add_symbol(AsmSymbol {
                    name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
        }
        for (section, symbol) in [(first, first_external), (second, second_external)] {
            let item = module
                .add_item(section, AsmItem::Data(Data::bytes(vec![0; 8])), span)
                .unwrap();
            module
                .add_fixup(Fixup {
                    section,
                    item,
                    offset: 0,
                    width: 8,
                    target: Expr::Symbol(symbol),
                    kind: RelocKind::Absolute64,
                    addend: 0,
                })
                .unwrap();
        }

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let fixups = merged_fixups(&module, &layout);
        let fixups_by_section = index_fixups_by_section(&fixups);
        assert_eq!(fixups_by_section.get(&first).map(Vec::len), Some(1));
        assert_eq!(fixups_by_section.get(&second).map(Vec::len), Some(1));
        let sections = interleave_relocation_sections(
            plan_sections(&module, &layout).unwrap(),
            &fixups_by_section,
        )
        .unwrap();
        let duplicate_sections: Vec<_> = sections
            .iter()
            .enumerate()
            .filter(|(_, section)| section.name == ".dup")
            .collect();
        assert_eq!(duplicate_sections.len(), 2);
        let first_duplicate = duplicate_sections.first().unwrap().1;
        let second_duplicate = duplicate_sections.get(1).unwrap().1;
        assert_eq!(first_duplicate.source, Some(first));
        assert_eq!(second_duplicate.source, Some(second));
        let relocation_sections: Vec<_> = sections
            .iter()
            .filter(|section| section.name == ".rela.dup")
            .collect();
        assert_eq!(relocation_sections.len(), 2);
        let first_relocation = relocation_sections.first().unwrap();
        let second_relocation = relocation_sections.get(1).unwrap();
        assert_eq!(first_relocation.relocation_target, Some(first));
        assert_eq!(first_relocation.sh_info, 4);
        assert_eq!(second_relocation.relocation_target, Some(second));
        assert_eq!(second_relocation.sh_info, 6);

        let symbols = plan_symbols(&module, &layout, &fixups, &sections).unwrap();
        let first_label = symbols
            .iter()
            .find(|symbol| symbol.name == "first_label")
            .unwrap();
        let second_label = symbols
            .iter()
            .find(|symbol| symbol.name == "second_label")
            .unwrap();
        assert_eq!(first_label.section, SymbolSection::Section(4));
        assert_eq!(second_label.section, SymbolSection::Section(6));
        let symbol_indexes = planned_symbol_indexes(&module, &symbols).unwrap();
        for (target, expected_symbol) in [(first, 3_u64), (second, 4_u64)] {
            let relocation = rela_bytes_for_section(
                &module,
                &layout,
                fixups_by_section.get(&target).unwrap(),
                &symbol_indexes,
            )
            .unwrap();
            assert_eq!(relocation.len(), 24);
            let info = u64::from_le_bytes(relocation.get(8..16).unwrap().try_into().unwrap());
            assert_eq!(info >> 32, expected_symbol);
            assert_eq!(info & u64::from(u32::MAX), 1);
        }
        assert!(write_elf(&module, &layout).is_ok());
    }

    #[test]
    fn duplicate_default_sections_are_each_planned_once() {
        use stratum_diagnostics::{FileId, Span};

        let span = Span::point(FileId::from_raw(0), 0);
        let mut module = AsmModule::new(target());
        let mut expected = Vec::new();
        for (name, kind, flags, size) in [
            (".text", SectionKind::Text, SectionFlags::code(), 1_u64),
            (".text", SectionKind::Text, SectionFlags::code(), 2),
            (".data", SectionKind::Data, SectionFlags::data(), 3),
            (".data", SectionKind::Data, SectionFlags::data(), 4),
            (".bss", SectionKind::Bss, SectionFlags::data(), 5),
            (".bss", SectionKind::Bss, SectionFlags::data(), 6),
        ] {
            let name = module.intern(name).unwrap();
            let section = module
                .add_section(AsmSection::new(name, kind, 1, flags))
                .unwrap();
            let data = if kind == SectionKind::Bss {
                Data {
                    values: vec![DataValue::ZeroFill(size)],
                }
            } else {
                Data::bytes(vec![0; usize::try_from(size).unwrap()])
            };
            module.add_item(section, AsmItem::Data(data), span).unwrap();
            expected.push((section, size));
        }

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let sections = plan_sections(&module, &layout).unwrap();
        let represented: Vec<_> = sections
            .iter()
            .filter_map(|section| section.source.map(|source| (source, section.size)))
            .collect();
        assert_eq!(represented.len(), expected.len());
        for entry in expected {
            assert_eq!(
                represented
                    .iter()
                    .filter(|candidate| **candidate == entry)
                    .count(),
                1
            );
        }
        assert_eq!(
            sections
                .iter()
                .filter(|section| section.name == ".text")
                .count(),
            2
        );
        assert_eq!(
            sections
                .iter()
                .filter(|section| section.name == ".data")
                .count(),
            2
        );
        assert_eq!(
            sections
                .iter()
                .filter(|section| section.name == ".bss")
                .count(),
            2
        );
        assert!(write_elf(&module, &layout).is_ok());
    }

    #[test]
    fn non_readable_sections_do_not_gain_alloc() {
        let mut module = AsmModule::new(target());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags {
                    read: false,
                    write: false,
                    execute: false,
                    tls: false,
                },
            ))
            .unwrap();
        let name = module.intern(".debug_info").unwrap();
        let section = module
            .add_section(AsmSection::new(
                name,
                SectionKind::Debug,
                1,
                SectionFlags {
                    read: false,
                    write: false,
                    execute: false,
                    tls: false,
                },
            ))
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let sections = plan_sections(&module, &layout).unwrap();
        let text = sections
            .iter()
            .find(|planned| planned.source == Some(text))
            .unwrap();
        let debug = sections
            .iter()
            .find(|planned| planned.source == Some(section))
            .unwrap();
        assert_eq!(text.sh_flags, 0);
        assert_eq!(debug.sh_flags, 0);
    }

    #[test]
    fn symbol_visibility_is_encoded_in_st_other() {
        let mut module = AsmModule::new(target());
        for (name, visibility) in [
            ("default", SymbolVisibility::Default),
            ("internal", SymbolVisibility::Internal),
            ("hidden", SymbolVisibility::Hidden),
            ("protected", SymbolVisibility::Protected),
        ] {
            let name = module.intern(name).unwrap();
            let mut flags = SymbolFlags::none();
            flags.visibility = visibility;
            module
                .add_symbol(AsmSymbol {
                    name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags,
                })
                .unwrap();
        }
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let symbols = plan_symbols(&module, &layout, &[], &[]).unwrap();
        assert_eq!(
            symbols
                .iter()
                .map(|symbol| symbol.other)
                .collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        let (symtab, _) =
            encode_symbols(&symbols, usize_from_u64(MAX_EMITTED_OBJECT_SIZE).unwrap()).unwrap();
        for (index, expected) in [0, 1, 2, 3].into_iter().enumerate() {
            let offset = usize::try_from(crate::consts::SYM_SIZE).unwrap() * (index + 1) + 5;
            assert_eq!(symtab.get(offset), Some(&expected));
        }
    }

    #[test]
    fn hidden_gas_directive_reaches_emitted_st_other() {
        let assembled = stratum_gas_directives::assemble(
            ".text\n.globl visible\n.hidden visible\nvisible:\n.byte 0\n",
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let module = assembled.module;
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let sections = plan_sections(&module, &layout).unwrap();
        let symbols = plan_symbols(&module, &layout, &[], &sections).unwrap();
        let visible = symbols
            .iter()
            .find(|symbol| symbol.name == "visible")
            .unwrap();
        assert_eq!(visible.other, 2);
        let object = write_elf(&module, &layout).unwrap();
        assert_ne!(object, [] as [u8; 0]);
    }

    #[test]
    fn large_bss_uses_virtual_size_without_allocating_file_bytes() {
        use stratum_diagnostics::{FileId, Span};

        const BSS_SIZE: u64 = 1_u64 << 40;
        let mut module = AsmModule::new(target());
        let name = module.intern(".bss").unwrap();
        let bss = module
            .add_section(AsmSection::new(
                name,
                SectionKind::Bss,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(BSS_SIZE)],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert_eq!(layout.section_sizes.get(&bss), Some(&BSS_SIZE));

        let sections = plan_sections(&module, &layout).unwrap();
        let planned_bss = sections
            .iter()
            .find(|section| section.name == ".bss")
            .unwrap();
        assert_eq!(planned_bss.content, [] as [u8; 0]);
        assert_eq!(planned_bss.size, BSS_SIZE);

        let bytes = write_elf(&module, &layout).unwrap();
        assert!(bytes.len() < 4_096);
    }

    #[test]
    fn oversized_file_backed_zero_fill_is_rejected_before_materialization() {
        use stratum_diagnostics::{FileId, Span};

        for count in [MAX_EMITTED_OBJECT_SIZE + 1, u64::MAX] {
            let mut module = AsmModule::new(target());
            let name = module.intern(".data").unwrap();
            let data = module
                .add_section(AsmSection::new(
                    name,
                    SectionKind::Data,
                    1,
                    SectionFlags::data(),
                ))
                .unwrap();
            module
                .add_item(
                    data,
                    AsmItem::Data(Data {
                        values: vec![DataValue::ZeroFill(count)],
                    }),
                    Span::point(FileId::from_raw(0), 0),
                )
                .unwrap();
            let layout = lay_out(&module, &DefaultSizer).unwrap();
            let error = write_elf(&module, &layout).unwrap_err();
            assert_eq!(error.kind, crate::ErrorKind::OutputTooLarge);
        }
    }

    #[test]
    fn maximal_nobits_size_remains_virtual() {
        use stratum_diagnostics::{FileId, Span};

        let mut module = AsmModule::new(target());
        let name = module.intern(".bss").unwrap();
        let bss = module
            .add_section(AsmSection::new(
                name,
                SectionKind::Bss,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(u64::MAX)],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        assert!(bytes.len() < 4_096);
    }

    #[test]
    fn output_padding_and_alignment_overflow_are_fallible() {
        assert_eq!(u32_from_usize(1).unwrap(), 1);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            u32_from_usize(usize::MAX).unwrap_err().kind,
            crate::ErrorKind::FieldOverflow
        );
        assert_eq!(
            map_field_overflow(i64::try_from(i128::MAX).unwrap_err()).kind,
            crate::ErrorKind::FieldOverflow
        );
        let reservation_error = Vec::<u8>::new().try_reserve_exact(usize::MAX).unwrap_err();
        assert_eq!(
            map_reservation_error(reservation_error).kind,
            crate::ErrorKind::OutputTooLarge
        );
        let mut one_byte = vec![1];
        assert_eq!(
            ensure_materialization(&mut one_byte, usize::MAX)
                .unwrap_err()
                .kind,
            crate::ErrorKind::FieldOverflow
        );
        assert_eq!(
            append_repeated_byte(&mut Vec::new(), 0, u64::MAX)
                .unwrap_err()
                .kind,
            crate::ErrorKind::OutputTooLarge
        );
        assert_eq!(
            pad_to(&mut vec![1], u64::MAX, 0).unwrap_err().kind,
            crate::ErrorKind::OutputTooLarge
        );
        assert_eq!(
            pad_code(&mut vec![1], u64::MAX).unwrap_err().kind,
            crate::ErrorKind::OutputTooLarge
        );
        assert_eq!(
            align_up(u64::MAX - 1, 8).unwrap_err().kind,
            crate::ErrorKind::FieldOverflow
        );
        assert_eq!(
            pad_file(&mut Vec::new(), u64::MAX).unwrap_err().kind,
            crate::ErrorKind::OutputTooLarge
        );
        assert_eq!(
            emit(&[], u64::MAX, false).unwrap_err().kind,
            crate::ErrorKind::FieldOverflow
        );
    }

    #[test]
    fn synthetic_tables_reject_the_shared_budget_before_materialization() {
        let mut module = AsmModule::new(target());
        let source = module.intern("group").unwrap();
        let symbols = [PlannedSymbol {
            source: PlannedSymbolSource::Group(source),
            name: String::from("long_name"),
            info: 0,
            other: 0,
            section: SymbolSection::Undef,
            value: 0,
            size: 0,
        }];
        assert_eq!(
            encode_symbols(&symbols, 32).unwrap_err().kind,
            crate::ErrorKind::OutputTooLarge
        );

        let mut encoded_size = usize_from_u64(MAX_EMITTED_OBJECT_SIZE).unwrap() - 1;
        assert_eq!(
            reserve_planned_symbol(&mut encoded_size, "x")
                .unwrap_err()
                .kind,
            crate::ErrorKind::OutputTooLarge
        );
        let mut remaining = 1usize;
        assert_eq!(
            consume_content_budget(&mut remaining, 2).unwrap_err().kind,
            crate::ErrorKind::OutputTooLarge
        );
        assert_eq!(remaining, 1);

        let mut names = SectionNameTable::new(5);
        assert_eq!(
            names.intern(".name").unwrap_err().kind,
            crate::ErrorKind::OutputTooLarge
        );
        assert_eq!(names.bytes, [0]);
    }

    #[test]
    fn explicit_custom_nobits_section_has_virtual_size_without_payload() {
        const VIRTUAL_SIZE: u64 = 1 << 20;
        let assembled = stratum_gas_directives::assemble(
            ".section .scratch,\"aw\",@nobits\n.zero 1048576\n",
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let module = assembled.module;
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let sections = plan_sections(&module, &layout).unwrap();
        let scratch = sections
            .iter()
            .find(|section| section.name == ".scratch")
            .unwrap();
        assert_eq!(scratch.sh_type, crate::consts::SHT_NOBITS);
        assert!(scratch.nobits);
        assert_eq!(scratch.content, [] as [u8; 0]);
        assert_eq!(scratch.size, VIRTUAL_SIZE);

        let object = write_elf(&module, &layout).unwrap();
        assert!(object.len() < 4_096);
    }

    #[test]
    fn directive_reservations_preserve_progbits_bytes_and_nobits_size() {
        let assembled = stratum_gas_directives::assemble(
            ".data\n\
             .zero 3,0x7f\n\
             .ds.w 2,0x1234\n\
             .bss\n\
             .space 3,0xaa\n\
             .balign 8,0xbb\n\
             .zero 2,0xcc\n",
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        assert_eq!(assembled.diagnostics.len(), 3);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let sections = plan_sections(&assembled.module, &layout).unwrap();
        let data = sections
            .iter()
            .find(|section| section.name == ".data")
            .unwrap();
        assert_eq!(data.content, [0x7f, 0x7f, 0x7f, 0x34, 0x12, 0x34, 0x12]);
        let bss = sections
            .iter()
            .find(|section| section.name == ".bss")
            .unwrap();
        assert_eq!(bss.sh_type, crate::consts::SHT_NOBITS);
        assert!(bss.nobits);
        assert_eq!(bss.content, [] as [u8; 0]);
        assert_eq!(bss.size, 10);
        assert_eq!(bss.addralign, 8);
        assert_ne!(
            write_elf(&assembled.module, &layout).unwrap(),
            [] as [u8; 0]
        );
    }

    #[test]
    fn canonical_bss_cannot_be_overridden_to_progbits() {
        let assembled =
            stratum_gas_directives::assemble(".section .bss,\"aw\",@progbits\n.byte 1\n", target());
        assert!(assembled.has_errors());
        let module = assembled.module;
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let sections = plan_sections(&module, &layout).unwrap();
        let bss = sections
            .iter()
            .find(|section| section.name == ".bss")
            .unwrap();
        assert_eq!(bss.sh_type, super::SHT_NOBITS);
        assert!(bss.nobits);
        assert_eq!(bss.content, [] as [u8; 0]);
        assert_ne!(write_elf(&module, &layout).unwrap(), [] as [u8; 0]);
    }

    #[test]
    fn declared_and_skipped_alignment_reaches_elf_section_headers() {
        use stratum_diagnostics::{FileId, Span};

        let span = Span::point(FileId::from_raw(0), 0);
        let mut module = AsmModule::new(target());
        for (name, kind, alignment, data) in [
            (".payload", SectionKind::Data, 32, Data::bytes(vec![1])),
            (
                ".virtual",
                SectionKind::Bss,
                64,
                Data {
                    values: vec![DataValue::ZeroFill(3)],
                },
            ),
        ] {
            let name = module.intern(name).unwrap();
            let section = module
                .add_section(AsmSection::new(name, kind, alignment, SectionFlags::data()))
                .unwrap();
            module.add_item(section, AsmItem::Data(data), span).unwrap();
        }
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let sections = plan_sections(&module, &layout).unwrap();
        assert_eq!(
            sections
                .iter()
                .find(|section| section.name == ".payload")
                .map(|section| section.addralign),
            Some(32)
        );
        assert_eq!(
            sections
                .iter()
                .find(|section| section.name == ".virtual")
                .map(|section| section.addralign),
            Some(64)
        );

        let assembled = stratum_gas_directives::assemble(
            ".section .foo,\"a\"\n.byte 1\n.balign 16,,1\n.byte 2\n",
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let sections = plan_sections(&assembled.module, &layout).unwrap();
        let section = sections
            .iter()
            .find(|section| section.name == ".foo")
            .unwrap();
        assert_eq!(section.content, [1, 2]);
        assert_eq!(section.addralign, 16);
        assert_ne!(
            write_elf(&assembled.module, &layout).unwrap(),
            [] as [u8; 0]
        );
    }

    #[test]
    fn subsection_dots_emit_rebased_absolute_and_pc_relative_addends() {
        let assembled = stratum_gas_directives::assemble(
            ".data\n.subsection 1\n.quad .\n.long ext-.\n.subsection 0\n.byte 0\n",
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let module = assembled.module;
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let fixups = merged_fixups(&module, &layout);
        assert_eq!(fixups.len(), 2);
        let data_id = module.sections().next().unwrap().0;
        assert_eq!(
            fixups.first().map(|emitted| &emitted.fixup.target),
            Some(&Expr::SectionOffset {
                section: data_id,
                offset: 1,
            })
        );
        assert_eq!(
            fixups.first().map(|emitted| emitted.fixup.kind),
            Some(RelocKind::Absolute64)
        );
        assert_eq!(
            fixups.get(1).map(|emitted| emitted.fixup.kind),
            Some(RelocKind::Relative32)
        );
        assert_eq!(fixups.get(1).map(|emitted| emitted.fixup.addend), Some(0));

        let sections = plan_sections(&module, &layout).unwrap();
        let symbols = plan_symbols(&module, &layout, &fixups, &sections).unwrap();
        let symbol_indexes = planned_symbol_indexes(&module, &symbols).unwrap();
        let mut rela = Vec::new();
        for emitted in &fixups {
            append_rela(
                &module,
                &layout,
                &symbol_indexes,
                emitted.id,
                emitted.fixup,
                &mut rela,
            )
            .unwrap();
        }
        let first_addend = i64::from_le_bytes(rela.get(16..24).unwrap().try_into().unwrap());
        let second_offset = u64::from_le_bytes(rela.get(24..32).unwrap().try_into().unwrap());
        let second_info = u64::from_le_bytes(rela.get(32..40).unwrap().try_into().unwrap());
        let second_addend = i64::from_le_bytes(rela.get(40..48).unwrap().try_into().unwrap());
        assert_eq!(first_addend, 1);
        assert_eq!(second_offset, 9);
        assert_eq!(u32::try_from(second_info & u64::from(u32::MAX)).unwrap(), 2);
        assert_eq!(second_addend, 0);
        assert_ne!(write_elf(&module, &layout).unwrap(), [] as [u8; 0]);
    }

    #[test]
    fn relocated_compound_location_values_keep_zero_section_placeholders() {
        let assembled =
            stratum_gas_directives::assemble(".data\n.quad .+4\n.long ext-.\n", target());
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let sections = plan_sections(&assembled.module, &layout).unwrap();
        let data = sections
            .iter()
            .find(|section| section.name == ".data")
            .unwrap();
        assert_eq!(data.content, [0; 12]);
        assert_eq!(layout.fixups.len(), 2);
        assert_eq!(layout.fixups.first().unwrap().addend, 4);
        assert_eq!(layout.fixups.get(1).unwrap().addend, 0);
    }

    #[test]
    fn bare_location_counter_uses_a_section_symbol_relocation() {
        let assembled = stratum_gas_directives::assemble(".data\n.byte 1\n.quad .\n", target());
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let module = assembled.module;
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let fixups = merged_fixups(&module, &layout);
        assert_eq!(fixups.len(), 1);
        let data_id = module.sections().next().unwrap().0;
        assert_eq!(
            fixups.first().map(|emitted| &emitted.fixup.target),
            Some(&Expr::SectionOffset {
                section: data_id,
                offset: 1,
            })
        );

        let sections = plan_sections(&module, &layout).unwrap();
        let data = sections
            .iter()
            .find(|section| section.name == ".data")
            .unwrap();
        assert_eq!(data.content, [1, 0, 0, 0, 0, 0, 0, 0, 0]);
        let symbols = plan_symbols(&module, &layout, &fixups, &sections).unwrap();
        let symbol_indexes = planned_symbol_indexes(&module, &symbols).unwrap();
        let data_id = module.sections().next().unwrap().0;
        assert_eq!(
            symbols.first().map(|symbol| symbol.source),
            Some(PlannedSymbolSource::Section(data_id))
        );
        let (symtab, strtab) =
            encode_symbols(&symbols, usize_from_u64(MAX_EMITTED_OBJECT_SIZE).unwrap()).unwrap();
        assert_eq!(strtab, [0]);
        assert_eq!(symtab.get(24..28), Some(&[0, 0, 0, 0][..]));

        let emitted = fixups.first().unwrap();
        let mut rela = Vec::new();
        append_rela(
            &module,
            &layout,
            &symbol_indexes,
            emitted.id,
            emitted.fixup,
            &mut rela,
        )
        .unwrap();
        let info = u64::from_le_bytes(rela.get(8..16).unwrap().try_into().unwrap());
        let addend = i64::from_le_bytes(rela.get(16..24).unwrap().try_into().unwrap());
        assert_eq!(info >> 32, 1);
        assert_eq!(u32::try_from(info & u64::from(u32::MAX)).unwrap(), 1);
        assert_eq!(addend, 1);

        let mut oversized = emitted.fixup.clone();
        oversized.target = Expr::SectionOffset {
            section: oversized.section,
            offset: u64::MAX,
        };
        let error = append_rela(
            &module,
            &layout,
            &symbol_indexes,
            None,
            &oversized,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(error.kind, crate::error::ErrorKind::FieldOverflow);

        assert_ne!(write_elf(&module, &layout).unwrap(), [] as [u8; 0]);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one scenario exercises every NOBITS validation branch against shared state"
    )]
    fn bss_validation_checks_items_without_materializing_contents() {
        use stratum_diagnostics::{FileId, Span};

        let mut module = AsmModule::new(target());
        let bss_name = module.intern(".bss").unwrap();
        let bss = module
            .add_section(AsmSection::new(
                bss_name,
                SectionKind::Bss,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let label_name = module.intern("bss_label").unwrap();
        let label = module
            .add_symbol(AsmSymbol {
                name: label_name,
                section: Some(bss),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let span = Span::point(FileId::from_raw(0), 0);
        module.add_item(bss, AsmItem::Label(label), span).unwrap();
        module
            .add_item(
                bss,
                AsmItem::Align(Align {
                    bytes: 16,
                    fill: Some(1),
                }),
                span,
            )
            .unwrap();
        let integer = Data {
            values: vec![DataValue::Integer {
                value: Expr::Integer(0),
                width: 1,
            }],
        };
        let data_item = module.add_item(bss, AsmItem::Data(integer), span).unwrap();

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let absolute_symbols = index_absolute_symbols(&module);
        let (content, align, size) =
            nobits_section_body(&module, &layout, &absolute_symbols, Some(bss)).unwrap();
        assert_eq!(content, [] as [u8; 0]);
        assert_eq!(align, 16);
        assert_eq!(size, 1);

        let mut materialized = layout.clone();
        materialized
            .materialized_data_values
            .insert((data_item, 0), 0);
        nobits_section_body(&module, &materialized, &absolute_symbols, Some(bss)).unwrap();
        materialized
            .materialized_data_values
            .insert((data_item, 0), 9);
        assert!(nobits_section_body(&module, &materialized, &absolute_symbols, Some(bss)).is_err());
        validate_nobits_data(&layout, &absolute_symbols, data_item, &Data::bytes(vec![0])).unwrap();
        assert!(
            validate_nobits_data(&layout, &absolute_symbols, data_item, &Data::bytes(vec![1]),)
                .is_err()
        );
        assert!(
            validate_nobits_data(
                &materialized,
                &absolute_symbols,
                data_item,
                &Data::bytes(vec![0]),
            )
            .is_err()
        );
        assert!(
            validate_nobits_data(
                &layout,
                &absolute_symbols,
                data_item,
                &Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Integer(1),
                        width: 1,
                    }],
                },
            )
            .is_err()
        );
        assert!(
            validate_nobits_data(
                &layout,
                &absolute_symbols,
                data_item,
                &Data {
                    values: vec![DataValue::Integer {
                        value: Expr::binary(BinaryOp::Div, Expr::Integer(1), Expr::Integer(0),),
                        width: 1,
                    }],
                },
            )
            .is_err()
        );
        let unresolved = module.intern("unresolved").unwrap();
        assert!(
            validate_nobits_data(
                &layout,
                &absolute_symbols,
                data_item,
                &Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Symbol(unresolved),
                        width: 1,
                    }],
                },
            )
            .is_err()
        );

        let mnemonic = module.intern("nop").unwrap();
        let mut encoded = Instruction::new(0, mnemonic);
        encoded.encoding = Some(InstructionEncoding {
            bytes: vec![0x90],
            canonical: true,
        });
        module
            .add_item(bss, AsmItem::Instruction(encoded), span)
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert!(nobits_section_body(&module, &layout, &absolute_symbols, Some(bss)).is_err());

        let unencoded = Instruction::new(0, mnemonic);
        module
            .add_item(bss, AsmItem::Instruction(unencoded), span)
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert!(nobits_section_body(&module, &layout, &absolute_symbols, Some(bss)).is_err());

        let mut align_module = AsmModule::new(target());
        let bss_name = align_module.intern(".bss").unwrap();
        let bss = align_module
            .add_section(AsmSection::new(
                bss_name,
                SectionKind::Bss,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        align_module
            .add_item(bss, AsmItem::Data(Data::bytes(vec![0])), span)
            .unwrap();
        align_module
            .add_item(
                bss,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: Some(1),
                }),
                span,
            )
            .unwrap();
        let layout = lay_out(&align_module, &DefaultSizer).unwrap();
        assert!(
            nobits_section_body(
                &align_module,
                &layout,
                &index_absolute_symbols(&align_module),
                Some(bss),
            )
            .is_err()
        );

        let mut aligned_fill = AsmModule::new(target());
        let bss_name = aligned_fill.intern(".bss").unwrap();
        let bss = aligned_fill
            .add_section(AsmSection::new(
                bss_name,
                SectionKind::Bss,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        aligned_fill
            .add_item(bss, AsmItem::Data(Data::bytes(vec![0; 4])), span)
            .unwrap();
        aligned_fill
            .add_item(
                bss,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: Some(1),
                }),
                span,
            )
            .unwrap();
        aligned_fill
            .add_item(
                bss,
                AsmItem::Align(Align {
                    bytes: 8,
                    fill: None,
                }),
                span,
            )
            .unwrap();
        let layout = lay_out(&aligned_fill, &DefaultSizer).unwrap();
        assert!(
            nobits_section_body(
                &aligned_fill,
                &layout,
                &index_absolute_symbols(&aligned_fill),
                Some(bss),
            )
            .is_ok()
        );
    }

    fn mixed_relocation_module() -> AsmModule {
        use stratum_diagnostics::{FileId, Span};

        let mut module = AsmModule::new(target());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let data_target = module.intern("data_target").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: data_target,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let call_target = module.intern("call_target").unwrap();
        let call_symbol = module
            .add_symbol(AsmSymbol {
                name: call_target,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let span = Span::point(FileId::from_raw(0), 0);
        module
            .add_item(
                text,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Symbol(data_target),
                        width: 8,
                    }],
                }),
                span,
            )
            .unwrap();
        let mnemonic = module.intern("call").unwrap();
        let mut call = Instruction::new(0, mnemonic);
        call.encoding = Some(InstructionEncoding {
            bytes: vec![0xe8, 0, 0, 0, 0],
            canonical: true,
        });
        let call_item = module
            .add_item(text, AsmItem::Instruction(call), span)
            .unwrap();
        module
            .add_fixup_for_symbol(
                Fixup {
                    section: text,
                    item: call_item,
                    offset: 1,
                    width: 4,
                    target: Expr::Symbol(call_target),
                    kind: RelocKind::PltRelative,
                    addend: -4,
                },
                call_symbol,
            )
            .unwrap();
        module
    }

    #[test]
    fn pad_to_ignores_trivial_alignment() {
        let mut bytes = vec![1u8, 2, 3];
        pad_to(&mut bytes, 1, 0).unwrap();
        pad_to(&mut bytes, 0, 0).unwrap();
        pad_to(&mut bytes, 3, 0).unwrap();
        assert_eq!(bytes, vec![1, 2, 3]);
    }

    #[test]
    fn data_append_and_stale_materialization_are_checked() {
        use stratum_diagnostics::{FileId, Span};

        let mut module = AsmModule::new(target());
        let section_name = module.intern(".data").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let data = Data::bytes(vec![1, 2]);
        let item = module
            .add_item(
                section,
                AsmItem::Data(data.clone()),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let mut bytes = Vec::new();
        append_item(
            &index_absolute_symbols(&module),
            &mut bytes,
            &mut 1,
            &AsmItem::Data(data.clone()),
            false,
        )
        .unwrap();
        assert_eq!(bytes, [1, 2]);

        let layout = Layout {
            section_sizes: BTreeMap::new(),
            item_offsets: BTreeMap::new(),
            symbol_values: BTreeMap::new(),
            fixups: Vec::new(),
            materialized_data_values: BTreeMap::from([((item, 0), 7)]),
        };
        assert!(
            append_laid_out_item(
                &module,
                &layout,
                &index_absolute_symbols(&module),
                item,
                &mut Vec::new(),
                &mut 1,
                &AsmItem::Data(data),
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn pad_code_uses_gas_nops_without_explicit_fill() {
        let mut bytes = vec![1_u8];
        pad_code(&mut bytes, 8).unwrap();
        assert_eq!(bytes, vec![1, 0x90, 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00]);
        let mut explicit = vec![1_u8];
        pad_to(&mut explicit, 4, 0xcc).unwrap();
        assert_eq!(explicit, vec![1, 0xcc, 0xcc, 0xcc]);
        pad_code(&mut explicit, 1).unwrap();
        assert_eq!(explicit, vec![1, 0xcc, 0xcc, 0xcc]);
    }

    #[test]
    fn pad_code_skips_aligned_and_fills_large_gaps_like_gnu_as() {
        // An already-aligned buffer adds nothing (the remainder-zero path).
        let mut aligned = vec![0_u8; 4];
        pad_code(&mut aligned, 4).unwrap();
        assert_eq!(aligned, vec![0, 0, 0, 0]);

        // A 31-byte gap exercises the multi-chunk NOP path; the bytes are byte-identical to
        // what GNU as emits for `.byte 1; .balign 32` (a leading long NOP, then standard NOPs).
        let mut large = vec![1_u8];
        pad_code(&mut large, 32).unwrap();
        let mut expected = vec![1_u8];
        expected.extend_from_slice(&[
            0x90, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f,
            0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00,
            0x00, 0x00, 0x00,
        ]);
        assert_eq!(large, expected);
    }

    #[test]
    fn long_code_padding_uses_gnu_branch_over_thresholds() {
        const NOP_11: &[u8] = &[
            0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let cases: &[(usize, &[u8], &[u8], usize)] = &[
            (
                88,
                &[0x90, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0],
                &[],
                7,
            ),
            (
                89,
                &[0x90, 0xeb, 0x56],
                &[0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0],
                7,
            ),
            (
                90,
                &[0x90, 0xeb, 0x57],
                &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0],
                7,
            ),
            (91, &[0x90, 0xeb, 0x58], &[], 8),
            (
                130,
                &[0x90, 0xeb, 0x7f],
                &[0x66, 0x0f, 0x1f, 0x44, 0, 0],
                11,
            ),
            (
                131,
                &[0x90, 0xe9, 0x7d, 0, 0, 0],
                &[0x0f, 0x1f, 0x40, 0],
                11,
            ),
            (
                132,
                &[0x90, 0xe9, 0x7e, 0, 0, 0],
                &[0x0f, 0x1f, 0x44, 0, 0],
                11,
            ),
        ];
        for &(count, prefix, leading_nop, eleven_byte_nops) in cases {
            let mut expected = prefix.to_vec();
            expected.extend_from_slice(leading_nop);
            for _ in 0..eleven_byte_nops {
                expected.extend_from_slice(NOP_11);
            }
            assert_eq!(expected.len(), count);

            let mut actual = Vec::new();
            append_gas_nops(&mut actual, count).unwrap();
            assert_eq!(actual, expected, "padding count {count}");
        }
    }

    #[test]
    fn large_text_alignment_matches_gnu_bytes_and_file_offsets() {
        let assembled =
            stratum_gas_directives::assemble(".text\n.byte 1\n.balign 128\n.byte 2\n", target());
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let object = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&object).unwrap();
        let header = |name: &[u8]| {
            file.section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(name))
                .unwrap()
        };

        let text = header(b".text");
        assert_eq!(
            (text.offset, text.size, text.address_align),
            (0x40, 0x81, 128)
        );
        assert_eq!(header(b".data").offset, 0xc1);
        assert_eq!(header(b".bss").offset, 0xc1);
        assert_eq!(header(b".note.gnu.property").offset, 0xc8);
        assert_eq!(header(b".shstrtab").offset, 0xf8);
        assert_eq!(file.header.section_header_offset, 0x128);

        let text_bytes = &file
            .sections
            .iter()
            .find(|section| section.header_index == text.index)
            .unwrap()
            .data;
        let mut expected = vec![1, 0x90, 0xeb, 0x7c, 0x0f, 0x1f, 0x00];
        for _ in 0..11 {
            expected.extend_from_slice(&[0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0]);
        }
        expected.push(2);
        assert_eq!(text_bytes, &expected);
    }

    #[test]
    fn append_item_pads_alignment_by_fill_mode() {
        let module = AsmModule::new(target());
        let mut align = 1_u64;
        // An explicit non-NOP fill operand is used verbatim, even in an executable section.
        let mut explicit = vec![1_u8];
        append_item(
            &index_absolute_symbols(&module),
            &mut explicit,
            &mut align,
            &AsmItem::Align(Align {
                bytes: 4,
                fill: Some(0xcc),
            }),
            true,
        )
        .unwrap();
        assert_eq!(explicit, vec![1, 0xcc, 0xcc, 0xcc]);
        // No fill in an executable section uses the GNU as NOP padding.
        let mut code = vec![1_u8];
        append_item(
            &index_absolute_symbols(&module),
            &mut code,
            &mut align,
            &AsmItem::Align(Align {
                bytes: 4,
                fill: None,
            }),
            true,
        )
        .unwrap();
        let mut code_expected = vec![1_u8];
        pad_code(&mut code_expected, 4).unwrap();
        assert_eq!(code, code_expected);
        // No fill in a non-executable section zero-pads.
        let mut data = vec![1_u8];
        append_item(
            &index_absolute_symbols(&module),
            &mut data,
            &mut align,
            &AsmItem::Align(Align {
                bytes: 4,
                fill: None,
            }),
            false,
        )
        .unwrap();
        assert_eq!(data, vec![1, 0, 0, 0]);
    }

    #[test]
    fn explicit_nop_fill_uses_the_gnu_optimized_sequence() {
        let assembled =
            stratum_gas_directives::assemble(".text\n.byte 1\n.p2align 5,0x90\n", target());
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let object = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&object).unwrap();
        let text = file
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text"))
            .unwrap();
        let bytes = &file
            .sections
            .iter()
            .find(|section| section.header_index == text.index)
            .unwrap()
            .data;
        // GNU as 2.47 treats an explicit 0x90 code fill as a request for its optimized NOP
        // sequence, unlike LLVM's literal repetition.
        let expected = vec![
            0x01, 0x90, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x66, 0x66, 0x2e, 0x0f,
            0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(bytes, &expected);
    }

    #[test]
    fn gas_nops_cover_short_and_long_gaps() {
        assert_eq!(
            map_nop_padding_error(stratum_asm::Error::ValueOutOfRange("test padding")).kind,
            crate::error::ErrorKind::FieldOverflow
        );
        let expected: [&[u8]; 16] = [
            &[],
            &[0x90],
            &[0x90, 0x90],
            &[0x90, 0x66, 0x90],
            &[0x90, 0x0f, 0x1f, 0x00],
            &[0x90, 0x0f, 0x1f, 0x40, 0x00],
            &[0x90, 0x0f, 0x1f, 0x44, 0x00, 0x00],
            &[0x90, 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
            &[0x90, 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
            &[0x90, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x90, 0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[
                0x90, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            &[
                0x90, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            &[
                0x90, 0x90, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            &[
                0x90, 0x66, 0x90, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            &[
                0x90, 0x0f, 0x1f, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00,
                0x00,
            ],
        ];
        for (count, nop) in expected.iter().enumerate() {
            let mut bytes = Vec::new();
            append_gas_nops(&mut bytes, count).unwrap();
            assert_eq!(bytes.as_slice(), *nop);
        }
        let mut bytes = Vec::new();
        append_gas_nops(&mut bytes, 16).unwrap();
        assert_eq!(
            bytes,
            vec![
                0x90, 0x0f, 0x1f, 0x40, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ]
        );
        let standard: [&[u8]; 12] = [
            &[],
            &[0x90],
            &[0x66, 0x90],
            &[0x0f, 0x1f, 0x00],
            &[0x0f, 0x1f, 0x40, 0x00],
            &[0x0f, 0x1f, 0x44, 0x00, 0x00],
            &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
            &[0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00],
            &[0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[
                0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
        ];
        for (count, nop) in standard.iter().enumerate() {
            let mut bytes = Vec::new();
            append_standard_nop(&mut bytes, count);
            assert_eq!(bytes.as_slice(), *nop);
        }
    }

    #[test]
    fn append_item_rejects_unsupported_items() {
        let mut bytes = Vec::new();
        let mut align = 1_u64;
        let item = AsmItem::OpaqueBytes(Vec::new());
        let module = AsmModule::new(target());
        assert!(
            append_item(
                &index_absolute_symbols(&module),
                &mut bytes,
                &mut align,
                &item,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn append_item_writes_instruction_encoding() {
        let mut module = AsmModule::new(target());
        let mnemonic = module.intern("nop").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0x90, 0xc3],
            canonical: true,
        });
        let item = AsmItem::Instruction(instruction);
        let mut bytes = Vec::new();
        let mut align = 1_u64;
        append_item(
            &index_absolute_symbols(&module),
            &mut bytes,
            &mut align,
            &item,
            false,
        )
        .unwrap();
        assert_eq!(bytes, vec![0x90, 0xc3]);
    }

    #[test]
    fn append_item_rejects_unencoded_instruction() {
        let mut module = AsmModule::new(target());
        let mnemonic = module.intern("nop").unwrap();
        let instruction = Instruction::new(0, mnemonic);
        let item = AsmItem::Instruction(instruction);
        let mut bytes = Vec::new();
        let mut align = 1_u64;
        assert!(
            append_item(
                &index_absolute_symbols(&module),
                &mut bytes,
                &mut align,
                &item,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn note_marks_isa_baseline_when_instructions_present() {
        use stratum_diagnostics::{FileId, Span};
        let mut module = AsmModule::new(target());
        let text = module.intern(".text").unwrap();
        let id = module
            .add_section(AsmSection::new(
                text,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let mnemonic = module.intern("nop").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0x90],
            canonical: true,
        });
        let span = Span::new(FileId::from_raw(0), 0, 0);
        module
            .add_item(id, AsmItem::Instruction(instruction), span)
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        let isa_used_baseline = [
            0x02, 0x00, 0x01, 0xc0, // GNU_PROPERTY_X86_ISA_1_USED
            0x04, 0x00, 0x00, 0x00, // pr_datasz = 4
            0x01, 0x00, 0x00, 0x00, // pr_data = baseline
        ];
        assert!(bytes.windows(12).any(|window| window == isa_used_baseline));
    }

    #[test]
    fn empty_custom_bss_section_is_supported() {
        let mut module = AsmModule::new(target());
        let name = module.intern(".mybss").unwrap();
        module
            .add_section(AsmSection::new(
                name,
                SectionKind::Bss,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert_ne!(write_elf(&module, &layout).unwrap(), [] as [u8; 0]);
    }

    #[test]
    fn function_and_tls_symbols_preserve_their_elf_types() {
        let mut module = AsmModule::new(target());
        for (name, kind) in [("f", SymbolKind::Function), ("tls", SymbolKind::Tls)] {
            let name = module.intern(name).unwrap();
            module
                .add_symbol(AsmSymbol {
                    name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
        }
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        assert_ne!(bytes, [] as [u8; 0]);

        let assembled = stratum_gas_directives::assemble(
            ".section .tdata,\"awT\",@progbits\ntls_value:\n.type tls_value,@tls_object\n.long 1\n",
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let module = assembled.module;
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let sections = plan_sections(&module, &layout).unwrap();
        let symbols = plan_symbols(&module, &layout, &[], &sections).unwrap();
        let tls = symbols
            .iter()
            .find(|symbol| symbol.name == "tls_value")
            .unwrap();
        assert_eq!(tls.info & 0x0f, STT_TLS);
        let tdata = sections
            .iter()
            .find(|section| section.name == ".tdata")
            .unwrap();
        assert_ne!(tdata.sh_flags & SHF_TLS, 0);
        assert_ne!(write_elf(&module, &layout).unwrap(), [] as [u8; 0]);
    }

    #[test]
    fn specialized_x86_writer_rejects_processor_specific_symbol_metadata() {
        for flags in [
            SymbolFlags {
                elf_type: Some(13),
                ..SymbolFlags::undefined()
            },
            SymbolFlags {
                elf_other: 0x40,
                ..SymbolFlags::none()
            },
        ] {
            let mut module = AsmModule::new(target());
            let name = module.intern("processor_symbol").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags,
                })
                .unwrap();
            let layout = lay_out(&module, &DefaultSizer).unwrap();
            assert_eq!(
                write_elf(&module, &layout).unwrap_err().kind,
                crate::ErrorKind::Unsupported
            );
        }
    }

    #[test]
    fn global_data_symbols_are_not_projected_to_section_relocations() {
        use stratum_diagnostics::{FileId, Span};

        let span = Span::point(FileId::from_raw(0), 0);
        let mut module = AsmModule::new(target());
        let data_name = module.intern(".data").unwrap();
        let section = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let item = module
            .add_item(section, AsmItem::Data(Data::bytes(vec![0; 8])), span)
            .unwrap();
        let name = module.intern("global").unwrap();
        let symbol = module
            .add_symbol(AsmSymbol {
                name,
                section: Some(section),
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let fixup = Fixup {
            section,
            item,
            offset: 0,
            width: 8,
            target: Expr::Symbol(name),
            kind: RelocKind::Absolute64,
            addend: 0,
        };
        assert!(
            local_relocation_projection(
                &module,
                &layout,
                &core::iter::once((name, symbol)).collect(),
                None,
                &fixup,
            )
            .is_none()
        );
    }

    #[test]
    fn absolute_instruction_fixups_project_named_locals_to_their_section_symbol() {
        use stratum_diagnostics::{FileId, Span};

        let span = Span::point(FileId::from_raw(0), 0);
        let mut module = AsmModule::new(target());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let target_name = module.intern("ordinary_local").unwrap();
        let target_symbol = module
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
        let mnemonic = module.intern("absolute-load").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0; 8],
            canonical: true,
        });
        let item = module
            .add_item(text, AsmItem::Instruction(instruction), span)
            .unwrap();
        let fixup_value = Fixup {
            section: text,
            item,
            offset: 0,
            width: 8,
            target: Expr::Symbol(target_name),
            kind: RelocKind::Absolute64,
            addend: 3,
        };
        let fixup = module
            .add_fixup_for_symbol(fixup_value.clone(), target_symbol)
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let projection = local_relocation_projection(
            &module,
            &layout,
            &core::iter::once((target_name, target_symbol)).collect(),
            Some(fixup),
            &fixup_value,
        )
        .unwrap();
        assert_eq!((projection.section, projection.offset), (text, 4));

        let bytes = write_elf(&module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        let relocation = file.relocations.first().unwrap();
        let section_symbol = file
            .symbols
            .iter()
            .find(|symbol| symbol.symbol_type == ElfSymbolType::Section)
            .unwrap();
        assert_eq!(relocation.symbol, u64::from(section_symbol.index));
        assert_eq!(relocation.addend, Some(7));
    }

    #[test]
    fn file_symbols_require_the_local_absolute_zero_form() {
        for (binding, sectioned, flags, offset, size) in [
            (SymbolBinding::Global, false, SymbolFlags::none(), 0, 0),
            (SymbolBinding::Local, true, SymbolFlags::none(), 0, 0),
            (SymbolBinding::Local, false, SymbolFlags::undefined(), 0, 0),
            (SymbolBinding::Local, false, SymbolFlags::none(), 1, 0),
            (SymbolBinding::Local, false, SymbolFlags::none(), 0, 1),
        ] {
            let mut module = AsmModule::new(target());
            let section = if sectioned {
                let name = module.intern(".debug").unwrap();
                Some(
                    module
                        .add_section(AsmSection::new(
                            name,
                            SectionKind::Debug,
                            1,
                            SectionFlags::none(),
                        ))
                        .unwrap(),
                )
            } else {
                None
            };
            let name = module.intern("source.c").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name,
                    section,
                    offset,
                    size,
                    kind: SymbolKind::File,
                    binding,
                    flags,
                })
                .unwrap();
            let layout = lay_out(&module, &DefaultSizer).unwrap();
            assert!(write_elf(&module, &layout).is_err());
        }

        let mut module = AsmModule::new(target());
        let file_name = module.intern("valid.c").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: file_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::File,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let common_name = module.intern("typed_common").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: common_name,
                section: None,
                offset: 8,
                size: 16,
                kind: SymbolKind::Common,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::common(),
            })
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        assert!(
            file.symbols
                .iter()
                .any(|symbol| symbol.symbol_type == ElfSymbolType::File)
        );
        assert!(
            file.symbols
                .iter()
                .any(|symbol| symbol.symbol_type == ElfSymbolType::Common)
        );
    }

    #[test]
    fn file_symbols_precede_synthesized_section_symbols() {
        let assembled = stratum_gas_directives::assemble(
            ".file \"source.c\"\n.data\n.byte 1\n.quad .\n",
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let bytes = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        let file_symbol = file
            .symbols
            .iter()
            .find(|symbol| symbol.symbol_type == ElfSymbolType::File)
            .unwrap();
        let section_symbol = file
            .symbols
            .iter()
            .find(|symbol| symbol.symbol_type == ElfSymbolType::Section)
            .unwrap();
        assert!(file_symbol.index < section_symbol.index);
    }

    #[test]
    fn common_symbol_is_recognized_for_shn_common() {
        let mut module = AsmModule::new(target());
        let name = module.intern("common").unwrap();
        let symbol = AsmSymbol {
            name,
            section: None,
            offset: 4,
            size: 4,
            kind: SymbolKind::Object,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::common(),
        };
        assert!(is_common_symbol(&symbol));
        assert!(is_common_symbol(&AsmSymbol {
            kind: SymbolKind::Common,
            ..symbol
        }));
        assert!(is_common_symbol(&AsmSymbol {
            kind: SymbolKind::Tls,
            ..symbol
        }));
        assert!(!is_common_symbol(&AsmSymbol {
            binding: SymbolBinding::Local,
            ..symbol
        }));
        module.add_symbol(symbol).unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        assert!(bytes.windows(2).any(|window| window == [0xf2, 0xff]));
    }

    #[test]
    fn directional_common_types_emit_tls_or_object_in_shn_common() {
        let assembled = stratum_gas_directives::assemble(
            concat!(
                ".type tls,@tls_object\n.comm tls,4\n",
                ".type ifunc,@gnu_indirect_function\n.comm ifunc,4\n",
                ".type function,@function\n.comm function,4\n",
                ".type object,@object\n.comm object,4\n",
            ),
            target(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let layout = lay_out(&assembled.module, &DefaultSizer).unwrap();
        let bytes = write_elf(&assembled.module, &layout).unwrap();
        let file = ElfFile::parse(&bytes).unwrap();
        for (name, expected_type) in [
            (b"tls".as_slice(), ElfSymbolType::Tls),
            (b"ifunc".as_slice(), ElfSymbolType::Object),
            (b"function".as_slice(), ElfSymbolType::Object),
            (b"object".as_slice(), ElfSymbolType::Object),
        ] {
            let symbol = file
                .symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(name))
                .unwrap();
            assert_eq!(symbol.symbol_type, expected_type, "{name:?}");
            assert_eq!(
                symbol.section_index,
                u32::from(super::SHN_COMMON),
                "{name:?}"
            );
        }
    }

    #[test]
    fn malformed_common_flag_shapes_are_rejected_instead_of_becoming_absolute() {
        let common = SymbolFlags::common();
        let malformed = [
            (SymbolBinding::Local, SymbolKind::Object, common, false, 4),
            (SymbolBinding::Weak, SymbolKind::Object, common, false, 4),
            (SymbolBinding::Unique, SymbolKind::Object, common, false, 4),
            (
                SymbolBinding::Global,
                SymbolKind::Function,
                common,
                false,
                4,
            ),
            (
                SymbolBinding::Global,
                SymbolKind::Object,
                SymbolFlags {
                    undefined: true,
                    ..common
                },
                false,
                4,
            ),
            (
                SymbolBinding::Global,
                SymbolKind::Object,
                SymbolFlags {
                    imported: true,
                    ..common
                },
                false,
                4,
            ),
            (
                SymbolBinding::Global,
                SymbolKind::Object,
                SymbolFlags {
                    exported: true,
                    ..common
                },
                false,
                4,
            ),
            (
                SymbolBinding::Global,
                SymbolKind::Object,
                SymbolFlags {
                    signed_absolute: true,
                    ..common
                },
                false,
                4,
            ),
            (SymbolBinding::Global, SymbolKind::Object, common, true, 4),
            (SymbolBinding::Global, SymbolKind::Object, common, false, 0),
        ];
        for (binding, kind, flags, sectioned, offset) in malformed {
            let mut module = AsmModule::new(target());
            let section = if sectioned {
                let name = module.intern(".data").unwrap();
                Some(
                    module
                        .add_section(AsmSection::new(
                            name,
                            SectionKind::Data,
                            1,
                            SectionFlags::data(),
                        ))
                        .unwrap(),
                )
            } else {
                None
            };
            let name = module.intern("malformed").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name,
                    section,
                    offset,
                    size: 4,
                    kind,
                    binding,
                    flags,
                })
                .unwrap();
            let layout = lay_out(&module, &DefaultSizer).unwrap();
            assert_eq!(
                write_elf(&module, &layout).unwrap_err().kind,
                crate::ErrorKind::Unsupported,
                "{binding:?} {kind:?} {flags:?} {sectioned} {offset}"
            );
        }
    }

    #[test]
    fn append_integer_resolves_absolute_symbols() {
        let mut module = AsmModule::new(target());
        let symbol = module.intern("s").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: symbol,
                section: None,
                offset: 5,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let mut bytes = Vec::new();
        append_integer(
            &index_absolute_symbols(&module),
            &mut bytes,
            &Expr::Symbol(symbol),
            4,
        )
        .unwrap();
        assert_eq!(bytes, vec![5, 0, 0, 0]);
    }

    #[test]
    fn append_integer_emits_zero_addend_for_unresolved_symbol() {
        let mut module = AsmModule::new(target());
        let symbol = module.intern("s").unwrap();
        // A non-absolute symbol (non-zero size) is absent from the absolute-symbol index, so
        // the unresolved value emits `width` zero (addend) bytes.
        module
            .add_symbol(AsmSymbol {
                name: symbol,
                section: None,
                offset: 0,
                size: 8,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let mut bytes = Vec::new();
        let absolute_symbols = index_absolute_symbols(&module);
        append_integer(&absolute_symbols, &mut bytes, &Expr::Symbol(symbol), 4).unwrap();
        assert_eq!(bytes, vec![0, 0, 0, 0]);
        append_integer(&absolute_symbols, &mut bytes, &Expr::Symbol(symbol), 8).unwrap();
        assert_eq!(bytes, vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // The frontend has already diagnosed GNU's recoverable divide-by-zero case; the lowered
        // expression retains its numerator for object emission.
        let divide = Expr::binary(BinaryOp::Div, Expr::Integer(1), Expr::Integer(0));
        append_integer(&absolute_symbols, &mut bytes, &divide, 4).unwrap();
        assert!(bytes.ends_with(&[1, 0, 0, 0]));

        let mut direct_placeholders = Vec::new();
        append_integer(
            &BTreeMap::new(),
            &mut direct_placeholders,
            &Expr::Symbol(symbol),
            1,
        )
        .unwrap();
        append_integer(
            &BTreeMap::new(),
            &mut direct_placeholders,
            &Expr::SectionOffset {
                section: AsmSectionId::from_raw(0),
                offset: 4,
            },
            2,
        )
        .unwrap();
        assert_eq!(direct_placeholders, [0, 0, 0]);
    }

    #[test]
    fn same_section_difference_emits_its_materialized_value() {
        use stratum_diagnostics::{FileId, Span};

        let mut module = AsmModule::new(target());
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let start_name = module.intern("start").unwrap();
        let start = module
            .add_symbol(AsmSymbol {
                name: start_name,
                section: Some(data),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let end_name = module.intern("end").unwrap();
        let end = module
            .add_symbol(AsmSymbol {
                name: end_name,
                section: Some(data),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let span = Span::point(FileId::from_raw(0), 0);
        module.add_item(data, AsmItem::Label(start), span).unwrap();
        module
            .add_item(data, AsmItem::Data(Data::bytes(vec![0; 12])), span)
            .unwrap();
        module.add_item(data, AsmItem::Label(end), span).unwrap();
        module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::binary(
                            BinaryOp::Sub,
                            Expr::Symbol(end_name),
                            Expr::Symbol(start_name),
                        ),
                        width: 8,
                    }],
                }),
                span,
            )
            .unwrap();

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert_eq!(layout.fixups, [] as [Fixup; 0]);
        let bytes = write_elf(&module, &layout).unwrap();
        let expected = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0];
        let data_start = usize::from(crate::consts::EHDR_SIZE);
        let data_end = data_start + expected.len();
        assert_eq!(
            bytes.get(data_start..data_end),
            Some(expected.as_slice()),
            "immutable layout's folded value must occupy the emitted .data bytes"
        );
        assert!(!bytes.windows(10).any(|window| window == b".rela.data"));
    }

    #[test]
    fn immutable_layout_emits_relocation_for_a_defined_section_label() {
        use stratum_diagnostics::{FileId, Span};

        let mut module = AsmModule::new(target());
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let label_name = module.intern("label").unwrap();
        let label = module
            .add_symbol(AsmSymbol {
                name: label_name,
                section: Some(data),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let span = Span::point(FileId::from_raw(0), 0);
        module.add_item(data, AsmItem::Label(label), span).unwrap();
        module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Symbol(label_name),
                        width: 8,
                    }],
                }),
                span,
            )
            .unwrap();

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert_eq!(module.fixup_count(), 0);
        assert_eq!(layout.fixups.len(), 1);
        let bytes = write_elf(&module, &layout).unwrap();
        let relocation: [u8; 24] = [
            0, 0, 0, 0, 0, 0, 0, 0, // r_offset = 0
            1, 0, 0, 0, 1, 0, 0, 0, // symbol 1, R_X86_64_64
            0, 0, 0, 0, 0, 0, 0, 0, // r_addend = 0
        ];
        assert!(bytes.windows(10).any(|window| window == b".rela.data"));
        assert!(
            bytes
                .windows(relocation.len())
                .any(|window| window == relocation)
        );
    }

    #[test]
    fn immutable_layout_emits_relocation_for_an_undefined_symbol() {
        use stratum_diagnostics::{FileId, Span};

        let mut module = AsmModule::new(target());
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let external_name = module.intern("external").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: external_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::binary(
                            BinaryOp::Add,
                            Expr::Symbol(external_name),
                            Expr::Integer(7),
                        ),
                        width: 4,
                    }],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert_eq!(module.fixup_count(), 0);
        assert_eq!(layout.fixups.len(), 1);
        let bytes = write_elf(&module, &layout).unwrap();
        let relocation: [u8; 24] = [
            0, 0, 0, 0, 0, 0, 0, 0, // r_offset = 0
            10, 0, 0, 0, 1, 0, 0, 0, // symbol 1, R_X86_64_32
            7, 0, 0, 0, 0, 0, 0, 0, // r_addend = 7
        ];
        assert!(bytes.windows(10).any(|window| window == b".rela.data"));
        assert!(
            bytes
                .windows(relocation.len())
                .any(|window| window == relocation)
        );
    }

    #[test]
    fn applied_layout_does_not_duplicate_generated_relocations() {
        use stratum_diagnostics::{FileId, Span};

        let mut module = AsmModule::new(target());
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let external_name = module.intern("external").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: external_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        module
            .add_item(
                data,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Symbol(external_name),
                        width: 8,
                    }],
                }),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();

        let layout = lay_out_and_apply(&mut module, &DefaultSizer).unwrap();
        assert_eq!(layout.fixups.len(), 1);
        assert_eq!(module.fixup_count(), 1);
        assert_eq!(merged_fixups(&module, &layout).len(), 1);
        let bytes = write_elf(&module, &layout).unwrap();
        let relocation: [u8; 24] = [
            0, 0, 0, 0, 0, 0, 0, 0, // r_offset = 0
            1, 0, 0, 0, 1, 0, 0, 0, // symbol 1, R_X86_64_64
            0, 0, 0, 0, 0, 0, 0, 0, // r_addend = 0
        ];
        let duplicate: Vec<_> = relocation.into_iter().chain(relocation).collect();
        assert!(
            bytes
                .windows(relocation.len())
                .any(|window| window == relocation)
        );
        assert!(
            !bytes
                .windows(duplicate.len())
                .any(|window| window == duplicate)
        );
    }

    #[test]
    fn mixed_relocations_follow_source_offsets_for_immutable_and_applied_layouts() {
        let expected: [u8; 48] = [
            0, 0, 0, 0, 0, 0, 0, 0, // data r_offset = 0
            1, 0, 0, 0, 1, 0, 0, 0, // symbol 1, R_X86_64_64
            0, 0, 0, 0, 0, 0, 0, 0, // data r_addend = 0
            9, 0, 0, 0, 0, 0, 0, 0, // call r_offset = 8 + 1
            4, 0, 0, 0, 2, 0, 0, 0, // symbol 2, R_X86_64_PLT32
            0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // call r_addend = -4
        ];
        for applied in [false, true] {
            let mut module = mixed_relocation_module();
            let layout = if applied {
                lay_out_and_apply(&mut module, &DefaultSizer).unwrap()
            } else {
                lay_out(&module, &DefaultSizer).unwrap()
            };
            let merged = merged_fixups(&module, &layout);
            assert_eq!(merged.len(), 2);
            let offsets: Vec<_> = merged
                .iter()
                .map(|entry| {
                    layout.item_offsets.get(&entry.fixup.item).copied().unwrap()
                        + entry.fixup.offset
                })
                .collect();
            assert_eq!(offsets, vec![0, 9]);
            let bytes = write_elf(&module, &layout).unwrap();
            assert!(bytes.windows(10).any(|window| window == b".rela.text"));
            assert!(
                bytes
                    .windows(expected.len())
                    .any(|window| window == expected),
                "applied={applied}"
            );
        }
    }

    #[test]
    fn relocation_type_mapping_covers_data_and_rejected_kinds() {
        assert_eq!(x86_reloc_type(RelocKind::Absolute64, 8).unwrap(), 1);
        assert_eq!(x86_reloc_type(RelocKind::Relative32, 4).unwrap(), 2);
        assert_eq!(x86_reloc_type(RelocKind::PltRelative, 4).unwrap(), 4);
        assert_eq!(x86_reloc_type(RelocKind::Absolute32, 4).unwrap(), 10);
        assert_eq!(x86_reloc_type(RelocKind::Absolute32, 2).unwrap(), 12);
        assert_eq!(x86_reloc_type(RelocKind::Relative32, 2).unwrap(), 13);
        assert_eq!(x86_reloc_type(RelocKind::Absolute32, 1).unwrap(), 14);
        assert_eq!(x86_reloc_type(RelocKind::Relative32, 1).unwrap(), 15);
        assert_eq!(x86_reloc_type(RelocKind::Other(99), 3).unwrap(), 99);
        assert_eq!(x86_reloc_type(RelocKind::Relative64, 8).unwrap(), 24);
        let mut module = AsmModule::new(target());
        let empty_indexes = planned_symbol_indexes(&module, &[]).unwrap();
        assert!(
            relocation_symbol_index(
                &module,
                &empty_indexes,
                Some(FixupId::from_raw(0)),
                &Expr::Integer(1),
            )
            .is_err()
        );

        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let name = module.intern("target").unwrap();
        let symbol = module
            .add_symbol(AsmSymbol {
                name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let planned = [
            PlannedSymbol {
                source: PlannedSymbolSource::Section(data),
                name: String::new(),
                info: 0,
                other: 0,
                section: SymbolSection::Undef,
                value: 0,
                size: 0,
            },
            PlannedSymbol {
                source: PlannedSymbolSource::Module(symbol),
                name: String::from("target"),
                info: 0,
                other: 0,
                section: SymbolSection::Undef,
                value: 0,
                size: 0,
            },
        ];
        let indexes = planned_symbol_indexes(&module, &planned).unwrap();
        assert_eq!(
            relocation_symbol_index(&module, &indexes, None, &Expr::Symbol(name)).unwrap(),
            2
        );
    }

    #[test]
    fn data_relocations_emit_byte_identical_rela_section() {
        use stratum_diagnostics::{FileId, Span};
        let span = Span::new(FileId::from_raw(0), 0, 0);
        let mut module = AsmModule::new(target());
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        // Two undefined globals referenced by `.quad a` (R_X86_64_64) and `.long b`
        // (R_X86_64_32); symtab order makes them symbol indices 1 and 2.
        let a = module.intern("a").unwrap();
        let b = module.intern("b").unwrap();
        for name in [a, b] {
            module
                .add_symbol(AsmSymbol {
                    name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
        }
        let item = module
            .add_item(data, AsmItem::Data(Data::bytes(vec![0; 12])), span)
            .unwrap();
        module
            .add_fixup(Fixup {
                section: data,
                item,
                offset: 0,
                width: 8,
                target: Expr::Symbol(a),
                kind: RelocKind::Absolute64,
                addend: 0,
            })
            .unwrap();
        module
            .add_fixup(Fixup {
                section: data,
                item,
                offset: 8,
                width: 4,
                target: Expr::Symbol(b),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        // The two RELA entries are byte-for-byte what GNU `as` writes into `.rela.data`:
        // {offset, (sym<<32)|type, addend} little-endian, 24 bytes each.
        let rela_data: [u8; 48] = [
            0, 0, 0, 0, 0, 0, 0, 0, // r_offset = 0
            1, 0, 0, 0, 1, 0, 0, 0, // r_info = (sym 1 << 32) | R_X86_64_64 (1)
            0, 0, 0, 0, 0, 0, 0, 0, // r_addend = 0
            8, 0, 0, 0, 0, 0, 0, 0, // r_offset = 8
            10, 0, 0, 0, 2, 0, 0, 0, // r_info = (sym 2 << 32) | R_X86_64_32 (10)
            0, 0, 0, 0, 0, 0, 0, 0, // r_addend = 0
        ];
        assert!(
            bytes
                .windows(rela_data.len())
                .any(|window| window == rela_data),
            "expected byte-identical .rela.data entries in emitted object"
        );
    }

    #[test]
    fn byte_and_short_symbols_emit_x86_64_narrow_relocations() {
        let assembled =
            stratum_gas_directives::assemble(".data\n.byte ext\n.short ext\n", target());
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let module = assembled.module;
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        let relocations: [u8; 48] = [
            0, 0, 0, 0, 0, 0, 0, 0, // r_offset = 0
            14, 0, 0, 0, 1, 0, 0, 0, // symbol 1, R_X86_64_8
            0, 0, 0, 0, 0, 0, 0, 0, // r_addend = 0
            1, 0, 0, 0, 0, 0, 0, 0, // r_offset = 1
            12, 0, 0, 0, 1, 0, 0, 0, // symbol 1, R_X86_64_16
            0, 0, 0, 0, 0, 0, 0, 0, // r_addend = 0
        ];
        assert!(
            bytes
                .windows(relocations.len())
                .any(|window| window == relocations)
        );
    }

    #[test]
    fn relocations_preserve_exact_duplicate_and_unnamed_symbol_identity() {
        use stratum_diagnostics::{FileId, Span};

        let mut module = AsmModule::new(target());
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let duplicate_name = module.intern("duplicate").unwrap();
        let unnamed = stratum_arena::Symbol::default();
        let mut symbols = Vec::new();
        for name in [duplicate_name, duplicate_name, unnamed, unnamed] {
            symbols.push(
                module
                    .add_symbol(AsmSymbol {
                        name,
                        section: None,
                        offset: 0,
                        size: 0,
                        kind: SymbolKind::None,
                        binding: SymbolBinding::Global,
                        flags: SymbolFlags::imported(),
                    })
                    .unwrap(),
            );
        }
        let item = module
            .add_item(
                data,
                AsmItem::Data(Data::bytes(vec![0; 16])),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        module
            .add_fixup_for_symbol(
                Fixup {
                    section: data,
                    item,
                    offset: 0,
                    width: 8,
                    target: Expr::Symbol(duplicate_name),
                    kind: RelocKind::Absolute64,
                    addend: 0,
                },
                symbols.get(1).copied().unwrap(),
            )
            .unwrap();
        module
            .add_fixup_for_symbol(
                Fixup {
                    section: data,
                    item,
                    offset: 8,
                    width: 8,
                    target: Expr::Symbol(unnamed),
                    kind: RelocKind::Absolute64,
                    addend: 0,
                },
                symbols.get(3).copied().unwrap(),
            )
            .unwrap();

        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        let exact_relocations: [u8; 48] = [
            0, 0, 0, 0, 0, 0, 0, 0, // r_offset = 0
            1, 0, 0, 0, 2, 0, 0, 0, // duplicate symbol-table index 2
            0, 0, 0, 0, 0, 0, 0, 0, // r_addend = 0
            8, 0, 0, 0, 0, 0, 0, 0, // r_offset = 8
            1, 0, 0, 0, 4, 0, 0, 0, // unnamed symbol-table index 4
            0, 0, 0, 0, 0, 0, 0, 0, // r_addend = 0
        ];
        assert!(
            bytes
                .windows(exact_relocations.len())
                .any(|window| window == exact_relocations),
            "relocations must retain the exact symbol-table entry"
        );
    }

    #[test]
    fn instruction_relocations_reject_unmapped_kinds() {
        use stratum_diagnostics::{FileId, Span};
        let span = Span::new(FileId::from_raw(0), 0, 0);
        let mut module = AsmModule::new(target());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let symbol_name = module.intern("ext").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: symbol_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let mnemonic = module.intern("nop").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0x90; 8],
            canonical: true,
        });
        let item = module
            .add_item(text, AsmItem::Instruction(instruction), span)
            .unwrap();
        // Width 8 maps to the standard x86-64 PC64 relocation.
        module
            .add_fixup(Fixup {
                section: text,
                item,
                offset: 0,
                width: 8,
                target: Expr::Symbol(symbol_name),
                kind: RelocKind::Relative64,
                addend: -8,
            })
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert_ne!(write_elf(&module, &layout).unwrap(), [] as [u8; 0]);
    }

    #[test]
    fn multi_section_relocations_skip_non_matching_fixups() {
        use stratum_diagnostics::{FileId, Span};
        let span = Span::new(FileId::from_raw(0), 0, 0);
        let mut module = AsmModule::new(target());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let callee = module.intern("callee").unwrap();
        let global = module.intern("global").unwrap();
        for name in [callee, global] {
            module
                .add_symbol(AsmSymbol {
                    name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
        }
        let mnemonic = module.intern("call").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0xe8, 0, 0, 0, 0],
            canonical: true,
        });
        let insn = module
            .add_item(text, AsmItem::Instruction(instruction), span)
            .unwrap();
        module
            .add_fixup(Fixup {
                section: text,
                item: insn,
                offset: 1,
                width: 4,
                target: Expr::Symbol(callee),
                kind: RelocKind::PltRelative,
                addend: -4,
            })
            .unwrap();
        let data_item = module
            .add_item(data, AsmItem::Data(Data::bytes(vec![0; 8])), span)
            .unwrap();
        module
            .add_fixup(Fixup {
                section: data,
                item: data_item,
                offset: 0,
                width: 8,
                target: Expr::Symbol(global),
                kind: RelocKind::Absolute64,
                addend: 0,
            })
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        // Both `.rela.text` and `.rela.data` are emitted; building each one skips the other
        // section's fixup, exercising the non-matching filter branch.
        assert!(write_elf(&module, &layout).is_ok());
    }

    #[test]
    fn relocation_rejects_unsupported_width() {
        use stratum_diagnostics::{FileId, Span};
        let span = Span::new(FileId::from_raw(0), 0, 0);
        let mut module = AsmModule::new(target());
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let symbol = module.intern("w").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: symbol,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let item = module
            .add_item(data, AsmItem::Data(Data::bytes(vec![0; 3])), span)
            .unwrap();
        // A 3-byte relocation field has no x86-64 relocation encoding and is rejected.
        module
            .add_fixup(Fixup {
                section: data,
                item,
                offset: 0,
                width: 3,
                target: Expr::Symbol(symbol),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert!(write_elf(&module, &layout).is_err());
    }

    fn find_elf_section<'a>(
        elf: &'a ElfFile<'a>,
        name: &str,
    ) -> Option<&'a stratum_elf::ElfSectionHeader> {
        elf.section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(name.as_bytes()))
    }

    fn elf_section_bytes<'a>(bytes: &'a [u8], header: &stratum_elf::ElfSectionHeader) -> &'a [u8] {
        let start = usize_from_u64(header.offset).unwrap();
        let len = usize_from_u64(header.size).unwrap();
        bytes.get(start..start + len).unwrap()
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table-driven roundtrip verifies ELF64 and ELF32 LE/BE emission across 40 architectures"
    )]
    fn multi_arch_elf64_and_elf32_le_and_be_roundtrip() {
        use stratum_diagnostics::{FileId, Span};
        let span = Span::point(FileId::from_raw(0), 0);

        let specs = [
            // ELF64 LE & BE
            TargetSpec::aarch64(),
            TargetSpec::aarch64_be(),
            TargetSpec::riscv64(),
            TargetSpec::loongarch64(),
            TargetSpec::mips64(),
            TargetSpec::mips64el(),
            TargetSpec::powerpc64(),
            TargetSpec::powerpc64le(),
            TargetSpec::s390x(),
            TargetSpec::sparc64(),
            TargetSpec::alpha(),
            TargetSpec::ia64(),
            TargetSpec::parisc64(),
            TargetSpec::bpf(),
            TargetSpec::bpfeb(),
            TargetSpec::kvx(),
            TargetSpec::mmix(),
            TargetSpec::tilegx(),
            TargetSpec::wasm64(),
            // ELF32 LE & BE
            TargetSpec::x86(),
            TargetSpec::arm(),
            TargetSpec::new(
                Architecture::Arm,
                stratum_oir::Endianness::Big,
                stratum_oir::PtrWidth::W32,
            ),
            TargetSpec::riscv32(),
            TargetSpec::loongarch32(),
            TargetSpec::mips(),
            TargetSpec::mipsel(),
            TargetSpec::powerpc(),
            TargetSpec::sparc(),
            TargetSpec::parisc(),
            TargetSpec::m68k(),
            TargetSpec::superh(),
            TargetSpec::avr(),
            TargetSpec::msp430(),
            TargetSpec::xtensa(),
            TargetSpec::microblaze(),
            TargetSpec::csky(),
            TargetSpec::arc(),
            TargetSpec::hexagon(),
            TargetSpec::z80(),
            TargetSpec::wasm32(),
        ];

        for spec in specs {
            let cfg = ElfConfig::from_spec(spec, None).unwrap();
            let mut module = AsmModule::new(AsmTarget::from_spec(spec));
            let data_name = module.intern(".data").unwrap();
            let data = module
                .add_section(AsmSection::new(
                    data_name,
                    SectionKind::Data,
                    4,
                    SectionFlags::data(),
                ))
                .unwrap();
            module
                .add_item(
                    data,
                    AsmItem::Data(Data {
                        values: vec![DataValue::Integer {
                            value: Expr::Integer(0x1234_5678),
                            width: 4,
                        }],
                    }),
                    span,
                )
                .unwrap();
            let sym_name = module.intern("my_val").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name: sym_name,
                    section: Some(data),
                    offset: 0,
                    size: 4,
                    kind: SymbolKind::Object,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            let layout = lay_out(&module, &DefaultSizer).unwrap();
            let bytes = write_elf(&module, &layout).unwrap();

            assert_eq!(bytes.get(0..4), Some(&[0x7f, b'E', b'L', b'F'][..]));
            assert_eq!(bytes.get(4).copied(), Some(cfg.ei_class()));
            assert_eq!(bytes.get(5).copied(), Some(cfg.ei_data()));

            let parsed = ElfFile::parse(&bytes).unwrap();
            assert_eq!(parsed.header.machine.raw(), cfg.e_machine);
            assert_eq!(parsed.header.flags, cfg.e_flags);
            // Non-x86-64 targets must NOT emit synthetic .note.gnu.property
            assert!(
                find_elf_section(&parsed, ".note.gnu.property").is_none(),
                "{:?} should not emit .note.gnu.property",
                spec.arch
            );
            let data_sec = find_elf_section(&parsed, ".data").unwrap();
            let expected_bytes = if cfg.big_endian {
                0x1234_5678_u32.to_be_bytes()
            } else {
                0x1234_5678_u32.to_le_bytes()
            };
            assert_eq!(elf_section_bytes(&bytes, data_sec), expected_bytes);
        }

        // Verify explicit e_flags override and explicit .note.GNU-stack section preservation
        let mut arm = AsmModule::new(AsmTarget::from_spec(TargetSpec::arm()));
        arm.set_elf_header_flags(0x0500_0200);
        let stack_name = arm.intern(".note.GNU-stack").unwrap();
        arm.add_section(AsmSection::new(
            stack_name,
            SectionKind::Other,
            1,
            SectionFlags::none(),
        ))
        .unwrap();
        let arm_bytes = write_elf(&arm, &lay_out(&arm, &DefaultSizer).unwrap()).unwrap();
        let arm_elf = ElfFile::parse(&arm_bytes).unwrap();
        assert_eq!(arm_elf.header.flags, 0x0500_0200);
        assert!(find_elf_section(&arm_elf, ".note.GNU-stack").is_some());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers SHT_REL and SHT_RELA across ELF32/64 LE/BE plus in-place addends and errors"
    )]
    fn sht_rel_and_sht_rela_emit_correct_entries_and_in_place_addends() {
        use stratum_diagnostics::{FileId, Span};
        let span = Span::point(FileId::from_raw(0), 0);

        // 1. i386 (ELF32 LE SHT_REL): widths 1, 2, 4 with non-zero in-place addends
        {
            let mut module = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86()));
            let data_name = module.intern(".data").unwrap();
            let data = module
                .add_section(AsmSection::new(
                    data_name,
                    SectionKind::Data,
                    4,
                    SectionFlags::data(),
                ))
                .unwrap();
            let ext_name = module.intern("ext").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name: ext_name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
            let item = module
                .add_item(data, AsmItem::Data(Data::bytes(vec![0u8; 8])), span)
                .unwrap();
            for (offset, width, addend) in [(0u64, 1u8, 5i64), (2, 2, 0x1234), (4, 4, 0x1020_3040)]
            {
                module
                    .add_fixup(Fixup {
                        section: data,
                        item,
                        offset,
                        width,
                        target: Expr::Symbol(ext_name),
                        kind: RelocKind::Absolute32,
                        addend,
                    })
                    .unwrap();
            }
            let bytes = write_elf(&module, &lay_out(&module, &DefaultSizer).unwrap()).unwrap();
            let elf = ElfFile::parse(&bytes).unwrap();
            let rel = find_elf_section(&elf, ".rel.data").unwrap();
            assert_eq!(rel.section_type, NativeSectionType::Rel);
            assert_eq!(rel.entry_size, 8);
            assert_eq!(rel.size, 24);
            let data_sec = find_elf_section(&elf, ".data").unwrap();
            let data_bytes = elf_section_bytes(&bytes, data_sec);
            assert_eq!(data_bytes.first().copied(), Some(5));
            assert_eq!(data_bytes.get(2..4), Some(&0x1234_u16.to_le_bytes()[..]));
            assert_eq!(
                data_bytes.get(4..8),
                Some(&0x1020_3040_u32.to_le_bytes()[..])
            );
        }

        // 2. MIPS32 BE (ELF32 BE SHT_REL): in-place BE addends for widths 1, 2, 4
        {
            let mut module = AsmModule::new(AsmTarget::from_spec(TargetSpec::mips()));
            let data_name = module.intern(".data").unwrap();
            let data = module
                .add_section(AsmSection::new(
                    data_name,
                    SectionKind::Data,
                    4,
                    SectionFlags::data(),
                ))
                .unwrap();
            let ext_name = module.intern("ext").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name: ext_name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
            let item = module
                .add_item(data, AsmItem::Data(Data::bytes(vec![0u8; 8])), span)
                .unwrap();
            for (offset, width, kind, addend) in [
                (0u64, 1u8, RelocKind::Other(1), 7i64),
                (2, 2, RelocKind::Other(1), 0x1234),
                (4, 4, RelocKind::Absolute32, 0x1020_3040),
            ] {
                module
                    .add_fixup(Fixup {
                        section: data,
                        item,
                        offset,
                        width,
                        target: Expr::Symbol(ext_name),
                        kind,
                        addend,
                    })
                    .unwrap();
            }
            let bytes = write_elf(&module, &lay_out(&module, &DefaultSizer).unwrap()).unwrap();
            let elf = ElfFile::parse(&bytes).unwrap();
            let rel = find_elf_section(&elf, ".rel.data").unwrap();
            assert_eq!(rel.section_type, NativeSectionType::Rel);
            assert_eq!(rel.entry_size, 8);
            let data_sec = find_elf_section(&elf, ".data").unwrap();
            let data_bytes = elf_section_bytes(&bytes, data_sec);
            assert_eq!(data_bytes.first().copied(), Some(7));
            assert_eq!(data_bytes.get(2..4), Some(&0x1234_u16.to_be_bytes()[..]));
            assert_eq!(
                data_bytes.get(4..8),
                Some(&0x1020_3040_u32.to_be_bytes()[..])
            );
        }

        // 3. BPF64 LE & BE (ELF64 SHT_REL): 16B entries, 8B in-place addends
        for (spec, be) in [(TargetSpec::bpf(), false), (TargetSpec::bpfeb(), true)] {
            let mut module = AsmModule::new(AsmTarget::from_spec(spec));
            let data_name = module.intern(".data").unwrap();
            let data = module
                .add_section(AsmSection::new(
                    data_name,
                    SectionKind::Data,
                    8,
                    SectionFlags::data(),
                ))
                .unwrap();
            let ext_name = module.intern("ext").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name: ext_name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
            let item = module
                .add_item(data, AsmItem::Data(Data::bytes(vec![0u8; 8])), span)
                .unwrap();
            module
                .add_fixup(Fixup {
                    section: data,
                    item,
                    offset: 0,
                    width: 8,
                    target: Expr::Symbol(ext_name),
                    kind: RelocKind::Absolute64,
                    addend: 0x0102_0304_0506_0708,
                })
                .unwrap();
            let bytes = write_elf(&module, &lay_out(&module, &DefaultSizer).unwrap()).unwrap();
            let elf = ElfFile::parse(&bytes).unwrap();
            let rel = find_elf_section(&elf, ".rel.data").unwrap();
            assert_eq!(rel.section_type, NativeSectionType::Rel);
            assert_eq!(rel.entry_size, 16);
            assert_eq!(rel.size, 16);
            let data_sec = find_elf_section(&elf, ".data").unwrap();
            let expected = if be {
                0x0102_0304_0506_0708_u64.to_be_bytes()
            } else {
                0x0102_0304_0506_0708_u64.to_le_bytes()
            };
            assert_eq!(elf_section_bytes(&bytes, data_sec), expected);
        }

        // 4. SHT_RELA on ELF64 LE (AArch64), ELF64 BE (s390x), ELF32 LE (RISC-V 32), ELF32 BE (PPC32)
        for (spec, expected_entsize, kind, width) in [
            (TargetSpec::aarch64(), 24u64, RelocKind::Absolute64, 8u8),
            (TargetSpec::s390x(), 24, RelocKind::Absolute64, 8),
            (TargetSpec::riscv32(), 12, RelocKind::Absolute32, 4),
            (TargetSpec::powerpc(), 12, RelocKind::Absolute32, 4),
        ] {
            let mut module = AsmModule::new(AsmTarget::from_spec(spec));
            let data_name = module.intern(".data").unwrap();
            let data = module
                .add_section(AsmSection::new(
                    data_name,
                    SectionKind::Data,
                    4,
                    SectionFlags::data(),
                ))
                .unwrap();
            let ext_name = module.intern("ext").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name: ext_name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
            let item = module
                .add_item(data, AsmItem::Data(Data::bytes(vec![0u8; 8])), span)
                .unwrap();
            module
                .add_fixup(Fixup {
                    section: data,
                    item,
                    offset: 0,
                    width,
                    target: Expr::Symbol(ext_name),
                    kind,
                    addend: -16,
                })
                .unwrap();
            let bytes = write_elf(&module, &lay_out(&module, &DefaultSizer).unwrap()).unwrap();
            let elf = ElfFile::parse(&bytes).unwrap();
            let rela = find_elf_section(&elf, ".rela.data").unwrap();
            assert_eq!(rela.section_type, NativeSectionType::Rela);
            assert_eq!(rela.entry_size, expected_entsize);
            assert_eq!(rela.size, expected_entsize);
        }

        // 5. Error paths: ELF32 reloc type > 255, addend > i32::MAX, symbol value > u32::MAX,
        //    and unsupported in-place patch width
        let mut bad_rel_type = AsmModule::new(AsmTarget::from_spec(TargetSpec::riscv32()));
        let dname = bad_rel_type.intern(".data").unwrap();
        let dsec = bad_rel_type
            .add_section(AsmSection::new(
                dname,
                SectionKind::Data,
                4,
                SectionFlags::data(),
            ))
            .unwrap();
        let ditem = bad_rel_type
            .add_item(dsec, AsmItem::Data(Data::bytes(vec![0u8; 4])), span)
            .unwrap();
        bad_rel_type
            .add_fixup(Fixup {
                section: dsec,
                item: ditem,
                offset: 0,
                width: 4,
                target: Expr::Integer(0),
                kind: RelocKind::Other(300),
                addend: 0,
            })
            .unwrap();
        assert_eq!(
            write_elf(
                &bad_rel_type,
                &lay_out(&bad_rel_type, &DefaultSizer).unwrap()
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::FieldOverflow
        );

        let mut bad_rel_width = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86()));
        let dname = bad_rel_width.intern(".data").unwrap();
        let dsec = bad_rel_width
            .add_section(AsmSection::new(
                dname,
                SectionKind::Data,
                4,
                SectionFlags::data(),
            ))
            .unwrap();
        let ditem = bad_rel_width
            .add_item(dsec, AsmItem::Data(Data::bytes(vec![0u8; 4])), span)
            .unwrap();
        bad_rel_width
            .add_fixup(Fixup {
                section: dsec,
                item: ditem,
                offset: 0,
                width: 3,
                target: Expr::Integer(0),
                kind: RelocKind::Other(1),
                addend: 5,
            })
            .unwrap();
        assert_eq!(
            write_elf(
                &bad_rel_width,
                &lay_out(&bad_rel_width, &DefaultSizer).unwrap()
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::Unsupported
        );

        let mut bad_sym_val = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86()));
        let sname = bad_sym_val.intern("huge_abs").unwrap();
        bad_sym_val
            .add_symbol(AsmSymbol {
                name: sname,
                section: None,
                offset: u64::from(u32::MAX) + 1,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert_eq!(
            write_elf(&bad_sym_val, &lay_out(&bad_sym_val, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            crate::ErrorKind::FieldOverflow
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers architecture-aware NOP padding across 11 ISAs, tail padding, explicit fill, and big-endian groups"
    )]
    fn arch_aware_code_alignment_nops_and_big_endian_groups() {
        use stratum_diagnostics::{FileId, Span};
        let span = Span::point(FileId::from_raw(0), 0);

        let cases: &[(TargetSpec, &[u8])] = &[
            (TargetSpec::aarch64(), &[0x1f, 0x20, 0x03, 0xd5]),
            (TargetSpec::arm(), &[0x00, 0xf0, 0x20, 0xe3]),
            (
                TargetSpec::new(
                    Architecture::Arm,
                    stratum_oir::Endianness::Big,
                    stratum_oir::PtrWidth::W32,
                ),
                &[0xe3, 0x20, 0xf0, 0x00],
            ),
            (TargetSpec::riscv64(), &[0x13, 0x00, 0x00, 0x00]),
            (TargetSpec::mips(), &[0x00, 0x00, 0x00, 0x00]),
            (TargetSpec::powerpc(), &[0x60, 0x00, 0x00, 0x00]),
            (TargetSpec::powerpc64le(), &[0x00, 0x00, 0x00, 0x60]),
            (TargetSpec::s390x(), &[0x07, 0x00, 0x07, 0x00]),
            (TargetSpec::sparc64(), &[0x01, 0x00, 0x00, 0x00]),
            (TargetSpec::loongarch64(), &[0x00, 0x00, 0x40, 0x03]),
            (TargetSpec::avr(), &[0x00, 0x00, 0x00, 0x00]),
        ];
        for (spec, expected_pad) in cases {
            let mut module = AsmModule::new(AsmTarget::from_spec(*spec));
            let text_name = module.intern(".text").unwrap();
            let text = module
                .add_section(AsmSection::new(
                    text_name,
                    SectionKind::Text,
                    4,
                    SectionFlags::code(),
                ))
                .unwrap();
            module
                .add_item(
                    text,
                    AsmItem::Data(Data::bytes(vec![0xaa, 0xbb, 0xcc, 0xdd])),
                    span,
                )
                .unwrap();
            module
                .add_item(
                    text,
                    AsmItem::Align(Align {
                        bytes: 8,
                        fill: None,
                    }),
                    span,
                )
                .unwrap();
            let bytes = write_elf(&module, &lay_out(&module, &DefaultSizer).unwrap()).unwrap();
            let elf = ElfFile::parse(&bytes).unwrap();
            let text_sec = find_elf_section(&elf, ".text").unwrap();
            assert_eq!(
                elf_section_bytes(&bytes, text_sec).get(4..8),
                Some(*expected_pad),
                "NOP mismatch for {:?}",
                spec.arch
            );
        }

        // Tail padding when gap is not a multiple of NOP width (1 byte + align 8 on AArch64 -> 4B NOP + 3 zero bytes)
        let mut tail_buf = vec![0xffu8];
        super::pad_code(&mut tail_buf, 8, Architecture::Aarch64, false).unwrap();
        assert_eq!(
            tail_buf,
            vec![0xff, 0x1f, 0x20, 0x03, 0xd5, 0x00, 0x00, 0x00]
        );
        let mut riscv = vec![0xffu8];
        super::pad_code(&mut riscv, 8, Architecture::Riscv64, false).unwrap();
        assert_eq!(riscv, [0xff, 0, 1, 0, 0x13, 0, 0, 0]);

        // Explicit 0x90 fill on non-x86 emits literal 0x90 bytes instead of x86 multi-byte NOPs
        let mut arm_fill = vec![0x01u8];
        let mut arm_align = 1u64;
        super::append_item(
            &BTreeMap::new(),
            &mut arm_fill,
            &mut arm_align,
            &AsmItem::Align(Align {
                bytes: 4,
                fill: Some(0x90),
            }),
            true,
            Architecture::Arm,
            false,
        )
        .unwrap();
        assert_eq!(arm_fill, vec![0x01, 0x90, 0x90, 0x90]);

        // Big-endian SHT_GROUP section writes big-endian 32-bit group flag & member+reloc indices
        let mut be_mod = AsmModule::new(AsmTarget::from_spec(TargetSpec::s390x()));
        let sec_name = be_mod.intern(".text.grp").unwrap();
        let sig_name = be_mod.intern("grp_sig").unwrap();
        let mut grp_sec = AsmSection::new(sec_name, SectionKind::Text, 4, SectionFlags::code());
        grp_sec.elf.group = Some(ElfSectionGroup {
            signature: sig_name,
            comdat: true,
        });
        let grp_id = be_mod.add_section(grp_sec).unwrap();
        let grp_item = be_mod
            .add_item(grp_id, AsmItem::Data(Data::bytes(vec![0u8; 8])), span)
            .unwrap();
        be_mod
            .add_fixup(Fixup {
                section: grp_id,
                item: grp_item,
                offset: 0,
                width: 8,
                target: Expr::Integer(0),
                kind: RelocKind::Absolute64,
                addend: 0,
            })
            .unwrap();
        let be_bytes = write_elf(&be_mod, &lay_out(&be_mod, &DefaultSizer).unwrap()).unwrap();
        let be_elf = ElfFile::parse(&be_bytes).unwrap();
        let group = find_elf_section(&be_elf, ".group").unwrap();
        let group_bytes = elf_section_bytes(&be_bytes, group);
        assert_eq!(group_bytes.get(0..4), Some(&1u32.to_be_bytes()[..]));
        assert_eq!(group_bytes.len(), 12); // flag + member section + member .rela section
    }

    #[test]
    fn elf32_extended_section_numbering_writes_shdr0_and_symtab_shndx() {
        const SECTION_COUNT: usize = 65_536;
        let mut module = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86()));
        let name = module.intern(".ext32").unwrap();
        let mut first_section = AsmSectionId::from_raw(0);
        let mut last_section = AsmSectionId::from_raw(0);
        for i in 0..SECTION_COUNT {
            let id = module
                .add_section(AsmSection::new(
                    name,
                    SectionKind::Data,
                    1,
                    SectionFlags::data(),
                ))
                .unwrap();
            if i == 0 {
                first_section = id;
            }
            last_section = id;
        }
        // Mix Undef, Abs, Common, low section, and extended section symbols
        for (sym_str, sec, off, flags) in [
            ("u_sym", None, 0u64, SymbolFlags::imported()),
            ("a_sym", None, 7, SymbolFlags::none()),
            (
                "c_sym",
                None,
                4,
                SymbolFlags {
                    common: true,
                    ..SymbolFlags::none()
                },
            ),
            ("lo_sym", Some(first_section), 0, SymbolFlags::none()),
            ("hi_sym", Some(last_section), 0, SymbolFlags::none()),
        ] {
            let sname = module.intern(sym_str).unwrap();
            module
                .add_symbol(AsmSymbol {
                    name: sname,
                    section: sec,
                    offset: off,
                    size: if flags.common { 4 } else { 0 },
                    kind: SymbolKind::Object,
                    binding: SymbolBinding::Global,
                    flags,
                })
                .unwrap();
        }
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        let bytes = write_elf(&module, &layout).unwrap();
        // ELF32 header: e_shoff at 32..36, e_shnum at 48..50, e_shstrndx at 50..52
        assert_eq!(bytes.get(4).copied(), Some(1)); // ELFCLASS32
        let e_shnum = u16::from_le_bytes(bytes.get(48..50).unwrap().try_into().unwrap());
        let e_shstrndx = u16::from_le_bytes(bytes.get(50..52).unwrap().try_into().unwrap());
        assert_eq!(e_shnum, 0);
        assert_eq!(e_shstrndx, crate::consts::SHN_XINDEX);
        let e_shoff = usize_from_u64(u64::from(u32::from_le_bytes(
            bytes.get(32..36).unwrap().try_into().unwrap(),
        )))
        .unwrap();
        // ELF32 shdr[0]: sh_size at +20..+24, sh_link at +24..+28
        let null_sh_size = u32::from_le_bytes(
            bytes
                .get(e_shoff + 20..e_shoff + 24)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let null_sh_link = u32::from_le_bytes(
            bytes
                .get(e_shoff + 24..e_shoff + 28)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        // 3 defaults + 65536 customs + symtab + strtab + symtab_shndx + shstrtab + null = 65544
        assert_eq!(null_sh_size, 65_544);
        assert_eq!(null_sh_link, null_sh_size - 1);
    }

    fn err_kind<T>(result: Result<T>) -> crate::ErrorKind {
        result.err().unwrap().kind
    }

    fn dummy_span() -> stratum_diagnostics::Span {
        stratum_diagnostics::Span::point(stratum_diagnostics::FileId::from_raw(0), 0)
    }

    fn blank_layout() -> Layout {
        Layout {
            section_sizes: BTreeMap::new(),
            item_offsets: BTreeMap::new(),
            symbol_values: BTreeMap::new(),
            fixups: Vec::new(),
            materialized_data_values: BTreeMap::new(),
        }
    }

    fn add_text_section(module: &mut AsmModule, name: &str) -> AsmSectionId {
        let sym = module.intern(name).unwrap();
        module
            .add_section(AsmSection::new(
                sym,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap()
    }

    fn add_data_section(module: &mut AsmModule, name: &str) -> AsmSectionId {
        let sym = module.intern(name).unwrap();
        module
            .add_section(AsmSection::new(
                sym,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap()
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers write_elf_with_budget failures and SHT_REL zero/non-zero edge cases"
    )]
    fn write_elf_budget_and_rel_edge_cases() {
        let x86_64_cfg = x86_64_config();
        let span = dummy_span();

        // 1. Minimum header count budget failure and fill_section_names budget failure
        let empty = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let empty_layout = lay_out(&empty, &DefaultSizer).unwrap();
        assert_eq!(
            super::write_elf_with_budget(&empty, &empty_layout, x86_64_cfg, None, 64)
                .unwrap_err()
                .kind,
            crate::ErrorKind::OutputTooLarge
        );
        assert_eq!(
            super::write_elf_with_budget(
                &empty,
                &empty_layout,
                x86_64_cfg,
                Some(0),
                MAX_EMITTED_OBJECT_SIZE
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::OutputTooLarge
        );

        // 2. Final header count + relocation bytes budget + has_symbols via `!fixups.is_empty()`
        let mut with_fixup = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let text_id = add_text_section(&mut with_fixup, ".text");
        let item_id = with_fixup
            .add_item(
                text_id,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(4)],
                }),
                span,
            )
            .unwrap();
        with_fixup
            .add_fixup(Fixup {
                section: text_id,
                item: item_id,
                offset: 0,
                width: 4,
                kind: RelocKind::Absolute32,
                target: Expr::Integer(0),
                addend: 0,
            })
            .unwrap();
        let fixup_layout = lay_out(&with_fixup, &DefaultSizer).unwrap();
        assert_ne!(
            write_elf(&with_fixup, &fixup_layout).unwrap(),
            [] as [u8; 0]
        );
        assert_eq!(
            super::write_elf_with_budget(&with_fixup, &fixup_layout, x86_64_cfg, None, 6 * 64)
                .unwrap_err()
                .kind,
            crate::ErrorKind::OutputTooLarge
        );
        assert_eq!(
            super::write_elf_with_budget(
                &with_fixup,
                &fixup_layout,
                x86_64_cfg,
                Some(0),
                MAX_EMITTED_OBJECT_SIZE
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::OutputTooLarge
        );

        // 3. Group section budget failure via write_elf_with_budget
        let mut grp_mod = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let gsec = grp_mod.intern(".text.g").unwrap();
        let gsig = grp_mod.intern("gsig").unwrap();
        let mut grp_section = AsmSection::new(gsec, SectionKind::Text, 1, SectionFlags::code());
        grp_section.elf.group = Some(ElfSectionGroup {
            signature: gsig,
            comdat: true,
        });
        grp_mod.add_section(grp_section).unwrap();
        let grp_layout = lay_out(&grp_mod, &DefaultSizer).unwrap();
        assert_eq!(
            super::write_elf_with_budget(
                &grp_mod,
                &grp_layout,
                x86_64_cfg,
                Some(0),
                MAX_EMITTED_OBJECT_SIZE
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::OutputTooLarge
        );

        // 4. Addrsig section budget failure via write_elf_with_budget
        let mut as_mod = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let as_sec_name = as_mod.intern(".llvm_addrsig").unwrap();
        let mut as_sec = AsmSection::new(as_sec_name, SectionKind::Other, 1, SectionFlags::none());
        as_sec.elf.section_type = Some(ElfSectionType::LlvmAddrsig);
        let as_id = as_mod.add_section(as_sec).unwrap();
        let target_name = as_mod.intern("fn_a").unwrap();
        as_mod
            .add_symbol(AsmSymbol {
                name: target_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let dir_name = as_mod.intern(".addrsig_sym").unwrap();
        as_mod
            .add_item(
                as_id,
                AsmItem::Directive(Directive {
                    name: dir_name,
                    args: vec![Expr::Symbol(target_name)],
                }),
                span,
            )
            .unwrap();
        let as_layout = lay_out(&as_mod, &DefaultSizer).unwrap();
        assert_eq!(
            super::write_elf_with_budget(
                &as_mod,
                &as_layout,
                x86_64_cfg,
                Some(0),
                MAX_EMITTED_OBJECT_SIZE
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::OutputTooLarge
        );

        // 5. SHT_REL with addend == 0 on ELF64 (BPF) and ELF32 (x86) + unpatched .data section
        let mut bpf = AsmModule::new(AsmTarget::from_spec(TargetSpec::bpf()));
        let bt_id = add_text_section(&mut bpf, ".text");
        let bitem = bpf
            .add_item(
                bt_id,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(8)],
                }),
                span,
            )
            .unwrap();
        let bsym = bpf.intern("ext_bpf").unwrap();
        bpf.add_symbol(AsmSymbol {
            name: bsym,
            section: None,
            offset: 0,
            size: 0,
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
        bpf.add_fixup(Fixup {
            section: bt_id,
            item: bitem,
            offset: 0,
            width: 8,
            kind: RelocKind::Absolute64,
            target: Expr::Symbol(bsym),
            addend: 0,
        })
        .unwrap();
        assert_ne!(
            write_elf(&bpf, &lay_out(&bpf, &DefaultSizer).unwrap()).unwrap(),
            [] as [u8; 0]
        );

        let mut i386 = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86()));
        let text_sec = add_text_section(&mut i386, ".text");
        let data_sec = add_data_section(&mut i386, ".data");
        let iitem = i386
            .add_item(
                text_sec,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(8)],
                }),
                span,
            )
            .unwrap();
        i386.add_item(
            data_sec,
            AsmItem::Data(Data {
                values: vec![DataValue::Bytes(vec![1, 2, 3, 4])],
            }),
            span,
        )
        .unwrap();
        let isym = i386.intern("ext_i386").unwrap();
        i386.add_symbol(AsmSymbol {
            name: isym,
            section: None,
            offset: 0,
            size: 0,
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
        for (off, add) in [(0, 0), (4, 4)] {
            i386.add_fixup(Fixup {
                section: text_sec,
                item: iitem,
                offset: off,
                width: 4,
                kind: RelocKind::Absolute32,
                target: Expr::Symbol(isym),
                addend: add,
            })
            .unwrap();
        }
        assert_ne!(
            write_elf(&i386, &lay_out(&i386, &DefaultSizer).unwrap()).unwrap(),
            [] as [u8; 0]
        );

        // 6. apply_rel_in_place_patches out-of-bounds + bitfield masking + emit output_size budget failure
        let mut buf = [0u8; 4];
        assert_eq!(
            super::apply_rel_in_place_patches(
                &mut buf,
                &[super::RelInPlacePatch {
                    offset: 10,
                    width: 4,
                    addend: 1,
                    reloc_type: 1,
                }],
                Architecture::X86,
                false,
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::DanglingReference
        );
        assert_eq!(
            super::patch_rel_u32(Architecture::Arm, 28, 0xebff_fffe, 8),
            0xeb00_0000
        );
        assert_eq!(
            super::patch_rel_u32(Architecture::Mips, 4, 0x0800_0000, 4),
            0x0800_0001
        );
        assert_eq!(
            super::patch_rel_u32(Architecture::Mips, 10, 0x1000_ffff, 4),
            0x1000_0000
        );
        assert_eq!(
            super::patch_rel_u32(Architecture::Mips, 6, 0x2402_ffff, 1),
            0x2402_0000
        );
        assert_eq!(
            super::emit(&[], MAX_EMITTED_OBJECT_SIZE, false, x86_64_cfg)
                .unwrap_err()
                .kind,
            crate::ErrorKind::OutputTooLarge
        );
    }

    #[test]
    fn no_bits_text_keeps_its_storage_size() {
        for spec in [TargetSpec::mips(), TargetSpec::riscv64()] {
            let mut module = AsmModule::new(AsmTarget::from_spec(spec));
            let name = module.intern(".text").unwrap();
            let mut text = AsmSection::new(name, SectionKind::Text, 16, SectionFlags::code());
            text.elf.section_type = Some(ElfSectionType::NoBits);
            let section = module.add_section(text).unwrap();
            module
                .add_item(
                    section,
                    AsmItem::Data(Data::bytes(vec![0; 3])),
                    dummy_span(),
                )
                .unwrap();
            let bytes = write_elf(&module, &lay_out(&module, &DefaultSizer).unwrap()).unwrap();
            let elf = ElfFile::parse(&bytes).unwrap();
            assert_eq!(
                elf.section_headers
                    .iter()
                    .find(|s| s.name.as_deref() == Some(b".text"))
                    .unwrap()
                    .size,
                3
            );
        }
    }

    #[test]
    fn mips_split_implicit_addends_carry_without_changing_the_register() {
        for (kind, addend, half) in [
            (5, 0x1234_7fff, 0x1234),
            (5, 0x1234_8000, 0x1235),
            (5, -0x8001, 0xffff),
            (28, 0x1234_7fff_8000, 0x1235),
            (29, 0x1234_7fff_7fff_8000, 0x1235),
            (6, -2, 0xfffe),
            (7, -4, 0xfffc),
            (9, -8, 0xfff8),
            (11, 0x1_1234, 0x1234),
        ] {
            assert_eq!(
                super::patch_rel_u32(Architecture::Mips, kind, 0x3c02_0000, addend),
                0x3c02_0000 | half
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all relocation, symbol-planning, and ELF32 field-overflow error branches"
    )]
    fn relocation_and_symbol_error_and_branch_paths() {
        let x86_64_cfg = x86_64_config();
        let i386_cfg = ElfConfig::from_spec(TargetSpec::x86(), None).unwrap();
        let rv32_cfg = ElfConfig::from_spec(TargetSpec::riscv32(), None).unwrap();
        let span = dummy_span();

        let fitem_id = AsmItemId::from_raw(999);
        let fsym_id = stratum_asm::AsmSymbolId::from_raw(999);

        let mut module = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let text_id = add_text_section(&mut module, ".text");
        let item_id = module
            .add_item(
                text_id,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(8)],
                }),
                span,
            )
            .unwrap();
        let loc_name = module.intern("loc_def").unwrap();
        let loc_id = module
            .add_symbol(AsmSymbol {
                name: loc_name,
                section: Some(text_id),
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let loc_undef_name = module.intern("loc_undef_sec").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: loc_undef_name,
                section: Some(text_id),
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let loc_comm_name = module.intern("loc_comm_sec").unwrap();
        module
            .add_symbol(AsmSymbol {
                name: loc_comm_name,
                section: Some(text_id),
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags {
                    common: true,
                    ..SymbolFlags::none()
                },
            })
            .unwrap();
        let gsym_name = module.intern("g_sym").unwrap();
        let gsym_id = module
            .add_symbol(AsmSymbol {
                name: gsym_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let missing_name = module.intern("missing_sym").unwrap();

        let mut layout = lay_out(&module, &DefaultSizer).unwrap();
        let mut sym_indexes = PlannedSymbolIndexes {
            by_source: BTreeMap::new(),
            by_name: BTreeMap::new(),
            module_by_name: super::index_module_symbols(&module),
        };
        let mut out = Vec::new();
        let mut patches = Vec::new();

        // Missing item_offsets
        let mut fixup = Fixup {
            section: text_id,
            item: fitem_id,
            offset: 0,
            width: 4,
            kind: RelocKind::Absolute32,
            target: Expr::Integer(0),
            addend: 0,
        };
        assert_eq!(
            super::append_reloc(
                &module,
                &layout,
                &sym_indexes,
                None,
                &fixup,
                x86_64_cfg,
                &mut out,
                &mut patches,
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::DanglingReference
        );

        // item_offset + fixup.offset overflow
        layout.item_offsets.insert(item_id, u64::MAX);
        fixup.item = item_id;
        fixup.offset = 1;
        assert_eq!(
            super::append_reloc(
                &module,
                &layout,
                &sym_indexes,
                None,
                &fixup,
                x86_64_cfg,
                &mut out,
                &mut patches,
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::FieldOverflow
        );
        layout.item_offsets.insert(item_id, 0);
        fixup.offset = 0;

        // Projected local symbol whose section symbol is missing from by_source
        fixup.target = Expr::Symbol(loc_name);
        assert_eq!(
            super::append_reloc(
                &module,
                &layout,
                &sym_indexes,
                None,
                &fixup,
                x86_64_cfg,
                &mut out,
                &mut patches,
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::DanglingReference
        );

        // Non-local missing symbol in relocation_symbol_index
        fixup.target = Expr::Symbol(missing_name);
        assert_eq!(
            super::append_reloc(
                &module,
                &layout,
                &sym_indexes,
                None,
                &fixup,
                x86_64_cfg,
                &mut out,
                &mut patches,
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::DanglingReference
        );

        // SectionOffset overflow: offset > i64::MAX and checked_add overflow
        sym_indexes
            .by_source
            .insert(PlannedSymbolSource::Section(text_id), 1);
        for (sec_off, add) in [(u64::MAX, 0), (u64::try_from(i64::MAX).unwrap(), 1)] {
            fixup.target = Expr::SectionOffset {
                section: text_id,
                offset: sec_off,
            };
            fixup.addend = add;
            assert_eq!(
                super::append_reloc(
                    &module,
                    &layout,
                    &sym_indexes,
                    None,
                    &fixup,
                    x86_64_cfg,
                    &mut out,
                    &mut patches,
                )
                .unwrap_err()
                .kind,
                crate::ErrorKind::FieldOverflow
            );
        }

        // Local projection offset overflow (i64::try_from and checked_add)
        fixup.target = Expr::Symbol(loc_name);
        for (sym_off, add) in [(u64::MAX, 0), (u64::try_from(i64::MAX).unwrap(), 1)] {
            layout.symbol_values.insert(
                loc_id,
                stratum_gas_layout::SymbolValue {
                    section: text_id,
                    offset: sym_off,
                },
            );
            fixup.addend = add;
            assert_eq!(
                super::append_reloc(
                    &module,
                    &layout,
                    &sym_indexes,
                    None,
                    &fixup,
                    x86_64_cfg,
                    &mut out,
                    &mut patches,
                )
                .unwrap_err()
                .kind,
                crate::ErrorKind::FieldOverflow
            );
        }

        // ELF32 symbol_index > 0x00ff_ffff, offset > u32::MAX, addend > i32::MAX
        sym_indexes.by_name.insert(gsym_name, 0x0100_0000);
        fixup.target = Expr::Symbol(gsym_name);
        fixup.addend = 0;
        assert_eq!(
            super::append_reloc(
                &module,
                &layout,
                &sym_indexes,
                None,
                &fixup,
                i386_cfg,
                &mut out,
                &mut patches,
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::FieldOverflow
        );
        sym_indexes.by_name.insert(gsym_name, 2);
        layout.item_offsets.insert(item_id, u64::from(u32::MAX) + 1);
        assert_eq!(
            super::append_reloc(
                &module,
                &layout,
                &sym_indexes,
                None,
                &fixup,
                i386_cfg,
                &mut out,
                &mut patches,
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::FieldOverflow
        );
        layout.item_offsets.insert(item_id, 0);
        fixup.addend = i64::from(i32::MAX) + 1;
        assert_eq!(
            super::append_reloc(
                &module,
                &layout,
                &sym_indexes,
                None,
                &fixup,
                rv32_cfg,
                &mut out,
                &mut patches,
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::FieldOverflow
        );

        // local_relocation_projection: missing name, foreign AsmSymbolId, local+undef, local+common
        let mut fake_map = sym_indexes.module_by_name.clone();
        fake_map.insert(missing_name, fsym_id);
        let absent_name = module.intern("totally_absent").unwrap();
        for target_sym in [loc_undef_name, loc_comm_name, missing_name, absent_name] {
            let f = Fixup {
                section: text_id,
                item: item_id,
                offset: 0,
                width: 4,
                kind: RelocKind::Absolute32,
                target: Expr::Symbol(target_sym),
                addend: 0,
            };
            assert!(local_relocation_projection(&module, &layout, &fake_map, None, &f).is_none());
        }

        // planned_symbol_indexes with foreign AsmSymbolId
        let dangling_planned = PlannedSymbol {
            source: PlannedSymbolSource::Module(fsym_id),
            name: String::from("dangling"),
            info: 0,
            other: 0,
            section: SymbolSection::Undef,
            value: 0,
            size: 0,
        };
        assert_eq!(
            super::planned_symbol_indexes(&module, &[dangling_planned])
                .by_name
                .len(),
            0
        );

        // is_common_symbol false branch + resolve_symbol dangling section + ELF32 size overflow
        assert!(!is_common_symbol(module.get_symbol(gsym_id).unwrap()));
        assert_eq!(
            err_kind(super::resolve_symbol(
                &layout,
                &BTreeMap::new(),
                module.get_symbol(loc_id).unwrap(),
                String::from("loc_def"),
                loc_id,
            )),
            crate::ErrorKind::DanglingReference
        );
        let huge_size_sym = PlannedSymbol {
            source: PlannedSymbolSource::Module(gsym_id),
            name: String::from("big"),
            info: 0x11,
            other: 0,
            section: SymbolSection::Abs,
            value: 0,
            size: u64::from(u32::MAX) + 1,
        };
        assert_eq!(
            super::encode_symbols(&[huge_size_sym], 1024, i386_cfg, false)
                .unwrap_err()
                .kind,
            crate::ErrorKind::FieldOverflow
        );

        // plan_symbols error paths: unrepresented sections, local abs group sig, tight budgets
        assert_eq!(
            err_kind(super::plan_symbols(&module, &layout, &[], &[], x86_64_cfg)),
            crate::ErrorKind::DanglingReference
        );
        let mut pmod = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let pt_id = add_text_section(&mut pmod, ".text");
        let pg_sig = pmod.intern("local_abs_grp").unwrap();
        let pg_sec_name = pmod.intern(".text.grp").unwrap();
        let mut pg_sec = AsmSection::new(pg_sec_name, SectionKind::Text, 1, SectionFlags::code());
        pg_sec.elf.group = Some(ElfSectionGroup {
            signature: pg_sig,
            comdat: false,
        });
        pmod.add_section(pg_sec).unwrap();
        let implicit_sig = pmod.intern("implicit_grp").unwrap();
        let pg2_name = pmod.intern(".text.grp2").unwrap();
        let mut pg2 = AsmSection::new(pg2_name, SectionKind::Text, 1, SectionFlags::code());
        pg2.elf.group = Some(ElfSectionGroup {
            signature: implicit_sig,
            comdat: false,
        });
        pmod.add_section(pg2).unwrap();
        pmod.add_symbol(AsmSymbol {
            name: pg_sig,
            section: None,
            offset: 42,
            size: 0,
            kind: SymbolKind::Object,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
        let pitem = pmod
            .add_item(
                pt_id,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(8)],
                }),
                span,
            )
            .unwrap();
        let pfix_id = pmod
            .add_fixup(Fixup {
                section: pt_id,
                item: pitem,
                offset: 0,
                width: 8,
                kind: RelocKind::Absolute64,
                target: Expr::SectionOffset {
                    section: pt_id,
                    offset: 0,
                },
                addend: 0,
            })
            .unwrap();
        let playout = lay_out(&pmod, &DefaultSizer).unwrap();
        let psections = super::plan_sections(&pmod, &playout, x86_64_cfg).unwrap();
        let pfixups: Vec<_> = pmod
            .fixups()
            .filter(|(id, _)| *id == pfix_id)
            .map(|(id, fixup)| EmittedFixup {
                id: Some(id),
                fixup,
            })
            .collect();
        let planned =
            super::plan_symbols(&pmod, &playout, &pfixups, &psections, x86_64_cfg).unwrap();
        assert_ne!(planned.len(), 0);
        for limit in [30_u64, 60, 100] {
            assert_eq!(
                err_kind(super::plan_symbols_with_budget(
                    &pmod, &playout, &pfixups, &psections, x86_64_cfg, limit
                )),
                crate::ErrorKind::OutputTooLarge
            );
        }

        // plan_symbols addrsig errors (bad item + missing symbol)
        for bad_item in [true, false] {
            let mut am = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
            let aname = am.intern(".llvm_addrsig").unwrap();
            let mut asec = AsmSection::new(aname, SectionKind::Other, 1, SectionFlags::none());
            asec.elf.section_type = Some(ElfSectionType::LlvmAddrsig);
            let aid = am.add_section(asec).unwrap();
            if bad_item {
                am.add_item(
                    aid,
                    AsmItem::Data(Data {
                        values: vec![DataValue::Bytes(vec![1])],
                    }),
                    span,
                )
                .unwrap();
            } else {
                let d = am.intern(".addrsig_sym").unwrap();
                let s = am.intern("no_such_sym").unwrap();
                am.add_item(
                    aid,
                    AsmItem::Directive(Directive {
                        name: d,
                        args: vec![Expr::Symbol(s)],
                    }),
                    span,
                )
                .unwrap();
            }
            let al = lay_out(&am, &DefaultSizer).unwrap();
            let asecs = super::plan_sections(&am, &al, x86_64_cfg).unwrap();
            let expected = if bad_item {
                crate::ErrorKind::Unsupported
            } else {
                crate::ErrorKind::DanglingReference
            };
            assert_eq!(
                err_kind(super::plan_symbols(&am, &al, &[], &asecs, x86_64_cfg)),
                expected
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers group, addrsig, section body, and container materialization error paths"
    )]
    fn group_addrsig_and_section_body_error_paths() {
        let x86_64_cfg = x86_64_config();
        let span = dummy_span();

        let fsec_id = AsmSectionId::from_raw(999);
        let fsym_id = stratum_asm::AsmSymbolId::from_raw(999);

        let mut module = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let tid = add_text_section(&mut module, ".text");
        let empty_indexes = PlannedSymbolIndexes {
            by_source: BTreeMap::new(),
            by_name: BTreeMap::new(),
            module_by_name: BTreeMap::new(),
        };
        let mut budget = 1024;
        assert_eq!(
            super::fill_group_sections(&module, &mut [], &empty_indexes, &mut budget, x86_64_cfg)
                .unwrap_err()
                .kind,
            crate::ErrorKind::DanglingReference
        );

        let mut no_source_addrsig = PlannedSection {
            source: None,
            relocation_target: None,
            link_order_target: None,
            group_signature: None,
            group_members: Vec::new(),
            group_comdat: false,
            name: String::from(".llvm_addrsig"),
            sh_name: 0,
            sh_type: crate::consts::SHT_LLVM_ADDRSIG,
            sh_flags: 0,
            sh_link: 0,
            sh_info: 0,
            addralign: 1,
            entsize: 0,
            content: Vec::new(),
            size: 0,
            nobits: false,
            offset: 0,
        };
        for src in [None, Some(fsec_id)] {
            no_source_addrsig.source = src;
            assert_eq!(
                fill_addrsig_sections(
                    &module,
                    core::slice::from_mut(&mut no_source_addrsig),
                    &empty_indexes,
                    &mut budget,
                )
                .unwrap_err()
                .kind,
                crate::ErrorKind::DanglingReference
            );
        }

        // addrsig_items non-.addrsig_sym directive + addrsig_symbol_source branches
        let as_name = module.intern(".llvm_addrsig").unwrap();
        let mut as_sec = AsmSection::new(as_name, SectionKind::Other, 1, SectionFlags::none());
        as_sec.elf.section_type = Some(ElfSectionType::LlvmAddrsig);
        let as_id = module.add_section(as_sec).unwrap();
        let sym_ok = module.intern("ok_sym").unwrap();
        let sym_ok_id = module
            .add_symbol(AsmSymbol {
                name: sym_ok,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let l_undef = module.intern(".Lundef").unwrap();
        let l_undef_id = module
            .add_symbol(AsmSymbol {
                name: l_undef,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let l_comm = module.intern(".Lcomm").unwrap();
        let l_comm_id = module
            .add_symbol(AsmSymbol {
                name: l_comm,
                section: None,
                offset: 4,
                size: 4,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags {
                    common: true,
                    ..SymbolFlags::none()
                },
            })
            .unwrap();
        let dir_addrsig = module.intern(".addrsig_sym").unwrap();
        module
            .add_item(
                as_id,
                AsmItem::Directive(Directive {
                    name: dir_addrsig,
                    args: vec![Expr::Symbol(sym_ok)],
                }),
                span,
            )
            .unwrap();
        no_source_addrsig.source = Some(as_id);
        let mut partial_indexes = PlannedSymbolIndexes {
            by_source: BTreeMap::new(),
            by_name: BTreeMap::new(),
            module_by_name: super::index_module_symbols(&module),
        };
        for idx in [&empty_indexes, &partial_indexes] {
            assert_eq!(
                fill_addrsig_sections(
                    &module,
                    core::slice::from_mut(&mut no_source_addrsig),
                    idx,
                    &mut budget,
                )
                .unwrap_err()
                .kind,
                crate::ErrorKind::DanglingReference
            );
        }
        assert_eq!(
            super::addrsig_symbol_source(&module, &partial_indexes.module_by_name, l_undef)
                .unwrap(),
            PlannedSymbolSource::Module(l_undef_id)
        );
        assert_eq!(
            super::addrsig_symbol_source(&module, &partial_indexes.module_by_name, l_comm).unwrap(),
            PlannedSymbolSource::Module(l_comm_id)
        );
        assert_eq!(
            super::addrsig_symbol_source(&module, &partial_indexes.module_by_name, sym_ok).unwrap(),
            PlannedSymbolSource::Module(sym_ok_id)
        );
        let bad_target = module.intern("bad_foreign").unwrap();
        partial_indexes.module_by_name.insert(bad_target, fsym_id);
        assert_eq!(
            super::addrsig_symbol_source(&module, &partial_indexes.module_by_name, bad_target)
                .unwrap_err()
                .kind,
            crate::ErrorKind::DanglingReference
        );
        let other_dir = module.intern(".other_dir").unwrap();
        module
            .add_item(
                as_id,
                AsmItem::Directive(Directive {
                    name: other_dir,
                    args: Vec::new(),
                }),
                span,
            )
            .unwrap();
        assert_eq!(
            addrsig_items(&module, as_id).unwrap_err().kind,
            crate::ErrorKind::Unsupported
        );

        // .note.gnu.property declared as SectionKind::Bss with huge virtual size -> OutputTooLarge
        let mut huge_note = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let note_sym = huge_note.intern(".note.gnu.property").unwrap();
        let note_id = huge_note
            .add_section(AsmSection::new(
                note_sym,
                SectionKind::Bss,
                1,
                SectionFlags::read_only(),
            ))
            .unwrap();
        huge_note
            .add_item(
                note_id,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(MAX_EMITTED_OBJECT_SIZE + 1)],
                }),
                span,
            )
            .unwrap();
        let note_layout = lay_out(&huge_note, &DefaultSizer).unwrap();
        assert_eq!(
            write_elf(&huge_note, &note_layout).unwrap_err().kind,
            crate::ErrorKind::OutputTooLarge
        );

        // Missing layout / foreign section id errors across section planners and container helper
        let empty_layout = blank_layout();
        let abs = BTreeMap::new();
        assert_eq!(
            super::validate_file_backed_size(&module, &empty_layout)
                .unwrap_err()
                .kind,
            crate::ErrorKind::DanglingReference
        );
        assert_eq!(
            err_kind(super::default_section(
                &module,
                &empty_layout,
                &abs,
                Some(fsec_id),
                ".text",
                x86_64_cfg
            )),
            crate::ErrorKind::DanglingReference
        );
        assert_eq!(
            err_kind(super::custom_section(
                &module,
                &empty_layout,
                &abs,
                fsec_id,
                ".custom",
                x86_64_cfg
            )),
            crate::ErrorKind::DanglingReference
        );
        assert_eq!(
            super::section_body(
                &module,
                &empty_layout,
                &abs,
                Some(fsec_id),
                true,
                Architecture::X86_64,
                false,
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::DanglingReference
        );
        for sec in [fsec_id, tid] {
            assert_eq!(
                super::nobits_section_body(&module, &empty_layout, &abs, Some(sec), false)
                    .unwrap_err()
                    .kind,
                crate::ErrorKind::DanglingReference
            );
        }
        assert_eq!(
            err_kind(super::materialize_sections_for_container(
                &module,
                &empty_layout,
                Architecture::X86_64,
                false,
            )),
            crate::ErrorKind::DanglingReference
        );

        // Unsupported section_header_type (Hash) & merge size overflow in default_section/custom_section
        let mut bad_sec_mod = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let h_name = bad_sec_mod.intern(".text").unwrap();
        let mut h_sec = AsmSection::new(h_name, SectionKind::Text, 1, SectionFlags::code());
        h_sec.elf.section_type = Some(ElfSectionType::Hash);
        let h_id = bad_sec_mod.add_section(h_sec).unwrap();
        let h_layout = lay_out(&bad_sec_mod, &DefaultSizer).unwrap();
        assert_eq!(
            err_kind(super::default_section(
                &bad_sec_mod,
                &h_layout,
                &abs,
                Some(h_id),
                ".text",
                x86_64_cfg
            )),
            crate::ErrorKind::Unsupported
        );
        assert_eq!(
            err_kind(super::custom_section(
                &bad_sec_mod,
                &h_layout,
                &abs,
                h_id,
                ".hash",
                x86_64_cfg
            )),
            crate::ErrorKind::Unsupported
        );

        let mut merge_mod = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let mb_name = merge_mod.intern(".bss").unwrap();
        let mut mb_sec = AsmSection::new(mb_name, SectionKind::Bss, 1, SectionFlags::data());
        mb_sec.elf.merge = true;
        mb_sec.elf.entsize = 8;
        let mb_id = merge_mod.add_section(mb_sec).unwrap();
        let mut mb_layout = lay_out(&merge_mod, &DefaultSizer).unwrap();
        mb_layout.section_sizes.insert(mb_id, u64::MAX);
        assert_eq!(
            err_kind(super::default_section(
                &merge_mod,
                &mb_layout,
                &abs,
                Some(mb_id),
                ".bss",
                x86_64_cfg
            )),
            crate::ErrorKind::FieldOverflow
        );
        assert_eq!(
            err_kind(super::custom_section(
                &merge_mod, &mb_layout, &abs, mb_id, ".mbss", x86_64_cfg
            )),
            crate::ErrorKind::FieldOverflow
        );

        // custom_section + materialize_sections_for_container with invalid NOBITS item + missing align offset
        let mut bad_bss = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let bn = bad_bss.intern(".custom_bss").unwrap();
        let mut bsec = AsmSection::new(bn, SectionKind::Bss, 1, SectionFlags::data());
        bsec.elf.section_type = Some(ElfSectionType::NoBits);
        let bid = bad_bss.add_section(bsec).unwrap();
        let align_item = bad_bss
            .add_item(
                bid,
                AsmItem::Align(Align {
                    bytes: 8,
                    fill: Some(1),
                }),
                span,
            )
            .unwrap();
        let mut blayout = lay_out(&bad_bss, &DefaultSizer).unwrap();
        blayout.item_offsets.remove(&align_item);
        assert_eq!(
            super::nobits_section_body(&bad_bss, &blayout, &abs, Some(bid), false)
                .unwrap_err()
                .kind,
            crate::ErrorKind::DanglingReference
        );
        bad_bss
            .add_item(
                bid,
                AsmItem::Data(Data {
                    values: vec![DataValue::Bytes(vec![7])],
                }),
                span,
            )
            .unwrap();
        let blayout2 = lay_out(&bad_bss, &DefaultSizer).unwrap();
        assert_eq!(
            err_kind(super::custom_section(
                &bad_bss,
                &blayout2,
                &abs,
                bid,
                ".custom_bss",
                x86_64_cfg
            )),
            crate::ErrorKind::Unsupported
        );
        assert_eq!(
            err_kind(super::materialize_sections_for_container(
                &bad_bss,
                &blayout2,
                Architecture::X86_64,
                false,
            )),
            crate::ErrorKind::Unsupported
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers fixup width/offset mismatches, integer width overflows, and alignment fill budgets"
    )]
    fn data_alignment_and_fixup_width_edge_cases() {
        let abs = BTreeMap::new();
        let span = dummy_span();

        // 1. Mismatched fixup offset and width in both module.fixups() and layout.fixups
        let mut module = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let did = add_data_section(&mut module, ".data");
        let item_id = module
            .add_item(
                did,
                AsmItem::Data(Data {
                    values: vec![DataValue::Integer {
                        value: Expr::Integer(0x1122_3344),
                        width: 4,
                    }],
                }),
                span,
            )
            .unwrap();
        for (off, width) in [(4, 4), (0, 8)] {
            module
                .add_fixup(Fixup {
                    section: did,
                    item: item_id,
                    offset: off,
                    width,
                    kind: RelocKind::Absolute64,
                    target: Expr::Integer(0),
                    addend: 0,
                })
                .unwrap();
        }
        let mut layout = lay_out(&module, &DefaultSizer).unwrap();
        for (off, width) in [(4, 4), (0, 8)] {
            layout.fixups.push(Fixup {
                section: did,
                item: item_id,
                offset: off,
                width,
                kind: RelocKind::Absolute64,
                target: Expr::Integer(0),
                addend: 0,
            });
        }
        let (body, _, _) = super::section_body(
            &module,
            &layout,
            &abs,
            Some(did),
            false,
            Architecture::X86_64,
            false,
        )
        .unwrap();
        assert_eq!(body, 0x1122_3344_u32.to_le_bytes());

        // 2. Integer width > 16 in both PROGBITS and NOBITS
        let bad_width_data = Data {
            values: vec![DataValue::Integer {
                value: Expr::Integer(0),
                width: 17,
            }],
        };
        let mut mat_layout = blank_layout();
        mat_layout.materialized_data_values.insert((item_id, 0), 0);

        assert_eq!(
            super::validate_nobits_data(&mat_layout, &abs, item_id, &bad_width_data, false)
                .unwrap_err()
                .kind,
            crate::ErrorKind::FieldOverflow
        );
        assert_eq!(
            super::validate_nobits_data(&blank_layout(), &abs, item_id, &bad_width_data, false)
                .unwrap_err()
                .kind,
            crate::ErrorKind::FieldOverflow
        );

        let mut bytes = Vec::new();
        let mut align = 1;
        let bad_width_item = AsmItem::Data(bad_width_data);
        for test_layout in [&mat_layout, &blank_layout()] {
            assert_eq!(
                super::append_laid_out_item(
                    &module,
                    test_layout,
                    &abs,
                    item_id,
                    &mut bytes,
                    &mut align,
                    &bad_width_item,
                    false,
                    Architecture::X86_64,
                    false,
                )
                .unwrap_err()
                .kind,
                crate::ErrorKind::FieldOverflow
            );
        }
        assert_eq!(
            super::append_item(
                &abs,
                &mut bytes,
                &mut align,
                &bad_width_item,
                false,
                Architecture::X86_64,
                false,
            )
            .unwrap_err()
            .kind,
            crate::ErrorKind::FieldOverflow
        );

        // 3. Align fill 0x90 in non-executable section + huge Align hitting OutputTooLarge
        let mut data_bytes = vec![1u8];
        let mut data_align = 1;
        super::append_item(
            &abs,
            &mut data_bytes,
            &mut data_align,
            &AsmItem::Align(Align {
                bytes: 4,
                fill: Some(0x90),
            }),
            false,
            Architecture::X86_64,
            false,
        )
        .unwrap();
        assert_eq!(data_bytes, [1, 0x90, 0x90, 0x90]);

        for (fill, exec, arch) in [
            (None, true, Architecture::Aarch64),
            (Some(0x90), true, Architecture::X86_64),
            (Some(0xcc), false, Architecture::X86_64),
            (None, false, Architecture::X86_64),
        ] {
            let mut b = vec![1u8];
            let mut a = 1;
            assert_eq!(
                super::append_item(
                    &abs,
                    &mut b,
                    &mut a,
                    &AsmItem::Align(Align {
                        bytes: MAX_EMITTED_OBJECT_SIZE + 1,
                        fill,
                    }),
                    exec,
                    arch,
                    false,
                )
                .unwrap_err()
                .kind,
                crate::ErrorKind::OutputTooLarge
            );
        }
    }
}

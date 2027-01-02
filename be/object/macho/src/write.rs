//! Serializes an [`ObjectModule`] into a canonical Mach-O image.
//!
//! The executable form uses the system dynamic linker (`LC_LOAD_DYLINKER` + `LC_MAIN`) and an
//! ad-hoc code signature, so self-emitted arm64 binaries are accepted by macOS. The writer also
//! emits symbol, string, dynamic-symbol, empty dyld-info, dylib, and relocation tables.

use crate::codesign;
use crate::consts::{
    ARM64_PAGE_SIZE, BUILD_VERSION_COMMAND_SIZE, CODE_SIGNATURE_COMMAND_SIZE, CPU_SUBTYPE_ARM_ALL,
    CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_I386_ALL, CPU_SUBTYPE_X86_64_ALL, CPU_TYPE_ARM,
    CPU_TYPE_ARM64, CPU_TYPE_I386, CPU_TYPE_X86_64, DYLD_INFO_COMMAND_SIZE, DYLD_PATH,
    DYLIB_COMMAND_HEADER_SIZE, DYLINKER_COMMAND_SIZE, DYNAMIC_LOOKUP_ORDINAL,
    DYSYMTAB_COMMAND_SIZE, EXECUTABLE_ORDINAL, LC_BUILD_VERSION, LC_CODE_SIGNATURE,
    LC_DYLD_INFO_ONLY, LC_DYSYMTAB, LC_LOAD_DYLIB, LC_LOAD_DYLINKER, LC_MAIN, LC_SEGMENT,
    LC_SEGMENT_64, LC_SYMTAB, LIBSYSTEM_PATH, MACH_HEADER_32_SIZE, MACH_HEADER_64_SIZE,
    MAIN_COMMAND_SIZE, MAX_LIBRARY_ORDINAL, MH_EXECUTE, MH_FLAGS, MH_MAGIC, MH_MAGIC_64, MH_OBJECT,
    MIN_MACOS_VERSION, N_ABS, N_EXT, N_SECT, N_UNDF, N_WEAK_DEF, N_WEAK_REF, NLIST_32_SIZE,
    NLIST_64_SIZE, PAGEZERO_32_SIZE, PAGEZERO_SIZE, PLATFORM_MACOS,
    REFERENCE_FLAG_UNDEFINED_NON_LAZY, RELOCATION_INFO_SIZE, S_REGULAR, S_TEXT_FLAGS,
    S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL, SECTION_32_SIZE, SECTION_64_SIZE,
    SEGMENT_COMMAND_32_SIZE, SEGMENT_COMMAND_64_SIZE, SYMTAB_COMMAND_SIZE, TEXT_32_VMADDR,
    TEXT_VMADDR, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE, X86_PAGE_SIZE,
};
use stratum_oir::{
    Architecture, ByteWriter, Endianness, Error, ObjectKind, ObjectModule, PtrWidth, RelocKind,
    Relocation, Result, Section, SectionFlags, SectionId, SectionKind, Symbol, SymbolBinding,
    SymbolEntry, SymbolKind, SymbolVisibility, TlsTemplate,
};

use crate::convert::{
    u8_from_u32, u16_from_usize, u32_from_u64, u32_from_usize, usize_from_u32, usize_from_u64,
};

extern crate alloc;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Fixed ad-hoc signing identifier used for every image Stratum produces.
pub const SIGNING_IDENTIFIER: &str = "stratum";

const MAX_SECTION_ORDINAL: u32 = 255;
const DEFAULT_ALIGN: u64 = 4;
const MAX_MATERIALIZED_MACHO_BYTES: u64 = 64 * 1024 * 1024;
const DYNAMIC_LOOKUP_LIBRARY_NAME: &str = "<mach-o-dynamic-lookup>";
const EXECUTABLE_LIBRARY_NAME: &str = "<mach-o-main-executable>";

/// Header and load-command size for the default arm64 hello-world sample.
pub const CODE_OFFSET: u32 = MACH_HEADER_64_SIZE
    + 3 * SEGMENT_COMMAND_64_SIZE
    + SECTION_64_SIZE
    + DYLINKER_COMMAND_SIZE
    + BUILD_VERSION_COMMAND_SIZE
    + MAIN_COMMAND_SIZE
    + DYLD_INFO_COMMAND_SIZE
    + SYMTAB_COMMAND_SIZE
    + DYSYMTAB_COMMAND_SIZE
    + CODE_SIGNATURE_COMMAND_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Width {
    W32,
    W64,
}

impl Width {
    const fn is_64(self) -> bool {
        matches!(self, Self::W64)
    }

    const fn header_size(self) -> u32 {
        match self {
            Self::W32 => MACH_HEADER_32_SIZE,
            Self::W64 => MACH_HEADER_64_SIZE,
        }
    }

    const fn segment_command_size(self) -> u32 {
        match self {
            Self::W32 => SEGMENT_COMMAND_32_SIZE,
            Self::W64 => SEGMENT_COMMAND_64_SIZE,
        }
    }

    const fn section_size(self) -> u32 {
        match self {
            Self::W32 => SECTION_32_SIZE,
            Self::W64 => SECTION_64_SIZE,
        }
    }

    const fn nlist_size(self) -> u32 {
        match self {
            Self::W32 => NLIST_32_SIZE,
            Self::W64 => NLIST_64_SIZE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentKind {
    PageZero,
    Text,
    Data,
    LinkEdit,
}

#[derive(Debug, Clone, Copy)]
struct SectionLayout {
    id: SectionId,
    segment: SegmentKind,
    addr: u64,
    offset: u64,
    vm_size: u64,
    reloc_offset: u32,
    reloc_count: u32,
}

#[derive(Debug, Clone, Copy)]
struct SegmentLayout {
    kind: SegmentKind,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    nsects: u32,
}

#[derive(Debug, Clone)]
struct SymbolLayout {
    name_offset: u32,
    section_ordinal: u8,
    ty: u8,
    desc: u16,
    value: u64,
}

#[derive(Debug, Clone)]
struct LinkEditLayout {
    symoff: u32,
    nsyms: u32,
    stroff: u32,
    strsize: u32,
    relocation_start: u32,
    signature_offset: u32,
    signature_size: u32,
}

#[derive(Debug, Clone)]
struct Layout {
    width: Width,
    cputype: u32,
    cpusubtype: u32,
    text_vmaddr: u64,
    sizeofcmds: u32,
    ncmds: u32,
    sections: Vec<SectionLayout>,
    segments: Vec<SegmentLayout>,
    dylibs: Vec<String>,
    symbols: Vec<SymbolLayout>,
    symbol_indices: Vec<u32>,
    string_table: Vec<u8>,
    linkedit: LinkEditLayout,
}

const fn align_up(value: u64, align: u64) -> u64 {
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value + (align - rem)
    }
}

fn checked_align_up(value: u64, align: u64, what: &'static str) -> Result<u64> {
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or(Error::ValueOutOfRange(what))
    }
}

fn u32_value(value: u64, what: &'static str) -> Result<u32> {
    match u32::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(Error::ValueOutOfRange(what)),
    }
}

fn fixed16(name: &str) -> Result<[u8; 16]> {
    reject_nul(name, "Mach-O fixed name contains NUL")?;
    if name.len() > 16 {
        return Err(Error::ValueOutOfRange("Mach-O name"));
    }
    let mut out = [0u8; 16];
    for (slot, byte) in out.iter_mut().zip(name.as_bytes()) {
        *slot = *byte;
    }
    Ok(out)
}

fn padded_command_len(header: u32, text: &str) -> u32 {
    let raw = header
        .saturating_add(u32_from_usize(text.len()))
        .saturating_add(1);
    u32_from_u64(align_up(u64::from(raw), 8))
}

fn arch_info(module: &ObjectModule) -> Result<(Width, u32, u32, u64, u64, u64)> {
    match (module.target().arch, module.target().ptr_width) {
        (Architecture::Aarch64, PtrWidth::W64) => Ok((
            Width::W64,
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            ARM64_PAGE_SIZE,
            PAGEZERO_SIZE,
            TEXT_VMADDR,
        )),
        (Architecture::X86_64, PtrWidth::W64) => Ok((
            Width::W64,
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            X86_PAGE_SIZE,
            PAGEZERO_SIZE,
            TEXT_VMADDR,
        )),
        (Architecture::X86, PtrWidth::W32) => Ok((
            Width::W32,
            CPU_TYPE_I386,
            CPU_SUBTYPE_I386_ALL,
            X86_PAGE_SIZE,
            PAGEZERO_32_SIZE,
            TEXT_32_VMADDR,
        )),
        (Architecture::Arm, PtrWidth::W32) => Ok((
            Width::W32,
            CPU_TYPE_ARM,
            CPU_SUBTYPE_ARM_ALL,
            X86_PAGE_SIZE,
            PAGEZERO_32_SIZE,
            TEXT_32_VMADDR,
        )),
        _ => Err(Error::Unsupported(
            "Mach-O writer supports x86, x86_64, arm, and arm64",
        )),
    }
}

fn segment_for(section: &Section) -> SegmentKind {
    match section.kind {
        SectionKind::Text | SectionKind::ReadOnlyData | SectionKind::Debug | SectionKind::Other => {
            SegmentKind::Text
        }
        SectionKind::Data | SectionKind::Bss => SegmentKind::Data,
    }
}

fn section_name(section: &Section, module: &ObjectModule) -> Result<String> {
    Ok(module.resolve(section.name)?.into())
}

fn segment_name(kind: SegmentKind) -> &'static str {
    match kind {
        SegmentKind::PageZero => "__PAGEZERO",
        SegmentKind::Text => "__TEXT",
        SegmentKind::Data => "__DATA",
        SegmentKind::LinkEdit => "__LINKEDIT",
    }
}

fn section_flags(section: &Section) -> u32 {
    if section.kind == SectionKind::Text {
        S_REGULAR | S_TEXT_FLAGS
    } else if section.kind == SectionKind::Bss {
        if section.flags.tls {
            S_THREAD_LOCAL_ZEROFILL
        } else {
            S_ZEROFILL
        }
    } else if section.kind == SectionKind::Data && section.flags.tls {
        S_THREAD_LOCAL_REGULAR
    } else {
        S_REGULAR
    }
}

fn push_unique_dylib(dylibs: &mut Vec<String>, name: &str) {
    for existing in dylibs.iter() {
        if existing == name {
            return;
        }
    }
    dylibs.push(name.into());
}

fn dylibs(module: &ObjectModule) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for import in module.imports() {
        if let Some(ordinal) = import.ordinal {
            if matches!(ordinal, value if value == u16::from(DYNAMIC_LOOKUP_ORDINAL) || value == u16::from(EXECUTABLE_ORDINAL))
            {
                continue;
            }
            return Err(Error::Unsupported("Mach-O import ordinal"));
        }
        let lib = module.resolve(import.library)?;
        push_unique_dylib(&mut out, lib);
    }
    if !out.is_empty() && !out.iter().any(|lib| lib == LIBSYSTEM_PATH) {
        push_unique_dylib(&mut out, LIBSYSTEM_PATH);
    }
    Ok(out)
}

fn symbol_string_offset(strings: &mut Vec<u8>, name: &str) -> u32 {
    let offset = u32_from_usize(strings.len());
    strings.extend_from_slice(name.as_bytes());
    strings.push(0);
    offset
}

fn section_ordinal(sections: &[SectionLayout], id: Option<SectionId>) -> Result<u8> {
    let Some(id) = id else {
        return Ok(0);
    };
    for (index, layout) in sections.iter().enumerate() {
        if layout.id.raw() == id.raw() {
            let raw = u32_from_usize(index.saturating_add(1));
            if raw > MAX_SECTION_ORDINAL {
                return Err(Error::ValueOutOfRange("section ordinal"));
            }
            return Ok(u8_from_u32(raw));
        }
    }
    Err(Error::Malformed("symbol references missing section"))
}

fn symbol_desc(module: &ObjectModule, sym: &SymbolEntry, dylibs: &[String]) -> Result<u16> {
    if sym.flags.common {
        return Err(Error::Unsupported(
            "Mach-O executable writer does not support common symbols",
        ));
    }
    if (sym.flags.undefined || sym.flags.imported) && (sym.value != 0 || sym.size != 0) {
        return Err(Error::Malformed("undefined Mach-O symbol shape"));
    }
    let mut desc = if sym.binding == SymbolBinding::Weak {
        if sym.flags.undefined || sym.flags.imported {
            N_WEAK_REF
        } else {
            N_WEAK_DEF
        }
    } else {
        0
    };
    if sym.flags.undefined || sym.flags.imported {
        desc |= REFERENCE_FLAG_UNDEFINED_NON_LAZY;
        let mut matched_ordinal = None;
        for import in module.imports() {
            if import.name != sym.name {
                continue;
            }
            let ordinal = if let Some(ordinal) = import.ordinal {
                if matches!(ordinal, value if value == u16::from(DYNAMIC_LOOKUP_ORDINAL) || value == u16::from(EXECUTABLE_ORDINAL))
                {
                    ordinal
                } else {
                    return Err(Error::Unsupported("Mach-O import ordinal"));
                }
            } else {
                let lib = module.resolve(import.library)?;
                let Some(index) = dylibs.iter().position(|candidate| candidate == lib) else {
                    continue;
                };
                if index >= usize::from(MAX_LIBRARY_ORDINAL) {
                    return Err(Error::ValueOutOfRange("dylib ordinal"));
                }
                u16_from_usize(index + 1)
            };
            if matched_ordinal.replace(ordinal).is_some() {
                return Err(Error::Malformed("multiple Mach-O imports for symbol"));
            }
        }
        if let Some(ordinal) = matched_ordinal {
            desc |= ordinal << 8;
        }
    }
    Ok(desc)
}

fn symbol_layouts(
    module: &ObjectModule,
    sections: &[SectionLayout],
    dylibs: &[String],
) -> Result<(Vec<SymbolLayout>, Vec<u8>, Vec<u32>)> {
    let mut strings = Vec::new();
    strings.push(0);
    let mut layouts = Vec::new();
    let mut ordered = module.symbols().collect::<Vec<_>>();
    ordered.sort_by_key(|(_, sym)| {
        let undefined = sym.flags.undefined || sym.flags.imported;
        let external = undefined || sym.binding != SymbolBinding::Local || sym.flags.exported;
        if !external {
            0
        } else if !undefined {
            1
        } else {
            2
        }
    });
    let mut symbol_indices = vec![0; module.symbol_count()];
    for (table_index, (id, sym)) in ordered.into_iter().enumerate() {
        let name = module.resolve(sym.name)?;
        let name_offset = symbol_string_offset(&mut strings, name);
        let undefined = sym.flags.undefined || sym.flags.imported;
        if undefined && sym.section.is_some() {
            return Err(Error::Malformed("undefined symbol has a section"));
        }
        let mut ty = if undefined {
            N_UNDF
        } else if sym.section.is_some() {
            N_SECT
        } else {
            N_ABS
        };
        if undefined || sym.binding != SymbolBinding::Local || sym.flags.exported {
            ty |= N_EXT;
        }
        layouts.push(SymbolLayout {
            name_offset,
            section_ordinal: if ty & crate::consts::N_TYPE == N_SECT {
                section_ordinal(sections, sym.section)?
            } else {
                0
            },
            ty,
            desc: symbol_desc(module, sym, dylibs)?,
            value: if let Some(section) = sym.section {
                translate_section_value(module, sections, section, sym.value)?
            } else {
                sym.value
            },
        });
        let slot = symbol_indices
            .get_mut(usize_from_u32(id.raw()))
            .ok_or(Error::Malformed("symbol arena is not dense"))?;
        *slot = u32_from_usize(table_index);
    }
    if strings.len() == 1 {
        strings.push(0);
    }
    Ok((layouts, strings, symbol_indices))
}

fn translate_section_value(
    module: &ObjectModule,
    layouts: &[SectionLayout],
    section_id: SectionId,
    value: u64,
) -> Result<u64> {
    let source = module.section(section_id);
    let offset = value
        .checked_sub(source.address)
        .ok_or(Error::ValueOutOfRange("symbol before section"))?;
    if offset > source.vm_size() {
        return Err(Error::ValueOutOfRange("symbol outside section"));
    }
    let destination = layouts
        .iter()
        .find(|layout| layout.id == section_id)
        .ok_or(Error::Malformed("symbol references missing section"))?;
    destination
        .addr
        .checked_add(offset)
        .ok_or(Error::ValueOutOfRange("symbol address"))
}

fn command_sizes(
    width: Width,
    section_count: u32,
    has_data_segment: bool,
    dylibs: &[String],
) -> (u32, u32) {
    let segment_count = if has_data_segment { 4_u32 } else { 3_u32 };
    let mut ncmds = segment_count;
    let mut sizeofcmds = segment_count
        .saturating_mul(width.segment_command_size())
        .saturating_add(section_count.saturating_mul(width.section_size()));

    ncmds = ncmds.saturating_add(7);
    sizeofcmds = sizeofcmds
        .saturating_add(DYLINKER_COMMAND_SIZE)
        .saturating_add(BUILD_VERSION_COMMAND_SIZE)
        .saturating_add(MAIN_COMMAND_SIZE)
        .saturating_add(DYLD_INFO_COMMAND_SIZE)
        .saturating_add(SYMTAB_COMMAND_SIZE)
        .saturating_add(DYSYMTAB_COMMAND_SIZE)
        .saturating_add(CODE_SIGNATURE_COMMAND_SIZE);

    for dylib in dylibs {
        ncmds = ncmds.saturating_add(1);
        sizeofcmds =
            sizeofcmds.saturating_add(padded_command_len(DYLIB_COMMAND_HEADER_SIZE, dylib));
    }
    (ncmds, sizeofcmds)
}

fn section_align(section: &Section) -> u64 {
    if section.align <= 1 {
        DEFAULT_ALIGN
    } else {
        section.align
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "layout construction must keep related offsets consistent"
)]
fn build_layout(module: &ObjectModule) -> Result<Layout> {
    let (width, cputype, cpusubtype, page_size, pagezero_size, text_vmaddr) = arch_info(module)?;
    let dylibs = dylibs(module)?;
    let section_count = u32_from_usize(module.section_count());
    let has_data_segment = module
        .sections()
        .any(|(_, section)| segment_for(section) == SegmentKind::Data);
    let (ncmds, sizeofcmds) = command_sizes(width, section_count, has_data_segment, &dylibs);
    let mut cursor = u64::from(width.header_size()) + u64::from(sizeofcmds);
    if cursor > page_size {
        return Err(Error::Unsupported("Mach-O load commands exceed first page"));
    }

    let mut sections = Vec::new();
    let mut text_end = cursor;
    for (id, section) in module.sections() {
        if segment_for(section) == SegmentKind::Text {
            cursor = checked_align_up(cursor, section_align(section), "text section alignment")?;
            let file_size = section.file_size();
            let vm_size = section.vm_size();
            sections.push(SectionLayout {
                id,
                segment: SegmentKind::Text,
                addr: text_vmaddr
                    .checked_add(cursor)
                    .ok_or(Error::ValueOutOfRange("text VM address"))?,
                offset: cursor,
                vm_size,
                reloc_offset: 0,
                reloc_count: 0,
            });
            cursor = cursor
                .checked_add(file_size)
                .ok_or(Error::ValueOutOfRange("text file size"))?;
            text_end = cursor;
        }
    }
    let text_filesize = checked_align_up(text_end, page_size, "text file size")?;
    let mut data_file_cursor = text_filesize;
    let mut data_vm_cursor = 0_u64;
    let data_vmaddr = text_vmaddr
        .checked_add(text_filesize)
        .ok_or(Error::ValueOutOfRange("data VM address"))?;
    // File-backed sections must precede S_ZEROFILL sections in one Mach-O segment: the segment's
    // file mapping is a prefix of its VM mapping. Keep their file and VM displacements congruent,
    // then append BSS using the VM-only cursor below.
    for (id, section) in module.sections() {
        if segment_for(section) == SegmentKind::Data && section.kind != SectionKind::Bss {
            data_file_cursor = checked_align_up(
                data_file_cursor,
                section_align(section),
                "data section alignment",
            )?;
            let file_size = section.file_size();
            let vm_size = section.vm_size();
            let relative = data_file_cursor
                .checked_sub(text_filesize)
                .ok_or(Error::Malformed("data file offset before segment"))?;
            sections.push(SectionLayout {
                id,
                segment: SegmentKind::Data,
                addr: data_vmaddr
                    .checked_add(relative)
                    .ok_or(Error::ValueOutOfRange("data VM address"))?,
                offset: data_file_cursor,
                vm_size,
                reloc_offset: 0,
                reloc_count: 0,
            });
            let occupied = file_size.max(vm_size);
            data_file_cursor = data_file_cursor
                .checked_add(occupied)
                .ok_or(Error::ValueOutOfRange("data file size"))?;
            data_vm_cursor = relative
                .checked_add(occupied)
                .ok_or(Error::ValueOutOfRange("data VM size"))?;
        }
    }
    for (id, section) in module.sections() {
        if section.kind == SectionKind::Bss {
            data_vm_cursor = checked_align_up(
                data_vm_cursor,
                section_align(section),
                "BSS section alignment",
            )?;
            let vm_size = section.vm_size();
            sections.push(SectionLayout {
                id,
                segment: SegmentKind::Data,
                addr: data_vmaddr
                    .checked_add(data_vm_cursor)
                    .ok_or(Error::ValueOutOfRange("BSS VM address"))?,
                offset: 0,
                vm_size,
                reloc_offset: 0,
                reloc_count: 0,
            });
            data_vm_cursor = data_vm_cursor
                .checked_add(vm_size)
                .ok_or(Error::ValueOutOfRange("BSS VM size"))?;
        }
    }
    validate_section_address_projection(module, &sections)?;
    let data_filesize = data_file_cursor
        .checked_sub(text_filesize)
        .ok_or(Error::Malformed("data file offset before segment"))?;
    let data_vmsize = checked_align_up(data_vm_cursor, page_size, "data VM size")?;
    let linkedit_fileoff = checked_align_up(data_file_cursor, page_size, "link-edit offset")?;
    let linkedit_vmaddr = data_vmaddr
        .checked_add(data_vmsize)
        .ok_or(Error::ValueOutOfRange("link-edit VM address"))?;

    let (symbols, string_table, symbol_indices) = symbol_layouts(module, &sections, &dylibs)?;
    let _ = &symbol_indices;
    let symoff = u32_value(linkedit_fileoff, "symbol table offset")?;
    let nsyms = u32_from_usize(symbols.len());
    let sym_bytes = u64::from(nsyms) * u64::from(width.nlist_size());
    let stroff64 = linkedit_fileoff
        .checked_add(sym_bytes)
        .ok_or(Error::ValueOutOfRange("string table offset"))?;
    let stroff = u32_value(stroff64, "string table offset")?;
    let strsize = u32_from_usize(string_table.len());
    let relocation_start64 = stroff64
        .checked_add(u64::from(strsize))
        .ok_or(Error::ValueOutOfRange("relocation table offset"))?;
    let relocation_start = u32_value(relocation_start64, "relocation table offset")?;
    let mut reloc_cursor = relocation_start;
    for layout in &mut sections {
        let mut count = 0_u32;
        for (_, reloc) in module.relocations() {
            if reloc.section.raw() == layout.id.raw() {
                count = count.saturating_add(1);
            }
        }
        layout.reloc_count = count;
        layout.reloc_offset = if count == 0 { 0 } else { reloc_cursor };
        reloc_cursor = reloc_cursor.saturating_add(count.saturating_mul(RELOCATION_INFO_SIZE));
    }
    let sig_offset64 = checked_align_up(u64::from(reloc_cursor), 16, "signature offset")?;
    let signature_offset = u32_value(sig_offset64, "signature offset")?;
    let sig_size = codesign::signature_size(SIGNING_IDENTIFIER, sig_offset64);
    let linkedit_filesize = sig_offset64
        .checked_sub(linkedit_fileoff)
        .and_then(|size| size.checked_add(u64::from(sig_size)))
        .ok_or(Error::ValueOutOfRange("link-edit file size"))?;
    let linkedit_vmsize = checked_align_up(linkedit_filesize, page_size, "link-edit VM size")?;

    let mut segments = Vec::new();
    segments.push(SegmentLayout {
        kind: SegmentKind::PageZero,
        vmaddr: 0,
        vmsize: pagezero_size,
        fileoff: 0,
        filesize: 0,
        maxprot: 0,
        initprot: 0,
        nsects: 0,
    });
    segments.push(SegmentLayout {
        kind: SegmentKind::Text,
        vmaddr: text_vmaddr,
        vmsize: text_filesize,
        fileoff: 0,
        filesize: text_filesize,
        maxprot: VM_PROT_READ | VM_PROT_EXECUTE,
        initprot: VM_PROT_READ | VM_PROT_EXECUTE,
        nsects: u32_from_usize(
            sections
                .iter()
                .filter(|layout| layout.segment == SegmentKind::Text)
                .count(),
        ),
    });
    if data_filesize != 0 || data_vmsize != 0 {
        segments.push(SegmentLayout {
            kind: SegmentKind::Data,
            vmaddr: data_vmaddr,
            vmsize: data_vmsize.max(page_size),
            fileoff: text_filesize,
            filesize: data_filesize,
            maxprot: VM_PROT_READ | VM_PROT_WRITE,
            initprot: VM_PROT_READ | VM_PROT_WRITE,
            nsects: u32_from_usize(
                sections
                    .iter()
                    .filter(|layout| layout.segment == SegmentKind::Data)
                    .count(),
            ),
        });
    }
    segments.push(SegmentLayout {
        kind: SegmentKind::LinkEdit,
        vmaddr: linkedit_vmaddr,
        vmsize: linkedit_vmsize,
        fileoff: linkedit_fileoff,
        filesize: linkedit_filesize,
        maxprot: VM_PROT_READ,
        initprot: VM_PROT_READ,
        nsects: 0,
    });

    Ok(Layout {
        width,
        cputype,
        cpusubtype,
        text_vmaddr,
        sizeofcmds,
        ncmds,
        sections,
        segments,
        dylibs,
        symbols,
        symbol_indices,
        string_table,
        linkedit: LinkEditLayout {
            symoff,
            nsyms,
            stroff,
            strsize,
            relocation_start,
            signature_offset,
            signature_size: sig_size,
        },
    })
}

fn validate_section_address_projection(
    module: &ObjectModule,
    layouts: &[SectionLayout],
) -> Result<()> {
    for layout in layouts {
        let source = module.section(layout.id);
        if source.address != 0 && source.address != layout.addr {
            return Err(Error::Unsupported("noncanonical Mach-O section address"));
        }
    }
    Ok(())
}

/// Serializes `module` to a canonical 32- or 64-bit little-endian Mach-O executable or
/// relocatable object (`MH_OBJECT`).
///
/// Executable images emit `__PAGEZERO`, `__TEXT`, optional `__DATA` (including optional
/// `__thread_data` / `__thread_bss` TLS sections), and `__LINKEDIT` segments along with dyld load
/// commands and an embedded pure-Rust SHA-256 ad-hoc `LC_CODE_SIGNATURE`. Relocatable objects
/// emit a single unnamed `LC_SEGMENT(_64)` containing all sections, per-section Mach-O relocation
/// tables, and `LC_SYMTAB`. Pair with [`crate::read()`] or [`crate::MachO`] for round-trips.
///
/// # Errors
///
/// Returns an error if the target is unsupported, the module kind is neither executable nor
/// relocatable, fields overflow their Mach-O widths, or ad-hoc signing fails.
pub fn write(module: &ObjectModule) -> Result<Vec<u8>> {
    if !matches!(
        module.kind(),
        ObjectKind::Executable | ObjectKind::Relocatable
    ) {
        return Err(Error::Unsupported(
            "Mach-O writer supports executable and relocatable images only",
        ));
    }
    if module.target().endian != Endianness::Little {
        return Err(Error::Unsupported(
            "Mach-O writer supports little-endian targets",
        ));
    }
    reject_unrepresentable_metadata(module)?;
    reject_initialized_bss(module)?;
    reject_initialized_section_size_mismatch(module)?;
    if module.kind() == ObjectKind::Relocatable {
        return write_relocatable(module);
    }
    reject_unlinked_relocations(module)?;
    let layout = build_layout(module)?;
    validate_segment_projection(module, &layout)?;
    validate_tls_template_projection(module, &layout.sections)?;
    let mut image = build_image(module, &layout)?;
    append_signature(&mut image, &layout)?;
    Ok(image)
}

fn compute_tls_template(module: &ObjectModule, sections: &[SectionLayout]) -> Option<TlsTemplate> {
    let mut min_addr: Option<u64> = None;
    let mut max_file_end = 0_u64;
    let mut max_mem_end = 0_u64;
    let mut max_align = 1_u64;
    for sl in sections {
        let sec = module.section(sl.id);
        if !sec.flags.tls {
            continue;
        }
        let start = sl.addr;
        min_addr = Some(min_addr.map_or(start, |cur| cur.min(start)));
        if sec.kind != SectionKind::Bss {
            max_file_end = max_file_end.max(start.saturating_add(sec.file_size()));
        }
        max_mem_end = max_mem_end.max(start.saturating_add(sl.vm_size));
        max_align = max_align.max(section_align(sec));
    }
    let address = min_addr?;
    Some(TlsTemplate {
        address,
        file_size: max_file_end.saturating_sub(address),
        memory_size: max_mem_end.saturating_sub(address),
        align: max_align,
    })
}

fn validate_tls_template_projection(
    module: &ObjectModule,
    sections: &[SectionLayout],
) -> Result<()> {
    let expected = compute_tls_template(module, sections);
    match (module.tls_template(), expected) {
        (None, _) => Ok(()),
        (Some(actual), Some(exp)) if actual == exp => Ok(()),
        _ => Err(Error::Unsupported("Mach-O TLS metadata")),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "builds a canonical relocatable MH_OBJECT with single unnamed segment, section relocations, and LC_SYMTAB"
)]
fn write_relocatable(module: &ObjectModule) -> Result<Vec<u8>> {
    if module.entry().is_some() {
        return Err(Error::Unsupported(
            "Mach-O relocatable object cannot define an entry point",
        ));
    }
    if !module.segments().is_empty()
        || !module.imports().is_empty()
        || !module.exports().is_empty()
        || module.tls_template().is_some()
    {
        return Err(Error::Unsupported(
            "Mach-O relocatable object does not model segments, imports, exports, or TLS templates",
        ));
    }
    let (width, cputype, cpusubtype, _, _, _) = arch_info(module)?;
    let section_count = u32_from_usize(module.section_count());
    let seg_cmd_size = width
        .segment_command_size()
        .saturating_add(section_count.saturating_mul(width.section_size()));
    let ncmds = 2_u32;
    let sizeofcmds = seg_cmd_size.saturating_add(SYMTAB_COMMAND_SIZE);
    let header_and_cmds = u64::from(width.header_size()).saturating_add(u64::from(sizeofcmds));

    let mut sections = Vec::with_capacity(module.section_count());
    let mut vm_cursor = 0_u64;
    let mut file_cursor = header_and_cmds;
    for (id, section) in module.sections() {
        let align = section_align(section);
        vm_cursor = checked_align_up(vm_cursor, align, "Mach-O object VM alignment")?;
        let vm_size = section.vm_size();
        let file_offset = if section.kind == SectionKind::Bss {
            0
        } else {
            file_cursor = checked_align_up(file_cursor, align, "Mach-O object file alignment")?;
            let off = file_cursor;
            file_cursor = file_cursor
                .checked_add(section.file_size())
                .ok_or(Error::ValueOutOfRange("Mach-O object file size"))?;
            off
        };
        sections.push(SectionLayout {
            id,
            segment: segment_for(section),
            addr: vm_cursor,
            offset: file_offset,
            vm_size,
            reloc_offset: 0,
            reloc_count: 0,
        });
        vm_cursor = vm_cursor
            .checked_add(vm_size)
            .ok_or(Error::ValueOutOfRange("Mach-O object VM size"))?;
    }
    validate_section_address_projection(module, &sections)?;
    let seg_filesize = file_cursor
        .checked_sub(header_and_cmds)
        .ok_or(Error::Malformed("Mach-O object file size underflow"))?;

    // Assign per-section relocation ranges right after section data.
    let reloc_start64 = checked_align_up(file_cursor, 4, "Mach-O object relocation offset")?;
    let mut reloc_cursor = u32_value(reloc_start64, "Mach-O object relocation offset")?;
    for sl in &mut sections {
        let mut count = 0_u32;
        for (rid, reloc) in module.relocations() {
            if reloc.section.raw() == sl.id.raw() {
                validate_relocation(module, rid, reloc)?;
                count = count.saturating_add(1);
            }
        }
        sl.reloc_count = count;
        sl.reloc_offset = if count == 0 { 0 } else { reloc_cursor };
        reloc_cursor = reloc_cursor.saturating_add(count.saturating_mul(RELOCATION_INFO_SIZE));
    }

    // Build symbol & string tables preserving module symbol order so relocation symbol indices
    // round-trip identically.
    let mut strings = vec![0_u8];
    let mut symbols = Vec::with_capacity(module.symbol_count());
    let mut symbol_indices = vec![0_u32; module.symbol_count()];
    for (table_index, (id, sym)) in module.symbols().enumerate() {
        let name = module.resolve(sym.name)?;
        let name_offset = symbol_string_offset(&mut strings, name);
        let is_undef = sym.flags.undefined || sym.flags.common;
        if is_undef && sym.section.is_some() {
            return Err(Error::Malformed("undefined or common symbol has a section"));
        }
        let mut ty = if is_undef {
            N_UNDF
        } else if sym.section.is_some() {
            N_SECT
        } else {
            N_ABS
        };
        if is_undef || sym.binding != SymbolBinding::Local {
            ty |= N_EXT;
        }
        let desc = if sym.binding == SymbolBinding::Weak {
            if sym.flags.undefined {
                N_WEAK_REF
            } else {
                N_WEAK_DEF
            }
        } else {
            0
        };
        let value = if let Some(section) = sym.section {
            translate_section_value(module, &sections, section, sym.value)?
        } else {
            sym.value
        };
        if sym.flags.common && value == 0 {
            return Err(Error::Malformed("Mach-O common symbol has zero size"));
        }
        symbols.push(SymbolLayout {
            name_offset,
            section_ordinal: if ty & crate::consts::N_TYPE == N_SECT {
                section_ordinal(&sections, sym.section)?
            } else {
                0
            },
            ty,
            desc,
            value,
        });
        let slot = symbol_indices
            .get_mut(usize_from_u32(id.raw()))
            .ok_or(Error::Malformed("symbol arena is not dense"))?;
        *slot = u32_from_usize(table_index);
    }
    if strings.len() == 1 {
        strings.push(0);
    }

    let symoff64 = checked_align_up(u64::from(reloc_cursor), 8, "Mach-O object symtab offset")?;
    let symoff = u32_value(symoff64, "Mach-O object symtab offset")?;
    let nsyms = u32_from_usize(symbols.len());
    let sym_bytes = u64::from(nsyms).saturating_mul(u64::from(width.nlist_size()));
    let stroff64 = symoff64
        .checked_add(sym_bytes)
        .ok_or(Error::ValueOutOfRange("Mach-O object strtab offset"))?;
    let stroff = u32_value(stroff64, "Mach-O object strtab offset")?;
    let strsize = u32_from_usize(strings.len());
    let total_size = stroff64
        .checked_add(u64::from(strsize))
        .ok_or(Error::ValueOutOfRange("Mach-O object size"))?;
    if total_size > MAX_MATERIALIZED_MACHO_BYTES {
        return Err(Error::ValueOutOfRange("Mach-O object size"));
    }

    let layout = Layout {
        width,
        cputype,
        cpusubtype,
        text_vmaddr: 0,
        sizeofcmds,
        ncmds,
        sections,
        segments: Vec::new(),
        dylibs: Vec::new(),
        symbols,
        symbol_indices,
        string_table: strings,
        linkedit: LinkEditLayout {
            symoff,
            nsyms,
            stroff,
            strsize,
            relocation_start: u32_value(reloc_start64, "Mach-O object relocation offset")?,
            signature_offset: u32_value(total_size, "Mach-O object size")?,
            signature_size: 0,
        },
    };

    let mut w = ByteWriter::new(Endianness::Little);
    w.try_reserve_exact(usize_from_u64(total_size))?;
    // MH_OBJECT header
    w.write_u32(if width.is_64() { MH_MAGIC_64 } else { MH_MAGIC });
    w.write_u32(cputype);
    w.write_u32(cpusubtype);
    w.write_u32(MH_OBJECT);
    w.write_u32(ncmds);
    w.write_u32(sizeofcmds);
    w.write_u32(0); // flags = 0
    if width.is_64() {
        w.write_u32(0);
    }
    // Single unnamed LC_SEGMENT / LC_SEGMENT_64 holding all sections.
    w.write_u32(if width.is_64() {
        LC_SEGMENT_64
    } else {
        LC_SEGMENT
    });
    w.write_u32(seg_cmd_size);
    w.write_bytes(&[0_u8; 16]);
    write_addr(&mut w, width, 0)?;
    write_addr(&mut w, width, vm_cursor)?;
    write_addr(&mut w, width, header_and_cmds)?;
    write_addr(&mut w, width, seg_filesize)?;
    let rwx = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
    w.write_u32(rwx);
    w.write_u32(rwx);
    w.write_u32(section_count);
    w.write_u32(0);
    for sl in &layout.sections {
        write_section(&mut w, module, &layout, sl)?;
    }
    write_symtab(&mut w, &layout);

    write_section_data(&mut w, module, &layout)?;
    pad_to(&mut w, reloc_start64)?;
    write_relocations(&mut w, module, &layout)?;
    pad_to(&mut w, symoff64)?;
    write_symbols(&mut w, &layout)?;
    w.write_bytes(&layout.string_table);
    w.finish()
}

fn reject_unrepresentable_metadata(module: &ObjectModule) -> Result<()> {
    if module.symbols().any(|(_, symbol)| {
        matches!(
            symbol.kind,
            SymbolKind::IndirectFunction | SymbolKind::Common | SymbolKind::File
        ) || symbol.binding == SymbolBinding::Unique
    }) {
        return Err(Error::Unsupported("Mach-O ELF-specific symbol semantics"));
    }
    if !module.debug().is_empty() {
        return Err(Error::Unsupported("Mach-O structured debug metadata"));
    }
    for (_, section) in module.sections() {
        let name = module.resolve(section.name)?;
        reject_nul(name, "Mach-O section name contains NUL")?;
        if name.len() > 16 {
            return Err(Error::ValueOutOfRange("Mach-O section name"));
        }
        let flags_valid = match section.kind {
            SectionKind::Text => section.flags == SectionFlags::code(),
            SectionKind::Data | SectionKind::Bss => {
                section.flags == SectionFlags::data()
                    || section.flags == SectionFlags::data().with_tls()
            }
            SectionKind::ReadOnlyData | SectionKind::Debug | SectionKind::Other => {
                section.flags == SectionFlags::read_only()
            }
        };
        if !flags_valid {
            return Err(Error::Unsupported("Mach-O section permissions"));
        }
        let kind_is_recoverable = match section.kind {
            SectionKind::Text | SectionKind::Data | SectionKind::Bss => true,
            SectionKind::ReadOnlyData => matches!(name, "__const" | "__cstring"),
            SectionKind::Debug => name.starts_with("__debug"),
            SectionKind::Other => {
                name != "__text"
                    && !matches!(name, "__const" | "__cstring")
                    && !name.starts_with("__debug")
            }
        };
        if !kind_is_recoverable {
            return Err(Error::Unsupported("Mach-O section kind/name combination"));
        }
    }

    validate_linkage_projection(module)
}

fn increment_count(counts: &mut BTreeMap<Symbol, usize>, name: Symbol) -> Result<()> {
    let count = counts.entry(name).or_insert(0);
    *count = count
        .checked_add(1)
        .ok_or(Error::ValueOutOfRange("Mach-O linkage count"))?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "validates symbol linkage, import, and export consistency across executable and relocatable Mach-O images"
)]
fn validate_linkage_projection(module: &ObjectModule) -> Result<()> {
    let is_relocatable = module.kind() == ObjectKind::Relocatable;
    let mut imported_symbols = BTreeMap::new();
    let mut exported_symbols = BTreeMap::new();
    for (_, symbol) in module.symbols() {
        if symbol.flags.elf_type.is_some() || symbol.flags.elf_other != 0 {
            return Err(Error::Unsupported("ELF-specific symbol metadata"));
        }
        reject_nul(
            module.resolve(symbol.name)?,
            "Mach-O symbol name contains NUL",
        )?;
        if symbol.flags.visibility != SymbolVisibility::Default {
            return Err(Error::Unsupported("Mach-O symbol visibility"));
        }
        let in_tls_section = symbol
            .section
            .is_some_and(|sid| module.section(sid).flags.tls);
        let valid_kind = if in_tls_section {
            symbol.kind == SymbolKind::Tls
        } else {
            symbol.kind == SymbolKind::None
        };
        if !valid_kind {
            return Err(Error::Unsupported("Mach-O symbol kind"));
        }
        if symbol.size != 0 {
            return Err(Error::Unsupported("Mach-O symbol size"));
        }
        if symbol.flags.common && !is_relocatable {
            return Err(Error::Unsupported(
                "Mach-O executable writer does not support common symbols",
            ));
        }
        if is_relocatable {
            if symbol.flags.imported || symbol.flags.exported {
                return Err(Error::Unsupported("Mach-O relocatable linkage flags"));
            }
            continue;
        }
        if symbol.flags.imported && !symbol.flags.undefined {
            return Err(Error::Malformed("imported Mach-O symbol is not undefined"));
        }
        let defined = !symbol.flags.undefined && !symbol.flags.imported;
        let should_export = defined && symbol.binding != SymbolBinding::Local;
        if symbol.flags.exported != should_export {
            return Err(Error::Unsupported("Mach-O symbol export projection"));
        }
        if symbol.flags.imported {
            increment_count(&mut imported_symbols, symbol.name)?;
        }
        if symbol.flags.exported {
            let previous = exported_symbols.insert(symbol.name, symbol.value);
            if previous.is_some() {
                return Err(Error::Malformed("duplicate exported Mach-O symbol name"));
            }
        }
    }
    if is_relocatable {
        return Ok(());
    }

    let mut imports = BTreeMap::new();
    for import in module.imports() {
        let library = module.resolve(import.library)?;
        reject_nul(library, "Mach-O import library contains NUL")?;
        reject_nul(
            module.resolve(import.name)?,
            "Mach-O import name contains NUL",
        )?;
        if import.hint.is_some() {
            return Err(Error::Unsupported("Mach-O import hint"));
        }
        match import.ordinal {
            Some(ordinal)
                if ordinal == u16::from(DYNAMIC_LOOKUP_ORDINAL)
                    && library != DYNAMIC_LOOKUP_LIBRARY_NAME =>
            {
                return Err(Error::Unsupported(
                    "Mach-O dynamic-lookup library projection",
                ));
            }
            Some(ordinal)
                if ordinal == u16::from(EXECUTABLE_ORDINAL)
                    && library != EXECUTABLE_LIBRARY_NAME =>
            {
                return Err(Error::Unsupported("Mach-O executable library projection"));
            }
            Some(value)
                if value == u16::from(DYNAMIC_LOOKUP_ORDINAL)
                    || value == u16::from(EXECUTABLE_ORDINAL) => {}
            Some(_) => return Err(Error::Unsupported("Mach-O import ordinal")),
            None => {}
        }
        increment_count(&mut imports, import.name)?;
    }
    if imports != imported_symbols || imports.values().any(|count| *count != 1) {
        return Err(Error::Malformed(
            "Mach-O import/symbol projection disagrees",
        ));
    }

    let mut exports = BTreeMap::new();
    for export in module.exports() {
        reject_nul(
            module.resolve(export.name)?,
            "Mach-O export name contains NUL",
        )?;
        if export.ordinal.is_some() || exports.insert(export.name, export.address).is_some() {
            return Err(Error::Unsupported("Mach-O export projection"));
        }
    }
    if exports != exported_symbols {
        return Err(Error::Malformed(
            "Mach-O export/symbol projection disagrees",
        ));
    }
    Ok(())
}

fn reject_nul(text: &str, what: &'static str) -> Result<()> {
    if text.as_bytes().contains(&0) {
        Err(Error::Malformed(what))
    } else {
        Ok(())
    }
}

fn segment_flags_from_protection(protection: u32) -> SectionFlags {
    SectionFlags {
        read: protection & VM_PROT_READ != 0,
        write: protection & VM_PROT_WRITE != 0,
        execute: protection & VM_PROT_EXECUTE != 0,
        tls: false,
    }
}

fn validate_segment_projection(module: &ObjectModule, layout: &Layout) -> Result<()> {
    if module.segments().is_empty() {
        return Ok(());
    }
    if module.segments().len() != layout.segments.len() {
        return Err(Error::Unsupported("Mach-O segment projection count"));
    }
    for (actual, expected) in module.segments().iter().zip(&layout.segments) {
        let name = module.resolve(actual.name)?;
        reject_nul(name, "Mach-O segment name contains NUL")?;
        let expected_sections = layout
            .sections
            .iter()
            .filter(|section| section.segment == expected.kind)
            .map(|section| section.id)
            .collect::<Vec<_>>();
        if name != segment_name(expected.kind)
            || actual.address != expected.vmaddr
            || actual.vm_size != expected.vmsize
            || actual.flags != segment_flags_from_protection(expected.initprot)
            || actual.sections != expected_sections
        {
            return Err(Error::Unsupported("Mach-O segment projection"));
        }
    }
    Ok(())
}

fn reject_initialized_bss(module: &ObjectModule) -> Result<()> {
    if module
        .sections()
        .any(|(_, section)| section.kind == SectionKind::Bss && !section.data.is_empty())
    {
        return Err(Error::Malformed("BSS section contains initialized data"));
    }
    Ok(())
}

fn reject_initialized_section_size_mismatch(module: &ObjectModule) -> Result<()> {
    if module.sections().any(|(_, section)| {
        section.kind != SectionKind::Bss && section.file_size() != section.vm_size()
    }) {
        return Err(Error::Malformed(
            "initialized section data does not match declared size",
        ));
    }
    Ok(())
}

fn reject_unlinked_relocations(module: &ObjectModule) -> Result<()> {
    if module.relocation_count() == 0 {
        Ok(())
    } else {
        Err(Error::Unsupported(
            "Mach-O executable writer requires linked relocation-free input",
        ))
    }
}

fn validate_relocation(
    module: &ObjectModule,
    id: stratum_oir::RelocationId,
    relocation: &Relocation,
) -> Result<()> {
    let section = module
        .sections()
        .find(|(section_id, _)| *section_id == relocation.section)
        .map(|(_, section)| section)
        .ok_or(Error::Malformed("relocation references missing section"))?;
    if !module
        .symbols()
        .any(|(symbol_id, _)| symbol_id == relocation.symbol)
    {
        return Err(Error::Malformed("relocation references missing symbol"));
    }
    let width = module
        .relocation_width(id)
        .ok_or(Error::Unsupported("Mach-O relocation field width"))?;
    let end = relocation
        .offset
        .checked_add(u64::from(width))
        .ok_or(Error::ValueOutOfRange("relocation field"))?;
    if section.kind == SectionKind::Bss || end > section.file_size() {
        return Err(Error::Malformed("relocation field exceeds section data"));
    }
    Ok(())
}

fn append_signature(image: &mut Vec<u8>, layout: &Layout) -> Result<()> {
    let signature_offset = usize_from_u32(layout.linkedit.signature_offset);
    if image.len() != signature_offset {
        return Err(Error::Malformed("Mach-O signature offset mismatch"));
    }
    let text_filesize = text_segment_filesize(layout)?;
    let signature_offset = u64::from(layout.linkedit.signature_offset);
    let signature = codesign::build(image, SIGNING_IDENTIFIER, signature_offset, text_filesize)?;
    image.extend_from_slice(&signature);
    Ok(())
}

fn text_segment_filesize(layout: &Layout) -> Result<u64> {
    layout
        .segments
        .iter()
        .find_map(|segment| (segment.kind == SegmentKind::Text).then_some(segment.filesize))
        .ok_or(Error::Malformed("missing text segment"))
}

fn build_image(module: &ObjectModule, layout: &Layout) -> Result<Vec<u8>> {
    let mut w = ByteWriter::new(Endianness::Little);
    w.try_reserve_exact(materialized_image_size(layout)?)?;
    write_header(&mut w, layout);
    for segment in &layout.segments {
        write_segment(&mut w, module, layout, segment)?;
    }
    write_load_dylinker(&mut w)?;
    for dylib in &layout.dylibs {
        write_load_dylib(&mut w, dylib)?;
    }
    write_build_version(&mut w);
    write_main(&mut w, module, layout)?;
    write_dyld_info(&mut w);
    write_symtab(&mut w, layout);
    write_dysymtab(&mut w, layout);
    write_code_signature(&mut w, layout);

    let header_end =
        usize_from_u64(u64::from(layout.width.header_size()) + u64::from(layout.sizeofcmds));
    if w.position() != header_end {
        return Err(Error::Malformed("Mach-O header size mismatch"));
    }

    write_section_data(&mut w, module, layout)?;
    pad_to(&mut w, u64::from(layout.linkedit.symoff))?;
    write_symbols(&mut w, layout)?;
    w.write_bytes(&layout.string_table);
    pad_to(&mut w, u64::from(layout.linkedit.relocation_start))?;
    write_relocations(&mut w, module, layout)?;
    pad_to(&mut w, u64::from(layout.linkedit.signature_offset))?;
    w.finish()
}

fn materialized_image_size(layout: &Layout) -> Result<usize> {
    let size = u64::from(layout.linkedit.signature_offset)
        .checked_add(u64::from(layout.linkedit.signature_size))
        .ok_or(Error::ValueOutOfRange("Mach-O image size"))?;
    if size > MAX_MATERIALIZED_MACHO_BYTES {
        return Err(Error::ValueOutOfRange("Mach-O image size"));
    }
    usize::try_from(size)
        .ok()
        .ok_or(Error::ValueOutOfRange("Mach-O image size"))
}

fn write_header(w: &mut ByteWriter, layout: &Layout) {
    w.write_u32(if layout.width.is_64() {
        MH_MAGIC_64
    } else {
        MH_MAGIC
    });
    w.write_u32(layout.cputype);
    w.write_u32(layout.cpusubtype);
    w.write_u32(MH_EXECUTE);
    w.write_u32(layout.ncmds);
    w.write_u32(layout.sizeofcmds);
    w.write_u32(MH_FLAGS);
    if layout.width.is_64() {
        w.write_u32(0);
    }
}

fn write_segment(
    w: &mut ByteWriter,
    module: &ObjectModule,
    layout: &Layout,
    segment: &SegmentLayout,
) -> Result<()> {
    let nsects = segment.nsects;
    let cmdsize = layout
        .width
        .segment_command_size()
        .saturating_add(nsects.saturating_mul(layout.width.section_size()));
    w.write_u32(if layout.width.is_64() {
        LC_SEGMENT_64
    } else {
        LC_SEGMENT
    });
    w.write_u32(cmdsize);
    w.write_bytes(&fixed16(segment_name(segment.kind))?);
    write_addr(w, layout.width, segment.vmaddr)?;
    write_addr(w, layout.width, segment.vmsize)?;
    write_addr(w, layout.width, segment.fileoff)?;
    write_addr(w, layout.width, segment.filesize)?;
    w.write_u32(segment.maxprot);
    w.write_u32(segment.initprot);
    w.write_u32(nsects);
    w.write_u32(0);
    for section_layout in layout
        .sections
        .iter()
        .filter(|item| item.segment == segment.kind)
    {
        write_section(w, module, layout, section_layout)?;
    }
    Ok(())
}

fn write_addr(w: &mut ByteWriter, width: Width, value: u64) -> Result<()> {
    match width {
        Width::W32 => w.write_u32(u32_value(value, "Mach-O 32-bit address")?),
        Width::W64 => w.write_u64(value),
    }
    Ok(())
}

fn write_section(
    w: &mut ByteWriter,
    module: &ObjectModule,
    layout: &Layout,
    section_layout: &SectionLayout,
) -> Result<()> {
    let section = module.section(section_layout.id);
    w.write_bytes(&fixed16(&section_name(section, module)?)?);
    w.write_bytes(&fixed16(segment_name(section_layout.segment))?);
    write_addr(w, layout.width, section_layout.addr)?;
    write_addr(w, layout.width, section_layout.vm_size)?;
    w.write_u32(u32_from_u64(section_layout.offset));
    w.write_u32(align_exp(section.align)?);
    w.write_u32(section_layout.reloc_offset);
    w.write_u32(section_layout.reloc_count);
    w.write_u32(section_flags(section));
    w.write_u32(0);
    w.write_u32(0);
    let _ = layout.width.is_64().then(|| w.write_u32(0));
    Ok(())
}

fn align_exp(align: u64) -> Result<u32> {
    if align <= 1 {
        return Ok(0);
    }
    if !align.is_power_of_two() {
        return Err(Error::Malformed("section alignment is not a power of two"));
    }
    Ok(align.trailing_zeros())
}

fn write_load_dylinker(w: &mut ByteWriter) -> Result<()> {
    w.write_u32(LC_LOAD_DYLINKER);
    w.write_u32(DYLINKER_COMMAND_SIZE);
    w.write_u32(12);
    let bytes = DYLD_PATH.as_bytes();
    w.write_bytes(bytes);
    w.write_u8(0);
    let written = 13 + bytes.len();
    let target = usize_from_u32(DYLINKER_COMMAND_SIZE);
    w.write_zeros(target.saturating_sub(written))?;
    Ok(())
}

fn write_load_dylib(w: &mut ByteWriter, path: &str) -> Result<()> {
    let cmdsize = padded_command_len(DYLIB_COMMAND_HEADER_SIZE, path);
    w.write_u32(LC_LOAD_DYLIB);
    w.write_u32(cmdsize);
    w.write_u32(DYLIB_COMMAND_HEADER_SIZE);
    w.write_u32(0);
    w.write_u32(MIN_MACOS_VERSION);
    w.write_u32(MIN_MACOS_VERSION);
    w.write_bytes(path.as_bytes());
    w.write_u8(0);
    let written = usize_from_u32(DYLIB_COMMAND_HEADER_SIZE)
        .saturating_add(path.len())
        .saturating_add(1);
    let target = usize_from_u32(cmdsize);
    w.write_zeros(target.saturating_sub(written))?;
    Ok(())
}

fn write_build_version(w: &mut ByteWriter) {
    w.write_u32(LC_BUILD_VERSION);
    w.write_u32(BUILD_VERSION_COMMAND_SIZE);
    w.write_u32(PLATFORM_MACOS);
    w.write_u32(MIN_MACOS_VERSION);
    w.write_u32(MIN_MACOS_VERSION);
    w.write_u32(0);
}

fn write_main(w: &mut ByteWriter, module: &ObjectModule, layout: &Layout) -> Result<()> {
    let entry = translated_entry(module, layout)?;
    let entryoff = entry
        .checked_sub(layout.text_vmaddr)
        .ok_or(Error::ValueOutOfRange("entry offset"))?;
    w.write_u32(LC_MAIN);
    w.write_u32(MAIN_COMMAND_SIZE);
    w.write_u64(entryoff);
    w.write_u64(0);
    Ok(())
}

fn translated_entry(module: &ObjectModule, layout: &Layout) -> Result<u64> {
    let Some(entry) = module.entry() else {
        if let Some(section) = layout.sections.iter().find(|section| {
            let source = module.section(section.id);
            source.kind == SectionKind::Text && source.vm_size() != 0
        }) {
            return Ok(section.addr);
        }
        if module
            .sections()
            .any(|(_, section)| section.kind == SectionKind::Text)
        {
            return Err(Error::ValueOutOfRange("entry outside text sections"));
        }
        return Ok(layout.text_vmaddr
            + u64::from(layout.width.header_size())
            + u64::from(layout.sizeofcmds));
    };
    if !module
        .sections()
        .any(|(_, section)| section.kind == SectionKind::Text)
    {
        return Err(Error::ValueOutOfRange("entry outside text sections"));
    }
    for destination in &layout.sections {
        let source = module.section(destination.id);
        if source.kind != SectionKind::Text {
            continue;
        }
        let Some(offset) = entry.checked_sub(source.address) else {
            continue;
        };
        if offset < source.vm_size() {
            return destination
                .addr
                .checked_add(offset)
                .ok_or(Error::ValueOutOfRange("entry address"));
        }
    }
    Err(Error::ValueOutOfRange("entry outside text sections"))
}

fn write_dyld_info(w: &mut ByteWriter) {
    w.write_u32(LC_DYLD_INFO_ONLY);
    w.write_u32(DYLD_INFO_COMMAND_SIZE);
    for _ in 0..10 {
        w.write_u32(0);
    }
}

fn write_symtab(w: &mut ByteWriter, layout: &Layout) {
    w.write_u32(LC_SYMTAB);
    w.write_u32(SYMTAB_COMMAND_SIZE);
    w.write_u32(layout.linkedit.symoff);
    w.write_u32(layout.linkedit.nsyms);
    w.write_u32(layout.linkedit.stroff);
    w.write_u32(layout.linkedit.strsize);
}

fn write_dysymtab(w: &mut ByteWriter, layout: &Layout) {
    let local_count = layout
        .symbols
        .iter()
        .filter(|sym| sym.ty & N_EXT == 0)
        .count();
    let ext_count = layout
        .symbols
        .iter()
        .filter(|sym| sym.ty & N_EXT != 0 && sym.ty & crate::consts::N_TYPE != N_UNDF)
        .count();
    let undef_count = layout
        .symbols
        .iter()
        .filter(|sym| sym.ty & crate::consts::N_TYPE == N_UNDF)
        .count();
    w.write_u32(LC_DYSYMTAB);
    w.write_u32(DYSYMTAB_COMMAND_SIZE);
    w.write_u32(0);
    w.write_u32(u32_from_usize(local_count));
    w.write_u32(u32_from_usize(local_count));
    w.write_u32(u32_from_usize(ext_count));
    w.write_u32(u32_from_usize(local_count.saturating_add(ext_count)));
    w.write_u32(u32_from_usize(undef_count));
    for _ in 0..12 {
        w.write_u32(0);
    }
}

fn write_code_signature(w: &mut ByteWriter, layout: &Layout) {
    w.write_u32(LC_CODE_SIGNATURE);
    w.write_u32(CODE_SIGNATURE_COMMAND_SIZE);
    w.write_u32(layout.linkedit.signature_offset);
    w.write_u32(layout.linkedit.signature_size);
}

fn write_section_data(w: &mut ByteWriter, module: &ObjectModule, layout: &Layout) -> Result<()> {
    for section_layout in &layout.sections {
        let section = module.section(section_layout.id);
        if section.kind != SectionKind::Bss {
            pad_to(w, section_layout.offset)?;
            let data = section.data.as_slice();
            let materialized =
                materialize_implicit_addends(module, section_layout.id, section_layout.addr, data)?;
            w.write_bytes(&materialized);
        }
    }
    Ok(())
}

fn materialize_implicit_addends(
    module: &ObjectModule,
    section: SectionId,
    section_address: u64,
    source: &[u8],
) -> Result<Vec<u8>> {
    let mut data = source.to_vec();
    for (id, reloc) in module.relocations() {
        if reloc.section != section {
            continue;
        }
        let plain_field = match module.target().arch {
            Architecture::Arm | Architecture::Aarch64 => {
                matches!(reloc.kind, RelocKind::Absolute32 | RelocKind::Absolute64)
            }
            _ => !matches!(reloc.kind, RelocKind::Other(_)),
        };
        if !plain_field {
            if reloc.addend != 0 {
                return Err(Error::Unsupported("Mach-O implicit relocation addend"));
            }
            continue;
        }
        let width = module
            .relocation_width(id)
            .ok_or(Error::Unsupported("Mach-O relocation field width"))?;
        let width = usize::from(width);
        let start = usize::try_from(reloc.offset)
            .ok()
            .ok_or(Error::ValueOutOfRange("Mach-O relocation offset"))?;
        let end = start
            .checked_add(width)
            .ok_or(Error::ValueOutOfRange("Mach-O relocation field"))?;
        let field = data
            .get_mut(start..end)
            .ok_or(Error::Malformed("Mach-O relocation field outside section"))?;
        let materialized = module.relocation_explicit_addend(id) == Some(false);
        if materialized {
            continue;
        }
        let raw_addend = raw_implicit_addend(
            module.target().arch,
            reloc.kind,
            width,
            section_address,
            reloc.offset,
            reloc.addend,
        )?;
        if width < 8 {
            let bits = u32::try_from(width * 8)
                .ok()
                .ok_or(Error::ValueOutOfRange("Mach-O relocation addend"))?;
            let limit = 1_i64 << (bits - 1);
            if raw_addend < -limit || raw_addend >= limit {
                return Err(Error::ValueOutOfRange("Mach-O relocation addend"));
            }
        }
        let encoded = raw_addend.to_le_bytes();
        let encoded = encoded
            .get(..width)
            .ok_or(Error::Unsupported("Mach-O relocation field width"))?;
        field.copy_from_slice(encoded);
    }
    Ok(data)
}

const fn normalized_implicit_addend(arch: Architecture, kind: RelocKind) -> bool {
    match arch {
        Architecture::X86 => matches!(kind, RelocKind::Relative32 | RelocKind::Relative64),
        Architecture::X86_64 => matches!(
            kind,
            RelocKind::Relative32 | RelocKind::PltRelative | RelocKind::GotRelative
        ),
        _ => false,
    }
}

fn raw_implicit_addend(
    arch: Architecture,
    kind: RelocKind,
    width: usize,
    section_address: u64,
    offset: u64,
    neutral: i64,
) -> Result<i64> {
    match arch {
        Architecture::X86 if normalized_implicit_addend(arch, kind) => {
            let place = section_address
                .checked_add(offset)
                .and_then(|value| i64::try_from(value).ok())
                .ok_or(Error::ValueOutOfRange("Mach-O relocation place"))?;
            neutral
                .checked_sub(place)
                .ok_or(Error::ValueOutOfRange("Mach-O relocation addend"))
        }
        Architecture::X86_64 if normalized_implicit_addend(arch, kind) => neutral
            .checked_add(
                i64::try_from(width)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("Mach-O relocation field width"))?,
            )
            .ok_or(Error::ValueOutOfRange("Mach-O relocation addend")),
        _ => Ok(neutral),
    }
}

fn pad_to(w: &mut ByteWriter, offset: u64) -> Result<()> {
    let target = usize_from_u64(offset);
    if w.position() > target {
        return Err(Error::Malformed("file layout overlap"));
    }
    w.write_zeros(target - w.position())?;
    Ok(())
}

fn write_symbols(w: &mut ByteWriter, layout: &Layout) -> Result<()> {
    for sym in &layout.symbols {
        w.write_u32(sym.name_offset);
        w.write_u8(sym.ty);
        w.write_u8(sym.section_ordinal);
        w.write_u16(sym.desc);
        write_addr(w, layout.width, sym.value)?;
    }
    Ok(())
}

fn write_relocations(w: &mut ByteWriter, module: &ObjectModule, layout: &Layout) -> Result<()> {
    for section_layout in &layout.sections {
        for (id, reloc) in module.relocations() {
            if reloc.section.raw() == section_layout.id.raw() {
                validate_relocation(module, id, reloc)?;
                let address = u32_value(reloc.offset, "relocation offset")?;
                w.write_u32(address);
                let symbol_num = *layout
                    .symbol_indices
                    .get(usize_from_u32(reloc.symbol.raw()))
                    .ok_or(Error::Malformed("relocation references missing symbol"))?;
                if symbol_num > 0x00FF_FFFF {
                    return Err(Error::ValueOutOfRange("relocation symbol"));
                }
                let width = module
                    .relocation_width(id)
                    .ok_or(Error::Unsupported("Mach-O relocation field width"))?;
                let (pcrel, len, rtype) = reloc_encoding(
                    reloc.kind,
                    layout.cputype,
                    width,
                    module.relocation_pc_relative(id),
                )?;
                let word =
                    symbol_num | (u32::from(pcrel) << 24) | (len << 25) | (1 << 27) | (rtype << 28);
                w.write_u32(word);
            }
        }
    }
    Ok(())
}

fn reloc_encoding(
    kind: RelocKind,
    cputype: u32,
    width: u8,
    format_pc_relative: Option<bool>,
) -> Result<(bool, u32, u32)> {
    let len = match width {
        1 => 0,
        2 => 1,
        4 => 2,
        8 => 3,
        _ => return Err(Error::Unsupported("Mach-O relocation field width")),
    };
    let encoding = match kind {
        RelocKind::Absolute64 => (false, 3, 0),
        RelocKind::Absolute32 => (false, 2, 0),
        RelocKind::Relative32 if cputype == CPU_TYPE_X86_64 => (true, 2, 1),
        RelocKind::Relative32 if matches!(cputype, CPU_TYPE_I386 | CPU_TYPE_ARM) => (true, 2, 0),
        RelocKind::Relative32 => {
            return Err(Error::Unsupported("Mach-O relative relocation"));
        }
        RelocKind::PltRelative if matches!(cputype, CPU_TYPE_X86_64 | CPU_TYPE_ARM64) => {
            (true, 2, 2)
        }
        RelocKind::PltRelative => {
            return Err(Error::Unsupported("Mach-O PLT-relative relocation"));
        }
        RelocKind::Relative64 if cputype == CPU_TYPE_I386 => (true, 3, 0),
        RelocKind::Relative64 => {
            return Err(Error::Unsupported("Mach-O 64-bit PC-relative relocation"));
        }
        RelocKind::GotRelative if cputype == CPU_TYPE_ARM64 => (true, 2, 5),
        RelocKind::GotRelative if cputype == CPU_TYPE_X86_64 => (true, 2, 4),
        RelocKind::GotRelative => {
            return Err(Error::Unsupported("Mach-O GOT-relative relocation"));
        }
        RelocKind::Other(raw) => {
            if raw > 0xF {
                return Err(Error::ValueOutOfRange("Mach-O relocation type"));
            }
            (format_pc_relative.unwrap_or(false), len, raw)
        }
    };
    if encoding.1 != len {
        return Err(Error::Malformed(
            "Mach-O relocation width does not match kind",
        ));
    }
    Ok(encoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};
    use stratum_oir::{
        BinaryFormat, Export, Import, Relocation, SectionFlags, Segment, Symbol, SymbolFlags,
        SymbolKind, SymbolVisibility, TargetSpec,
    };

    fn module_for(target: TargetSpec) -> ObjectModule {
        ObjectModule::new(BinaryFormat::MachO, target)
    }

    fn intern(module: &mut ObjectModule, name: &str) -> Symbol {
        module.intern(name).unwrap()
    }

    #[test]
    fn rejects_elf_specific_symbol_semantics() {
        for (kind, binding) in [
            (SymbolKind::IndirectFunction, SymbolBinding::Global),
            (SymbolKind::File, SymbolBinding::Local),
            (SymbolKind::Object, SymbolBinding::Unique),
        ] {
            let mut module = module_for(TargetSpec::x86_64());
            let name = intern(&mut module, "special");
            module
                .add_symbol(SymbolEntry {
                    name,
                    value: 0,
                    size: 0,
                    section: None,
                    kind,
                    binding,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            assert!(matches!(
                reject_unrepresentable_metadata(&module),
                Err(Error::Unsupported("Mach-O ELF-specific symbol semantics"))
            ));
        }
    }

    fn text_section(module: &mut ObjectModule, align: u64) -> SectionId {
        let name = intern(module, "__text");
        module
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: 0,
                align,
                flags: SectionFlags::code(),
                data: vec![0xC3],
                size: 1,
            })
            .unwrap()
    }

    fn minimal_layout(id: SectionId) -> Layout {
        Layout {
            width: Width::W64,
            cputype: CPU_TYPE_X86_64,
            cpusubtype: CPU_SUBTYPE_X86_64_ALL,
            text_vmaddr: TEXT_VMADDR,
            sizeofcmds: 0,
            ncmds: 0,
            sections: vec![SectionLayout {
                id,
                segment: SegmentKind::Text,
                addr: TEXT_VMADDR,
                offset: 0,
                vm_size: 1,
                reloc_offset: 0,
                reloc_count: 1,
            }],
            segments: vec![SegmentLayout {
                kind: SegmentKind::Text,
                vmaddr: TEXT_VMADDR,
                vmsize: 1,
                fileoff: 0,
                filesize: 1,
                maxprot: VM_PROT_READ | VM_PROT_EXECUTE,
                initprot: VM_PROT_READ | VM_PROT_EXECUTE,
                nsects: 1,
            }],
            dylibs: Vec::new(),
            symbols: Vec::new(),
            symbol_indices: Vec::new(),
            string_table: vec![0],
            linkedit: LinkEditLayout {
                symoff: 0,
                nsyms: 0,
                stroff: 0,
                strsize: 1,
                relocation_start: 0,
                signature_offset: 0,
                signature_size: 0,
            },
        }
    }

    #[test]
    fn rejects_unsupported_arch_and_endian_targets() {
        assert!(write(&module_for(TargetSpec::riscv64())).is_err());
        assert!(write(&module_for(TargetSpec::aarch64_be())).is_err());

        let mut shared = module_for(TargetSpec::x86_64());
        shared.set_kind(ObjectKind::Shared);
        assert!(write(&shared).is_err());

        let mut initialized_bss = module_for(TargetSpec::x86_64());
        let name = intern(&mut initialized_bss, "__bss");
        initialized_bss
            .add_section(Section {
                name,
                kind: SectionKind::Bss,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
        assert!(write(&initialized_bss).is_err());

        let x86 = arch_info(&module_for(TargetSpec::x86())).unwrap();
        assert_eq!(x86.0, Width::W32);
        assert_eq!(x86.1, CPU_TYPE_I386);
        let arm = arch_info(&module_for(TargetSpec::arm())).unwrap();
        assert_eq!(arm.0, Width::W32);
        assert_eq!(arm.1, CPU_TYPE_ARM);
        assert_eq!(Width::W32.header_size(), MACH_HEADER_32_SIZE);
        assert_eq!(Width::W32.segment_command_size(), SEGMENT_COMMAND_32_SIZE);
        assert_eq!(Width::W32.section_size(), SECTION_32_SIZE);
        assert_eq!(Width::W32.nlist_size(), NLIST_32_SIZE);
        assert!(reloc_encoding(RelocKind::GotRelative, CPU_TYPE_ARM, 4, None).is_err());
    }

    #[test]
    fn dylibs_and_symbol_desc_cover_import_paths() {
        let mut module = module_for(TargetSpec::x86_64());
        let lib = intern(&mut module, "/custom/libthing.dylib");
        let name = intern(&mut module, "_thing");
        module.add_import(Import {
            library: lib,
            name,
            ordinal: None,
            hint: None,
        });
        let libs = dylibs(&module).unwrap();
        assert!(libs.iter().any(|item| item == "/custom/libthing.dylib"));
        assert!(libs.iter().any(|item| item == LIBSYSTEM_PATH));
        let mut unique = libs.clone();
        let before = unique.len();
        push_unique_dylib(&mut unique, LIBSYSTEM_PATH);
        assert_eq!(unique.len(), before);

        let symbol = SymbolEntry {
            name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Weak,
            flags: SymbolFlags::imported(),
        };
        let desc = symbol_desc(&module, &symbol, &libs).unwrap();
        assert_ne!(desc & N_WEAK_REF, 0);
        assert_eq!(desc & N_WEAK_DEF, 0);
        assert_ne!(desc >> 8, 0);

        let other = intern(&mut module, "_other");
        let unmatched = SymbolEntry {
            name: other,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::imported(),
        };
        let unmatched_desc = symbol_desc(&module, &unmatched, &libs).unwrap();
        assert_eq!(unmatched_desc >> 8, 0);

        let missing_dylib = symbol_desc(&module, &symbol, &Vec::new()).unwrap();
        assert_eq!(missing_dylib >> 8, 0);

        let mut malformed_undefined = unmatched.clone();
        malformed_undefined.value = 1;
        assert!(symbol_desc(&module, &malformed_undefined, &libs).is_err());

        let mut common = unmatched;
        common.flags = SymbolFlags::common();
        assert!(symbol_desc(&module, &common, &libs).is_err());

        let defined_weak = SymbolEntry {
            name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Weak,
            flags: SymbolFlags::none(),
        };
        assert_ne!(
            symbol_desc(&module, &defined_weak, &libs).unwrap() & N_WEAK_DEF,
            0
        );
    }

    fn module_with_unique_import_libraries(count: u16) -> ObjectModule {
        let mut module = module_for(TargetSpec::aarch64());
        text_section(&mut module, 4);
        for value in 0..count {
            let library = intern(&mut module, &alloc::format!("l{value}"));
            let name = intern(&mut module, &alloc::format!("_s{value}"));
            module.add_import(Import {
                library,
                name,
                ordinal: None,
                hint: None,
            });
            module
                .add_symbol(SymbolEntry {
                    name,
                    value: 0,
                    size: 0,
                    section: None,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
        }
        module
    }

    #[test]
    fn writer_rejects_import_library_ordinals_reserved_by_mach_o() {
        let maximum = u16::from(MAX_LIBRARY_ORDINAL);
        assert!(write(&module_with_unique_import_libraries(maximum)).is_ok());
        assert!(write(&module_with_unique_import_libraries(maximum + 1)).is_err());
    }

    #[test]
    fn symbol_description_rejects_multiple_import_libraries_for_one_name() {
        let mut module = module_for(TargetSpec::x86_64());
        let name = intern(&mut module, "_ambiguous");
        for library in ["lib-one", "lib-two"] {
            let library = intern(&mut module, library);
            module.add_import(Import {
                library,
                name,
                ordinal: None,
                hint: None,
            });
        }
        let symbol = SymbolEntry {
            name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::imported(),
        };
        let libraries = dylibs(&module).unwrap();
        assert!(symbol_desc(&module, &symbol, &libraries).is_err());
    }

    #[test]
    fn special_library_ordinals_survive_read_write_round_trips() {
        for ordinal in [DYNAMIC_LOOKUP_ORDINAL, EXECUTABLE_ORDINAL] {
            let mut module = module_for(TargetSpec::aarch64());
            text_section(&mut module, 4);
            let library_name = if ordinal == DYNAMIC_LOOKUP_ORDINAL {
                DYNAMIC_LOOKUP_LIBRARY_NAME
            } else {
                EXECUTABLE_LIBRARY_NAME
            };
            let library = intern(&mut module, library_name);
            let name = intern(&mut module, "_special");
            module.add_import(Import {
                library,
                name,
                ordinal: Some(u16::from(ordinal)),
                hint: None,
            });
            module
                .add_symbol(SymbolEntry {
                    name,
                    value: 0,
                    size: 0,
                    section: None,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();

            let bytes = write(&module).unwrap();
            let parsed = crate::read::read(&bytes).unwrap();
            assert_eq!(parsed.imports().len(), 1);
            assert_eq!(
                parsed.imports().first().unwrap().ordinal,
                Some(u16::from(ordinal))
            );
            assert_eq!(write(&parsed).unwrap(), bytes);
        }

        let mut unsupported = module_for(TargetSpec::aarch64());
        let library = intern(&mut unsupported, "lib");
        let name = intern(&mut unsupported, "_bad");
        unsupported.add_import(Import {
            library,
            name,
            ordinal: Some(1),
            hint: None,
        });
        assert!(dylibs(&unsupported).is_err());
        let symbol = SymbolEntry {
            name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::imported(),
        };
        assert!(symbol_desc(&unsupported, &symbol, &[]).is_err());
    }

    #[test]
    fn entry_outside_source_text_is_rejected() {
        let mut module = module_for(TargetSpec::x86_64());
        text_section(&mut module, 4);
        module.set_entry(2);
        assert!(write(&module).is_err());

        let mut no_text = module_for(TargetSpec::x86_64());
        no_text.set_entry(TEXT_VMADDR);
        assert!(write(&no_text).is_err());
    }

    #[test]
    fn entry_translation_skips_non_text_and_later_source_addresses() {
        let mut module = module_for(TargetSpec::x86_64());
        let text_name = intern(&mut module, "__text");
        let text = module
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0xC3],
                size: 1,
            })
            .unwrap();
        let data_name = intern(&mut module, "__data");
        let data = module
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let layout = build_layout(&module).unwrap();
        module.section_mut(text).address = 0x2000;
        module.section_mut(data).address = 0x3000;
        module.set_entry(0x1000);
        assert!(translated_entry(&module, &layout).is_err());
    }

    #[test]
    fn empty_text_sections_cannot_supply_an_executable_entry() {
        let mut module = module_for(TargetSpec::x86_64());
        let name = intern(&mut module, "__text");
        module
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        assert!(write(&module).is_err());
        module.set_entry(0);
        assert!(write(&module).is_err());
    }

    #[test]
    fn symbol_layout_helpers_reject_inconsistent_section_values() {
        assert_eq!(section_ordinal(&[], None).unwrap(), 0);

        let mut module = module_for(TargetSpec::x86_64());
        let text = text_section(&mut module, 4);
        let name = intern(&mut module, "_undefined_in_text");
        module
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: Some(text),
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags {
                    undefined: true,
                    imported: false,
                    exported: false,
                    common: false,
                    signed_absolute: false,
                    elf_type: None,
                    elf_other: 0,
                    visibility: SymbolVisibility::Default,
                },
            })
            .unwrap();
        let layout = minimal_layout(text);
        assert!(symbol_layouts(&module, &layout.sections, &[]).is_err());
        assert!(translate_section_value(&module, &layout.sections, text, 2).is_err());

        let mut absolute = module_for(TargetSpec::x86_64());
        let name = intern(&mut absolute, "_absolute");
        absolute
            .add_symbol(SymbolEntry {
                name,
                value: 42,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let (symbols, _, _) = symbol_layouts(&absolute, &[], &[]).unwrap();
        let symbol = symbols.first().unwrap();
        assert_eq!(symbol.ty, N_ABS);
        assert_eq!(symbol.value, 42);
    }

    #[test]
    fn relocation_offset_above_u32_is_rejected() {
        let mut module = module_for(TargetSpec::x86_64());
        let text = text_section(&mut module, 4);
        let sym_name = intern(&mut module, "_s");
        let sym = module
            .add_symbol(SymbolEntry {
                name: sym_name,
                value: 0,
                size: 0,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(
            module
                .add_relocation(Relocation {
                    section: text,
                    offset: 0x1_0000_0000,
                    symbol: sym,
                    kind: RelocKind::Absolute64,
                    addend: 0,
                })
                .is_err()
        );
        assert!(u32_value(0x1_0000_0000, "relocation offset").is_err());
    }

    fn foreign_symbol() -> Symbol {
        let mut other = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        for index in 0..128 {
            other.intern(&alloc::format!("foreign{index}")).unwrap();
        }
        other.intern("foreign").unwrap()
    }

    #[test]
    fn write_rejects_foreign_section_name() {
        let mut module = module_for(TargetSpec::x86_64());
        module
            .add_section(Section {
                name: foreign_symbol(),
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0xC3],
                size: 1,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    #[test]
    fn write_rejects_foreign_symbol_name() {
        let mut module = module_for(TargetSpec::x86_64());
        text_section(&mut module, 4);
        module
            .add_symbol(SymbolEntry {
                name: foreign_symbol(),
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    #[test]
    fn write_rejects_foreign_import_library() {
        let mut module = module_for(TargetSpec::x86_64());
        let name = intern(&mut module, "_n");
        module.add_import(Import {
            library: foreign_symbol(),
            name,
            ordinal: None,
            hint: None,
        });
        assert!(write(&module).is_err());
    }

    #[test]
    fn append_signature_succeeds_for_consistent_layout() {
        let mut module = module_for(TargetSpec::x86_64());
        text_section(&mut module, 4);
        let layout = build_layout(&module).unwrap();
        let mut image = build_image(&module, &layout).unwrap();
        let signature_offset = usize::try_from(layout.linkedit.signature_offset).unwrap();
        assert_eq!(image.len(), signature_offset);
        append_signature(&mut image, &layout).unwrap();
        assert!(image.len() > signature_offset);
    }

    #[test]
    fn layout_helpers_reject_oversized_commands_and_ordinals() {
        let mut module = module_for(TargetSpec::x86_64());
        for value in 0_u32..600 {
            let lib = intern(
                &mut module,
                &alloc::format!("/very/long/path/to/lib{value}.dylib"),
            );
            let name = intern(&mut module, &alloc::format!("_symbol_{value}"));
            module.add_import(Import {
                library: lib,
                name,
                ordinal: None,
                hint: None,
            });
        }
        assert!(build_layout(&module).is_err());

        let mut layouts = Vec::new();
        for raw in 0_u32..256 {
            layouts.push(SectionLayout {
                id: SectionId::from_raw(raw),
                segment: SegmentKind::Text,
                addr: 0,
                offset: 0,
                vm_size: 0,
                reloc_offset: 0,
                reloc_count: 0,
            });
        }
        assert!(section_ordinal(&layouts, Some(SectionId::from_raw(255))).is_err());
        assert!(section_ordinal(&[], Some(SectionId::from_raw(0))).is_err());
    }

    #[test]
    fn section_align_and_padding_errors_are_exercised() {
        let mut module = module_for(TargetSpec::x86_64());
        let id = text_section(&mut module, 0);
        assert_eq!(section_align(module.section(id)), DEFAULT_ALIGN);
        let const_name = intern(&mut module, "__const");
        let aligned = module
            .add_section(Section {
                name: const_name,
                kind: SectionKind::ReadOnlyData,
                address: 0,
                align: 16,
                flags: SectionFlags::read_only(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
        assert_eq!(section_align(module.section(aligned)), 16);
        assert_eq!(align_exp(0).unwrap(), 0);
        assert!(align_exp(3).is_err());

        let mut writer = ByteWriter::new(Endianness::Little);
        writer.write_u8(1);
        assert!(pad_to(&mut writer, 0).is_err());

        let mut data_alignment_overflow = module_for(TargetSpec::x86_64());
        let huge_name = intern(&mut data_alignment_overflow, "__huge");
        data_alignment_overflow
            .add_section(Section {
                name: huge_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: u64::MAX - X86_PAGE_SIZE - 4,
            })
            .unwrap();
        let aligned_name = intern(&mut data_alignment_overflow, "__aligned");
        data_alignment_overflow
            .add_section(Section {
                name: aligned_name,
                kind: SectionKind::Data,
                address: 0,
                align: 8,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        assert!(build_layout(&data_alignment_overflow).is_err());

        let mut bss_alignment_overflow = module_for(TargetSpec::x86_64());
        let huge_name = intern(&mut bss_alignment_overflow, "__huge_bss");
        bss_alignment_overflow
            .add_section(Section {
                name: huge_name,
                kind: SectionKind::Bss,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: u64::MAX - 4,
            })
            .unwrap();
        let aligned_name = intern(&mut bss_alignment_overflow, "__aligned_bss");
        bss_alignment_overflow
            .add_section(Section {
                name: aligned_name,
                kind: SectionKind::Bss,
                address: 0,
                align: 8,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        assert!(build_layout(&bss_alignment_overflow).is_err());

        let mut oversized = module_for(TargetSpec::x86_64());
        let name = intern(&mut oversized, "__oversized");
        oversized
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![1, 2],
                size: 1,
            })
            .unwrap();
        assert!(reject_initialized_section_size_mismatch(&oversized).is_err());
    }

    #[test]
    fn manual_layout_checks_reject_inconsistent_state() {
        let mut module = module_for(TargetSpec::x86_64());
        text_section(&mut module, 4);
        let mut layout = build_layout(&module).unwrap();
        layout.sizeofcmds = layout.sizeofcmds.checked_add(8).unwrap();
        assert!(build_image(&module, &layout).is_err());

        let mut no_text = build_layout(&module).unwrap();
        no_text
            .segments
            .retain(|segment| segment.kind != SegmentKind::Text);
        assert!(text_segment_filesize(&no_text).is_err());

        let mut image = vec![0_u8, 1];
        let mut mismatch = build_layout(&module).unwrap();
        mismatch.linkedit.signature_offset = 8;
        assert!(append_signature(&mut image, &mismatch).is_err());
    }

    #[test]
    fn relocation_writer_covers_overflow_and_encodings() {
        let mut module = module_for(TargetSpec::x86_64());
        let section = text_section(&mut module, 1);
        module.section_mut(section).data.resize(8, 0);
        module.section_mut(section).size = 8;
        let name = intern(&mut module, "_target");
        let symbol = module
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: Some(section),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_relocation(Relocation {
                section,
                offset: 0,
                symbol,
                kind: RelocKind::Absolute64,
                addend: 0,
            })
            .unwrap();
        let layout = minimal_layout(section);
        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(write_relocations(&mut writer, &module, &layout).is_err());

        let dangling = Relocation {
            section,
            offset: 0,
            symbol: stratum_oir::SymbolId::from_raw(99),
            kind: RelocKind::Absolute64,
            addend: 0,
        };
        assert!(
            validate_relocation(&module, stratum_oir::RelocationId::from_raw(0), &dangling,)
                .is_err()
        );

        assert_eq!(
            reloc_encoding(RelocKind::Absolute64, CPU_TYPE_X86_64, 8, None).unwrap(),
            (false, 3, 0)
        );
        assert_eq!(
            reloc_encoding(RelocKind::Absolute32, CPU_TYPE_X86_64, 4, None).unwrap(),
            (false, 2, 0)
        );
        assert_eq!(
            reloc_encoding(RelocKind::Relative32, CPU_TYPE_X86_64, 4, None).unwrap(),
            (true, 2, 1)
        );
        assert!(reloc_encoding(RelocKind::Relative64, CPU_TYPE_X86_64, 8, None).is_err());
        assert_eq!(
            reloc_encoding(RelocKind::GotRelative, CPU_TYPE_ARM64, 4, None).unwrap(),
            (true, 2, 5)
        );
        assert_eq!(
            reloc_encoding(RelocKind::PltRelative, CPU_TYPE_ARM64, 4, None).unwrap(),
            (true, 2, 2)
        );
        assert!(reloc_encoding(RelocKind::Other(0x2A), CPU_TYPE_X86_64, 4, None).is_err());
        assert_eq!(
            reloc_encoding(RelocKind::Other(7), CPU_TYPE_X86_64, 2, Some(true)).unwrap(),
            (true, 1, 7)
        );
        assert_eq!(
            reloc_encoding(RelocKind::Other(7), CPU_TYPE_X86_64, 1, Some(false)).unwrap(),
            (false, 0, 7)
        );
        assert!(reloc_encoding(RelocKind::Other(7), CPU_TYPE_X86_64, 3, None).is_err());
        assert!(reloc_encoding(RelocKind::Absolute32, CPU_TYPE_X86_64, 8, None).is_err());
        assert!(reloc_encoding(RelocKind::Relative32, CPU_TYPE_ARM64, 4, None).is_err());
        assert!(reloc_encoding(RelocKind::PltRelative, CPU_TYPE_ARM, 4, None).is_err());
    }

    #[test]
    fn relocation_writer_checks_encoded_symbol_range_and_emits_valid_records() {
        fn relocation_module(kind: RelocKind) -> (ObjectModule, SectionId) {
            let mut module = module_for(TargetSpec::x86_64());
            let section = text_section(&mut module, 1);
            module.section_mut(section).data.resize(8, 0);
            module.section_mut(section).size = 8;
            let name = intern(&mut module, "_target");
            let symbol = module
                .add_symbol(SymbolEntry {
                    name,
                    value: 0,
                    size: 0,
                    section: Some(section),
                    kind: SymbolKind::Object,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            module
                .add_relocation(Relocation {
                    section,
                    offset: 0,
                    symbol,
                    kind,
                    addend: 0,
                })
                .unwrap();
            (module, section)
        }

        let (oversized, section) = relocation_module(RelocKind::Absolute64);
        let mut oversized_layout = minimal_layout(section);
        oversized_layout.symbol_indices = vec![0x0100_0000];
        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(write_relocations(&mut writer, &oversized, &oversized_layout).is_err());

        let (valid, section) = relocation_module(RelocKind::Absolute64);
        let counted_layout = build_layout(&valid).unwrap();
        assert_eq!(
            counted_layout
                .sections
                .iter()
                .map(|section| section.reloc_count)
                .sum::<u32>(),
            1
        );
        let mut valid_layout = minimal_layout(section);
        valid_layout.symbol_indices = vec![0];
        let unrelated = SectionLayout {
            id: SectionId::from_raw(section.raw() + 1),
            ..valid_layout.sections.first().copied().unwrap()
        };
        valid_layout.sections.insert(0, unrelated);
        let mut writer = ByteWriter::new(Endianness::Little);
        write_relocations(&mut writer, &valid, &valid_layout).unwrap();
        assert_eq!(
            writer.position(),
            usize::try_from(RELOCATION_INFO_SIZE).unwrap()
        );

        let (unsupported, section) = relocation_module(RelocKind::Relative64);
        let mut unsupported_layout = minimal_layout(section);
        unsupported_layout.symbol_indices = vec![0];
        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(write_relocations(&mut writer, &unsupported, &unsupported_layout).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one matrix covers implicit provenance, architecture arithmetic, range, and bounds"
    )]
    fn implicit_addend_materialization_validates_arch_kind_range_and_bounds() {
        fn module_with_relocation(
            target: TargetSpec,
            kind: RelocKind,
            addend: i64,
            shrink_after_add: bool,
        ) -> (ObjectModule, SectionId) {
            let mut module = module_for(target);
            let name = intern(&mut module, "__data");
            let section = module
                .add_section(Section {
                    name,
                    kind: SectionKind::Data,
                    address: 0,
                    align: 8,
                    flags: SectionFlags::data(),
                    data: vec![0; 8],
                    size: 8,
                })
                .unwrap();
            let symbol_name = intern(&mut module, "_target");
            let symbol = module
                .add_symbol(SymbolEntry {
                    name: symbol_name,
                    value: 0,
                    size: 0,
                    section: Some(section),
                    kind: SymbolKind::Object,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            let relocation = Relocation {
                section,
                offset: 0,
                symbol,
                kind,
                addend,
            };
            if matches!(kind, RelocKind::Other(_)) {
                module.add_relocation_with_width(relocation, 4).unwrap();
            } else {
                module.add_relocation(relocation).unwrap();
            }
            if shrink_after_add {
                module.section_mut(section).data.clear();
            }
            (module, section)
        }

        let (aarch64, section) =
            module_with_relocation(TargetSpec::aarch64(), RelocKind::Absolute32, 1, false);
        assert_eq!(
            materialize_implicit_addends(&aarch64, section, 0, &aarch64.section(section).data,)
                .unwrap(),
            [1, 0, 0, 0, 0, 0, 0, 0]
        );

        for (target, kind, addend, shrink_after_add) in [
            (TargetSpec::aarch64(), RelocKind::Relative32, 1, false),
            (TargetSpec::x86_64(), RelocKind::Other(7), 1, false),
            (
                TargetSpec::x86_64(),
                RelocKind::Absolute32,
                i64::from(i32::MAX) + 1,
                false,
            ),
            (TargetSpec::x86_64(), RelocKind::Absolute32, 1, true),
        ] {
            let (module, section) = module_with_relocation(target, kind, addend, shrink_after_add);
            assert!(
                materialize_implicit_addends(&module, section, 0, &module.section(section).data,)
                    .is_err()
            );
        }

        let (invalidated, _) =
            module_with_relocation(TargetSpec::x86_64(), RelocKind::Absolute32, 0, true);
        let (id, relocation) = invalidated.relocations().next().unwrap();
        assert!(validate_relocation(&invalidated, id, relocation).is_err());

        let (mut materialized, section) =
            module_with_relocation(TargetSpec::x86_64(), RelocKind::Relative32, 0, false);
        let (relocation, _) = materialized.relocations().next().unwrap();
        materialized
            .set_relocation_explicit_addend(relocation, false)
            .unwrap();
        assert_eq!(
            materialize_implicit_addends(
                &materialized,
                section,
                0,
                &materialized.section(section).data,
            )
            .unwrap(),
            vec![0; 8]
        );
        let (mut i386_materialized, section) =
            module_with_relocation(TargetSpec::x86(), RelocKind::Relative32, 0, false);
        i386_materialized.section_mut(section).address = 1;
        i386_materialized
            .section_mut(section)
            .data
            .get_mut(..4)
            .unwrap()
            .copy_from_slice(&(-5_i32).to_le_bytes());
        let (relocation, _) = i386_materialized.relocations().next().unwrap();
        i386_materialized
            .set_relocation_explicit_addend(relocation, false)
            .unwrap();
        assert_eq!(
            materialize_implicit_addends(
                &i386_materialized,
                section,
                1,
                &i386_materialized.section(section).data,
            )
            .unwrap(),
            [(-5_i32).to_le_bytes(), [0; 4]].concat()
        );
        assert_eq!(
            raw_implicit_addend(Architecture::X86_64, RelocKind::PltRelative, 4, 0, 0, -4,)
                .unwrap(),
            0
        );
        // Captured with LLVM's Mach-O oracle:
        // `leaq _external@GOTPCREL(%rip), %rax` has a zero relocation field.
        assert_eq!(
            raw_implicit_addend(Architecture::X86_64, RelocKind::GotRelative, 4, 0, 0, -4,)
                .unwrap(),
            0
        );
        // LLVM's i386 Mach-O oracle emits -5 at P=1 and -7 at P=3.
        assert_eq!(
            raw_implicit_addend(Architecture::X86, RelocKind::Relative32, 4, 0, 1, -4).unwrap(),
            -5
        );
        assert_eq!(
            raw_implicit_addend(Architecture::X86, RelocKind::Relative32, 4, 0, 3, -4).unwrap(),
            -7
        );
        assert_eq!(
            raw_implicit_addend(Architecture::Aarch64, RelocKind::PltRelative, 4, 0, 0, -4,)
                .unwrap(),
            -4
        );
        assert!(
            raw_implicit_addend(Architecture::X86, RelocKind::Relative32, 4, u64::MAX, 1, 0,)
                .is_err()
        );
        assert!(!normalized_implicit_addend(
            Architecture::Aarch64,
            RelocKind::Relative32
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table-driven fixture exercises every rejected metadata projection"
    )]
    fn metadata_projection_rejects_each_lossy_shape() {
        fn symbol(module: &mut ObjectModule, name: &str, flags: SymbolFlags) {
            let name = intern(module, name);
            module
                .add_symbol(SymbolEntry {
                    name,
                    value: 0,
                    size: 0,
                    section: None,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags,
                })
                .unwrap();
        }

        assert!(fixed16("seventeen-byte-name").is_err());

        let mut bad_permissions = module_for(TargetSpec::x86_64());
        let text = text_section(&mut bad_permissions, 4);
        bad_permissions.section_mut(text).flags = SectionFlags::data();
        assert!(reject_unrepresentable_metadata(&bad_permissions).is_err());

        let mut bad_kind = module_for(TargetSpec::x86_64());
        let name = intern(&mut bad_kind, "__not_const");
        bad_kind
            .add_section(Section {
                name,
                kind: SectionKind::ReadOnlyData,
                address: 0,
                align: 1,
                flags: SectionFlags::read_only(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        assert!(reject_unrepresentable_metadata(&bad_kind).is_err());

        let mut foreign_name = module_for(TargetSpec::x86_64());
        foreign_name
            .add_symbol(SymbolEntry {
                name: foreign_symbol(),
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(validate_linkage_projection(&foreign_name).is_err());

        let mut nul_symbol = module_for(TargetSpec::x86_64());
        symbol(&mut nul_symbol, "bad\0symbol", SymbolFlags::none());
        assert!(validate_linkage_projection(&nul_symbol).is_err());

        let mut sized = module_for(TargetSpec::x86_64());
        let name = intern(&mut sized, "_sized");
        sized
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 1,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(validate_linkage_projection(&sized).is_err());

        let mut common = module_for(TargetSpec::x86_64());
        symbol(&mut common, "_common", SymbolFlags::common());
        assert!(validate_linkage_projection(&common).is_err());

        for flags in [
            SymbolFlags {
                elf_type: Some(13),
                ..SymbolFlags::none()
            },
            SymbolFlags {
                elf_other: 0x40,
                ..SymbolFlags::none()
            },
        ] {
            let mut processor_specific = module_for(TargetSpec::x86_64());
            symbol(&mut processor_specific, "_processor_specific", flags);
            assert!(validate_linkage_projection(&processor_specific).is_err());
        }

        let mut malformed_import = module_for(TargetSpec::x86_64());
        let mut malformed_import_flags = SymbolFlags::none();
        malformed_import_flags.imported = true;
        symbol(&mut malformed_import, "_import", malformed_import_flags);
        assert!(validate_linkage_projection(&malformed_import).is_err());

        let mut missing_export_flag = module_for(TargetSpec::x86_64());
        symbol(
            &mut missing_export_flag,
            "_defined_global",
            SymbolFlags::none(),
        );
        assert!(validate_linkage_projection(&missing_export_flag).is_err());

        let mut duplicate_symbols = module_for(TargetSpec::x86_64());
        let mut exported = SymbolFlags::none();
        exported.exported = true;
        symbol(&mut duplicate_symbols, "_duplicate", exported);
        symbol(&mut duplicate_symbols, "_duplicate", exported);
        assert!(validate_linkage_projection(&duplicate_symbols).is_err());

        let mut foreign_import = module_for(TargetSpec::x86_64());
        let library = intern(&mut foreign_import, LIBSYSTEM_PATH);
        foreign_import.add_import(Import {
            library,
            name: foreign_symbol(),
            ordinal: None,
            hint: None,
        });
        assert!(validate_linkage_projection(&foreign_import).is_err());

        let mut nul_import = module_for(TargetSpec::x86_64());
        let library = intern(&mut nul_import, LIBSYSTEM_PATH);
        let name = intern(&mut nul_import, "bad\0import");
        nul_import.add_import(Import {
            library,
            name,
            ordinal: None,
            hint: None,
        });
        assert!(validate_linkage_projection(&nul_import).is_err());

        let mut hinted = module_for(TargetSpec::x86_64());
        let library = intern(&mut hinted, LIBSYSTEM_PATH);
        let name = intern(&mut hinted, "_hinted");
        hinted.add_import(Import {
            library,
            name,
            ordinal: None,
            hint: Some(1),
        });
        assert!(validate_linkage_projection(&hinted).is_err());

        for (library_name, ordinal) in [
            (LIBSYSTEM_PATH, u16::from(DYNAMIC_LOOKUP_ORDINAL)),
            (LIBSYSTEM_PATH, u16::from(EXECUTABLE_ORDINAL)),
            (LIBSYSTEM_PATH, 42),
        ] {
            let mut invalid = module_for(TargetSpec::x86_64());
            let library = intern(&mut invalid, library_name);
            let name = intern(&mut invalid, "_ordinal");
            invalid.add_import(Import {
                library,
                name,
                ordinal: Some(ordinal),
                hint: None,
            });
            assert!(validate_linkage_projection(&invalid).is_err());
        }

        let mut missing_import_symbol = module_for(TargetSpec::x86_64());
        let library = intern(&mut missing_import_symbol, LIBSYSTEM_PATH);
        let name = intern(&mut missing_import_symbol, "_missing");
        missing_import_symbol.add_import(Import {
            library,
            name,
            ordinal: None,
            hint: None,
        });
        assert!(validate_linkage_projection(&missing_import_symbol).is_err());

        let mut foreign_export = module_for(TargetSpec::x86_64());
        foreign_export.add_export(Export {
            name: foreign_symbol(),
            address: 0,
            ordinal: None,
        });
        assert!(validate_linkage_projection(&foreign_export).is_err());

        let mut nul_export = module_for(TargetSpec::x86_64());
        let name = intern(&mut nul_export, "bad\0export");
        nul_export.add_export(Export {
            name,
            address: 0,
            ordinal: None,
        });
        assert!(validate_linkage_projection(&nul_export).is_err());

        let mut ordinal_export = module_for(TargetSpec::x86_64());
        let name = intern(&mut ordinal_export, "_ordinal_export");
        ordinal_export.add_export(Export {
            name,
            address: 0,
            ordinal: Some(1),
        });
        assert!(validate_linkage_projection(&ordinal_export).is_err());

        let mut duplicate_exports = module_for(TargetSpec::x86_64());
        let name = intern(&mut duplicate_exports, "_duplicate_export");
        for _ in 0..2 {
            duplicate_exports.add_export(Export {
                name,
                address: 0,
                ordinal: None,
            });
        }
        assert!(validate_linkage_projection(&duplicate_exports).is_err());

        let mut mismatched_exports = module_for(TargetSpec::x86_64());
        let name = intern(&mut mismatched_exports, "_mismatched_export");
        mismatched_exports.add_export(Export {
            name,
            address: 0,
            ordinal: None,
        });
        assert!(validate_linkage_projection(&mismatched_exports).is_err());

        let mut segment_module = module_for(TargetSpec::x86_64());
        text_section(&mut segment_module, 4);
        let layout = build_layout(&segment_module).unwrap();
        for (index, expected) in layout.segments.iter().enumerate() {
            let projected_name = if index == 0 {
                "__WRONG"
            } else {
                segment_name(expected.kind)
            };
            let name = intern(&mut segment_module, projected_name);
            let sections = layout
                .sections
                .iter()
                .filter(|section| section.segment == expected.kind)
                .map(|section| section.id)
                .collect();
            segment_module.add_segment(Segment {
                name,
                address: expected.vmaddr,
                vm_size: expected.vmsize,
                flags: segment_flags_from_protection(expected.initprot),
                sections,
            });
        }
        assert!(validate_segment_projection(&segment_module, &layout).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one matrix covers filtering, width, range, and wrapper propagation"
    )]
    fn section_data_materialization_covers_filtered_and_rejected_relocations() {
        let mut module = module_for(TargetSpec::x86());
        let first_name = intern(&mut module, "__first");
        let first = module
            .add_section(Section {
                name: first_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let second_name = intern(&mut module, "__second");
        let second = module
            .add_section(Section {
                name: second_name,
                kind: SectionKind::Data,
                address: i64::MAX as u64 + 1,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let symbol_name = intern(&mut module, "_target");
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: i64::MAX as u64 + 1,
                size: 0,
                section: Some(second),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_relocation(Relocation {
                section: second,
                offset: 0,
                symbol,
                kind: RelocKind::Relative32,
                addend: 0,
            })
            .unwrap();
        assert_eq!(
            materialize_implicit_addends(&module, first, 0, &module.section(first).data).unwrap(),
            [0; 4]
        );
        assert!(
            materialize_implicit_addends(
                &module,
                second,
                module.section(second).address,
                &module.section(second).data,
            )
            .is_err()
        );

        let mut bitfield = module_for(TargetSpec::aarch64());
        let section = text_section(&mut bitfield, 4);
        bitfield.section_mut(section).data.resize(4, 0);
        bitfield.section_mut(section).data.fill(0);
        bitfield.section_mut(section).size = 4;
        let symbol_name = intern(&mut bitfield, "_branch");
        let symbol = bitfield
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: Some(section),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        bitfield
            .add_relocation(Relocation {
                section,
                offset: 0,
                symbol,
                kind: RelocKind::PltRelative,
                addend: 0,
            })
            .unwrap();
        assert_eq!(
            materialize_implicit_addends(&bitfield, section, 0, &bitfield.section(section).data)
                .unwrap(),
            [0; 4]
        );

        let (absolute64, section) = {
            let mut absolute64 = module_for(TargetSpec::x86_64());
            let section = text_section(&mut absolute64, 8);
            absolute64.section_mut(section).data.resize(8, 0);
            absolute64.section_mut(section).size = 8;
            let symbol_name = intern(&mut absolute64, "_absolute64");
            let symbol = absolute64
                .add_symbol(SymbolEntry {
                    name: symbol_name,
                    value: 0,
                    size: 0,
                    section: Some(section),
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            absolute64
                .add_relocation(Relocation {
                    section,
                    offset: 0,
                    symbol,
                    kind: RelocKind::Absolute64,
                    addend: 1,
                })
                .unwrap();
            (absolute64, section)
        };
        assert_eq!(
            materialize_implicit_addends(
                &absolute64,
                section,
                0,
                &absolute64.section(section).data,
            )
            .unwrap(),
            [1, 0, 0, 0, 0, 0, 0, 0]
        );

        let layout = minimal_layout(second);
        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(write_section_data(&mut writer, &module, &layout).is_err());
    }

    #[test]
    fn executable_layout_counts_section_relocations() {
        let mut module = module_for(TargetSpec::x86_64());
        let text = text_section(&mut module, 8);
        module.section_mut(text).data.resize(8, 0);
        module.section_mut(text).size = 8;
        let data_name = intern(&mut module, "__data");
        module
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![1, 2, 3, 4],
                size: 4,
            })
            .unwrap();
        let sym_name = intern(&mut module, "_target");
        let symbol = module
            .add_symbol(SymbolEntry {
                name: sym_name,
                value: 0,
                size: 0,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_relocation(Relocation {
                section: text,
                offset: 0,
                symbol,
                kind: RelocKind::Absolute64,
                addend: 0,
            })
            .unwrap();
        let layout = build_layout(&module).unwrap();
        assert_eq!(layout.sections.first().map(|s| s.reloc_count), Some(1));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "focused branch-coverage matrix exercises remaining writer boundary conditions"
    )]
    fn writer_branch_edge_cases() {
        // symbol_desc: imported-only flag (undefined == false) for weak/shape/import checks.
        let mut module = module_for(TargetSpec::x86_64());
        let imp_name = intern(&mut module, "_imp");
        let imported_only = SymbolEntry {
            name: imp_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Weak,
            flags: SymbolFlags {
                undefined: false,
                imported: true,
                ..SymbolFlags::none()
            },
        };
        let desc = symbol_desc(&module, &imported_only, &[]).unwrap();
        assert_eq!(desc, N_WEAK_REF | REFERENCE_FLAG_UNDEFINED_NON_LAZY);
        let sized_imported = SymbolEntry {
            size: 4,
            ..imported_only
        };
        assert!(symbol_desc(&module, &sized_imported, &[]).is_err());

        // symbol_layouts: local binding with exported flag triggers external classification.
        let mut sym_mod = module_for(TargetSpec::x86_64());
        let local_name = intern(&mut sym_mod, "_local");
        let exp_local_name = intern(&mut sym_mod, "_exp_local");
        sym_mod
            .add_symbol(SymbolEntry {
                name: local_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        sym_mod
            .add_symbol(SymbolEntry {
                name: exp_local_name,
                value: 1,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::exported(),
            })
            .unwrap();
        let (layouts, _, _) = symbol_layouts(&sym_mod, &[], &[]).unwrap();
        assert_eq!(layouts.len(), 2);
        assert_ne!(layouts.get(1).unwrap().ty & N_EXT, 0);

        // BSS-only __DATA segment (data_filesize == 0, data_vmsize != 0).
        let mut bss_only = module_for(TargetSpec::x86_64());
        let bss_name = intern(&mut bss_only, "__bss");
        bss_only
            .add_section(Section {
                name: bss_name,
                kind: SectionKind::Bss,
                address: 0,
                align: 8,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 16,
            })
            .unwrap();
        assert!(write(&bss_only).is_ok());

        // SectionKind::Other with reserved names "__text" and "__const".
        for bad_other in ["__text", "__const"] {
            let mut m = module_for(TargetSpec::x86_64());
            let name = intern(&mut m, bad_other);
            m.add_section(Section {
                name,
                kind: SectionKind::Other,
                address: 0,
                align: 1,
                flags: SectionFlags::read_only(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
            assert!(write(&m).is_err());
        }

        // Duplicate imported symbols matching duplicate Import entries (count == 2 != 1).
        let mut dup_imp = module_for(TargetSpec::x86_64());
        let dup_name = intern(&mut dup_imp, "_dup");
        let lib_name = intern(&mut dup_imp, LIBSYSTEM_PATH);
        for _ in 0..2 {
            dup_imp
                .add_symbol(SymbolEntry {
                    name: dup_name,
                    value: 0,
                    size: 0,
                    section: None,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
            dup_imp.add_import(Import {
                library: lib_name,
                name: dup_name,
                ordinal: None,
                hint: None,
            });
        }
        assert!(write(&dup_imp).is_err());

        // Segment projection divergences: address, vm_size, flags, and sections.
        let canonical_bytes = write(&crate::samples::hello_world_x86_64_macos().unwrap()).unwrap();
        let parsed = crate::read::read(&canonical_bytes).unwrap();
        for mutation in 0_u8..4 {
            let mut mutated = ObjectModule::new(parsed.format(), parsed.target());
            mutated.set_kind(parsed.kind());
            mutated.set_entry(parsed.entry().unwrap());
            for (_, sec) in parsed.sections() {
                let mut copied = sec.clone();
                copied.name = mutated.intern(parsed.resolve(sec.name).unwrap()).unwrap();
                let _ = mutated.add_section(copied).unwrap();
            }
            for (idx, seg) in parsed.segments().iter().enumerate() {
                let mut copied = seg.clone();
                copied.name = mutated.intern(parsed.resolve(seg.name).unwrap()).unwrap();
                if idx == 1 {
                    match mutation {
                        0 => copied.address = copied.address.saturating_add(1),
                        1 => copied.vm_size = copied.vm_size.saturating_add(1),
                        2 => copied.flags = SectionFlags::data(),
                        _ => copied.sections.clear(),
                    }
                }
                mutated.add_segment(copied);
            }
            assert!(write(&mutated).is_err());
        }

        // validate_relocation rejects BSS target section.
        let mut bss_reloc = module_for(TargetSpec::x86_64());
        let bss_name = intern(&mut bss_reloc, "__bss");
        let bss_sec = bss_reloc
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
        let sym_name = intern(&mut bss_reloc, "_s");
        let sym = bss_reloc
            .add_symbol(SymbolEntry {
                name: sym_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let reloc = Relocation {
            section: bss_sec,
            offset: 0,
            symbol: sym,
            kind: RelocKind::Absolute32,
            addend: 0,
        };
        let reloc_id = bss_reloc.add_relocation(reloc).unwrap();
        assert!(validate_relocation(&bss_reloc, reloc_id, &reloc).is_err());

        // raw_implicit_addend on X86 with non-normalized kind.
        assert_eq!(
            raw_implicit_addend(Architecture::X86, RelocKind::Absolute32, 4, 0, 0, 12).unwrap(),
            12
        );

        // reloc_encoding for i386 Relative64 and x86_64 GotRelative.
        assert_eq!(
            reloc_encoding(RelocKind::Relative64, CPU_TYPE_I386, 8, None).unwrap(),
            (true, 3, 0)
        );
        assert_eq!(
            reloc_encoding(RelocKind::GotRelative, CPU_TYPE_X86_64, 4, None).unwrap(),
            (true, 2, 4)
        );
    }
}

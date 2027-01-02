//! Mach-O reader for the canonical images emitted by this crate and common little-endian Mach-O
//! files using the same core load commands.

use crate::codesign;
use crate::consts::{
    ARM_THREAD_STATE, ARM_THREAD_STATE_COUNT, ARM_THREAD_STATE64, ARM_THREAD_STATE64_COUNT,
    BUILD_VERSION_COMMAND_SIZE, CODE_SIGNATURE_COMMAND_SIZE, CPU_SUBTYPE_ARM_ALL,
    CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_I386_ALL, CPU_SUBTYPE_X86_64_ALL, CPU_TYPE_ARM,
    CPU_TYPE_ARM64, CPU_TYPE_I386, CPU_TYPE_X86_64, DYLD_INFO_COMMAND_SIZE, DYLD_PATH,
    DYLIB_COMMAND_HEADER_SIZE, DYLINKER_COMMAND_SIZE, DYNAMIC_LOOKUP_ORDINAL,
    DYSYMTAB_COMMAND_SIZE, EXECUTABLE_ORDINAL, LC_BUILD_VERSION, LC_CODE_SIGNATURE,
    LC_DYLD_INFO_ONLY, LC_DYSYMTAB, LC_ID_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_DYLIB,
    LC_LOAD_DYLINKER, LC_LOAD_UPWARD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_MAIN, LC_REEXPORT_DYLIB,
    LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB, LC_THREAD, LC_UNIXTHREAD, LIBSYSTEM_PATH,
    MAIN_COMMAND_SIZE, MH_CORE, MH_DYLIB, MH_EXECUTE, MH_FLAGS, MH_MAGIC, MH_MAGIC_64, MH_OBJECT,
    MIN_MACOS_VERSION, N_ABS, N_DESC_LIBRARY_ORDINAL_MASK, N_EXT, N_PEXT, N_SECT, N_STAB, N_TYPE,
    N_UNDF, N_WEAK_DEF, N_WEAK_REF, NLIST_32_SIZE, NLIST_64_SIZE, PLATFORM_MACOS, S_REGULAR,
    S_TEXT_FLAGS, S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL, SECTION_32_SIZE,
    SECTION_64_SIZE, SECTION_TYPE_MASK, SEGMENT_COMMAND_32_SIZE, SEGMENT_COMMAND_64_SIZE,
    SYMTAB_COMMAND_SIZE, THREAD_COMMAND_HEADER_SIZE, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE,
    X86_THREAD_STATE32, X86_THREAD_STATE32_COUNT, X86_THREAD_STATE64, X86_THREAD_STATE64_COUNT,
};
use crate::convert::{u64_from_usize, usize_from_u32, usize_from_u64};
use crate::write::SIGNING_IDENTIFIER;
use stratum_oir::{
    Architecture, BinaryFormat, ByteReader, Endianness, Error, Export, Import, ObjectKind,
    ObjectModule, RelocKind, Relocation, Result, Section, SectionFlags, SectionId, SectionKind,
    Segment, Symbol, SymbolBinding, SymbolEntry, SymbolFlags, SymbolId, SymbolKind,
    SymbolVisibility, TargetSpec, TlsTemplate,
};

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Width {
    W32,
    W64,
}

const DYNAMIC_LOOKUP_LIBRARY_NAME: &str = "<mach-o-dynamic-lookup>";
const EXECUTABLE_LIBRARY_NAME: &str = "<mach-o-main-executable>";
const MAX_PROJECTED_SECTION_BYTES: u64 = 64 * 1024 * 1024;

impl Width {
    const fn is_64(self) -> bool {
        matches!(self, Self::W64)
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

#[derive(Debug, Clone)]
struct SectionRecord {
    sectname: String,
    segname: String,
    addr: u64,
    size: u64,
    offset: u32,
    align_exp: u32,
    reloff: u32,
    nreloc: u32,
    flags: u32,
}

#[derive(Debug, Clone)]
struct SegmentRecord {
    name: String,
    addr: u64,
    size: u64,
    flags: SectionFlags,
    first_section: usize,
    section_count: usize,
}

#[derive(Debug, Clone, Copy, Default)]
struct Symtab {
    symoff: u32,
    nsyms: u32,
    stroff: u32,
    strsize: u32,
}

#[derive(Debug, Clone, Copy)]
struct Dysymtab {
    nlocalsym: u32,
    nextdefsym: u32,
    nundefsym: u32,
}

#[derive(Debug, Clone, Copy)]
struct CodeSignature {
    offset: u32,
    size: u32,
}

#[derive(Debug, Default)]
struct TextSegmentFacts {
    vmaddr: Option<u64>,
    fileoff: Option<u64>,
    filesize: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct ThreadStateLayout {
    flavor: u32,
    count: u32,
    pc_offset: usize,
}

#[derive(Debug, Clone)]
struct Parsed {
    width: Width,
    target: TargetSpec,
    kind: ObjectKind,
    entry: Option<u64>,
    sections: Vec<SectionRecord>,
    segments: Vec<SegmentRecord>,
    dylibs: Vec<String>,
    symtab: Option<Symtab>,
}

/// Parses a 32- or 64-bit little-endian Mach-O image into an [`ObjectModule`].
///
/// Recovers segments, sections, the `LC_MAIN` (or thread-state) entry point, symbols, imports,
/// and relocations so that images emitted by [`crate::write()`] round-trip byte-identically. Also
/// accessible through [`crate::MachO`] via [`stratum_oir::OirBridge::read`].
///
/// # Errors
///
/// Returns an error for unsupported magic or architectures, malformed load commands, out-of-bounds
/// table references, or invalid UTF-8 names.
pub fn read(bytes: &[u8]) -> Result<ObjectModule> {
    let parsed = parse_load_commands(bytes)?;
    project_parsed(bytes, &parsed)
}

fn project_parsed(bytes: &[u8], parsed: &Parsed) -> Result<ObjectModule> {
    validate_section_materialization(bytes, &parsed.sections)?;
    let mut module = ObjectModule::new(BinaryFormat::MachO, parsed.target);
    module.set_kind(parsed.kind);
    let mut section_ids = Vec::new();
    for section in &parsed.sections {
        section_ids.push(add_section(&mut module, bytes, section)?);
    }
    if parsed.kind == ObjectKind::Executable {
        for segment in &parsed.segments {
            add_segment(&mut module, segment, &section_ids)?;
        }
        if let Some(tpl) = synthesize_tls_template(&parsed.sections) {
            module.set_tls_template(tpl);
        }
    }
    if let Some(entry) = parsed.entry {
        module.set_entry(entry);
    }
    let symtab = parsed.symtab.ok_or(Error::Malformed(
        "canonical Mach-O image has no symbol table",
    ))?;
    let symbol_ids = read_symbols(
        &mut module,
        bytes,
        parsed.width,
        symtab,
        &section_ids,
        &parsed.dylibs,
    )?;
    if parsed.kind == ObjectKind::Relocatable {
        read_relocations(
            &mut module,
            bytes,
            parsed.target.arch,
            &parsed.sections,
            &section_ids,
            &symbol_ids,
        )?;
    }
    Ok(module)
}

fn synthesize_tls_template(sections: &[SectionRecord]) -> Option<TlsTemplate> {
    let mut min_addr: Option<u64> = None;
    let mut max_file_end = 0_u64;
    let mut max_mem_end = 0_u64;
    let mut max_align = 1_u64;
    for sec in sections {
        let stype = sec.flags & SECTION_TYPE_MASK;
        if !matches!(stype, S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL) {
            continue;
        }
        let start = sec.addr;
        min_addr = Some(min_addr.map_or(start, |cur| cur.min(start)));
        if stype == S_THREAD_LOCAL_REGULAR {
            max_file_end = max_file_end.max(start.saturating_add(sec.size));
        }
        max_mem_end = max_mem_end.max(start.saturating_add(sec.size));
        let align = 1_u64.checked_shl(sec.align_exp).unwrap_or(1).max(4);
        max_align = max_align.max(align);
    }
    let address = min_addr?;
    Some(TlsTemplate {
        address,
        file_size: max_file_end.saturating_sub(address),
        memory_size: max_mem_end.saturating_sub(address),
        align: max_align,
    })
}

fn parse_header(
    bytes: &[u8],
) -> Result<(ByteReader<'_>, Width, TargetSpec, ObjectKind, usize, u32)> {
    let mut r = ByteReader::new(bytes, Endianness::Little);
    let magic = r.read_u32()?;
    let width = match magic {
        MH_MAGIC => Width::W32,
        MH_MAGIC_64 => Width::W64,
        _ => return Err(Error::Unsupported("not a little-endian Mach-O image")),
    };
    let cputype = r.read_u32()?;
    let cpusubtype = r.read_u32()?;
    let kind = object_kind(r.read_u32()?)?;
    let ncmds = r.read_u32()?;
    let sizeofcmds = r.read_u32()?;
    let flags = r.read_u32()?;
    if width.is_64() {
        require_u32(r.read_u32()?, 0, "unsupported Mach-O reserved header field")?;
    }
    let target = target_for(cputype, width)?;
    require_u32(
        cpusubtype,
        cpu_subtype_for(cputype, width)?,
        "unsupported Mach-O CPU subtype",
    )?;
    let expected_flags = if kind == ObjectKind::Relocatable {
        0
    } else {
        MH_FLAGS
    };
    require_u32(flags, expected_flags, "unsupported Mach-O header flags")?;
    let commands_start = r.position();
    let command_bytes = usize_from_u32(sizeofcmds);
    let commands_end = commands_start.saturating_add(command_bytes);
    Ok((r, width, target, kind, commands_end, ncmds))
}

fn cpu_subtype_for(cputype: u32, width: Width) -> Result<u32> {
    match (cputype, width) {
        (CPU_TYPE_ARM64, Width::W64) => Ok(CPU_SUBTYPE_ARM64_ALL),
        (CPU_TYPE_X86_64, Width::W64) => Ok(CPU_SUBTYPE_X86_64_ALL),
        (CPU_TYPE_I386, Width::W32) => Ok(CPU_SUBTYPE_I386_ALL),
        (CPU_TYPE_ARM, Width::W32) => Ok(CPU_SUBTYPE_ARM_ALL),
        _ => Err(Error::Unsupported("unsupported Mach-O architecture")),
    }
}

fn require_u32(actual: u32, expected: u32, message: &'static str) -> Result<()> {
    if actual != expected {
        return Err(Error::Unsupported(message));
    }
    Ok(())
}

fn object_kind(raw: u32) -> Result<ObjectKind> {
    match raw {
        MH_EXECUTE => Ok(ObjectKind::Executable),
        MH_OBJECT => Ok(ObjectKind::Relocatable),
        MH_DYLIB | MH_CORE => Err(Error::Unsupported(
            "non-executable Mach-O images are not modeled",
        )),
        _ => Err(Error::Unsupported("Mach-O file type")),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one pass keeps Mach-O command bounds, sections, symbols, and entry facts synchronized"
)]
fn parse_load_commands(bytes: &[u8]) -> Result<Parsed> {
    let (mut r, width, target, kind, commands_end, ncmds) = parse_header(bytes)?;

    let mut sections = Vec::new();
    let mut segments = Vec::new();
    let mut dylibs = Vec::new();
    let mut symtab = None;
    let mut dysymtab = None;
    let mut code_signature = None;
    let mut entryoff = None;
    let mut thread_entry = None;
    let mut load_dylinker = false;
    let mut build_version = false;
    let mut dyld_info = false;
    let mut text_segment = TextSegmentFacts::default();

    for _ in 0..ncmds {
        let command_offset = r.position();
        if command_offset >= commands_end {
            return Err(Error::Malformed("load command count exceeds sizeofcmds"));
        }
        let cmd = r.read_u32()?;
        let cmdsize = r.read_u32()?;
        let command_alignment = if width.is_64() { 8 } else { 4 };
        if cmdsize < 8 || cmdsize % command_alignment != 0 {
            return Err(Error::Malformed("invalid Mach-O load-command size"));
        }
        let cmd_end = command_offset.saturating_add(usize_from_u32(cmdsize));
        if cmd_end > commands_end {
            return Err(Error::Malformed("load command extends past command area"));
        }
        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                if (cmd == LC_SEGMENT_64) != width.is_64() {
                    return Err(Error::Malformed("segment command width mismatch"));
                }
                parse_segment_for_kind(
                    &mut r,
                    bytes,
                    width,
                    kind,
                    cmdsize,
                    &mut sections,
                    &mut segments,
                    &mut text_segment,
                )?;
            }
            LC_SYMTAB => {
                require_u32(
                    cmdsize,
                    SYMTAB_COMMAND_SIZE,
                    "unsupported Mach-O symbol-table command size",
                )?;
                let parsed = Symtab {
                    symoff: r.read_u32()?,
                    nsyms: r.read_u32()?,
                    stroff: r.read_u32()?,
                    strsize: r.read_u32()?,
                };
                if symtab.replace(parsed).is_some() {
                    return Err(Error::Unsupported("duplicate Mach-O symbol table"));
                }
            }
            LC_LOAD_DYLIB => dylibs.push(parse_load_dylib(
                &mut r,
                bytes,
                width,
                command_offset,
                cmdsize,
            )?),
            LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB | LC_LOAD_UPWARD_DYLIB
            | LC_ID_DYLIB => {
                return Err(Error::Unsupported(
                    "unsupported Mach-O dylib command flavor",
                ));
            }
            LC_MAIN => {
                require_u32(
                    cmdsize,
                    MAIN_COMMAND_SIZE,
                    "unsupported Mach-O entry command size",
                )?;
                if entryoff.is_some() || thread_entry.is_some() {
                    return Err(Error::Unsupported("duplicate Mach-O entry command"));
                }
                entryoff = Some(r.read_u64()?);
                if r.read_u64()? != 0 {
                    return Err(Error::Unsupported("unsupported Mach-O entry stack size"));
                }
            }
            LC_THREAD | LC_UNIXTHREAD => {
                if thread_entry.is_some() || entryoff.is_some() {
                    return Err(Error::Unsupported("duplicate Mach-O thread command"));
                }
                thread_entry = Some(parse_thread_state(&mut r, target, width, cmdsize)?);
            }
            LC_LOAD_DYLINKER => {
                mark_singleton(
                    &mut load_dylinker,
                    "duplicate Mach-O dynamic-linker command",
                )?;
                parse_load_dylinker(&mut r, bytes, command_offset, cmdsize)?;
            }
            LC_BUILD_VERSION => {
                mark_singleton(&mut build_version, "duplicate Mach-O build-version command")?;
                parse_build_version(&mut r, cmdsize)?;
            }
            LC_DYLD_INFO_ONLY => {
                mark_singleton(&mut dyld_info, "duplicate Mach-O dyld-info command")?;
                parse_dyld_info(&mut r, cmdsize)?;
            }
            LC_DYSYMTAB => {
                let parsed = parse_dysymtab(&mut r, cmdsize)?;
                if dysymtab.replace(parsed).is_some() {
                    return Err(Error::Unsupported("duplicate Mach-O dynamic symbol table"));
                }
            }
            LC_CODE_SIGNATURE => {
                require_u32(
                    cmdsize,
                    CODE_SIGNATURE_COMMAND_SIZE,
                    "unsupported Mach-O code-signature command size",
                )?;
                let parsed = CodeSignature {
                    offset: r.read_u32()?,
                    size: r.read_u32()?,
                };
                if code_signature.replace(parsed).is_some() {
                    return Err(Error::Unsupported("duplicate Mach-O code signature"));
                }
            }
            _ => return Err(Error::Unsupported("unsupported Mach-O load command")),
        }
        r.seek(cmd_end)?;
    }
    if r.position() != commands_end {
        return Err(Error::Malformed("load commands do not match sizeofcmds"));
    }
    if kind == ObjectKind::Relocatable {
        if segments.len() != 1
            || segments.first().is_none_or(|s| !s.name.is_empty())
            || load_dylinker
            || build_version
            || dyld_info
            || entryoff.is_some()
            || thread_entry.is_some()
            || symtab.is_none()
            || dysymtab.is_some()
            || code_signature.is_some()
            || !dylibs.is_empty()
        {
            return Err(Error::Unsupported(
                "noncanonical Mach-O relocatable object command set",
            ));
        }
        return Ok(Parsed {
            width,
            target,
            kind,
            entry: None,
            sections,
            segments,
            dylibs,
            symtab,
        });
    }
    let code_signature = validate_canonical_executable_commands(
        &segments,
        load_dylinker,
        build_version,
        dyld_info,
        entryoff,
        thread_entry,
        symtab,
        dysymtab,
        code_signature,
    )?;
    validate_dysymtab(dysymtab, symtab)?;
    reject_executable_relocation_tables(&sections)?;
    if !dylibs.is_empty() {
        validate_dylib_projection(
            bytes,
            width,
            symtab.ok_or(Error::Malformed("Mach-O dylib image has no symbol table"))?,
            &dylibs,
        )?;
    }
    let has_text_section = sections
        .iter()
        .any(|section| section_kind(section) == SectionKind::Text);
    let main_entry = resolve_main_entry(entryoff, &text_segment)?;
    let entry = if has_text_section {
        main_entry
    } else if entryoff == Some(u64_from_usize(commands_end)) {
        None
    } else {
        return Err(Error::Malformed("entry has no text section"));
    };
    validate_entry_section(entry, &sections)?;
    validate_code_signature(
        bytes,
        code_signature,
        text_segment.filesize,
        kind == ObjectKind::Executable,
    )?;
    Ok(Parsed {
        width,
        target,
        kind,
        entry,
        sections,
        segments,
        dylibs,
        symtab,
    })
}

fn reject_executable_relocation_tables(sections: &[SectionRecord]) -> Result<()> {
    if sections.iter().any(|section| section.nreloc != 0) {
        return Err(Error::Unsupported(
            "Mach-O executable relocation tables are not modeled",
        ));
    }
    Ok(())
}

fn validate_dylib_projection(
    bytes: &[u8],
    width: Width,
    symtab: Symtab,
    dylibs: &[String],
) -> Result<()> {
    for (index, dylib) in dylibs.iter().enumerate() {
        if dylibs.get(..index).is_some_and(|seen| seen.contains(dylib)) {
            return Err(Error::Unsupported("duplicate Mach-O dylib command"));
        }
    }
    let symbol_bytes = bytes_at(
        bytes,
        u64::from(symtab.symoff),
        u64::from(symtab.nsyms) * u64::from(width.nlist_size()),
    )?;
    let mut referenced = Vec::new();
    referenced.resize(dylibs.len(), false);
    let mut r = ByteReader::new(symbol_bytes, Endianness::Little);
    for _ in 0..symtab.nsyms {
        r.skip(4)?;
        let n_type = r.read_u8()?;
        r.skip(1)?;
        let desc = r.read_u16()?;
        let _ = read_addr(&mut r, width)?;
        if n_type & N_TYPE == N_UNDF {
            let ordinal = usize::from((desc & N_DESC_LIBRARY_ORDINAL_MASK) >> 8);
            if let Some(slot) = ordinal
                .checked_sub(1)
                .and_then(|index| referenced.get_mut(index))
            {
                *slot = true;
            }
        }
    }
    for (index, is_referenced) in referenced.iter().enumerate() {
        if *is_referenced {
            continue;
        }
        let is_synthesized_libsystem = index + 1 == dylibs.len()
            && dylibs
                .get(index)
                .is_some_and(|dylib| dylib == LIBSYSTEM_PATH)
            && referenced.iter().any(|referenced| *referenced);
        if !is_synthesized_libsystem {
            return Err(Error::Unsupported("unreferenced Mach-O dylib command"));
        }
    }
    Ok(())
}

fn validate_entry_section(entry: Option<u64>, sections: &[SectionRecord]) -> Result<()> {
    let Some(entry) = entry else {
        return Ok(());
    };
    for section in sections
        .iter()
        .filter(|section| section_kind(section) == SectionKind::Text)
    {
        let end = section
            .addr
            .checked_add(section.size)
            .ok_or(Error::ValueOutOfRange("Mach-O text section range"))?;
        if section.addr <= entry && entry < end {
            return Ok(());
        }
    }
    Err(Error::Malformed(
        "Mach-O entry is outside every text section",
    ))
}

fn mark_singleton(seen: &mut bool, message: &'static str) -> Result<()> {
    if core::mem::replace(seen, true) {
        Err(Error::Unsupported(message))
    } else {
        Ok(())
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the canonical command contract checks each independently parsed singleton"
)]
fn validate_canonical_executable_commands(
    segments: &[SegmentRecord],
    load_dylinker: bool,
    build_version: bool,
    dyld_info: bool,
    entryoff: Option<u64>,
    thread_entry: Option<u64>,
    symtab: Option<Symtab>,
    dysymtab: Option<Dysymtab>,
    code_signature: Option<CodeSignature>,
) -> Result<CodeSignature> {
    let code_signature = code_signature.ok_or(Error::Unsupported(
        "incomplete canonical Mach-O executable command set",
    ))?;
    if !load_dylinker
        || !build_version
        || !dyld_info
        || entryoff.is_none()
        || thread_entry.is_some()
        || symtab.is_none()
        || dysymtab.is_none()
    {
        return Err(Error::Unsupported(
            "incomplete canonical Mach-O executable command set",
        ));
    }
    for (name, expected) in [("__PAGEZERO", 1_usize), ("__TEXT", 1), ("__LINKEDIT", 1)] {
        if segments
            .iter()
            .filter(|segment| segment.name == name)
            .count()
            != expected
        {
            return Err(Error::Unsupported(
                "noncanonical Mach-O executable segment set",
            ));
        }
    }
    if segments
        .iter()
        .filter(|segment| segment.name == "__DATA")
        .count()
        > 1
    {
        return Err(Error::Unsupported(
            "noncanonical Mach-O executable segment set",
        ));
    }
    Ok(code_signature)
}

fn thread_state_layout(architecture: Architecture) -> Result<ThreadStateLayout> {
    let layout = match architecture {
        Architecture::X86 => ThreadStateLayout {
            flavor: X86_THREAD_STATE32,
            count: X86_THREAD_STATE32_COUNT,
            pc_offset: 10 * 4,
        },
        Architecture::X86_64 => ThreadStateLayout {
            flavor: X86_THREAD_STATE64,
            count: X86_THREAD_STATE64_COUNT,
            pc_offset: 16 * 8,
        },
        Architecture::Arm => ThreadStateLayout {
            flavor: ARM_THREAD_STATE,
            count: ARM_THREAD_STATE_COUNT,
            pc_offset: 15 * 4,
        },
        Architecture::Aarch64 => ThreadStateLayout {
            flavor: ARM_THREAD_STATE64,
            count: ARM_THREAD_STATE64_COUNT,
            pc_offset: 32 * 8,
        },
        _ => return Err(Error::Unsupported("unsupported Mach-O thread architecture")),
    };
    Ok(layout)
}

fn parse_thread_state(
    r: &mut ByteReader<'_>,
    target: TargetSpec,
    width: Width,
    cmdsize: u32,
) -> Result<u64> {
    let layout = thread_state_layout(target.arch)?;
    require_u32(
        r.read_u32()?,
        layout.flavor,
        "unsupported Mach-O thread-state flavor",
    )?;
    require_u32(
        r.read_u32()?,
        layout.count,
        "unsupported Mach-O thread-state count",
    )?;
    let state_size = layout
        .count
        .checked_mul(4)
        .ok_or(Error::ValueOutOfRange("Mach-O thread-state size"))?;
    let expected_size = THREAD_COMMAND_HEADER_SIZE
        .checked_add(state_size)
        .ok_or(Error::ValueOutOfRange("Mach-O thread command size"))?;
    require_u32(
        cmdsize,
        expected_size,
        "unsupported Mach-O thread command size",
    )?;
    let state = r.read_bytes(usize_from_u32(state_size))?;
    let mut state_reader = ByteReader::new(state, Endianness::Little);
    state_reader.skip(layout.pc_offset)?;
    read_addr(&mut state_reader, width)
}

fn resolve_main_entry(entryoff: Option<u64>, text: &TextSegmentFacts) -> Result<Option<u64>> {
    let Some(entryoff) = entryoff else {
        return Ok(None);
    };
    let vmaddr = text
        .vmaddr
        .ok_or(Error::Malformed("Mach-O entry has no __TEXT segment"))?;
    let fileoff = text
        .fileoff
        .ok_or(Error::Malformed("Mach-O entry has no __TEXT segment"))?;
    let filesize = text
        .filesize
        .ok_or(Error::Malformed("Mach-O entry has no __TEXT segment"))?;
    let file_end = fileoff
        .checked_add(filesize)
        .ok_or(Error::ValueOutOfRange("Mach-O text file range"))?;
    if entryoff < fileoff || entryoff >= file_end {
        return Err(Error::Malformed(
            "Mach-O entry offset is outside the __TEXT file range",
        ));
    }
    let displacement = entryoff
        .checked_sub(fileoff)
        .ok_or(Error::ValueOutOfRange("Mach-O entry offset"))?;
    vmaddr
        .checked_add(displacement)
        .map(Some)
        .ok_or(Error::ValueOutOfRange("entry"))
}

fn parse_load_dylib(
    r: &mut ByteReader<'_>,
    bytes: &[u8],
    _width: Width,
    command_offset: usize,
    cmdsize: u32,
) -> Result<String> {
    if cmdsize < DYLIB_COMMAND_HEADER_SIZE {
        return Err(Error::Malformed("short Mach-O dylib command"));
    }
    let name_offset = r.read_u32()?;
    require_u32(
        name_offset,
        DYLIB_COMMAND_HEADER_SIZE,
        "unsupported Mach-O dylib name offset",
    )?;
    require_u32(r.read_u32()?, 0, "unsupported Mach-O dylib timestamp")?;
    require_u32(
        r.read_u32()?,
        MIN_MACOS_VERSION,
        "unsupported Mach-O dylib version",
    )?;
    require_u32(
        r.read_u32()?,
        MIN_MACOS_VERSION,
        "unsupported Mach-O dylib compatibility version",
    )?;
    let path = read_command_string(bytes, command_offset, cmdsize, name_offset)?;
    let raw_size = usize_from_u32(DYLIB_COMMAND_HEADER_SIZE)
        .checked_add(path.len())
        .and_then(|value| value.checked_add(1))
        .ok_or(Error::ValueOutOfRange("Mach-O dylib command size"))?;
    let expected_size = raw_size
        .checked_add(7)
        .map(|value| value & !7)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(Error::ValueOutOfRange("Mach-O dylib command size"))?;
    require_u32(
        cmdsize,
        expected_size,
        "unsupported Mach-O dylib command padding",
    )?;
    require_zero_string_padding(bytes, command_offset, cmdsize, name_offset, &path)?;
    Ok(path)
}

fn parse_load_dylinker(
    r: &mut ByteReader<'_>,
    bytes: &[u8],
    command_offset: usize,
    cmdsize: u32,
) -> Result<()> {
    require_u32(
        cmdsize,
        DYLINKER_COMMAND_SIZE,
        "unsupported Mach-O dynamic-linker command size",
    )?;
    let name_offset = r.read_u32()?;
    require_u32(
        name_offset,
        12,
        "unsupported Mach-O dynamic-linker name offset",
    )?;
    let path = read_command_string(bytes, command_offset, cmdsize, name_offset)?;
    if path != DYLD_PATH {
        return Err(Error::Unsupported("unsupported Mach-O dynamic linker"));
    }
    require_zero_string_padding(bytes, command_offset, cmdsize, name_offset, &path)
}

fn require_zero_string_padding(
    bytes: &[u8],
    command_offset: usize,
    cmdsize: u32,
    string_offset: u32,
    value: &str,
) -> Result<()> {
    let padding_start = command_offset
        .checked_add(usize_from_u32(string_offset))
        .and_then(|start| start.checked_add(value.len()))
        .and_then(|end| end.checked_add(1))
        .ok_or(Error::ValueOutOfRange("Mach-O command padding"))?;
    let command_end = command_offset
        .checked_add(usize_from_u32(cmdsize))
        .ok_or(Error::ValueOutOfRange("Mach-O command padding"))?;
    if bytes
        .get(padding_start..command_end)
        .ok_or(Error::Malformed("Mach-O command padding"))?
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(Error::Unsupported("nonzero Mach-O command padding"));
    }
    Ok(())
}

fn parse_build_version(r: &mut ByteReader<'_>, cmdsize: u32) -> Result<()> {
    require_u32(
        cmdsize,
        BUILD_VERSION_COMMAND_SIZE,
        "unsupported Mach-O build-version command size",
    )?;
    for (expected, message) in [
        (PLATFORM_MACOS, "unsupported Mach-O platform"),
        (MIN_MACOS_VERSION, "unsupported Mach-O minimum OS version"),
        (MIN_MACOS_VERSION, "unsupported Mach-O SDK version"),
        (0, "unsupported Mach-O build tool records"),
    ] {
        require_u32(r.read_u32()?, expected, message)?;
    }
    Ok(())
}

fn parse_dyld_info(r: &mut ByteReader<'_>, cmdsize: u32) -> Result<()> {
    require_u32(
        cmdsize,
        DYLD_INFO_COMMAND_SIZE,
        "unsupported Mach-O dyld-info command size",
    )?;
    for _ in 0..10 {
        require_u32(r.read_u32()?, 0, "unsupported nonempty Mach-O dyld info")?;
    }
    Ok(())
}

fn parse_dysymtab(r: &mut ByteReader<'_>, cmdsize: u32) -> Result<Dysymtab> {
    require_u32(
        cmdsize,
        DYSYMTAB_COMMAND_SIZE,
        "unsupported Mach-O dynamic-symbol command size",
    )?;
    require_u32(r.read_u32()?, 0, "unsupported Mach-O local-symbol index")?;
    let nlocalsym = r.read_u32()?;
    require_u32(
        r.read_u32()?,
        nlocalsym,
        "unsupported Mach-O external-symbol index",
    )?;
    let nextdefsym = r.read_u32()?;
    let iundefsym = nlocalsym
        .checked_add(nextdefsym)
        .ok_or(Error::ValueOutOfRange("Mach-O dynamic-symbol counts"))?;
    require_u32(
        r.read_u32()?,
        iundefsym,
        "unsupported Mach-O undefined-symbol index",
    )?;
    let nundefsym = r.read_u32()?;
    for _ in 0..12 {
        require_u32(
            r.read_u32()?,
            0,
            "unsupported Mach-O dynamic-symbol auxiliary table",
        )?;
    }
    Ok(Dysymtab {
        nlocalsym,
        nextdefsym,
        nundefsym,
    })
}

fn validate_dysymtab(dysymtab: Option<Dysymtab>, symtab: Option<Symtab>) -> Result<()> {
    let Some(dysymtab) = dysymtab else {
        return Ok(());
    };
    let symtab = symtab.ok_or(Error::Malformed(
        "Mach-O dynamic symbol table has no symbol table",
    ))?;
    let count = dysymtab
        .nlocalsym
        .checked_add(dysymtab.nextdefsym)
        .and_then(|value| value.checked_add(dysymtab.nundefsym))
        .ok_or(Error::ValueOutOfRange("Mach-O dynamic-symbol counts"))?;
    require_u32(
        count,
        symtab.nsyms,
        "Mach-O dynamic-symbol counts disagree with symbol table",
    )
}

fn validate_code_signature(
    bytes: &[u8],
    signature: CodeSignature,
    text_filesize: Option<u64>,
    verify_payload: bool,
) -> Result<()> {
    let expected = if verify_payload {
        Some(codesign::build(
            bytes,
            SIGNING_IDENTIFIER,
            u64::from(signature.offset),
            text_filesize.ok_or(Error::Malformed(
                "Mach-O code signature has no text segment",
            ))?,
        )?)
    } else {
        None
    };
    let actual = bytes_at(
        bytes,
        u64::from(signature.offset),
        u64::from(signature.size),
    )?;
    let end = u64::from(signature.offset)
        .checked_add(u64::from(signature.size))
        .ok_or(Error::ValueOutOfRange("Mach-O code signature"))?;
    if end != u64_from_usize(bytes.len()) {
        return Err(Error::Unsupported(
            "unsupported Mach-O code-signature range",
        ));
    }
    require_u32(
        signature.size,
        codesign::signature_size(SIGNING_IDENTIFIER, u64::from(signature.offset)),
        "unsupported Mach-O code-signature size",
    )?;
    let Some(expected) = expected else {
        return Ok(());
    };
    if actual != expected {
        return Err(Error::Unsupported("unsupported Mach-O code signature"));
    }
    Ok(())
}

fn target_for(cputype: u32, width: Width) -> Result<TargetSpec> {
    let spec = match (cputype, width) {
        (CPU_TYPE_ARM64, Width::W64) => TargetSpec::aarch64(),
        (CPU_TYPE_X86_64, Width::W64) => TargetSpec::x86_64(),
        (CPU_TYPE_I386, Width::W32) => TargetSpec::x86(),
        (CPU_TYPE_ARM, Width::W32) => TargetSpec::arm(),
        _ => return Err(Error::Unsupported("unsupported Mach-O architecture")),
    };
    Ok(spec)
}

#[cfg(test)]
fn parse_segment(
    r: &mut ByteReader<'_>,
    bytes: &[u8],
    width: Width,
    cmdsize: u32,
    sections: &mut Vec<SectionRecord>,
    segments: &mut Vec<SegmentRecord>,
    text_segment: &mut TextSegmentFacts,
) -> Result<()> {
    parse_segment_for_kind(
        r,
        bytes,
        width,
        ObjectKind::Executable,
        cmdsize,
        sections,
        segments,
        text_segment,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "segment parsing coordinates reader state, object kind, and accumulated section/segment lists"
)]
fn parse_segment_for_kind(
    r: &mut ByteReader<'_>,
    bytes: &[u8],
    width: Width,
    kind: ObjectKind,
    cmdsize: u32,
    sections: &mut Vec<SectionRecord>,
    segments: &mut Vec<SegmentRecord>,
    text_segment: &mut TextSegmentFacts,
) -> Result<()> {
    let segname = fixed_name(r.read_bytes(16)?)?;
    let vmaddr = read_addr(r, width)?;
    let vmsize = read_addr(r, width)?;
    let fileoff = read_addr(r, width)?;
    let filesize = read_addr(r, width)?;
    let maxprot = r.read_u32()?;
    let initprot = r.read_u32()?;
    let nsects = r.read_u32()?;
    let flags = r.read_u32()?;
    if maxprot != initprot {
        return Err(Error::Unsupported(
            "Mach-O maximum and initial segment protections differ",
        ));
    }
    if initprot & !(VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE) != 0 {
        return Err(Error::Unsupported("unsupported Mach-O segment protection"));
    }
    require_u32(flags, 0, "unsupported Mach-O segment flags")?;
    let expected_protection = match segname.as_str() {
        "" if kind == ObjectKind::Relocatable => VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
        "__PAGEZERO" => 0,
        "__TEXT" => VM_PROT_READ | VM_PROT_EXECUTE,
        "__DATA" => VM_PROT_READ | VM_PROT_WRITE,
        "__LINKEDIT" => VM_PROT_READ,
        _ => return Err(Error::Unsupported("unsupported Mach-O segment name")),
    };
    require_u32(
        initprot,
        expected_protection,
        "unsupported Mach-O segment protection",
    )?;
    check_range(bytes, fileoff, filesize)?;
    if segname == "__TEXT" {
        if text_segment.vmaddr.is_some()
            || text_segment.fileoff.is_some()
            || text_segment.filesize.is_some()
        {
            return Err(Error::Unsupported("duplicate Mach-O text segment"));
        }
        text_segment.vmaddr = Some(vmaddr);
        text_segment.fileoff = Some(fileoff);
        text_segment.filesize = Some(filesize);
    }
    let expected = width
        .section_size()
        .checked_mul(nsects)
        .and_then(|value| {
            value.checked_add(if width.is_64() {
                SEGMENT_COMMAND_64_SIZE
            } else {
                SEGMENT_COMMAND_32_SIZE
            })
        })
        .ok_or(Error::ValueOutOfRange("segment command"))?;
    if cmdsize != expected {
        return Err(Error::Malformed(
            "segment command has inconsistent section count",
        ));
    }
    let first_section = sections.len();
    for _ in 0..nsects {
        let section = parse_section(r, bytes, width)?;
        validate_section_in_segment(&section, &segname, vmaddr, vmsize, fileoff, filesize)?;
        sections.push(section);
    }
    segments.push(SegmentRecord {
        name: segname,
        addr: vmaddr,
        size: vmsize,
        flags: flags_from_prot(initprot),
        first_section,
        section_count: usize_from_u32(nsects),
    });
    Ok(())
}

fn read_addr(r: &mut ByteReader<'_>, width: Width) -> Result<u64> {
    match width {
        Width::W32 => Ok(u64::from(r.read_u32()?)),
        Width::W64 => r.read_u64(),
    }
}

fn parse_section(r: &mut ByteReader<'_>, bytes: &[u8], width: Width) -> Result<SectionRecord> {
    let sectname = fixed_name(r.read_bytes(16)?)?;
    let segname = fixed_name(r.read_bytes(16)?)?;
    let addr = read_addr(r, width)?;
    let size = read_addr(r, width)?;
    let offset = r.read_u32()?;
    let align_exp = r.read_u32()?;
    let reloff = r.read_u32()?;
    let nreloc = r.read_u32()?;
    let flags = r.read_u32()?;
    require_u32(
        r.read_u32()?,
        0,
        "unsupported Mach-O section reserved field",
    )?;
    require_u32(
        r.read_u32()?,
        0,
        "unsupported Mach-O section reserved field",
    )?;
    if width.is_64() {
        require_u32(
            r.read_u32()?,
            0,
            "unsupported Mach-O section reserved field",
        )?;
    }
    if !matches!(
        flags & SECTION_TYPE_MASK,
        S_REGULAR | S_ZEROFILL | S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL
    ) {
        return Err(Error::Unsupported("unsupported Mach-O section type"));
    }
    if align_exp >= 64 {
        return Err(Error::ValueOutOfRange("Mach-O section alignment"));
    }
    if nreloc == 0 && reloff != 0 {
        return Err(Error::Unsupported("nonzero empty Mach-O relocation offset"));
    }
    if nreloc != 0 {
        let reloc_bytes = u64::from(nreloc) * 8;
        check_range(bytes, u64::from(reloff), reloc_bytes)?;
    }
    let record = SectionRecord {
        sectname,
        segname,
        addr,
        size,
        offset,
        align_exp,
        reloff,
        nreloc,
        flags,
    };
    let kind = section_kind(&record);
    let stype = flags & SECTION_TYPE_MASK;
    let expected_flags = if kind == SectionKind::Text {
        S_TEXT_FLAGS
    } else if kind == SectionKind::Bss {
        if stype == S_THREAD_LOCAL_ZEROFILL {
            S_THREAD_LOCAL_ZEROFILL
        } else {
            S_ZEROFILL
        }
    } else if kind == SectionKind::Data && stype == S_THREAD_LOCAL_REGULAR {
        S_THREAD_LOCAL_REGULAR
    } else {
        S_REGULAR
    };
    require_u32(flags, expected_flags, "unsupported Mach-O section flags")?;
    Ok(record)
}

fn validate_section_in_segment(
    section: &SectionRecord,
    segment_name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
) -> Result<()> {
    let kind = section_kind(section);
    let expected_segment = if matches!(kind, SectionKind::Data | SectionKind::Bss) {
        "__DATA"
    } else {
        "__TEXT"
    };
    if segment_name.is_empty() {
        if section.segname != expected_segment {
            return Err(Error::Unsupported(
                "unsupported Mach-O section/segment combination",
            ));
        }
    } else {
        if section.segname != segment_name {
            return Err(Error::Malformed("Mach-O section names a different segment"));
        }
        if segment_name != expected_segment {
            return Err(Error::Unsupported(
                "unsupported Mach-O section/segment combination",
            ));
        }
    }
    require_contained_range(
        section.addr,
        section.size,
        vmaddr,
        vmsize,
        "Mach-O section exceeds segment VM range",
    )?;
    if kind != SectionKind::Bss {
        require_contained_range(
            u64::from(section.offset),
            section.size,
            fileoff,
            filesize,
            "Mach-O section exceeds segment file range",
        )?;
    } else if section.offset != 0 {
        return Err(Error::Unsupported("file-backed Mach-O zerofill section"));
    }
    Ok(())
}

fn require_contained_range(
    start: u64,
    size: u64,
    outer_start: u64,
    outer_size: u64,
    message: &'static str,
) -> Result<()> {
    let end = start
        .checked_add(size)
        .ok_or(Error::ValueOutOfRange("Mach-O range"))?;
    let outer_end = outer_start
        .checked_add(outer_size)
        .ok_or(Error::ValueOutOfRange("Mach-O range"))?;
    if start < outer_start || end > outer_end {
        return Err(Error::Malformed(message));
    }
    Ok(())
}

fn add_section(
    module: &mut ObjectModule,
    bytes: &[u8],
    record: &SectionRecord,
) -> Result<SectionId> {
    let name = module.intern(&record.sectname)?;
    let kind = section_kind(record);
    let file_size = if kind == SectionKind::Bss {
        0
    } else {
        record.size
    };
    let source = if file_size == 0 {
        &[][..]
    } else {
        bytes_at(bytes, u64::from(record.offset), file_size)?
    };
    let mut data = Vec::new();
    data.try_reserve_exact(source.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("Mach-O projected section data"))?;
    data.extend_from_slice(source);
    module.add_section(Section {
        name,
        kind,
        address: record.addr,
        align: 1_u64.checked_shl(record.align_exp).unwrap_or(0),
        flags: section_flags(record),
        data,
        size: record.size,
    })
}

fn validate_section_materialization(bytes: &[u8], sections: &[SectionRecord]) -> Result<()> {
    validate_section_materialization_with_limit(bytes, sections, MAX_PROJECTED_SECTION_BYTES)
}

fn validate_section_materialization_with_limit(
    bytes: &[u8],
    sections: &[SectionRecord],
    limit: u64,
) -> Result<()> {
    let mut ranges = Vec::new();
    let mut total = 0_u64;
    for section in sections {
        if section_kind(section) == SectionKind::Bss || section.size == 0 {
            continue;
        }
        let start = u64::from(section.offset);
        let end = start
            .checked_add(section.size)
            .ok_or(Error::ValueOutOfRange("Mach-O section file range"))?;
        check_range(bytes, start, section.size)?;
        if ranges
            .iter()
            .any(|(previous_start, previous_end)| start < *previous_end && *previous_start < end)
        {
            return Err(Error::Unsupported("overlapping Mach-O section file ranges"));
        }
        ranges.push((start, end));
        total = total
            .checked_add(section.size)
            .ok_or(Error::ValueOutOfRange("Mach-O projected section data"))?;
        if total > limit {
            return Err(Error::ValueOutOfRange("Mach-O projected section data"));
        }
    }
    Ok(())
}

fn add_segment(
    module: &mut ObjectModule,
    segment: &SegmentRecord,
    ids: &[SectionId],
) -> Result<()> {
    let name = module.intern(&segment.name)?;
    let end = segment
        .first_section
        .checked_add(segment.section_count)
        .ok_or(Error::ValueOutOfRange("segment sections"))?;
    let mut sections = Vec::new();
    let slice = ids
        .get(segment.first_section..end)
        .ok_or(Error::Malformed("segment section range"))?;
    sections.extend_from_slice(slice);
    module.add_segment(Segment {
        name,
        address: segment.addr,
        vm_size: segment.size,
        flags: segment.flags,
        sections,
    });
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "symbol decoding validates coordinated nlist, section, linkage, and ordinal state"
)]
fn read_symbols(
    module: &mut ObjectModule,
    bytes: &[u8],
    width: Width,
    symtab: Symtab,
    section_ids: &[SectionId],
    dylibs: &[String],
) -> Result<Vec<SymbolId>> {
    let is_relocatable = module.kind() == ObjectKind::Relocatable;
    let entry_size = width.nlist_size();
    check_range(
        bytes,
        u64::from(symtab.symoff),
        u64::from(symtab.nsyms) * u64::from(entry_size),
    )?;
    check_range(bytes, u64::from(symtab.stroff), u64::from(symtab.strsize))?;
    let mut ids = Vec::new();
    let symbol_bytes_len = u64::from(symtab.nsyms) * u64::from(entry_size);
    let symbol_bytes = bytes_at(bytes, u64::from(symtab.symoff), symbol_bytes_len)?;
    let mut r = ByteReader::new(symbol_bytes, Endianness::Little);
    let mut pending_imports = Vec::new();
    for _ in 0..symtab.nsyms {
        let strx = r.read_u32()?;
        let n_type = r.read_u8()?;
        let sect = r.read_u8()?;
        let desc = r.read_u16()?;
        let raw_value = read_addr(&mut r, width)?;
        let name_text = string_at(bytes, symtab.stroff, symtab.strsize, strx)?;
        let name = module.intern(&name_text)?;
        if n_type & (N_STAB | N_PEXT) != 0 {
            return Err(Error::Unsupported("Mach-O STABS/private symbol"));
        }
        let symbol_type = n_type & N_TYPE;
        if !matches!(symbol_type, N_UNDF | N_ABS | N_SECT) {
            return Err(Error::Unsupported("Mach-O symbol type"));
        }
        validate_symbol_description(n_type, symbol_type, desc, raw_value, is_relocatable)?;
        let common = is_relocatable && symbol_type == N_UNDF && raw_value != 0;
        let undefined = symbol_type == N_UNDF && !common;
        let ordinal = u8::try_from((desc & N_DESC_LIBRARY_ORDINAL_MASK) >> 8)
            .ok()
            .ok_or(Error::ValueOutOfRange("Mach-O library ordinal"))?;
        let imported = !is_relocatable && undefined && ordinal != 0;
        let section = match (symbol_type, sect) {
            (N_SECT, 1..) => section_ids.get(usize::from(sect) - 1).copied(),
            (N_SECT, 0) => return Err(Error::Malformed("section symbol has no section")),
            (_, 0) => None,
            _ => return Err(Error::Malformed("non-section symbol has a section")),
        };
        if symbol_type == N_SECT && section.is_none() {
            return Err(Error::Malformed("symbol references missing section"));
        }
        let mut in_tls_section = false;
        if let Some(section_id) = section {
            let referenced = module
                .sections()
                .find_map(|(candidate, section)| (candidate == section_id).then_some(section))
                .ok_or(Error::Malformed("symbol references missing section"))?;
            in_tls_section = referenced.flags.tls;
            let section_end = referenced
                .address
                .checked_add(referenced.vm_size())
                .ok_or(Error::ValueOutOfRange("Mach-O section symbol range"))?;
            if raw_value < referenced.address || raw_value > section_end {
                return Err(Error::Malformed(
                    "Mach-O symbol value is outside its section",
                ));
            }
        }
        let flags = SymbolFlags {
            undefined,
            imported,
            exported: !is_relocatable && n_type & N_EXT != 0 && !undefined,
            common,
            signed_absolute: false,
            elf_type: None,
            elf_other: 0,
            visibility: SymbolVisibility::Default,
        };
        let weak = if undefined {
            desc & N_WEAK_REF != 0
        } else {
            desc & N_WEAK_DEF != 0
        };
        let binding = if weak {
            SymbolBinding::Weak
        } else if n_type & N_EXT == 0 {
            SymbolBinding::Local
        } else {
            SymbolBinding::Global
        };
        let entry = SymbolEntry {
            name,
            value: raw_value,
            size: 0,
            section,
            kind: if in_tls_section {
                SymbolKind::Tls
            } else {
                SymbolKind::None
            },
            binding,
            flags,
        };
        let id = module.add_symbol(entry)?;
        if imported {
            pending_imports.push((ordinal, name));
        }
        if flags.exported {
            module.add_export(Export {
                name,
                address: raw_value,
                ordinal: None,
            });
        }
        ids.push(id);
    }
    pending_imports.sort_by_key(|(ordinal, _)| *ordinal);
    for (ordinal, name) in pending_imports {
        add_symbol_import(module, name, ordinal, dylibs)?;
    }
    Ok(ids)
}

fn validate_symbol_description(
    n_type: u8,
    symbol_type: u8,
    desc: u16,
    raw_value: u64,
    allow_common: bool,
) -> Result<()> {
    let external = n_type & N_EXT != 0;
    if symbol_type == N_UNDF {
        if raw_value != 0 && !allow_common {
            return Err(Error::Unsupported("Mach-O common symbol"));
        }
        if !external {
            return Err(Error::Unsupported("local Mach-O undefined symbol"));
        }
        let allowed = N_DESC_LIBRARY_ORDINAL_MASK | N_WEAK_REF;
        if desc & !allowed != 0 {
            return Err(Error::Unsupported(
                "unsupported Mach-O undefined-symbol description",
            ));
        }
        return Ok(());
    }

    if desc & !N_WEAK_DEF != 0 {
        return Err(Error::Unsupported(
            "unsupported Mach-O defined-symbol description",
        ));
    }
    if desc & N_WEAK_DEF != 0 && !external {
        return Err(Error::Unsupported("local weak Mach-O definition"));
    }
    Ok(())
}

fn add_symbol_import(
    module: &mut ObjectModule,
    name: Symbol,
    ordinal: u8,
    dylibs: &[String],
) -> Result<()> {
    match ordinal {
        DYNAMIC_LOOKUP_ORDINAL => add_import(
            module,
            DYNAMIC_LOOKUP_LIBRARY_NAME,
            name,
            Some(u16::from(ordinal)),
        ),
        EXECUTABLE_ORDINAL => add_import(
            module,
            EXECUTABLE_LIBRARY_NAME,
            name,
            Some(u16::from(ordinal)),
        ),
        1.. => {
            let library = dylibs
                .get(usize::from(ordinal) - 1)
                .ok_or(Error::Malformed("Mach-O symbol library ordinal"))?;
            add_import(module, library, name, None)
        }
        0 => Err(Error::Malformed("zero Mach-O import ordinal")),
    }
}

fn add_import(
    module: &mut ObjectModule,
    library: &str,
    name: Symbol,
    ordinal: Option<u16>,
) -> Result<()> {
    let library = module.intern(library)?;
    module.add_import(Import {
        library,
        name,
        ordinal,
        hint: None,
    });
    Ok(())
}

fn read_relocations(
    module: &mut ObjectModule,
    bytes: &[u8],
    arch: Architecture,
    records: &[SectionRecord],
    section_ids: &[SectionId],
    symbol_ids: &[SymbolId],
) -> Result<()> {
    for (index, record) in records.iter().enumerate() {
        if record.nreloc == 0 {
            continue;
        }
        let section = section_ids
            .get(index)
            .copied()
            .ok_or(Error::Malformed("relocation section"))?;
        let mut r = ByteReader::new(
            bytes_at(
                bytes,
                u64::from(record.reloff),
                u64::from(record.nreloc) * 8,
            )?,
            Endianness::Little,
        );
        let mut fields = Vec::new();
        for _ in 0..record.nreloc {
            let address = r.read_u32()?;
            if address & 0x8000_0000 != 0 {
                return Err(Error::Unsupported("scattered Mach-O relocation"));
            }
            let word = r.read_u32()?;
            let symbol_num = word & 0x00FF_FFFF;
            let pcrel = (word >> 24) & 1 != 0;
            let len = (word >> 25) & 0x3;
            let extern_bit = (word >> 27) & 1 != 0;
            let rtype = (word >> 28) & 0xF;
            if !extern_bit {
                return Err(Error::Unsupported("local Mach-O relocation"));
            }
            let symbol_index = usize_from_u32(symbol_num);
            let symbol = symbol_ids
                .get(symbol_index)
                .copied()
                .ok_or(Error::Malformed("relocation references missing symbol"))?;
            let width = 1_u8
                .checked_shl(len)
                .ok_or(Error::ValueOutOfRange("relocation width"))?;
            let field_start = u64::from(address);
            let field_end = field_start
                .checked_add(u64::from(width))
                .ok_or(Error::ValueOutOfRange("relocation field"))?;
            if fields
                .iter()
                .any(|(start, end)| field_start < *end && *start < field_end)
            {
                return Err(Error::Unsupported("overlapping Mach-O relocation fields"));
            }
            fields.push((field_start, field_end));
            let kind = reloc_kind(arch, pcrel, len, rtype);
            let addend = if implicit_addend_is_plain(arch, pcrel, rtype, kind) {
                let raw = take_implicit_addend(module, section, u64::from(address), width)?;
                neutral_implicit_addend(arch, kind, width, record.addr, u64::from(address), raw)?
            } else {
                0
            };
            let relocation = Relocation {
                section,
                offset: u64::from(address),
                symbol,
                kind,
                addend,
            };
            if matches!(kind, RelocKind::Other(_)) {
                module.add_format_relocation(relocation, width, pcrel)?;
            } else {
                module.add_relocation_with_width(relocation, width)?;
            }
        }
    }
    Ok(())
}

const fn implicit_addend_is_plain(
    arch: Architecture,
    pcrel: bool,
    rtype: u32,
    kind: RelocKind,
) -> bool {
    if matches!(kind, RelocKind::Other(_)) {
        return false;
    }
    match arch {
        Architecture::X86 | Architecture::X86_64 => true,
        Architecture::Arm | Architecture::Aarch64 => !pcrel && rtype == 0,
        _ => false,
    }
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

fn neutral_implicit_addend(
    arch: Architecture,
    kind: RelocKind,
    width: u8,
    section_address: u64,
    offset: u64,
    raw: i64,
) -> Result<i64> {
    match arch {
        Architecture::X86 if normalized_implicit_addend(arch, kind) => {
            let place = section_address
                .checked_add(offset)
                .and_then(|value| i64::try_from(value).ok())
                .ok_or(Error::ValueOutOfRange("Mach-O relocation place"))?;
            raw.checked_add(place)
                .ok_or(Error::ValueOutOfRange("Mach-O relocation addend"))
        }
        Architecture::X86_64 if normalized_implicit_addend(arch, kind) => raw
            .checked_sub(i64::from(width))
            .ok_or(Error::ValueOutOfRange("Mach-O relocation addend")),
        _ => Ok(raw),
    }
}

fn take_implicit_addend(
    module: &mut ObjectModule,
    section: SectionId,
    offset: u64,
    width: u8,
) -> Result<i64> {
    let start = usize::try_from(offset)
        .ok()
        .ok_or(Error::ValueOutOfRange("relocation offset"))?;
    let end = start
        .checked_add(usize::from(width))
        .ok_or(Error::ValueOutOfRange("relocation field"))?;
    let field = module
        .section_mut(section)
        .data
        .get_mut(start..end)
        .ok_or(Error::Malformed("relocation field outside section data"))?;
    let addend = {
        let mut reader = ByteReader::new(field, Endianness::Little);
        match width {
            1 => i64::from(i8::from_le_bytes([reader.read_u8()?])),
            2 => i64::from(i16::from_le_bytes(reader.read_u16()?.to_le_bytes())),
            4 => i64::from(i32::from_le_bytes(reader.read_u32()?.to_le_bytes())),
            8 => i64::from_le_bytes(reader.read_u64()?.to_le_bytes()),
            _ => return Err(Error::Unsupported("Mach-O relocation field width")),
        }
    };
    field.fill(0);
    Ok(addend)
}

fn reloc_kind(arch: Architecture, pcrel: bool, len: u32, rtype: u32) -> RelocKind {
    if !pcrel && len == 3 && rtype == 0 {
        RelocKind::Absolute64
    } else if !pcrel && len == 2 && rtype == 0 {
        RelocKind::Absolute32
    } else if pcrel
        && len == 2
        && rtype == 2
        && matches!(arch, Architecture::X86_64 | Architecture::Aarch64)
    {
        RelocKind::PltRelative
    } else if pcrel
        && len == 2
        && ((rtype == 1 && arch == Architecture::X86_64)
            || (rtype == 0 && matches!(arch, Architecture::X86 | Architecture::Arm)))
    {
        RelocKind::Relative32
    } else if pcrel && len == 3 && rtype == 0 && arch == Architecture::X86 {
        RelocKind::Relative64
    } else if pcrel
        && len == 2
        && ((arch == Architecture::X86_64 && rtype == 4)
            || (arch == Architecture::Aarch64 && rtype == 5))
    {
        RelocKind::GotRelative
    } else {
        RelocKind::Other(rtype)
    }
}

fn section_kind(record: &SectionRecord) -> SectionKind {
    let stype = record.flags & SECTION_TYPE_MASK;
    if matches!(stype, S_ZEROFILL | S_THREAD_LOCAL_ZEROFILL) {
        SectionKind::Bss
    } else if record.sectname == "__text" || record.flags & S_TEXT_FLAGS == S_TEXT_FLAGS {
        SectionKind::Text
    } else if record.segname == "__DATA" || stype == S_THREAD_LOCAL_REGULAR {
        SectionKind::Data
    } else if record.sectname == "__const" || record.sectname == "__cstring" {
        SectionKind::ReadOnlyData
    } else if record.sectname.starts_with("__debug") {
        SectionKind::Debug
    } else {
        SectionKind::Other
    }
}

fn section_flags(record: &SectionRecord) -> SectionFlags {
    let stype = record.flags & SECTION_TYPE_MASK;
    if matches!(stype, S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL) {
        return SectionFlags::data().with_tls();
    }
    match section_kind(record) {
        SectionKind::Text => SectionFlags::code(),
        SectionKind::Data | SectionKind::Bss => SectionFlags::data(),
        SectionKind::ReadOnlyData | SectionKind::Debug | SectionKind::Other => {
            SectionFlags::read_only()
        }
    }
}

fn flags_from_prot(prot: u32) -> SectionFlags {
    SectionFlags {
        read: prot & 0x1 != 0,
        write: prot & 0x2 != 0,
        execute: prot & 0x4 != 0,
        tls: false,
    }
}

fn fixed_name(bytes: &[u8]) -> Result<String> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let text = core::str::from_utf8(bytes.split_at(end).0)
        .ok()
        .ok_or(Error::Malformed("invalid UTF-8 Mach-O name"))?;
    Ok(text.into())
}

fn read_command_string(
    bytes: &[u8],
    command_start: usize,
    cmdsize: u32,
    offset: u32,
) -> Result<String> {
    if offset >= cmdsize {
        return Err(Error::Malformed("load-command string offset"));
    }
    let start = command_start.saturating_add(usize_from_u32(offset));
    let end_limit = command_start.saturating_add(usize_from_u32(cmdsize));
    let slice = bytes
        .get(start..end_limit)
        .ok_or(Error::Malformed("load-command string"))?;
    let nul = slice
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::Malformed("unterminated load-command string"))?;
    let text = core::str::from_utf8(slice.split_at(nul).0)
        .ok()
        .ok_or(Error::Malformed("invalid UTF-8 load-command string"))?;
    Ok(text.into())
}

fn string_at(bytes: &[u8], stroff: u32, strsize: u32, strx: u32) -> Result<String> {
    if strx >= strsize {
        return Err(Error::Malformed("string-table index out of bounds"));
    }
    let base = u64::from(stroff) + u64::from(strx);
    let remaining = strsize - strx;
    let slice = bytes_at(bytes, base, u64::from(remaining))?;
    let nul = slice
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::Malformed("unterminated string-table entry"))?;
    let text = core::str::from_utf8(slice.split_at(nul).0)
        .ok()
        .ok_or(Error::Malformed("invalid UTF-8 string-table entry"))?;
    Ok(text.into())
}

fn bytes_at(bytes: &[u8], offset: u64, size: u64) -> Result<&[u8]> {
    let end = offset
        .checked_add(size)
        .ok_or(Error::ValueOutOfRange("range"))?;
    let start = usize_from_u64(offset);
    let end = usize_from_u64(end);
    let needed = usize_from_u64(size);
    let len = bytes.len();
    bytes.get(start..end).ok_or(Error::UnexpectedEof {
        offset: start,
        needed,
        len,
    })
}

fn check_range(bytes: &[u8], offset: u64, size: u64) -> Result<()> {
    let end = offset
        .checked_add(size)
        .ok_or(Error::ValueOutOfRange("range"))?;
    if end > u64_from_usize(bytes.len()) {
        return Err(Error::UnexpectedEof {
            offset: usize_from_u64(offset),
            needed: usize_from_u64(size),
            len: bytes.len(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::{
        LC_LOAD_DYLINKER, MACH_HEADER_64_SIZE, MAIN_COMMAND_SIZE, N_SECT, S_REGULAR,
    };
    use alloc::{vec, vec::Vec};
    use stratum_oir::{PtrWidth, RelocKind, Symbol};

    fn push_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(buf: &mut Vec<u8>, value: u64) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_name(buf: &mut Vec<u8>, value: &[u8]) {
        let start = buf.len();
        buf.resize(start + 16, 0);
        let end = start + value.len();
        buf.get_mut(start..end).unwrap().copy_from_slice(value);
    }

    fn header(magic: u32, cputype: u32, ncmds: u32, sizeofcmds: u32) -> Vec<u8> {
        let mut buf = Vec::new();
        let width = if magic == MH_MAGIC_64 {
            Width::W64
        } else {
            Width::W32
        };
        push_u32(&mut buf, magic);
        push_u32(&mut buf, cputype);
        push_u32(&mut buf, cpu_subtype_for(cputype, width).unwrap_or(0));
        push_u32(&mut buf, 2);
        push_u32(&mut buf, ncmds);
        push_u32(&mut buf, sizeofcmds);
        push_u32(&mut buf, MH_FLAGS);
        if magic == MH_MAGIC_64 {
            push_u32(&mut buf, 0);
        }
        buf
    }

    fn one_symbol(n_type: u8, section: u8, desc: u16) -> (Vec<u8>, Symtab) {
        let mut bytes = Vec::new();
        push_u32(&mut bytes, 1);
        bytes.push(n_type);
        bytes.push(section);
        bytes.extend_from_slice(&desc.to_le_bytes());
        push_u64(&mut bytes, 0);
        bytes.extend_from_slice(b"\0s\0");
        (
            bytes,
            Symtab {
                symoff: 0,
                nsyms: 1,
                stroff: NLIST_64_SIZE,
                strsize: 3,
            },
        )
    }

    fn thread_image(magic: u32, cpu: u32, command: u32, entry: u64) -> Vec<u8> {
        let width = if magic == MH_MAGIC_64 {
            Width::W64
        } else {
            Width::W32
        };
        let target = target_for(cpu, width).unwrap();
        let layout = thread_state_layout(target.arch).unwrap();
        let state_size = layout.count * 4;
        let cmdsize = THREAD_COMMAND_HEADER_SIZE + state_size;
        let mut image = header(magic, cpu, 1, cmdsize);
        push_u32(&mut image, command);
        push_u32(&mut image, cmdsize);
        push_u32(&mut image, layout.flavor);
        push_u32(&mut image, layout.count);
        let state_start = image.len();
        image.resize(state_start + usize_from_u32(state_size), 0);
        let pc_start = state_start + layout.pc_offset;
        match width {
            Width::W32 => image
                .get_mut(pc_start..pc_start + 4)
                .unwrap()
                .copy_from_slice(&u32::try_from(entry).unwrap().to_le_bytes()),
            Width::W64 => image
                .get_mut(pc_start..pc_start + 8)
                .unwrap()
                .copy_from_slice(&entry.to_le_bytes()),
        }
        image
    }

    fn empty_module() -> ObjectModule {
        ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64())
    }

    fn symbol_name(module: &mut ObjectModule, name: &str) -> Symbol {
        module.intern(name).unwrap()
    }

    fn command_offset(image: &[u8], header_size: u32, wanted: u32) -> Option<usize> {
        let ncmds = u32::from_le_bytes(image.get(16..20)?.try_into().ok()?);
        let mut offset = usize_from_u32(header_size);
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(image.get(offset..offset + 4)?.try_into().ok()?);
            let size = u32::from_le_bytes(image.get(offset + 4..offset + 8)?.try_into().ok()?);
            if cmd == wanted {
                return Some(offset);
            }
            offset = offset.checked_add(usize_from_u32(size))?;
        }
        None
    }

    #[test]
    fn unsupported_commands_are_rejected() {
        let mut buf = header(MH_MAGIC, CPU_TYPE_I386, 1, 8);
        push_u32(&mut buf, 0x8000_1234);
        push_u32(&mut buf, 8);

        assert!(read(&buf).is_err());
    }

    #[test]
    fn malformed_load_commands_are_rejected() {
        assert!(read(&header(MH_MAGIC_64, CPU_TYPE_ARM64, 1, 0)).is_err());

        let mut invalid_size = header(MH_MAGIC_64, CPU_TYPE_ARM64, 1, 8);
        push_u32(&mut invalid_size, 0x8000_1234);
        push_u32(&mut invalid_size, 4);
        assert!(read(&invalid_size).is_err());

        let mut past_area = header(MH_MAGIC_64, CPU_TYPE_ARM64, 1, 8);
        push_u32(&mut past_area, LC_SYMTAB);
        push_u32(&mut past_area, 16);
        assert!(read(&past_area).is_err());

        let mut width_mismatch = header(MH_MAGIC_64, CPU_TYPE_ARM64, 1, 56);
        push_u32(&mut width_mismatch, LC_SEGMENT);
        push_u32(&mut width_mismatch, 56);
        width_mismatch.resize(width_mismatch.len() + 48, 0);
        assert!(read(&width_mismatch).is_err());

        let mut bad_segment = header(MH_MAGIC_64, CPU_TYPE_ARM64, 1, 72);
        push_u32(&mut bad_segment, LC_SEGMENT_64);
        push_u32(&mut bad_segment, 72);
        push_name(&mut bad_segment, b"__TEXT");
        push_u64(&mut bad_segment, 0);
        push_u64(&mut bad_segment, 0);
        push_u64(&mut bad_segment, 0);
        push_u64(&mut bad_segment, 0);
        push_u32(&mut bad_segment, 7);
        push_u32(&mut bad_segment, 5);
        push_u32(&mut bad_segment, 1);
        push_u32(&mut bad_segment, 0);
        assert!(read(&bad_segment).is_err());

        let mut bad_dylib = header(MH_MAGIC_64, CPU_TYPE_X86_64, 1, 24);
        push_u32(&mut bad_dylib, LC_LOAD_DYLIB);
        push_u32(&mut bad_dylib, 24);
        push_u32(&mut bad_dylib, 24);
        bad_dylib.resize(bad_dylib.len() + 12, 0);
        assert!(read(&bad_dylib).is_err());

        let mut dylinker_padding = header(MH_MAGIC_64, CPU_TYPE_X86_64, 1, 16);
        push_u32(&mut dylinker_padding, LC_LOAD_DYLINKER);
        push_u32(&mut dylinker_padding, 16);
        push_u32(&mut dylinker_padding, 12);
        dylinker_padding.extend_from_slice(b"/x\0");
        dylinker_padding.push(0);
        assert!(read(&dylinker_padding).is_err());

        let mut bad_symtab = header(MH_MAGIC_64, CPU_TYPE_X86_64, 1, 24);
        push_u32(&mut bad_symtab, LC_SYMTAB);
        push_u32(&mut bad_symtab, 24);
        push_u32(&mut bad_symtab, 56);
        push_u32(&mut bad_symtab, 1);
        push_u32(&mut bad_symtab, 56);
        push_u32(&mut bad_symtab, 1);
        assert!(read(&bad_symtab).is_err());

        let mut mismatched_size = header(MH_MAGIC_64, CPU_TYPE_X86_64, 0, 8);
        mismatched_size.resize(mismatched_size.len() + 8, 0);
        assert!(read(&mismatched_size).is_err());

        let mut bad_relocs = header(MH_MAGIC_64, CPU_TYPE_X86_64, 1, 152);
        push_u32(&mut bad_relocs, LC_SEGMENT_64);
        push_u32(&mut bad_relocs, 152);
        push_name(&mut bad_relocs, b"__TEXT");
        push_u64(&mut bad_relocs, 0);
        push_u64(&mut bad_relocs, 0);
        push_u64(&mut bad_relocs, 0);
        push_u64(&mut bad_relocs, 0);
        push_u32(&mut bad_relocs, 7);
        push_u32(&mut bad_relocs, 5);
        push_u32(&mut bad_relocs, 1);
        push_u32(&mut bad_relocs, 0);
        push_name(&mut bad_relocs, b"__text");
        push_name(&mut bad_relocs, b"__TEXT");
        push_u64(&mut bad_relocs, 0);
        push_u64(&mut bad_relocs, 0);
        push_u32(&mut bad_relocs, 0);
        push_u32(&mut bad_relocs, 0);
        push_u32(&mut bad_relocs, 999);
        push_u32(&mut bad_relocs, 1);
        push_u32(&mut bad_relocs, S_REGULAR);
        push_u32(&mut bad_relocs, 0);
        push_u32(&mut bad_relocs, 0);
        push_u32(&mut bad_relocs, 0);
        assert!(read(&bad_relocs).is_err());
    }

    #[test]
    fn main_entry_without_text_and_malformed_symbol_shapes_are_rejected() {
        let mut no_text = header(MH_MAGIC_64, CPU_TYPE_X86_64, 1, MAIN_COMMAND_SIZE);
        push_u32(&mut no_text, LC_MAIN);
        push_u32(&mut no_text, MAIN_COMMAND_SIZE);
        push_u64(&mut no_text, 1);
        push_u64(&mut no_text, 0);
        assert!(read(&no_text).is_err());

        for (n_type, section, section_ids) in [
            (0x04, 0, Vec::new()),
            (N_SECT, 0, Vec::new()),
            (N_ABS, 1, Vec::new()),
            (N_SECT, 2, vec![SectionId::from_raw(0)]),
        ] {
            let (bytes, symtab) = one_symbol(n_type, section, 0);
            let mut module = empty_module();
            assert!(
                read_symbols(&mut module, &bytes, Width::W64, symtab, &section_ids, &[],).is_err()
            );
        }
    }

    #[test]
    fn target_mapping_covers_supported_and_unknown_cpus() {
        assert_eq!(
            target_for(CPU_TYPE_ARM, Width::W32).unwrap().arch,
            Architecture::Arm
        );
        assert_eq!(
            target_for(CPU_TYPE_ARM64, Width::W64).unwrap().ptr_width,
            PtrWidth::W64
        );
        assert_eq!(
            target_for(CPU_TYPE_X86_64, Width::W64).unwrap().arch,
            Architecture::X86_64
        );
        assert_eq!(
            target_for(CPU_TYPE_I386, Width::W32).unwrap().ptr_width,
            PtrWidth::W32
        );
        assert!(target_for(0xFFFF, Width::W32).is_err());
        assert_eq!(object_kind(MH_EXECUTE).unwrap(), ObjectKind::Executable);
        assert_eq!(object_kind(MH_OBJECT).unwrap(), ObjectKind::Relocatable);
        for raw in [MH_DYLIB, MH_CORE, u32::MAX] {
            assert!(object_kind(raw).is_err());
        }

        assert_eq!(
            reloc_kind(Architecture::X86_64, true, 2, 5),
            RelocKind::Other(5)
        );
    }

    #[test]
    fn section_helpers_cover_variants() {
        let data = b"abcdefghij";
        let mut command = Vec::new();
        push_name(&mut command, b"__const");
        push_name(&mut command, b"__TEXT");
        push_u64(&mut command, 0x1000);
        push_u64(&mut command, 3);
        push_u32(&mut command, 2);
        push_u32(&mut command, 0);
        push_u32(&mut command, 0);
        push_u32(&mut command, 0);
        push_u32(&mut command, S_REGULAR);
        push_u32(&mut command, 0);
        push_u32(&mut command, 0);
        push_u32(&mut command, 0);
        let mut reader = ByteReader::new(&command, Endianness::Little);
        let record = parse_section(&mut reader, data, Width::W64).unwrap();
        assert_eq!(record.sectname, "__const");
        assert_eq!(record.offset, 2);
        assert_eq!(section_kind(&record), SectionKind::ReadOnlyData);

        let text = SectionRecord {
            sectname: "__text".into(),
            segname: "__TEXT".into(),
            addr: 0,
            size: 0,
            offset: 0,
            align_exp: 0,
            reloff: 0,
            nreloc: 0,
            flags: S_TEXT_FLAGS,
        };
        assert_eq!(section_kind(&text), SectionKind::Text);
        assert_eq!(section_flags(&text), SectionFlags::code());
        let bss = SectionRecord {
            sectname: "__bss".into(),
            segname: "__DATA".into(),
            flags: S_ZEROFILL,
            ..text
        };
        assert_eq!(section_kind(&bss), SectionKind::Bss);
        assert_eq!(section_flags(&bss), SectionFlags::data());
        let debug = SectionRecord {
            sectname: "__debug_info".into(),
            segname: "__DWARF".into(),
            flags: 0,
            ..text
        };
        assert_eq!(section_kind(&debug), SectionKind::Debug);

        let ro = SectionRecord {
            sectname: "__cstring".into(),
            segname: "__TEXT".into(),
            flags: 0,
            ..text
        };
        assert_eq!(section_kind(&ro), SectionKind::ReadOnlyData);
        assert_eq!(section_flags(&ro), SectionFlags::read_only());
        let data_record = SectionRecord {
            sectname: "__mystery".into(),
            segname: "__DATA".into(),
            flags: 0,
            ..text
        };
        assert_eq!(section_kind(&data_record), SectionKind::Data);
        let other = SectionRecord {
            sectname: "__custom".into(),
            segname: "__OTHER".into(),
            flags: 0,
            ..text
        };
        assert_eq!(section_kind(&other), SectionKind::Other);
    }

    #[test]
    fn section_materialization_rejects_overlap_and_cumulative_limits() {
        let regular = SectionRecord {
            sectname: "__one".into(),
            segname: "__TEXT".into(),
            addr: 0,
            size: 2,
            offset: 0,
            align_exp: 0,
            reloff: 0,
            nreloc: 0,
            flags: S_REGULAR,
        };
        let overlapping = SectionRecord {
            sectname: "__two".into(),
            offset: 1,
            ..regular.clone()
        };
        assert!(
            validate_section_materialization_with_limit(
                b"abcd",
                &[regular.clone(), overlapping],
                4,
            )
            .is_err()
        );
        let adjacent = SectionRecord {
            sectname: "__two".into(),
            offset: 2,
            ..regular.clone()
        };
        assert!(
            validate_section_materialization_with_limit(b"abcd", &[regular, adjacent], 3).is_err()
        );
    }

    #[test]
    fn segment_helpers_cover_variants() {
        let data = b"abcdefghij";
        let mut bad = Vec::new();
        push_name(&mut bad, b"__bad");
        push_name(&mut bad, b"__TEXT");
        push_u64(&mut bad, 0);
        push_u64(&mut bad, 8);
        push_u32(&mut bad, 0);
        push_u32(&mut bad, 0);
        push_u32(&mut bad, 999);
        push_u32(&mut bad, 1);
        push_u32(&mut bad, S_REGULAR);
        bad.resize(80, 0);
        let mut bad_reader = ByteReader::new(&bad, Endianness::Little);
        assert!(parse_section(&mut bad_reader, data, Width::W64).is_err());

        let mut segment = Vec::new();
        push_name(&mut segment, b"__TEXT");
        push_u32(&mut segment, 0x1000);
        push_u32(&mut segment, 0x20);
        push_u32(&mut segment, 0);
        push_u32(&mut segment, 0);
        push_u32(&mut segment, 5);
        push_u32(&mut segment, 5);
        push_u32(&mut segment, 0);
        push_u32(&mut segment, 0);
        let mut reader = ByteReader::new(&segment, Endianness::Little);
        let mut sections = Vec::new();
        let mut segments = Vec::new();
        let mut text_segment = TextSegmentFacts::default();
        parse_segment(
            &mut reader,
            data,
            Width::W32,
            SEGMENT_COMMAND_32_SIZE,
            &mut sections,
            &mut segments,
            &mut text_segment,
        )
        .unwrap();
        assert_eq!(text_segment.vmaddr, Some(0x1000));
        assert_eq!(text_segment.filesize, Some(0));
        assert_eq!(segments.len(), 1);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table-driven test covers symbol classifications and malformed records"
    )]
    fn symbol_table_imports_exports_and_errors() {
        let mut module = empty_module();
        let mut bytes = Vec::new();
        push_u32(&mut bytes, 1);
        bytes.push(N_EXT | N_UNDF);
        bytes.push(0);
        bytes.extend_from_slice(&(u16::try_from(1_u32 << 8).unwrap()).to_le_bytes());
        push_u64(&mut bytes, 0);
        bytes.extend_from_slice(b"\0_import\0");
        let symbol_ids = read_symbols(
            &mut module,
            &bytes,
            Width::W64,
            Symtab {
                symoff: 0,
                nsyms: 1,
                stroff: 16,
                strsize: 9,
            },
            &[],
            &["/usr/lib/libSystem.B.dylib".into()],
        )
        .unwrap();
        assert_eq!(symbol_ids.len(), 1);
        assert_eq!(module.imports().len(), 1);

        for ordinal in [DYNAMIC_LOOKUP_ORDINAL, EXECUTABLE_ORDINAL] {
            let (bytes, symtab) = one_symbol(N_EXT | N_UNDF, 0, u16::from(ordinal) << 8);
            let mut special = empty_module();
            let ids = read_symbols(&mut special, &bytes, Width::W64, symtab, &[], &[]).unwrap();
            assert_eq!(ids.len(), 1);
            assert_eq!(special.imports().len(), 1);
            assert_eq!(
                special.imports().first().unwrap().ordinal,
                Some(u16::from(ordinal))
            );
        }

        let (missing_library, symtab) = one_symbol(N_EXT | N_UNDF, 0, 1_u16 << 8);
        assert!(
            read_symbols(
                &mut empty_module(),
                &missing_library,
                Width::W64,
                symtab,
                &[],
                &[],
            )
            .is_err()
        );
        let name = symbol_name(&mut module, "_zero");
        assert!(add_symbol_import(&mut module, name, 0, &[]).is_err());

        let mut exported = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86());
        let text_name = symbol_name(&mut exported, "__text");
        let text = exported
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0x20,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![1, 2, 3],
                size: 3,
            })
            .unwrap();
        let mut sym = Vec::new();
        push_u32(&mut sym, 0);
        sym.push(N_EXT | N_SECT);
        sym.push(1);
        sym.extend_from_slice(&0_u16.to_le_bytes());
        push_u32(&mut sym, 0x20);
        sym.extend_from_slice(b"_exp\0");
        let ids = read_symbols(
            &mut exported,
            &sym,
            Width::W32,
            Symtab {
                symoff: 0,
                nsyms: 1,
                stroff: 12,
                strsize: 5,
            },
            &[text],
            &[],
        )
        .unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(exported.exports().len(), 1);

        for raw_value in [0x1f_u32, 0x24] {
            let mut outside = sym.clone();
            outside
                .get_mut(8..12)
                .unwrap()
                .copy_from_slice(&raw_value.to_le_bytes());
            let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86());
            let text_name = symbol_name(&mut module, "__text");
            let text = module
                .add_section(Section {
                    name: text_name,
                    kind: SectionKind::Text,
                    address: 0x20,
                    align: 1,
                    flags: SectionFlags::code(),
                    data: vec![1, 2, 3],
                    size: 3,
                })
                .unwrap();
            assert!(
                read_symbols(
                    &mut module,
                    &outside,
                    Width::W32,
                    Symtab {
                        symoff: 0,
                        nsyms: 1,
                        stroff: 12,
                        strsize: 5,
                    },
                    &[text],
                    &[],
                )
                .is_err(),
                "out-of-section symbol value {raw_value:#x}"
            );
        }

        let mut end_label = sym.clone();
        end_label
            .get_mut(8..12)
            .unwrap()
            .copy_from_slice(&0x23_u32.to_le_bytes());
        assert!(
            read_symbols(
                &mut exported,
                &end_label,
                Width::W32,
                Symtab {
                    symoff: 0,
                    nsyms: 1,
                    stroff: 12,
                    strsize: 5,
                },
                &[text],
                &[],
            )
            .is_ok()
        );

        let mut empty_section_module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86());
        let empty_name = symbol_name(&mut empty_section_module, "__empty");
        let empty = empty_section_module
            .add_section(Section {
                name: empty_name,
                kind: SectionKind::Data,
                address: 0x20,
                align: 1,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        assert!(
            read_symbols(
                &mut empty_section_module,
                &sym,
                Width::W32,
                Symtab {
                    symoff: 0,
                    nsyms: 1,
                    stroff: 12,
                    strsize: 5,
                },
                &[empty],
                &[],
            )
            .is_ok()
        );

        let mut bad = Vec::new();
        push_u32(&mut bad, 100);
        bad.resize(12, 0);
        assert!(
            read_symbols(
                &mut empty_module(),
                &bad,
                Width::W32,
                Symtab {
                    symoff: 0,
                    nsyms: 1,
                    stroff: 12,
                    strsize: 1
                },
                &[],
                &[],
            )
            .is_err()
        );
        assert!(
            read_symbols(
                &mut empty_module(),
                &[],
                Width::W32,
                Symtab {
                    symoff: 0,
                    nsyms: 1,
                    stroff: 0,
                    strsize: 0
                },
                &[],
                &[],
            )
            .is_err()
        );
        for n_type in [N_STAB, N_PEXT | N_ABS] {
            let mut unsupported = Vec::new();
            push_u32(&mut unsupported, 0);
            unsupported.push(n_type);
            unsupported.push(0);
            unsupported.extend_from_slice(&0_u16.to_le_bytes());
            push_u32(&mut unsupported, 0);
            unsupported.push(0);
            assert!(
                read_symbols(
                    &mut empty_module(),
                    &unsupported,
                    Width::W32,
                    Symtab {
                        symoff: 0,
                        nsyms: 1,
                        stroff: 12,
                        strsize: 1,
                    },
                    &[],
                    &[],
                )
                .is_err()
            );
        }

        let (bytes, symtab) = one_symbol(N_ABS | N_EXT, 0, N_WEAK_DEF);
        let mut module = empty_module();
        let ids = read_symbols(&mut module, &bytes, Width::W64, symtab, &[], &[]).unwrap();
        assert_eq!(
            module.symbol(*ids.first().unwrap()).binding,
            SymbolBinding::Weak
        );

        for n_type in [N_UNDF, N_UNDF | N_EXT] {
            let (mut common, symtab) = one_symbol(n_type, 0, 3_u16 << 8);
            common
                .get_mut(8..16)
                .unwrap()
                .copy_from_slice(&8_u64.to_le_bytes());
            assert!(
                read_symbols(&mut empty_module(), &common, Width::W64, symtab, &[], &[],).is_err()
            );
        }

        for (n_type, desc) in [
            (N_ABS | N_EXT, 0x10),
            (N_ABS | N_EXT, N_WEAK_REF),
            (N_ABS | N_EXT, 1_u16 << 8),
            (N_ABS, N_WEAK_DEF),
            (N_UNDF | N_EXT, 1),
            (N_UNDF | N_EXT, N_WEAK_DEF),
            (N_UNDF, 0),
        ] {
            let (bytes, symtab) = one_symbol(n_type, 0, desc);
            assert!(
                read_symbols(&mut empty_module(), &bytes, Width::W64, symtab, &[], &[],).is_err(),
                "n_type={n_type:#x}, desc={desc:#x}"
            );
        }

        let (bytes, symtab) = one_symbol(N_UNDF | N_EXT, 0, N_WEAK_REF);
        let mut weak_module = empty_module();
        let ids = read_symbols(&mut weak_module, &bytes, Width::W64, symtab, &[], &[]).unwrap();
        assert_eq!(
            weak_module.symbol(*ids.first().unwrap()).binding,
            SymbolBinding::Weak
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises full rich Mach-O read pipeline and truncation sweep"
    )]
    fn self_emitted_rich_image_exercises_full_read_pipeline() {
        let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        let text_name = symbol_name(&mut module, "__text");
        let data_name = symbol_name(&mut module, "__data");
        let bss_name = symbol_name(&mut module, "__bss");
        let text = module
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0xE8, 0, 0, 0, 0],
                size: 5,
            })
            .unwrap();
        let data = module
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 8,
                flags: SectionFlags::data(),
                data: vec![1, 2, 3, 4, 5, 6, 7, 8],
                size: 8,
            })
            .unwrap();
        module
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
        let start_name = symbol_name(&mut module, "_start");
        let data_symbol_name = symbol_name(&mut module, "_global_data");
        let import_name = symbol_name(&mut module, "_puts");
        let library_name = symbol_name(&mut module, "/usr/lib/libSystem.B.dylib");
        module
            .add_symbol(SymbolEntry {
                name: start_name,
                value: 0,
                size: 0,
                section: Some(text),
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::exported(),
            })
            .unwrap();
        module.add_export(Export {
            name: start_name,
            address: 0,
            ordinal: None,
        });
        module
            .add_symbol(SymbolEntry {
                name: data_symbol_name,
                value: 0,
                size: 0,
                section: Some(data),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_symbol(SymbolEntry {
                name: import_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        module.add_import(Import {
            library: library_name,
            name: import_name,
            ordinal: None,
            hint: None,
        });
        let bytes = crate::write::write(&module).unwrap();
        let parsed = read(&bytes).unwrap();
        assert_eq!(parsed.section_count(), 3);
        assert_eq!(parsed.symbol_count(), 3);
        assert_eq!(parsed.imports().len(), 1);
        assert_eq!(parsed.exports().len(), 1);
        assert_eq!(parsed.relocation_count(), 0);
        let rewritten = crate::write::write(&parsed).unwrap();
        assert_eq!(bytes, rewritten);

        // Truncating the image at every length must be rejected gracefully (never panic),
        // which drives every short-read error path in the parser.
        for len in 0..bytes.len() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "truncation panic-freedom test"
            )]
            let _ = read(bytes.get(..len).unwrap());
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive single-test matrix over relocation kinds and external/local symbols"
    )]
    fn relocation_helpers_cover_external_local_and_kinds() {
        let mut module = empty_module();
        let section_name = symbol_name(&mut module, "__text");
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let symbol_name = symbol_name(&mut module, "sym");
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: Some(section),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let mut bytes = Vec::new();
        push_u32(&mut bytes, 4);
        push_u32(&mut bytes, 2 << 28);
        let records = [SectionRecord {
            sectname: "__text".into(),
            segname: "__TEXT".into(),
            addr: 0,
            size: 8,
            offset: 0,
            align_exp: 0,
            reloff: 0,
            nreloc: 1,
            flags: S_TEXT_FLAGS,
        }];
        assert!(
            read_relocations(
                &mut module,
                &bytes,
                Architecture::X86_64,
                &records,
                &[section],
                &[symbol],
            )
            .is_err()
        );
        assert_eq!(module.relocation_count(), 0);

        let mut external = Vec::new();
        push_u32(&mut external, 4);
        push_u32(&mut external, 0x0800_0000 | (2 << 28));
        let records = [SectionRecord {
            sectname: "__text".into(),
            segname: "__TEXT".into(),
            addr: 0,
            size: 8,
            offset: 0,
            align_exp: 0,
            reloff: 0,
            nreloc: 1,
            flags: S_TEXT_FLAGS,
        }];
        read_relocations(
            &mut module,
            &external,
            Architecture::X86_64,
            &records,
            &[section],
            &[symbol],
        )
        .unwrap();
        assert_eq!(module.relocation_count(), 1);
        let (relocation_id, relocation) = module.relocations().next().unwrap();
        assert_eq!(relocation.kind, RelocKind::Other(2));
        assert_eq!(module.relocation_width(relocation_id), Some(1));
        assert_eq!(module.relocation_pc_relative(relocation_id), Some(false));

        let mut duplicate = Vec::new();
        for _ in 0..2 {
            push_u32(&mut duplicate, 0);
            push_u32(&mut duplicate, 0x0800_0000 | (2 << 25));
        }
        let duplicate_records = [SectionRecord {
            sectname: "__text".into(),
            segname: "__TEXT".into(),
            addr: 0,
            size: 8,
            offset: 0,
            align_exp: 0,
            reloff: 0,
            nreloc: 2,
            flags: S_TEXT_FLAGS,
        }];
        assert!(
            read_relocations(
                &mut module,
                &duplicate,
                Architecture::X86_64,
                &duplicate_records,
                &[section],
                &[symbol],
            )
            .is_err()
        );
        assert!(
            read_relocations(
                &mut module,
                &[],
                Architecture::X86_64,
                &records,
                &[section],
                &[symbol]
            )
            .is_err()
        );
        let mut scattered = external.clone();
        scattered
            .get_mut(..4)
            .unwrap()
            .copy_from_slice(&0x8000_0004_u32.to_le_bytes());
        assert!(
            read_relocations(
                &mut module,
                &scattered,
                Architecture::X86_64,
                &records,
                &[section],
                &[symbol],
            )
            .is_err()
        );

        assert_eq!(
            reloc_kind(Architecture::Aarch64, true, 2, 0),
            RelocKind::Other(0)
        );
        assert_eq!(
            reloc_kind(Architecture::Aarch64, false, 3, 0),
            RelocKind::Absolute64
        );
        assert_eq!(
            reloc_kind(Architecture::X86_64, true, 2, 4),
            RelocKind::GotRelative
        );
        assert_eq!(
            reloc_kind(Architecture::X86_64, true, 2, 2),
            RelocKind::PltRelative
        );
        assert_eq!(
            reloc_kind(Architecture::X86_64, true, 2, 1),
            RelocKind::Relative32
        );
        assert_eq!(
            reloc_kind(Architecture::X86, false, 2, 0),
            RelocKind::Absolute32
        );
        assert_eq!(
            reloc_kind(Architecture::X86, true, 3, 0),
            RelocKind::Relative64
        );
        assert_eq!(
            reloc_kind(Architecture::Arm, false, 2, 3),
            RelocKind::Other(3)
        );
        assert_eq!(
            reloc_kind(Architecture::Aarch64, true, 2, 2),
            RelocKind::PltRelative
        );
        assert_eq!(
            reloc_kind(Architecture::Aarch64, true, 2, 3),
            RelocKind::Other(3)
        );
        assert_eq!(
            reloc_kind(Architecture::Aarch64, true, 2, 5),
            RelocKind::GotRelative
        );
        assert_eq!(
            reloc_kind(Architecture::X86_64, true, 2, 3),
            RelocKind::Other(3)
        );
        assert_eq!(
            reloc_kind(Architecture::X86_64, true, 2, 5),
            RelocKind::Other(5)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one matrix covers raw widths plus x86 place and x86-64 end-relative arithmetic"
    )]
    fn implicit_addend_helpers_cover_plain_fields_and_widths() {
        assert!(implicit_addend_is_plain(
            Architecture::X86,
            true,
            2,
            RelocKind::Relative32
        ));
        assert!(implicit_addend_is_plain(
            Architecture::Arm,
            false,
            0,
            RelocKind::Absolute32
        ));
        assert!(!implicit_addend_is_plain(
            Architecture::Aarch64,
            true,
            2,
            RelocKind::Relative32
        ));
        assert!(!implicit_addend_is_plain(
            Architecture::Wasm32,
            false,
            0,
            RelocKind::Absolute32
        ));
        assert_eq!(
            neutral_implicit_addend(Architecture::X86_64, RelocKind::PltRelative, 4, 0, 0, 0,)
                .unwrap(),
            -4
        );
        // Captured with LLVM's Mach-O oracle:
        // `leaq _external@GOTPCREL(%rip), %rax` has a zero relocation field.
        assert_eq!(
            neutral_implicit_addend(Architecture::X86_64, RelocKind::GotRelative, 4, 0, 0, 0,)
                .unwrap(),
            -4
        );
        // Captured with LLVM's i386 Mach-O oracle. A call's raw field changes
        // with its relocation place, while the neutral field-start addend stays -4.
        assert_eq!(
            neutral_implicit_addend(Architecture::X86, RelocKind::Relative32, 4, 0, 1, -5).unwrap(),
            -4
        );
        assert_eq!(
            neutral_implicit_addend(Architecture::X86, RelocKind::Relative32, 4, 0, 3, -7).unwrap(),
            -4
        );
        assert_eq!(
            neutral_implicit_addend(Architecture::Aarch64, RelocKind::PltRelative, 4, 0, 0, 0,)
                .unwrap(),
            0
        );
        assert!(
            neutral_implicit_addend(
                Architecture::X86_64,
                RelocKind::Relative32,
                4,
                0,
                0,
                i64::MIN,
            )
            .is_err()
        );
        assert!(
            neutral_implicit_addend(Architecture::X86, RelocKind::Relative32, 4, u64::MAX, 1, 0,)
                .is_err()
        );

        for (width, data, expected) in [
            (1, vec![0x80], -128),
            (2, vec![0xfe, 0xff], -2),
            (4, vec![0xfc, 0xff, 0xff, 0xff], -4),
            (8, vec![0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], -8),
        ] {
            let mut module = empty_module();
            let name = symbol_name(&mut module, "__data");
            let size = u64::try_from(data.len()).unwrap();
            let section = module
                .add_section(Section {
                    name,
                    kind: SectionKind::Data,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::data(),
                    data,
                    size,
                })
                .unwrap();
            assert_eq!(
                take_implicit_addend(&mut module, section, 0, width).unwrap(),
                expected
            );
            assert!(module.section(section).data.iter().all(|byte| *byte == 0));
        }

        let mut module = empty_module();
        let name = symbol_name(&mut module, "__data");
        let section = module
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; 3],
                size: 3,
            })
            .unwrap();
        assert!(take_implicit_addend(&mut module, section, 0, 3).is_err());
        assert!(take_implicit_addend(&mut module, section, u64::MAX, 1).is_err());
        assert!(take_implicit_addend(&mut module, section, 3, 1).is_err());
    }

    #[test]
    fn string_and_range_helpers_reject_bad_offsets() {
        assert_eq!(string_at(b"abc\0tail", 0, 8, 0).unwrap(), "abc");
        assert!(string_at(b"abc", 0, 3, 1).is_err());
        assert!(string_at(b"abc", 0, 0, 0).is_err());
        assert!(string_at(b"abc", 4, 1, 0).is_err());
        assert!(fixed_name(&[0xff, 0]).is_err());
        assert!(check_range(b"abcd", 2, 5).is_err());
        assert!(check_range(b"abcd", u64::MAX, 1).is_err());

        let mut command = Vec::new();
        push_u32(&mut command, 20);
        command.resize(20, 0);
        assert!(read_command_string(&command, 0, 20, 20).is_err());
        let command_without_nul = vec![b'a'; 20];
        assert!(read_command_string(&command_without_nul, 0, 20, 1).is_err());
        // Command string whose range extends past the buffer is rejected.
        assert!(read_command_string(b"short", 0, 100, 4).is_err());
        // Invalid UTF-8 in a load-command string is rejected.
        assert!(read_command_string(b"\xff\0\0\0", 0, 4, 0).is_err());
        // Invalid UTF-8 in a string-table entry is rejected.
        assert!(string_at(b"\xff\0", 0, 2, 0).is_err());
        // Out-of-range and overflowing byte ranges are rejected.
        assert!(bytes_at(b"abc", 8, 1).is_err());
        assert!(bytes_at(b"abc", u64::MAX, 1).is_err());
        assert_eq!(bytes_at(b"abcd", 1, 2).unwrap(), b"bc");
    }

    #[test]
    fn unixthread_command_sets_absolute_entry() {
        let buf = thread_image(MH_MAGIC_64, CPU_TYPE_ARM64, LC_UNIXTHREAD, 0x4000);
        let command_start = usize_from_u32(MACH_HEADER_64_SIZE);
        let cmdsize = u32::try_from(buf.len() - command_start).unwrap();
        let mut reader = ByteReader::new(buf.get(command_start + 8..).unwrap(), Endianness::Little);
        assert_eq!(
            parse_thread_state(&mut reader, TargetSpec::aarch64(), Width::W64, cmdsize,).unwrap(),
            0x4000
        );
        assert!(read(&buf).is_err());
        for len in 0..buf.len() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "truncation test verifies parser rejects short inputs without panicking"
            )]
            let _ = read(buf.get(..len).unwrap());
        }
    }

    #[test]
    fn thread_command_program_counter_arch_variants_are_parsed() {
        for (magic, cpu, entry) in [
            (MH_MAGIC_64, CPU_TYPE_X86_64, 0x4000_u64),
            (MH_MAGIC, CPU_TYPE_I386, 0x5000),
            (MH_MAGIC, CPU_TYPE_ARM, 0x6000),
            (MH_MAGIC_64, CPU_TYPE_ARM64, 0x7000),
        ] {
            let buf = thread_image(magic, cpu, LC_THREAD, entry);
            let (width, command_start) = if magic == MH_MAGIC_64 {
                (Width::W64, usize_from_u32(MACH_HEADER_64_SIZE))
            } else {
                (
                    Width::W32,
                    usize_from_u32(crate::consts::MACH_HEADER_32_SIZE),
                )
            };
            let cmdsize = u32::try_from(buf.len() - command_start).unwrap();
            let target = target_for(cpu, width).unwrap();
            let mut reader =
                ByteReader::new(buf.get(command_start + 8..).unwrap(), Endianness::Little);
            assert_eq!(
                parse_thread_state(&mut reader, target, width, cmdsize).unwrap(),
                entry
            );
        }
    }

    #[test]
    fn thread_commands_require_exact_state_and_are_unique() {
        let valid = thread_image(MH_MAGIC_64, CPU_TYPE_ARM64, LC_THREAD, 0x4000);
        let command_start = usize_from_u32(MACH_HEADER_64_SIZE);

        let mut wrong_flavor = valid.clone();
        wrong_flavor
            .get_mut(command_start + 8..command_start + 12)
            .unwrap()
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read(&wrong_flavor).is_err());

        let mut wrong_count = valid.clone();
        wrong_count
            .get_mut(command_start + 12..command_start + 16)
            .unwrap()
            .copy_from_slice(&(ARM_THREAD_STATE64_COUNT - 1).to_le_bytes());
        assert!(read(&wrong_count).is_err());

        let mut wrong_size = valid.clone();
        let short_size = THREAD_COMMAND_HEADER_SIZE + ARM_THREAD_STATE64_COUNT * 4 - 8;
        wrong_size
            .get_mut(command_start + 4..command_start + 8)
            .unwrap()
            .copy_from_slice(&short_size.to_le_bytes());
        assert!(read(&wrong_size).is_err());

        let mut truncated = valid.clone();
        truncated.pop();
        assert!(read(&truncated).is_err());

        let cmdsize = u32::try_from(valid.len() - command_start).unwrap();
        let mut duplicate = header(MH_MAGIC_64, CPU_TYPE_ARM64, 2, cmdsize * 2);
        duplicate.extend_from_slice(valid.get(command_start..).unwrap());
        duplicate.extend_from_slice(valid.get(command_start..).unwrap());
        assert!(read(&duplicate).is_err());
    }

    #[test]
    fn only_canonical_load_dylib_commands_are_accepted() {
        for cmd in [
            LC_LOAD_DYLIB,
            LC_LOAD_WEAK_DYLIB,
            LC_REEXPORT_DYLIB,
            LC_LAZY_LOAD_DYLIB,
            LC_LOAD_UPWARD_DYLIB,
            LC_ID_DYLIB,
        ] {
            let cmdsize = 32_u32;
            let mut buf = header(MH_MAGIC_64, CPU_TYPE_X86_64, 1, cmdsize);
            push_u32(&mut buf, cmd);
            push_u32(&mut buf, cmdsize);
            push_u32(&mut buf, 24); // name offset within the command
            push_u32(&mut buf, 0);
            push_u32(&mut buf, MIN_MACOS_VERSION);
            push_u32(&mut buf, MIN_MACOS_VERSION);
            buf.extend_from_slice(b"/x\0");
            buf.resize(32 + 32, 0);
            if cmd == LC_LOAD_DYLIB {
                let mut reader = ByteReader::new(buf.get(40..).unwrap(), Endianness::Little);
                assert_eq!(
                    parse_load_dylib(&mut reader, &buf, Width::W64, 32, cmdsize).unwrap(),
                    "/x"
                );
            } else {
                assert!(read(&buf).is_err());
            }
        }
    }

    #[test]
    fn section_with_out_of_range_offset_is_rejected() {
        let cmdsize = SEGMENT_COMMAND_64_SIZE + SECTION_64_SIZE;
        let mut buf = header(MH_MAGIC_64, CPU_TYPE_X86_64, 1, cmdsize);
        push_u32(&mut buf, LC_SEGMENT_64);
        push_u32(&mut buf, cmdsize);
        push_name(&mut buf, b"__TEXT");
        push_u64(&mut buf, 0); // vmaddr
        push_u64(&mut buf, 8); // vmsize
        push_u64(&mut buf, 0); // fileoff
        push_u64(&mut buf, 0); // filesize
        push_u32(&mut buf, 7); // maxprot
        push_u32(&mut buf, 5); // initprot
        push_u32(&mut buf, 1); // nsects
        push_u32(&mut buf, 0); // flags
        push_name(&mut buf, b"__text");
        push_name(&mut buf, b"__TEXT");
        push_u64(&mut buf, 0); // addr
        push_u64(&mut buf, 8); // size
        push_u32(&mut buf, 0xF000_0000); // offset far past the buffer
        push_u32(&mut buf, 0); // align
        push_u32(&mut buf, 0); // reloff
        push_u32(&mut buf, 0); // nreloc
        push_u32(&mut buf, S_REGULAR); // flags
        push_u32(&mut buf, 0);
        push_u32(&mut buf, 0);
        push_u32(&mut buf, 0);
        assert!(read(&buf).is_err());
    }

    #[test]
    fn entry_offset_overflow_is_rejected() {
        let cmdsize = SEGMENT_COMMAND_64_SIZE + MAIN_COMMAND_SIZE;
        let mut buf = header(MH_MAGIC_64, CPU_TYPE_X86_64, 2, cmdsize);
        push_u32(&mut buf, LC_SEGMENT_64);
        push_u32(&mut buf, SEGMENT_COMMAND_64_SIZE);
        push_name(&mut buf, b"__TEXT");
        push_u64(&mut buf, u64::MAX); // vmaddr
        push_u64(&mut buf, 0);
        push_u64(&mut buf, 0);
        push_u64(&mut buf, 0);
        push_u32(&mut buf, 5);
        push_u32(&mut buf, 5);
        push_u32(&mut buf, 0); // nsects
        push_u32(&mut buf, 0);
        push_u32(&mut buf, LC_MAIN);
        push_u32(&mut buf, MAIN_COMMAND_SIZE);
        push_u64(&mut buf, u64::MAX); // entryoff
        push_u64(&mut buf, 0);
        assert!(read(&buf).is_err());
    }

    #[test]
    fn main_entry_uses_text_fileoff_and_must_be_file_contained() {
        let text = TextSegmentFacts {
            vmaddr: Some(0x1000),
            fileoff: Some(0x200),
            filesize: Some(0x40),
        };
        assert_eq!(
            resolve_main_entry(Some(0x210), &text).unwrap(),
            Some(0x1010)
        );
        assert!(resolve_main_entry(Some(0x1ff), &text).is_err());
        assert!(resolve_main_entry(Some(0x240), &text).is_err());

        let text_section = SectionRecord {
            sectname: "__text".into(),
            segname: "__TEXT".into(),
            addr: 0x1020,
            size: 0x20,
            offset: 0x20,
            align_exp: 2,
            reloff: 0,
            nreloc: 0,
            flags: S_TEXT_FLAGS,
        };
        let constant_section = SectionRecord {
            sectname: "__const".into(),
            segname: "__TEXT".into(),
            addr: 0x1000,
            size: 0x20,
            offset: 0,
            align_exp: 2,
            reloff: 0,
            nreloc: 0,
            flags: S_REGULAR,
        };
        assert!(validate_entry_section(None, &[]).is_ok());
        assert!(
            validate_entry_section(Some(0x1000), core::slice::from_ref(&text_section)).is_err()
        );
        assert!(
            validate_entry_section(Some(0x1010), &[constant_section, text_section.clone()],)
                .is_err()
        );
        assert!(validate_entry_section(Some(0x1020), core::slice::from_ref(&text_section)).is_ok());
        assert!(validate_entry_section(Some(0x103f), core::slice::from_ref(&text_section)).is_ok());
        assert!(validate_entry_section(Some(0x1040), &[text_section]).is_err());
    }

    #[test]
    fn canonical_entry_must_not_resolve_into_mach_header_bytes() {
        let mut image =
            crate::write::write(&crate::samples::hello_world_x86_64_macos().unwrap()).unwrap();
        let offset = command_offset(&image, MACH_HEADER_64_SIZE, LC_MAIN).unwrap();
        image
            .get_mut(offset + 8..offset + 16)
            .unwrap()
            .copy_from_slice(&0_u64.to_le_bytes());
        assert!(parse_load_commands(&image).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one public-boundary fixture mutates both executable relocation and dylib projections"
    )]
    fn public_reader_rejects_executable_relocations_and_unreferenced_dylibs() {
        let canonical =
            crate::write::write(&crate::samples::hello_world_x86_64_macos().unwrap()).unwrap();

        let mut relocation = canonical;
        let pagezero = command_offset(&relocation, MACH_HEADER_64_SIZE, LC_SEGMENT_64).unwrap();
        let pagezero_size = u32::from_le_bytes(
            relocation
                .get(pagezero + 4..pagezero + 8)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let section_command = pagezero + usize_from_u32(pagezero_size);
        assert_eq!(
            u32::from_le_bytes(
                relocation
                    .get(section_command..section_command + 4)
                    .unwrap()
                    .try_into()
                    .unwrap()
            ),
            LC_SEGMENT_64
        );
        assert_ne!(
            u32::from_le_bytes(
                relocation
                    .get(section_command + 64..section_command + 68)
                    .unwrap()
                    .try_into()
                    .unwrap()
            ),
            0
        );
        relocation
            .get_mut(
                section_command + usize_from_u32(SEGMENT_COMMAND_64_SIZE) + 60
                    ..section_command + usize_from_u32(SEGMENT_COMMAND_64_SIZE) + 64,
            )
            .unwrap()
            .copy_from_slice(&1_u32.to_le_bytes());
        assert!(read(&relocation).is_err());

        let mut custom = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        custom.set_kind(ObjectKind::Executable);
        let name = custom.intern("_custom_import").unwrap();
        let library = custom.intern("/custom/libexample.dylib").unwrap();
        custom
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
        custom.add_import(Import {
            library,
            name,
            ordinal: None,
            hint: None,
        });
        let custom_image = crate::write::write(&custom).unwrap();
        let custom_round_trip = read(&custom_image).unwrap();
        assert_eq!(
            crate::write::write(&custom_round_trip).unwrap(),
            custom_image
        );

        let mut unreferenced = custom_image;
        let symtab_command = command_offset(&unreferenced, MACH_HEADER_64_SIZE, LC_SYMTAB).unwrap();
        let symoff = usize_from_u32(u32::from_le_bytes(
            unreferenced
                .get(symtab_command + 8..symtab_command + 12)
                .unwrap()
                .try_into()
                .unwrap(),
        ));
        let nsyms = u32::from_le_bytes(
            unreferenced
                .get(symtab_command + 12..symtab_command + 16)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let imported_symbol = (0..nsyms)
            .map(|index| symoff + usize_from_u32(index * NLIST_64_SIZE))
            .find(|symbol| unreferenced.get(*symbol + 4).copied().unwrap() & N_TYPE == N_UNDF)
            .unwrap();
        unreferenced
            .get_mut(imported_symbol + 6..imported_symbol + 8)
            .unwrap()
            .copy_from_slice(&0_u16.to_le_bytes());
        assert!(read(&unreferenced).is_err());

        let (symbol, symtab) = one_symbol(N_EXT | N_UNDF, 0, 1_u16 << 8);
        assert!(
            validate_dylib_projection(
                &symbol,
                Width::W64,
                symtab,
                &["/same.dylib".into(), "/same.dylib".into()],
            )
            .is_err()
        );
        assert!(
            validate_dylib_projection(
                &symbol,
                Width::W64,
                symtab,
                &["/used.dylib".into(), "/unused.dylib".into()],
            )
            .is_err()
        );
        assert!(
            validate_dylib_projection(
                &[],
                Width::W64,
                Symtab {
                    nsyms: 1,
                    ..Symtab::default()
                },
                &["/used.dylib".into()],
            )
            .is_err()
        );
    }

    #[test]
    fn dylib_load_order_survives_opposite_symbol_and_import_orders() {
        let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        module.set_kind(ObjectKind::Executable);
        let symbol_a = module.intern("_from_a").unwrap();
        let symbol_b = module.intern("_from_b").unwrap();
        let library_a = module.intern("/custom/libA.dylib").unwrap();
        let library_b = module.intern("/custom/libB.dylib").unwrap();
        for name in [symbol_a, symbol_b] {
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
        for (library, name) in [(library_b, symbol_b), (library_a, symbol_a)] {
            module.add_import(Import {
                library,
                name,
                ordinal: None,
                hint: None,
            });
        }

        let bytes = crate::write::write(&module).unwrap();
        let reparsed = read(&bytes).unwrap();
        let libraries = reparsed
            .imports()
            .iter()
            .map(|import| reparsed.resolve(import.library).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(libraries, ["/custom/libB.dylib", "/custom/libA.dylib"]);
        assert_eq!(crate::write::write(&reparsed).unwrap(), bytes);
    }

    #[test]
    fn canonical_sample_truncations_are_rejected() {
        let images = [
            crate::write::write(&crate::samples::hello_world_aarch64_macos().unwrap()).unwrap(),
            crate::write::write(&crate::samples::hello_world_x86_64_macos().unwrap()).unwrap(),
            crate::write::write(&crate::samples::empty_i386_macos().unwrap()).unwrap(),
            crate::write::write(&crate::samples::empty_arm_macos().unwrap()).unwrap(),
        ];
        for image in &images {
            assert!(read(image).is_ok());
            for len in 0..image.len() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "truncation test verifies parser rejects short inputs without panicking"
                )]
                let _ = read(image.get(..len).unwrap());
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one defensive matrix validates each independently malformed load-command field"
    )]
    fn load_command_helpers_reject_noncanonical_fields() {
        assert!(cpu_subtype_for(CPU_TYPE_ARM64, Width::W32).is_err());
        assert!(thread_state_layout(Architecture::Wasm32).is_err());
        assert_eq!(
            resolve_main_entry(None, &TextSegmentFacts::default()).unwrap(),
            None
        );

        let canonical_segments = vec![
            SegmentRecord {
                name: "__PAGEZERO".into(),
                addr: 0,
                size: 0,
                flags: SectionFlags::read_only(),
                first_section: 0,
                section_count: 0,
            },
            SegmentRecord {
                name: "__TEXT".into(),
                addr: 0,
                size: 0,
                flags: SectionFlags::code(),
                first_section: 0,
                section_count: 0,
            },
            SegmentRecord {
                name: "__LINKEDIT".into(),
                addr: 0,
                size: 0,
                flags: SectionFlags::read_only(),
                first_section: 0,
                section_count: 0,
            },
        ];
        let complete = |segments: &[SegmentRecord]| {
            validate_canonical_executable_commands(
                segments,
                true,
                true,
                true,
                Some(0),
                None,
                Some(Symtab::default()),
                Some(Dysymtab {
                    nlocalsym: 0,
                    nextdefsym: 0,
                    nundefsym: 0,
                }),
                Some(CodeSignature { offset: 0, size: 0 }),
            )
        };
        assert!(complete(&canonical_segments).is_ok());
        assert!(
            validate_canonical_executable_commands(
                &canonical_segments,
                false,
                true,
                true,
                Some(0),
                None,
                Some(Symtab::default()),
                Some(Dysymtab {
                    nlocalsym: 0,
                    nextdefsym: 0,
                    nundefsym: 0,
                }),
                Some(CodeSignature { offset: 0, size: 0 }),
            )
            .is_err()
        );
        assert!(complete(canonical_segments.get(1..).unwrap()).is_err());
        let mut duplicate_data = canonical_segments;
        for _ in 0..2 {
            duplicate_data.push(SegmentRecord {
                name: "__DATA".into(),
                addr: 0,
                size: 0,
                flags: SectionFlags::data(),
                first_section: 0,
                section_count: 0,
            });
        }
        assert!(complete(&duplicate_data).is_err());

        let mut command = Vec::new();
        push_u32(&mut command, LC_LOAD_DYLIB);
        push_u32(&mut command, 32);
        push_u32(&mut command, DYLIB_COMMAND_HEADER_SIZE);
        push_u32(&mut command, 0);
        push_u32(&mut command, MIN_MACOS_VERSION);
        push_u32(&mut command, MIN_MACOS_VERSION);
        command.extend_from_slice(b"/x\0");
        command.resize(32, 0);
        assert!(
            parse_load_dylib(
                &mut ByteReader::new(command.get(8..).unwrap(), Endianness::Little),
                &command,
                Width::W64,
                0,
                DYLIB_COMMAND_HEADER_SIZE - 1,
            )
            .is_err()
        );
        for (word, value) in [(2_usize, 25_u32), (5, MIN_MACOS_VERSION + 1)] {
            let mut invalid = command.clone();
            invalid
                .get_mut(word * 4..word * 4 + 4)
                .unwrap()
                .copy_from_slice(&value.to_le_bytes());
            assert!(
                parse_load_dylib(
                    &mut ByteReader::new(invalid.get(8..).unwrap(), Endianness::Little),
                    &invalid,
                    Width::W64,
                    0,
                    32,
                )
                .is_err()
            );
        }
        let mut bad_padding = command.clone();
        *bad_padding.last_mut().unwrap() = 1;
        assert!(
            parse_load_dylib(
                &mut ByteReader::new(bad_padding.get(8..).unwrap(), Endianness::Little),
                &bad_padding,
                Width::W64,
                0,
                32,
            )
            .is_err()
        );
        let mut oversized_command = command.clone();
        oversized_command.resize(40, 0);
        assert!(
            parse_load_dylib(
                &mut ByteReader::new(oversized_command.get(8..).unwrap(), Endianness::Little),
                &oversized_command,
                Width::W64,
                0,
                40,
            )
            .is_err()
        );

        let mut dylinker = Vec::new();
        push_u32(&mut dylinker, LC_LOAD_DYLINKER);
        push_u32(&mut dylinker, DYLINKER_COMMAND_SIZE);
        push_u32(&mut dylinker, 13);
        dylinker.extend_from_slice(DYLD_PATH.as_bytes());
        dylinker.push(0);
        dylinker.resize(usize_from_u32(DYLINKER_COMMAND_SIZE), 0);
        assert!(
            parse_load_dylinker(
                &mut ByteReader::new(dylinker.get(8..).unwrap(), Endianness::Little),
                &dylinker,
                0,
                DYLINKER_COMMAND_SIZE,
            )
            .is_err()
        );

        assert!(
            parse_build_version(
                &mut ByteReader::new(&[], Endianness::Little),
                BUILD_VERSION_COMMAND_SIZE + 8,
            )
            .is_err()
        );
        assert!(
            parse_dyld_info(
                &mut ByteReader::new(&[], Endianness::Little),
                DYLD_INFO_COMMAND_SIZE + 8,
            )
            .is_err()
        );
        assert!(
            parse_dysymtab(
                &mut ByteReader::new(&[], Endianness::Little),
                DYSYMTAB_COMMAND_SIZE + 8,
            )
            .is_err()
        );

        let mut bad_external_index = Vec::new();
        for value in [0, 1, 0, 0, 1, 0] {
            push_u32(&mut bad_external_index, value);
        }
        bad_external_index.resize(72, 0);
        assert!(
            parse_dysymtab(
                &mut ByteReader::new(&bad_external_index, Endianness::Little),
                DYSYMTAB_COMMAND_SIZE,
            )
            .is_err()
        );
        let mut bad_undefined_index = Vec::new();
        for value in [0, 1, 1, 1, 1, 0] {
            push_u32(&mut bad_undefined_index, value);
        }
        bad_undefined_index.resize(72, 0);
        assert!(
            parse_dysymtab(
                &mut ByteReader::new(&bad_undefined_index, Endianness::Little),
                DYSYMTAB_COMMAND_SIZE,
            )
            .is_err()
        );
        assert!(validate_dysymtab(None, None).is_ok());
    }

    #[test]
    fn code_signature_validation_covers_range_size_and_payload_failures() {
        let canonical =
            crate::write::write(&crate::samples::hello_world_x86_64_macos().unwrap()).unwrap();
        assert!(read(&canonical).is_ok());
        let mut corrupt_signature = canonical;
        *corrupt_signature.last_mut().unwrap() ^= 1;
        assert!(read(&corrupt_signature).is_err());

        assert!(
            validate_code_signature(&[], CodeSignature { offset: 1, size: 0 }, Some(0), true,)
                .is_err()
        );

        let size = codesign::signature_size(SIGNING_IDENTIFIER, 0);
        let blank = vec![0; usize_from_u32(size)];
        let short = vec![0; usize_from_u32(size - 1)];
        assert!(
            validate_code_signature(
                &short,
                CodeSignature {
                    offset: 0,
                    size: size - 1,
                },
                Some(0),
                false,
            )
            .is_err()
        );
        assert!(
            validate_code_signature(&blank, CodeSignature { offset: 0, size }, Some(0), false,)
                .is_ok()
        );
        assert!(
            validate_code_signature(&blank, CodeSignature { offset: 0, size }, None, true,)
                .is_err()
        );
        assert!(
            validate_code_signature(&blank, CodeSignature { offset: 0, size }, Some(0), true,)
                .is_err()
        );
        assert!(
            validate_code_signature(
                &blank,
                CodeSignature { offset: 0, size },
                Some(u64::from(size) + 1),
                true,
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::items_after_statements,
        clippy::too_many_lines,
        reason = "the byte-level section matrix keeps all malformed reserved fields explicit"
    )]
    fn segment_and_section_validation_rejects_each_malformed_shape() {
        fn section_bytes() -> Vec<u8> {
            let mut bytes = Vec::new();
            push_name(&mut bytes, b"__const");
            push_name(&mut bytes, b"__TEXT");
            push_u64(&mut bytes, 0);
            push_u64(&mut bytes, 0);
            for value in [0, 0, 0, 0, S_REGULAR, 0, 0, 0] {
                push_u32(&mut bytes, value);
            }
            bytes
        }

        for (offset, value) in [(68_usize, 1_u32), (72, 1), (76, 1), (52, 64), (56, 8)] {
            let mut bytes = section_bytes();
            bytes
                .get_mut(offset..offset + 4)
                .unwrap()
                .copy_from_slice(&value.to_le_bytes());
            assert!(
                parse_section(
                    &mut ByteReader::new(&bytes, Endianness::Little),
                    &[0; 16],
                    Width::W64,
                )
                .is_err()
            );
        }

        let text = SectionRecord {
            sectname: "__text".into(),
            segname: "__TEXT".into(),
            addr: 0x1000,
            size: 4,
            offset: 0,
            align_exp: 0,
            reloff: 0,
            nreloc: 0,
            flags: S_TEXT_FLAGS,
        };
        let mut wrong_name = text.clone();
        wrong_name.segname = "__DATA".into();
        assert!(validate_section_in_segment(&wrong_name, "__TEXT", 0x1000, 4, 0, 4).is_err());
        assert!(validate_section_in_segment(&wrong_name, "__DATA", 0x1000, 4, 0, 4).is_err());

        let mut outside_vm = text.clone();
        outside_vm.addr = 0x1004;
        assert!(validate_section_in_segment(&outside_vm, "__TEXT", 0x1000, 4, 0, 4).is_err());
        let mut outside_file = text.clone();
        outside_file.offset = 4;
        assert!(validate_section_in_segment(&outside_file, "__TEXT", 0x1000, 4, 0, 4).is_err());
        let bss = SectionRecord {
            sectname: "__bss".into(),
            segname: "__DATA".into(),
            addr: 0,
            size: 4,
            offset: 1,
            flags: S_ZEROFILL,
            ..text
        };
        assert!(validate_section_in_segment(&bss, "__DATA", 0, 4, 0, 0).is_err());
        assert!(require_contained_range(0, 5, 0, 4, "outside").is_err());

        fn segment_bytes(name: &[u8], protection: u32, nsects: u32) -> Vec<u8> {
            let mut bytes = Vec::new();
            push_name(&mut bytes, name);
            for value in [0_u64, 0, 0, 0] {
                push_u64(&mut bytes, value);
            }
            push_u32(&mut bytes, protection);
            push_u32(&mut bytes, protection);
            push_u32(&mut bytes, nsects);
            push_u32(&mut bytes, 0);
            bytes
        }
        for (name, protection, cmdsize) in [
            (&b"__TEXT"[..], 8, SEGMENT_COMMAND_64_SIZE),
            (&b"__UNKNOWN"[..], 0, SEGMENT_COMMAND_64_SIZE),
            (&b"__TEXT"[..], VM_PROT_READ, SEGMENT_COMMAND_64_SIZE),
            (
                &b"__LINKEDIT"[..],
                VM_PROT_READ,
                SEGMENT_COMMAND_64_SIZE + 8,
            ),
        ] {
            let bytes = segment_bytes(name, protection, 0);
            assert!(
                parse_segment(
                    &mut ByteReader::new(&bytes, Endianness::Little),
                    &bytes,
                    Width::W64,
                    cmdsize,
                    &mut Vec::new(),
                    &mut Vec::new(),
                    &mut TextSegmentFacts::default(),
                )
                .is_err()
            );
        }
        let bytes = segment_bytes(b"__TEXT", VM_PROT_READ | VM_PROT_EXECUTE, 0);
        assert!(
            parse_segment(
                &mut ByteReader::new(&bytes, Endianness::Little),
                &bytes,
                Width::W64,
                SEGMENT_COMMAND_64_SIZE,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut TextSegmentFacts {
                    vmaddr: Some(0),
                    fileoff: None,
                    filesize: None,
                },
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one canonical-image mutation matrix covers coordinated load-command invariants"
    )]
    fn canonical_parser_rejects_duplicate_and_missized_core_commands() {
        fn commands(image: &[u8]) -> Vec<(usize, u32, u32)> {
            let ncmds = u32::from_le_bytes(image.get(16..20).unwrap().try_into().unwrap());
            let mut offset = usize_from_u32(MACH_HEADER_64_SIZE);
            let mut result = Vec::new();
            for _ in 0..ncmds {
                let cmd =
                    u32::from_le_bytes(image.get(offset..offset + 4).unwrap().try_into().unwrap());
                let size = u32::from_le_bytes(
                    image
                        .get(offset + 4..offset + 8)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                );
                result.push((offset, cmd, size));
                offset += usize_from_u32(size);
            }
            result
        }

        let image =
            crate::write::write(&crate::samples::hello_world_x86_64_macos().unwrap()).unwrap();
        for command in [LC_SYMTAB, LC_DYSYMTAB, LC_CODE_SIGNATURE, LC_MAIN] {
            let entries = commands(&image);
            let (offset, _, size) = *entries.iter().find(|(_, cmd, _)| *cmd == command).unwrap();
            let commands_end = usize_from_u32(MACH_HEADER_64_SIZE)
                + usize_from_u32(u32::from_le_bytes(
                    image.get(20..24).unwrap().try_into().unwrap(),
                ));
            let mut duplicate = image.clone();
            let copied = duplicate
                .get(offset..offset + usize_from_u32(size))
                .unwrap()
                .to_vec();
            duplicate.splice(commands_end..commands_end, copied);
            let ncmds = u32::from_le_bytes(duplicate.get(16..20).unwrap().try_into().unwrap()) + 1;
            duplicate
                .get_mut(16..20)
                .unwrap()
                .copy_from_slice(&ncmds.to_le_bytes());
            let sizeofcmds =
                u32::from_le_bytes(duplicate.get(20..24).unwrap().try_into().unwrap()) + size;
            duplicate
                .get_mut(20..24)
                .unwrap()
                .copy_from_slice(&sizeofcmds.to_le_bytes());
            assert!(parse_load_commands(&duplicate).is_err());
        }

        for (command, wrong_size) in [
            (LC_SYMTAB, SYMTAB_COMMAND_SIZE + 8),
            (LC_MAIN, MAIN_COMMAND_SIZE + 8),
            (LC_CODE_SIGNATURE, CODE_SIGNATURE_COMMAND_SIZE + 8),
        ] {
            let mut invalid = image.clone();
            let offset = commands(&invalid)
                .into_iter()
                .find(|(_, cmd, _)| *cmd == command)
                .unwrap()
                .0;
            invalid
                .get_mut(offset + 4..offset + 8)
                .unwrap()
                .copy_from_slice(&wrong_size.to_le_bytes());
            assert!(parse_load_commands(&invalid).is_err());
        }

        // Keep the missized command wholly within `sizeofcmds` so the parser reaches the
        // command-specific size check instead of the generic command-range guard.
        let mut missized_signature = header(
            MH_MAGIC_64,
            CPU_TYPE_X86_64,
            1,
            CODE_SIGNATURE_COMMAND_SIZE + 8,
        );
        for value in [
            LC_CODE_SIGNATURE,
            CODE_SIGNATURE_COMMAND_SIZE + 8,
            0,
            0,
            0,
            0,
        ] {
            push_u32(&mut missized_signature, value);
        }
        assert!(parse_load_commands(&missized_signature).is_err());

        let mut bad_signature_range = image.clone();
        let signature = commands(&bad_signature_range)
            .into_iter()
            .find(|(_, cmd, _)| *cmd == LC_CODE_SIGNATURE)
            .unwrap()
            .0;
        bad_signature_range
            .get_mut(signature + 8..signature + 12)
            .unwrap()
            .copy_from_slice(&0_u32.to_le_bytes());
        assert!(parse_load_commands(&bad_signature_range).is_err());

        assert!(
            validate_code_signature(&[0], CodeSignature { offset: 2, size: 0 }, Some(1), true,)
                .is_err()
        );
        assert!(
            validate_code_signature(&[], CodeSignature { offset: 1, size: 0 }, None, false,)
                .is_err()
        );

        let malformed_projection = Parsed {
            width: Width::W64,
            target: TargetSpec::x86_64(),
            kind: ObjectKind::Executable,
            entry: None,
            sections: Vec::new(),
            segments: Vec::new(),
            dylibs: Vec::new(),
            symtab: Some(Symtab {
                nsyms: 1,
                ..Symtab::default()
            }),
        };
        assert!(project_parsed(&[], &malformed_projection).is_err());
        assert_eq!(command_offset(&image, MACH_HEADER_64_SIZE, u32::MAX), None);

        let mut nonzero_stack = image;
        let main = commands(&nonzero_stack)
            .into_iter()
            .find(|(_, cmd, _)| *cmd == LC_MAIN)
            .unwrap()
            .0;
        nonzero_stack
            .get_mut(main + 16..main + 24)
            .unwrap()
            .copy_from_slice(&1_u64.to_le_bytes());
        assert!(parse_load_commands(&nonzero_stack).is_err());

        let mut no_text_entry =
            crate::write::write(&crate::samples::empty_i386_macos().unwrap()).unwrap();
        let mut offset = usize_from_u32(crate::consts::MACH_HEADER_32_SIZE);
        loop {
            let cmd = u32::from_le_bytes(
                no_text_entry
                    .get(offset..offset + 4)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            );
            let size = u32::from_le_bytes(
                no_text_entry
                    .get(offset + 4..offset + 8)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            );
            if cmd == LC_MAIN {
                no_text_entry
                    .get_mut(offset + 8..offset + 16)
                    .unwrap()
                    .copy_from_slice(&1_u64.to_le_bytes());
                break;
            }
            offset += usize_from_u32(size);
        }
        assert!(parse_load_commands(&no_text_entry).is_err());

        assert!(!normalized_implicit_addend(
            Architecture::Aarch64,
            RelocKind::Relative32
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "focused branch-coverage matrix exercises remaining reader boundary conditions"
    )]
    fn reader_branch_edge_cases() {
        // Unaligned load command size (>= 8 but not a multiple of 8 in 64-bit Mach-O).
        let mut unaligned = header(MH_MAGIC_64, CPU_TYPE_X86_64, 1, 12);
        push_u32(&mut unaligned, LC_MAIN);
        push_u32(&mut unaligned, 12);
        push_u32(&mut unaligned, 0);
        assert!(parse_load_commands(&unaligned).is_err());

        // LC_UNIXTHREAD followed by LC_MAIN (thread_entry already set when LC_MAIN arrives).
        let layout = thread_state_layout(Architecture::X86_64).unwrap();
        let thread_size = THREAD_COMMAND_HEADER_SIZE + layout.count * 4;
        let mut thread_then_main = header(
            MH_MAGIC_64,
            CPU_TYPE_X86_64,
            2,
            thread_size + MAIN_COMMAND_SIZE,
        );
        push_u32(&mut thread_then_main, LC_UNIXTHREAD);
        push_u32(&mut thread_then_main, thread_size);
        push_u32(&mut thread_then_main, layout.flavor);
        push_u32(&mut thread_then_main, layout.count);
        thread_then_main.resize(thread_then_main.len() + usize_from_u32(layout.count * 4), 0);
        push_u32(&mut thread_then_main, LC_MAIN);
        push_u32(&mut thread_then_main, MAIN_COMMAND_SIZE);
        push_u64(&mut thread_then_main, 0);
        push_u64(&mut thread_then_main, 0);
        assert!(parse_load_commands(&thread_then_main).is_err());

        // LC_MAIN followed by LC_UNIXTHREAD (entryoff already set when LC_UNIXTHREAD arrives).
        let mut main_then_thread = header(
            MH_MAGIC_64,
            CPU_TYPE_X86_64,
            2,
            MAIN_COMMAND_SIZE + thread_size,
        );
        push_u32(&mut main_then_thread, LC_MAIN);
        push_u32(&mut main_then_thread, MAIN_COMMAND_SIZE);
        push_u64(&mut main_then_thread, 0);
        push_u64(&mut main_then_thread, 0);
        push_u32(&mut main_then_thread, LC_UNIXTHREAD);
        push_u32(&mut main_then_thread, thread_size);
        push_u32(&mut main_then_thread, layout.flavor);
        push_u32(&mut main_then_thread, layout.count);
        main_then_thread.resize(main_then_thread.len() + usize_from_u32(layout.count * 4), 0);
        assert!(parse_load_commands(&main_then_thread).is_err());

        // Every missing/conflicting singleton in validate_canonical_executable_commands.
        let canonical_segments = vec![
            SegmentRecord {
                name: "__PAGEZERO".into(),
                addr: 0,
                size: 0,
                flags: SectionFlags::read_only(),
                first_section: 0,
                section_count: 0,
            },
            SegmentRecord {
                name: "__TEXT".into(),
                addr: 0,
                size: 0,
                flags: SectionFlags::code(),
                first_section: 0,
                section_count: 0,
            },
            SegmentRecord {
                name: "__LINKEDIT".into(),
                addr: 0,
                size: 0,
                flags: SectionFlags::read_only(),
                first_section: 0,
                section_count: 0,
            },
        ];
        let dysymtab = Some(Dysymtab {
            nlocalsym: 0,
            nextdefsym: 0,
            nundefsym: 0,
        });
        let sig = Some(CodeSignature { offset: 0, size: 0 });
        for (bv, di, entry, thread, sym, dysym) in [
            (
                false,
                true,
                Some(0),
                None,
                Some(Symtab::default()),
                dysymtab,
            ),
            (
                true,
                false,
                Some(0),
                None,
                Some(Symtab::default()),
                dysymtab,
            ),
            (true, true, None, None, Some(Symtab::default()), dysymtab),
            (
                true,
                true,
                Some(0),
                Some(1),
                Some(Symtab::default()),
                dysymtab,
            ),
            (true, true, Some(0), None, None, dysymtab),
            (true, true, Some(0), None, Some(Symtab::default()), None),
        ] {
            assert!(
                validate_canonical_executable_commands(
                    &canonical_segments,
                    true,
                    bv,
                    di,
                    entry,
                    thread,
                    sym,
                    dysym,
                    sig,
                )
                .is_err()
            );
        }

        // Duplicate __TEXT segment detected via fileoff or filesize alone.
        let mut text_seg = Vec::new();
        push_name(&mut text_seg, b"__TEXT");
        push_u64(&mut text_seg, 0);
        push_u64(&mut text_seg, 0);
        push_u64(&mut text_seg, 0);
        push_u64(&mut text_seg, 0);
        push_u32(&mut text_seg, VM_PROT_READ | VM_PROT_EXECUTE);
        push_u32(&mut text_seg, VM_PROT_READ | VM_PROT_EXECUTE);
        push_u32(&mut text_seg, 0);
        push_u32(&mut text_seg, 0);
        for mut facts in [
            TextSegmentFacts {
                vmaddr: None,
                fileoff: Some(0),
                filesize: None,
            },
            TextSegmentFacts {
                vmaddr: None,
                fileoff: None,
                filesize: Some(0),
            },
        ] {
            assert!(
                parse_segment(
                    &mut ByteReader::new(&text_seg, Endianness::Little),
                    &text_seg,
                    Width::W64,
                    SEGMENT_COMMAND_64_SIZE,
                    &mut Vec::new(),
                    &mut Vec::new(),
                    &mut facts,
                )
                .is_err()
            );
        }

        // require_contained_range with start < outer_start.
        assert!(require_contained_range(0, 4, 8, 16, "under").is_err());

        // validate_section_materialization skips zero-sized non-BSS section.
        let empty_text = SectionRecord {
            sectname: "__stubs".into(),
            segname: "__TEXT".into(),
            addr: 0,
            size: 0,
            offset: 0,
            align_exp: 0,
            reloff: 0,
            nreloc: 0,
            flags: S_TEXT_FLAGS,
        };
        assert_eq!(section_kind(&empty_text), SectionKind::Text);
        validate_section_materialization(&[], core::slice::from_ref(&empty_text)).unwrap();

        // read_relocations with a zero-reloc section plus non-overlapping relocs in both orders.
        let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        let text_name = module.intern("__text").unwrap();
        let sec_id = module
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 12],
                size: 12,
            })
            .unwrap();
        let sym_name = module.intern("_s").unwrap();
        let sym_id = module
            .add_symbol(SymbolEntry {
                name: sym_name,
                value: 0,
                size: 0,
                section: Some(sec_id),
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::exported(),
            })
            .unwrap();
        let mut reloc_bytes = Vec::new();
        // Offsets 4, 0, 8 exercise both non-overlap inequalities (start >= field_end and field_start >= end).
        for offset in [4_u32, 0, 8] {
            push_u32(&mut reloc_bytes, offset);
            push_u32(&mut reloc_bytes, (2 << 25) | (1 << 27));
        }
        let rec = SectionRecord {
            sectname: "__text".into(),
            segname: "__TEXT".into(),
            addr: 0,
            size: 12,
            offset: 0,
            align_exp: 2,
            reloff: 0,
            nreloc: 3,
            flags: S_TEXT_FLAGS,
        };
        read_relocations(
            &mut module,
            &reloc_bytes,
            Architecture::X86_64,
            &[empty_text, rec],
            &[sec_id, sec_id],
            &[sym_id],
        )
        .unwrap();

        // neutral_implicit_addend on X86 with non-normalized kind.
        assert_eq!(
            neutral_implicit_addend(Architecture::X86, RelocKind::Absolute32, 4, 0, 0, 12).unwrap(),
            12
        );

        // Remaining reloc_kind false-branch combinations.
        assert_eq!(
            reloc_kind(Architecture::X86_64, false, 3, 1),
            RelocKind::Other(1)
        );
        assert_eq!(
            reloc_kind(Architecture::Aarch64, true, 2, 1),
            RelocKind::Other(1)
        );
        assert_eq!(
            reloc_kind(Architecture::X86, true, 3, 1),
            RelocKind::Other(1)
        );
        assert_eq!(
            reloc_kind(Architecture::X86_64, true, 3, 0),
            RelocKind::Other(0)
        );
    }
}

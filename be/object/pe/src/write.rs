//! Serializes an [`ObjectModule`] into a canonical, loadable PE executable.

use crate::consts::{
    COFF_HEADER_SIZE, DIRECTORY_BASERELOC, DIRECTORY_DEBUG, DIRECTORY_EXPORT, DIRECTORY_IMPORT,
    DIRECTORY_TLS, DOS_MAGIC, E_LFANEW_OFFSET, FILE_ALIGNMENT, IMAGE_BASE32, IMAGE_BASE64,
    IMAGE_DEBUG_TYPE_CODEVIEW, IMAGE_FILE_32BIT_MACHINE, IMAGE_FILE_EXECUTABLE_IMAGE,
    IMAGE_FILE_LARGE_ADDRESS_AWARE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_FILE_MACHINE_ARMNT, IMAGE_FILE_MACHINE_I386, NUMBER_OF_DIRECTORIES,
    OPTIONAL_HEADER_SIZE_PE32, OPTIONAL_HEADER_SIZE_PE32PLUS, OPTIONAL_MAGIC_PE32,
    OPTIONAL_MAGIC_PE32PLUS, PE_RELOC_AMD64_ADDR32, PE_RELOC_AMD64_ADDR64, PE_RELOC_AMD64_REL32,
    PE_RELOC_AMD64_REL32_1, PE_RELOC_AMD64_REL32_5, PE_RELOC_AMD64_SECREL, PE_RELOC_ARM_ADDR32,
    PE_RELOC_ARM_REL32, PE_RELOC_ARM64_ADDR32, PE_RELOC_ARM64_ADDR64, PE_RELOC_ARM64_BRANCH26,
    PE_RELOC_ARM64_PAGEBASE_REL21, PE_RELOC_ARM64_PAGEOFFSET_12A, PE_RELOC_ARM64_REL32,
    PE_RELOC_ARM64_SECREL, PE_RELOC_I386_DIR32, PE_RELOC_I386_REL32, PE_RELOC_I386_SECREL,
    PE_SIGNATURE, RELOCATION_ENTRY_SIZE, SCN_CNT_CODE, SCN_CNT_INITIALIZED_DATA,
    SCN_CNT_UNINITIALIZED_DATA, SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE, SECTION_ALIGNMENT,
    SECTION_HEADER_SIZE, SUBSYSTEM_WINDOWS_CUI, SYM_CLASS_EXTERNAL, SYM_CLASS_STATIC,
    SYM_DTYPE_FUNCTION, SYM_SECTION_ABSOLUTE, SYM_SECTION_UNDEFINED, TLS_DIRECTORY_SIZE_PE32,
    TLS_DIRECTORY_SIZE_PE32PLUS, coff_reloc_pc_relative, coff_reloc_width,
};
use stratum_oir::{
    Architecture, ByteWriter, DebugFileFormat, Endianness, Error, ExternalDebugFile, Import,
    ObjectKind, ObjectModule, PtrWidth, RelocKind, Relocation, Result, Section, SectionFlags,
    SectionId, SectionKind, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind, SymbolVisibility,
    TlsTemplate,
};

extern crate alloc;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const DOS_HEADER_SIZE: u32 = 0x40;
const DEBUG_DIRECTORY_SIZE: u32 = 28;
const DEBUG_DIRECTORY_SIZE_USIZE: usize = 28;
/// In-memory PE materialization is bounded so untrusted section sizes cannot force an OOM.
const MAX_MATERIALIZED_PE_BYTES: u64 = 64 * 1024 * 1024;

fn checked_align_up(value: u32, align: u32, what: &'static str) -> Result<u32> {
    if align <= 1 {
        return Ok(value);
    }
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or(Error::ValueOutOfRange(what))
    }
}

fn machine(arch: Architecture) -> Result<u16> {
    match arch {
        Architecture::X86 => Ok(IMAGE_FILE_MACHINE_I386),
        Architecture::Arm => Ok(IMAGE_FILE_MACHINE_ARMNT),
        Architecture::X86_64 => Ok(IMAGE_FILE_MACHINE_AMD64),
        Architecture::Aarch64 => Ok(IMAGE_FILE_MACHINE_ARM64),
        _ => Err(Error::Unsupported("PE target architecture")),
    }
}

fn validate_target_shape(arch: Architecture, ptr_width: PtrWidth) -> Result<()> {
    if matches!(
        (arch, ptr_width),
        (Architecture::X86 | Architecture::Arm, PtrWidth::W32)
            | (Architecture::X86_64 | Architecture::Aarch64, PtrWidth::W64)
    ) {
        Ok(())
    } else {
        Err(Error::Unsupported("PE architecture/pointer-width pair"))
    }
}

fn u32_of(value: usize, what: &'static str) -> Result<u32> {
    match u32::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(Error::ValueOutOfRange(what)),
    }
}

fn rva(section: &OutputSection) -> Result<u32> {
    u32::try_from(section.address)
        .ok()
        .ok_or(Error::ValueOutOfRange("section RVA"))
}

fn virtual_size(section: &OutputSection) -> Result<u32> {
    let size = section.vm_size().max(section.file_size());
    u32::try_from(size)
        .ok()
        .ok_or(Error::ValueOutOfRange("section virtual size"))
}

fn aligned_section_file_size(len: usize) -> Result<u32> {
    checked_align_up(
        u32_of(len, "section raw size")?,
        FILE_ALIGNMENT,
        "section raw size",
    )
}

fn characteristics(section: &OutputSection) -> u32 {
    let mut chars = 0;
    if section.kind == SectionKind::Bss {
        chars |= SCN_CNT_UNINITIALIZED_DATA;
    } else if section.flags.execute {
        chars |= SCN_CNT_CODE;
    } else {
        chars |= SCN_CNT_INITIALIZED_DATA;
    }
    if section.flags.read {
        chars |= SCN_MEM_READ;
    }
    if section.flags.write {
        chars |= SCN_MEM_WRITE;
    }
    if section.flags.execute {
        chars |= SCN_MEM_EXECUTE;
    }
    chars
}

#[derive(Debug, Clone)]
struct OutputSection {
    origin: Option<SectionId>,
    name: String,
    kind: SectionKind,
    address: u64,
    flags: SectionFlags,
    data: Vec<u8>,
    size: u64,
}

impl OutputSection {
    fn from_module(module: &ObjectModule, id: SectionId, section: &Section) -> Result<Self> {
        Ok(Self {
            origin: Some(id),
            name: module.resolve(section.name)?.to_string(),
            kind: section.kind,
            address: section.address,
            flags: section.flags,
            data: section.data.clone(),
            size: section.size,
        })
    }

    fn synthetic(
        name: &str,
        kind: SectionKind,
        address: u32,
        flags: SectionFlags,
        data: Vec<u8>,
    ) -> Self {
        let size = data.len() as u64;
        Self {
            origin: None,
            name: name.to_string(),
            kind,
            address: u64::from(address),
            flags,
            data,
            size,
        }
    }

    fn file_size(&self) -> u64 {
        u64::try_from(self.data.len()).unwrap_or(0)
    }

    const fn vm_size(&self) -> u64 {
        self.size
    }
}

/// Computed file/RVA placement for one section.
struct Placement {
    rva: u32,
    virtual_size: u32,
    file_offset: u32,
    raw_size: u32,
}

fn name_bytes(section: &OutputSection) -> Result<[u8; 8]> {
    let raw = section.name.as_bytes();
    if raw.len() > 8 {
        return Err(Error::Unsupported("PE section name longer than 8 bytes"));
    }
    let mut out = [0u8; 8];
    for (slot, byte) in out.iter_mut().zip(raw) {
        *slot = *byte;
    }
    Ok(out)
}

fn output_sections(module: &ObjectModule, is_pe32_plus: bool) -> Result<Vec<OutputSection>> {
    let mut sections = Vec::with_capacity(module.section_count().saturating_add(4));
    for (id, section) in module.sections() {
        sections.push(OutputSection::from_module(module, id, section)?);
    }

    if !module.imports().is_empty() {
        let existing = unique_section_index(&sections, ".idata")?;
        let address = projection_rva(&sections, existing)?;
        let data = build_import_section(module, address, is_pe32_plus)?;
        install_projection_section(
            &mut sections,
            existing,
            ".idata",
            SectionKind::Data,
            address,
            SectionFlags::data(),
            data,
        )?;
    }

    if !module.exports().is_empty() {
        let existing = unique_section_index(&sections, ".edata")?;
        let address = projection_rva(&sections, existing)?;
        let data = build_export_section(module, address)?;
        install_projection_section(
            &mut sections,
            existing,
            ".edata",
            SectionKind::ReadOnlyData,
            address,
            SectionFlags::read_only(),
            data,
        )?;
    }

    if let Some(reference) = pdb_debug_file(module)? {
        let existing = unique_section_index(&sections, ".cvdbg")?;
        let address = projection_rva(&sections, existing)?;
        let mut data = build_debug_section(reference, address)?;
        if let Some(index) = existing {
            copy_existing_debug_pointer(&sections, index, &mut data)?;
        }
        install_projection_section(
            &mut sections,
            existing,
            ".cvdbg",
            SectionKind::Debug,
            address,
            SectionFlags::read_only(),
            data,
        )?;
    }

    if let Some(tpl) = compute_pe_tls_template(module) {
        let existing = unique_section_index(&sections, ".tlsdir")?;
        let address = projection_rva(&sections, existing)?;
        let data = build_tls_dir_section(tpl, address, is_pe32_plus)?;
        install_projection_section(
            &mut sections,
            existing,
            ".tlsdir",
            SectionKind::Other,
            address,
            SectionFlags::read_only(),
            data,
        )?;
    }

    Ok(sections)
}

fn is_tls_section_name(name: &str) -> bool {
    name == ".tls" || name.starts_with(".tls$")
}

fn compute_pe_tls_template(module: &ObjectModule) -> Option<TlsTemplate> {
    let mut min_addr: Option<u64> = None;
    let mut max_file_end = 0_u64;
    let mut max_mem_end = 0_u64;
    let mut max_align = 1_u64;
    for (_, sec) in module.sections() {
        if !sec.flags.tls {
            continue;
        }
        min_addr = Some(min_addr.map_or(sec.address, |cur| cur.min(sec.address)));
        if sec.kind != SectionKind::Bss {
            max_file_end = max_file_end.max(sec.address.saturating_add(sec.file_size()));
        }
        max_mem_end = max_mem_end.max(sec.address.saturating_add(sec.vm_size()));
        max_align = max_align.max(sec.align.max(1));
    }
    let address = min_addr?;
    Some(TlsTemplate {
        address,
        file_size: max_file_end.saturating_sub(address),
        memory_size: max_mem_end.saturating_sub(address),
        align: max_align,
    })
}

fn build_tls_dir_section(tpl: TlsTemplate, dir_rva: u32, is_pe32_plus: bool) -> Result<Vec<u8>> {
    let mut w = ByteWriter::new(Endianness::Little);
    let zero_fill = u32::try_from(tpl.memory_size.saturating_sub(tpl.file_size))
        .ok()
        .ok_or(Error::ValueOutOfRange("PE TLS zero fill"))?;
    let align_code = if tpl.align.is_power_of_two() && tpl.align <= 8192 {
        (tpl.align.trailing_zeros().saturating_add(1)) << 20
    } else {
        0
    };
    if is_pe32_plus {
        let start = IMAGE_BASE64
            .checked_add(tpl.address)
            .ok_or(Error::ValueOutOfRange("PE TLS start address"))?;
        let end = start
            .checked_add(tpl.file_size)
            .ok_or(Error::ValueOutOfRange("PE TLS end address"))?;
        let idx_va = IMAGE_BASE64
            .checked_add(u64::from(dir_rva))
            .and_then(|v| v.checked_add(u64::from(TLS_DIRECTORY_SIZE_PE32PLUS)))
            .ok_or(Error::ValueOutOfRange("PE TLS index address"))?;
        w.write_u64(start);
        w.write_u64(end);
        w.write_u64(idx_va);
        w.write_u64(0); // AddressOfCallBacks
    } else {
        let start = IMAGE_BASE32
            .checked_add(
                u32::try_from(tpl.address)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("PE TLS start RVA"))?,
            )
            .ok_or(Error::ValueOutOfRange("PE TLS start address"))?;
        let end = start
            .checked_add(
                u32::try_from(tpl.file_size)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("PE TLS file size"))?,
            )
            .ok_or(Error::ValueOutOfRange("PE TLS end address"))?;
        let idx_va = IMAGE_BASE32
            .checked_add(dir_rva)
            .and_then(|v| v.checked_add(TLS_DIRECTORY_SIZE_PE32))
            .ok_or(Error::ValueOutOfRange("PE TLS index address"))?;
        w.write_u32(start);
        w.write_u32(end);
        w.write_u32(idx_va);
        w.write_u32(0); // AddressOfCallBacks
    }
    w.write_u32(zero_fill);
    w.write_u32(align_code);
    w.write_u32(0); // 4-byte TLS index slot referenced by AddressOfIndex
    w.finish()
}

fn unique_section_index(sections: &[OutputSection], name: &str) -> Result<Option<usize>> {
    let mut indexes = sections
        .iter()
        .enumerate()
        .filter_map(|(index, section)| (section.name == name).then_some(index));
    let first = indexes.next();
    if indexes.next().is_some() {
        return Err(Error::Malformed("duplicate PE projection section"));
    }
    Ok(first)
}

fn copy_existing_debug_pointer(
    sections: &[OutputSection],
    index: usize,
    projected: &mut [u8],
) -> Result<()> {
    let existing = sections
        .get(index)
        .ok_or(Error::Malformed("missing PE projection section"))?;
    let pointer = existing
        .data
        .get(24..28)
        .ok_or(Error::Malformed("debug projection section"))?;
    let slot = projected
        .get_mut(24..28)
        .ok_or(Error::Malformed("debug projection section"))?;
    slot.copy_from_slice(pointer);
    Ok(())
}

fn projection_rva(sections: &[OutputSection], existing: Option<usize>) -> Result<u32> {
    match existing {
        Some(index) => sections
            .get(index)
            .ok_or(Error::Malformed("missing PE projection section"))
            .and_then(rva),
        None => next_synthetic_rva(sections),
    }
}

fn install_projection_section(
    sections: &mut Vec<OutputSection>,
    existing: Option<usize>,
    name: &str,
    kind: SectionKind,
    address: u32,
    flags: SectionFlags,
    data: Vec<u8>,
) -> Result<()> {
    if let Some(index) = existing {
        let section = sections
            .get(index)
            .ok_or(Error::Malformed("missing PE projection section"))?;
        if section.kind == SectionKind::Bss {
            return Err(Error::Malformed("PE projection section is NOBITS"));
        }
        if section.data != data {
            return Err(Error::Malformed(
                "PE semantic metadata disagrees with projection section",
            ));
        }
    } else {
        sections.push(OutputSection::synthetic(name, kind, address, flags, data));
    }
    Ok(())
}

fn next_synthetic_rva(sections: &[OutputSection]) -> Result<u32> {
    let mut next = SECTION_ALIGNMENT;
    for section in sections {
        let start = rva(section)?;
        let end = start
            .checked_add(virtual_size(section)?)
            .ok_or(Error::ValueOutOfRange("section RVA"))?;
        next = next.max(checked_align_up(end, SECTION_ALIGNMENT, "section RVA")?);
    }
    Ok(next)
}

fn checked_add_u32(lhs: u32, rhs: u32, what: &'static str) -> Result<u32> {
    lhs.checked_add(rhs).ok_or(Error::ValueOutOfRange(what))
}

fn checked_mul_u32(lhs: u32, rhs: u32, what: &'static str) -> Result<u32> {
    lhs.checked_mul(rhs).ok_or(Error::ValueOutOfRange(what))
}

#[derive(Clone)]
struct ImportSpec {
    name: String,
    ordinal: Option<u16>,
    hint: u16,
}

struct ImportGroup {
    library: String,
    imports: Vec<ImportSpec>,
}

struct ImportGroupLayout {
    lookup_off: u32,
    addr_off: u32,
    dll_off: u32,
    name_offsets: Vec<u32>,
}

fn build_import_section(
    module: &ObjectModule,
    section_rva: u32,
    is_pe32_plus: bool,
) -> Result<Vec<u8>> {
    let groups = import_groups(module)?;
    let thunk_width = if is_pe32_plus { 8 } else { 4 };
    let descriptor_count = u32_of(groups.len().saturating_add(1), "import descriptors")?;
    let mut cursor = checked_mul_u32(descriptor_count, 20, "import descriptors")?;
    let mut layouts = Vec::with_capacity(groups.len());

    for group in &groups {
        let entry_count = u32_of(group.imports.len().saturating_add(1), "import thunks")?;
        let entries_size = checked_mul_u32(entry_count, thunk_width, "import thunks")?;
        let lookup_off = cursor;
        cursor = checked_add_u32(cursor, entries_size, "import lookup table")?;
        let addr_off = cursor;
        cursor = checked_add_u32(cursor, entries_size, "import address table")?;
        layouts.push(ImportGroupLayout {
            lookup_off,
            addr_off,
            dll_off: 0,
            name_offsets: Vec::new(),
        });
    }

    for (group, layout) in groups.iter().zip(&mut layouts) {
        let mut name_offsets = Vec::with_capacity(group.imports.len());
        for import in &group.imports {
            if import.ordinal.is_some() {
                name_offsets.push(0);
                continue;
            }
            if import.name.is_empty() {
                return Err(Error::Malformed("named import has empty name"));
            }
            cursor = checked_align_up(cursor, 2, "import name")?;
            name_offsets.push(cursor);
            let name_len = u32_of(import.name.len(), "import name")?;
            let raw_len = checked_add_u32(name_len, 3, "import name")?;
            cursor = checked_add_u32(cursor, align_even(raw_len), "import name")?;
        }
        let dll_off = cursor;
        let dll_len = u32_of(group.library.len(), "import library")?;
        cursor = checked_add_u32(cursor, dll_len.saturating_add(1), "import library")?;
        layout.dll_off = dll_off;
        layout.name_offsets = name_offsets;
    }

    let mut w = ByteWriter::new(Endianness::Little);
    for layout in &layouts {
        let lookup_rva = checked_add_u32(section_rva, layout.lookup_off, "import lookup RVA")?;
        w.write_u32(lookup_rva);
        w.write_u32(0);
        w.write_u32(0);
        let dll_rva = checked_add_u32(section_rva, layout.dll_off, "import DLL RVA")?;
        w.write_u32(dll_rva);
        let addr_rva = checked_add_u32(section_rva, layout.addr_off, "import address RVA")?;
        w.write_u32(addr_rva);
    }
    w.write_zeros(20)?;

    for (group, layout) in groups.iter().zip(&layouts) {
        write_import_thunks(&mut w, section_rva, group, layout, is_pe32_plus)?;
        write_import_thunks(&mut w, section_rva, group, layout, is_pe32_plus)?;
    }

    for (group, layout) in groups.iter().zip(&layouts) {
        for (import, name_off) in group.imports.iter().zip(&layout.name_offsets) {
            if import.ordinal.is_some() {
                continue;
            }
            pad_to(&mut w, *name_off)?;
            w.write_u16(import.hint);
            w.write_bytes(import.name.as_bytes());
            w.write_u8(0);
            if !w.position().is_multiple_of(2) {
                w.write_u8(0);
            }
        }
        pad_to(&mut w, layout.dll_off)?;
        w.write_bytes(group.library.as_bytes());
        w.write_u8(0);
    }

    let bytes = w.finish()?;
    ensure_section_size(bytes.len(), cursor, "import section size")?;
    Ok(bytes)
}

fn import_groups(module: &ObjectModule) -> Result<Vec<ImportGroup>> {
    let mut groups: Vec<ImportGroup> = Vec::new();
    for import in module.imports() {
        let library = module.resolve(import.library)?;
        let spec = import_spec(module, *import)?;
        if let Some(group) = groups.iter_mut().find(|group| group.library == library) {
            group.imports.push(spec);
        } else {
            groups.push(ImportGroup {
                library: library.to_string(),
                imports: alloc::vec![spec],
            });
        }
    }
    Ok(groups)
}

fn import_spec(module: &ObjectModule, import: Import) -> Result<ImportSpec> {
    let name = module.resolve(import.name)?;
    Ok(ImportSpec {
        name: name.to_string(),
        ordinal: import.ordinal,
        hint: import.hint.unwrap_or(0),
    })
}

fn write_import_thunks(
    w: &mut ByteWriter,
    section_rva: u32,
    group: &ImportGroup,
    layout: &ImportGroupLayout,
    is_pe32_plus: bool,
) -> Result<()> {
    for (import, name_off) in group.imports.iter().zip(&layout.name_offsets) {
        let value = import_thunk_value(section_rva, import, *name_off, is_pe32_plus)?;
        if is_pe32_plus {
            w.write_u64(value);
        } else {
            w.write_u32(
                u32::try_from(value)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("import thunk"))?,
            );
        }
    }
    if is_pe32_plus {
        w.write_u64(0);
    } else {
        w.write_u32(0);
    }
    Ok(())
}

fn import_thunk_value(
    section_rva: u32,
    import: &ImportSpec,
    name_off: u32,
    is_pe32_plus: bool,
) -> Result<u64> {
    if let Some(ordinal) = import.ordinal {
        let flag = if is_pe32_plus {
            0x8000_0000_0000_0000_u64
        } else {
            0x8000_0000_u64
        };
        return Ok(flag | u64::from(ordinal));
    }
    let value = checked_add_u32(section_rva, name_off, "import name RVA")?;
    Ok(u64::from(value))
}

const fn align_even(value: u32) -> u32 {
    value + (value & 1)
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct ExportSpec {
    name: String,
    address: u32,
    ordinal: u16,
}

struct ExportLayout {
    base: u16,
    function_count: u32,
    name_count: u32,
    dll_name_off: u32,
    function_table_off: u32,
    name_pointer_table_off: u32,
    ordinal_table_off: u32,
    name_offsets: Vec<u32>,
    section_size: u32,
}

struct ExportTableOffsets {
    names: u32,
    ordinals: u32,
    end: u32,
}

fn build_export_section(module: &ObjectModule, section_rva: u32) -> Result<Vec<u8>> {
    let mut exports = export_specs(module)?;
    exports.sort();
    let layout = export_layout(&exports)?;

    let mut w = ByteWriter::new(Endianness::Little);
    write_export_header(&mut w, section_rva, &layout)?;
    w.write_bytes(b"stratum.exe\0");
    pad_to(&mut w, layout.function_table_off)?;
    write_export_tables(&mut w, section_rva, &exports, &layout)?;
    let bytes = w.finish()?;
    ensure_section_size(bytes.len(), layout.section_size, "export section size")?;
    Ok(bytes)
}

fn export_layout(exports: &[ExportSpec]) -> Result<ExportLayout> {
    let base = exports
        .iter()
        .map(|export| export.ordinal)
        .min()
        .ok_or(Error::Malformed("empty export table"))?;
    let max_ordinal = exports
        .iter()
        .map(|export| export.ordinal)
        .max()
        .ok_or(Error::Malformed("empty export table"))?;
    let function_count = u32::from(max_ordinal.saturating_sub(base)).saturating_add(1);
    let dll_name_off = 40_u32;
    let dll_name_len = u32_of("stratum.exe".len(), "export DLL name")?.saturating_add(1);
    let function_table_off = checked_add_u32(dll_name_off, dll_name_len, "export DLL name")?;
    let name_count = u32_of(exports.len(), "export name count")?;
    let table_offsets = export_table_offsets(function_table_off, function_count, name_count)?;
    let mut cursor = table_offsets.end;
    let mut name_offsets = Vec::with_capacity(exports.len());
    for export in exports {
        name_offsets.push(cursor);
        let name_len = u32_of(export.name.len(), "export name")?.saturating_add(1);
        cursor = checked_add_u32(cursor, name_len, "export name")?;
    }
    Ok(ExportLayout {
        base,
        function_count,
        name_count,
        dll_name_off,
        function_table_off,
        name_pointer_table_off: table_offsets.names,
        ordinal_table_off: table_offsets.ordinals,
        name_offsets,
        section_size: cursor,
    })
}

fn export_table_offsets(
    functions_off: u32,
    function_count: u32,
    name_count: u32,
) -> Result<ExportTableOffsets> {
    let address_bytes = checked_mul_u32(function_count, 4, "export address table")?;
    let names = checked_add_u32(functions_off, address_bytes, "export address table")?;
    let name_bytes = checked_mul_u32(name_count, 4, "export name pointer table")?;
    let ordinals = checked_add_u32(names, name_bytes, "export name pointer table")?;
    let ordinal_bytes = checked_mul_u32(name_count, 2, "export ordinal table")?;
    let end = checked_add_u32(ordinals, ordinal_bytes, "export ordinal table")?;
    Ok(ExportTableOffsets {
        names,
        ordinals,
        end,
    })
}

fn write_export_header(w: &mut ByteWriter, section_rva: u32, layout: &ExportLayout) -> Result<()> {
    w.write_u32(0);
    w.write_u32(0);
    w.write_u16(0);
    w.write_u16(0);
    let dll_name_rva = checked_add_u32(section_rva, layout.dll_name_off, "export DLL name RVA")?;
    w.write_u32(dll_name_rva);
    w.write_u32(u32::from(layout.base));
    w.write_u32(layout.function_count);
    w.write_u32(layout.name_count);
    for (offset, what) in [
        (layout.function_table_off, "export function table RVA"),
        (layout.name_pointer_table_off, "export name table RVA"),
        (layout.ordinal_table_off, "export ordinal table RVA"),
    ] {
        write_export_rva(w, section_rva, offset, what)?;
    }
    Ok(())
}

fn write_export_rva(
    w: &mut ByteWriter,
    section_rva: u32,
    offset: u32,
    what: &'static str,
) -> Result<()> {
    let rva = checked_add_u32(section_rva, offset, what)?;
    w.write_u32(rva);
    Ok(())
}

fn write_export_tables(
    w: &mut ByteWriter,
    section_rva: u32,
    exports: &[ExportSpec],
    layout: &ExportLayout,
) -> Result<()> {
    for ordinal_index in 0..layout.function_count {
        let ordinal = layout.base.saturating_add(
            u16::try_from(ordinal_index)
                .ok()
                .ok_or(Error::ValueOutOfRange("export ordinal"))?,
        );
        let address = exports
            .iter()
            .find_map(|export| (export.ordinal == ordinal).then_some(export.address))
            .unwrap_or(0);
        w.write_u32(address);
    }
    for name_off in &layout.name_offsets {
        w.write_u32(checked_add_u32(section_rva, *name_off, "export name RVA")?);
    }
    for export in exports {
        w.write_u16(export.ordinal.saturating_sub(layout.base));
    }
    for export in exports {
        w.write_bytes(export.name.as_bytes());
        w.write_u8(0);
    }
    Ok(())
}

fn export_specs(module: &ObjectModule) -> Result<Vec<ExportSpec>> {
    let mut used = Vec::new();
    for export in module.exports() {
        if let Some(ordinal) = export.ordinal {
            if used.contains(&ordinal) {
                return Err(Error::Malformed("duplicate export ordinal"));
            }
            used.push(ordinal);
        }
    }
    let base = used.iter().copied().min().unwrap_or(1);
    let mut next = base;
    let mut specs = Vec::with_capacity(module.exports().len());
    for export in module.exports() {
        if !module_export_target_is_mapped(module, export.address) {
            return Err(Error::Malformed(
                "PE export target is outside mapped sections",
            ));
        }
        let ordinal = if let Some(ordinal) = export.ordinal {
            ordinal
        } else {
            while used.contains(&next) {
                next = next
                    .checked_add(1)
                    .ok_or(Error::ValueOutOfRange("export ordinal"))?;
            }
            let assigned = next;
            used.push(assigned);
            assigned
        };
        next = next.max(
            ordinal
                .checked_add(1)
                .ok_or(Error::ValueOutOfRange("export ordinal"))?,
        );
        specs.push(ExportSpec {
            name: module.resolve(export.name)?.to_string(),
            address: u32::try_from(export.address)
                .ok()
                .ok_or(Error::ValueOutOfRange("export address"))?,
            ordinal,
        });
    }
    Ok(specs)
}

fn module_export_target_is_mapped(module: &ObjectModule, address: u64) -> bool {
    address != 0
        && module.sections().any(|(_, section)| {
            address
                .checked_sub(section.address)
                .is_some_and(|offset| offset < section.size)
        })
}

fn pdb_debug_file(module: &ObjectModule) -> Result<Option<&ExternalDebugFile>> {
    let mut files = module
        .debug()
        .external_files()
        .iter()
        .filter(|file| file.format() == DebugFileFormat::Pdb);
    let first = files.next();
    if files.next().is_some() {
        return Err(Error::Malformed("multiple PDB debug projections"));
    }
    Ok(first)
}

fn build_debug_section(reference: &ExternalDebugFile, section_rva: u32) -> Result<Vec<u8>> {
    let guid = reference
        .pdb_guid()
        .ok_or(Error::Malformed("PDB debug identifier must be 16 bytes"))?;
    let age = reference
        .pdb_age()
        .ok_or(Error::Malformed("PDB debug age is missing"))?;
    let mut rsds = Vec::with_capacity(
        24usize
            .checked_add(reference.path().len())
            .and_then(|value| value.checked_add(1))
            .ok_or(Error::ValueOutOfRange("RSDS record"))?,
    );
    rsds.extend_from_slice(b"RSDS");
    rsds.extend_from_slice(&guid);
    rsds.extend_from_slice(&age.to_le_bytes());
    rsds.extend_from_slice(reference.path().as_bytes());
    rsds.push(0);

    let mut w = ByteWriter::new(Endianness::Little);
    w.write_u32(0);
    w.write_u32(0);
    w.write_u16(0);
    w.write_u16(0);
    w.write_u32(IMAGE_DEBUG_TYPE_CODEVIEW);
    w.write_u32(u32_of(rsds.len(), "RSDS record")?);
    let raw_rva = checked_add_u32(section_rva, DEBUG_DIRECTORY_SIZE, "debug data RVA")?;
    w.write_u32(raw_rva);
    w.write_u32(0);
    w.write_bytes(&rsds);
    w.finish()
}

fn ensure_section_size(actual: usize, expected: u32, what: &'static str) -> Result<()> {
    if u32_of(actual, what)? != expected {
        return Err(Error::Malformed("section size mismatch"));
    }
    Ok(())
}

/// Serializes `module` to canonical, deterministic PE32/PE32+ executable bytes or COFF
/// relocatable `.obj` bytes (`ObjectKind::Relocatable`).
///
/// Executable images emit a DOS stub, `PE\0\0` signature, COFF header, optional header with data
/// directories (imports, exports, base relocations, `CodeView` debug metadata, and TLS directory),
/// section table, aligned section bodies, and an optional COFF symbol/string table. Relocatable
/// objects emit a 20-byte COFF header (`SizeOfOptionalHeader = 0`), section headers (with
/// `/offset` long section name support), raw section data, 10-byte `IMAGE_RELOCATION` tables, and
/// a COFF symbol/string table. Pair with [`crate::read()`] or [`crate::Pe`] for round-trips.
///
/// # Errors
///
/// Returns an error if the module is neither an executable nor a relocatable object, the
/// architecture is unsupported, a PE executable section name exceeds eight bytes, or any computed
/// offset or size exceeds the 32-bit fields PE/COFF provides.
#[expect(
    clippy::too_many_lines,
    reason = "validates PE/COFF invariants, dispatches relocatable COFF vs PE executable layout, and serializes"
)]
pub fn write(module: &ObjectModule) -> Result<Vec<u8>> {
    if !matches!(
        module.kind(),
        ObjectKind::Executable | ObjectKind::Relocatable
    ) {
        return Err(Error::Unsupported(
            "PE writer supports executable and relocatable COFF images only",
        ));
    }
    let target = module.target();
    if target.endian != Endianness::Little {
        return Err(Error::Unsupported(
            "PE writer supports little-endian targets",
        ));
    }
    reject_unrepresentable_metadata(module)?;
    reject_initialized_bss(module)?;
    reject_initialized_section_size_mismatch(module)?;
    validate_target_shape(target.arch, target.ptr_width)?;
    let machine = machine(target.arch)?;
    validate_relocations(module, machine)?;
    if module.kind() == ObjectKind::Relocatable {
        return write_coff_object(module, machine);
    }
    if module.entry() == Some(0) {
        return Err(Error::Malformed(
            "PE entry point zero must be represented as absent",
        ));
    }
    validate_entry_point(module)?;
    validate_opaque_base_relocations(module, machine)?;
    if module.relocation_count() != 0 {
        return Err(Error::Unsupported(
            "PE executable writer cannot emit unresolved relocations",
        ));
    }
    let is_pe32_plus = target.ptr_width == PtrWidth::W64;
    let optional_size = if is_pe32_plus {
        OPTIONAL_HEADER_SIZE_PE32PLUS
    } else {
        OPTIONAL_HEADER_SIZE_PE32
    };
    let mut sections = output_sections(module, is_pe32_plus)?;
    let section_count = u16::try_from(sections.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("PE section count"))?;

    let header_end = DOS_HEADER_SIZE
        .saturating_add(4)
        .saturating_add(COFF_HEADER_SIZE)
        .saturating_add(u32::from(optional_size))
        .saturating_add(SECTION_HEADER_SIZE.saturating_mul(u32::from(section_count)));
    let size_of_headers = checked_align_up(header_end, FILE_ALIGNMENT, "PE header size")?;

    let mut placements: Vec<Placement> = Vec::with_capacity(sections.len());
    let mut file_cursor = size_of_headers;
    for section in &sections {
        let vsize = virtual_size(section)?;
        let raw_size = if section.kind == SectionKind::Bss || section.data.is_empty() {
            0
        } else {
            aligned_section_file_size(section.data.len())?
        };
        let file_offset = if raw_size == 0 { 0 } else { file_cursor };
        placements.push(Placement {
            rva: rva(section)?,
            virtual_size: vsize,
            file_offset,
            raw_size,
        });
        if raw_size != 0 {
            file_cursor = file_cursor
                .checked_add(raw_size)
                .ok_or(Error::ValueOutOfRange("PE file size"))?;
        }
    }

    validate_virtual_section_layout(&placements, size_of_headers)?;
    patch_debug_sections(&mut sections, &placements)?;

    let mut size_of_image = checked_align_up(size_of_headers, SECTION_ALIGNMENT, "PE image size")?;
    for placement in &placements {
        let end = placement
            .rva
            .checked_add(placement.virtual_size)
            .ok_or(Error::ValueOutOfRange("PE image size"))?;
        size_of_image =
            size_of_image.max(checked_align_up(end, SECTION_ALIGNMENT, "PE image size")?);
    }

    let directories = data_directories(&sections, &placements, is_pe32_plus)?;
    let symbols = CoffSymbols::new(module, &sections, file_cursor)?;

    let layout = Layout {
        machine,
        is_pe32_plus,
        optional_size,
        section_count,
        size_of_headers,
        size_of_image,
        entry: u32::try_from(module.entry().unwrap_or(0))
            .ok()
            .ok_or(Error::ValueOutOfRange("PE entry point"))?,
        directories,
        section_data_end: file_cursor,
        symbols,
    };

    emit(module, &sections, &placements, &layout)
}

fn coff_align_characteristic(align: u64) -> Result<u32> {
    if align <= 1 {
        return Ok(1_u32 << 20); // IMAGE_SCN_ALIGN_1BYTES
    }
    if !align.is_power_of_two() || align > 8192 {
        return Err(Error::Malformed(
            "COFF section alignment is not representable",
        ));
    }
    Ok((align.trailing_zeros().saturating_add(1)) << 20)
}

struct ObjSecLayout {
    raw_ptr: u32,
    raw_size: u32,
    reloc_ptr: u32,
    reloc_count: u16,
    chars: u32,
    relocs: Vec<(u32, u32, u16)>,
}

#[expect(
    clippy::too_many_lines,
    reason = "emits canonical relocatable COFF .obj with header, sections, relocations, and symbol/string tables"
)]
fn write_coff_object(module: &ObjectModule, machine: u16) -> Result<Vec<u8>> {
    if module.entry().is_some()
        || !module.imports().is_empty()
        || !module.exports().is_empty()
        || module.tls_template().is_some()
        || !module.debug().is_empty()
    {
        return Err(Error::Unsupported(
            "COFF relocatable object does not model entry points, imports, exports, TLS directories, or debug metadata",
        ));
    }

    let is_32bit = module.target().ptr_width == PtrWidth::W32;
    let sections: Vec<OutputSection> = module
        .sections()
        .map(|(id, sec)| OutputSection::from_module(module, id, sec))
        .collect::<Result<Vec<_>>>()?;
    let section_count = u16::try_from(sections.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("COFF section count"))?;

    // Pre-build COFF string table so `/offset` long section names and long symbol names share it.
    let mut strings = ByteWriter::new(Endianness::Little);
    strings.write_u32(4);
    let mut encoded_sec_names: Vec<[u8; 8]> = Vec::with_capacity(sections.len());
    for sec in &sections {
        let raw = sec.name.as_bytes();
        if raw.len() <= 8 {
            let mut buf = [0_u8; 8];
            for (slot, &b) in buf.iter_mut().zip(raw) {
                *slot = b;
            }
            encoded_sec_names.push(buf);
        } else {
            let str_off = u32_of(strings.position(), "COFF string offset")?;
            strings.write_bytes(raw);
            strings.write_u8(0);
            let slash = format!("/{str_off}");
            if slash.len() > 8 {
                return Err(Error::ValueOutOfRange("COFF long section name offset"));
            }
            let mut buf = [0_u8; 8];
            for (slot, &b) in buf.iter_mut().zip(slash.as_bytes()) {
                *slot = b;
            }
            encoded_sec_names.push(buf);
        }
    }

    // Build symbol entries appending long symbol names to `strings`.
    let mut sym_entries = ByteWriter::new(Endianness::Little);
    let mut sym_count = 0_u32;
    for (_, symbol) in module.symbols() {
        let name = module.resolve(symbol.name)?;
        write_symbol_name(&mut sym_entries, &mut strings, name)?;
        let fields = coff_symbol_fields(&sections, symbol)?;
        sym_entries.write_u32(fields.value);
        sym_entries.write_u16(fields.section_number);
        let ty = if symbol.kind == SymbolKind::Function {
            SYM_DTYPE_FUNCTION
        } else {
            0
        };
        sym_entries.write_u16(ty);
        sym_entries.write_u8(fields.storage_class);
        sym_entries.write_u8(0);
        sym_count = sym_count
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("COFF symbol count"))?;
    }
    let string_len = u32_of(strings.position(), "COFF string table")?;
    strings.patch_u32(0, string_len)?;
    let string_bytes = strings.finish()?;
    let sym_bytes = sym_entries.finish()?;

    // Plan file layout: 20-byte header + N*40-byte section headers + [raw data + relocs]* + symtab + strtab.
    let header_end = COFF_HEADER_SIZE
        .checked_add(SECTION_HEADER_SIZE.saturating_mul(u32::from(section_count)))
        .ok_or(Error::ValueOutOfRange("COFF header size"))?;
    let mut cursor = header_end;

    let mut sec_layouts: Vec<ObjSecLayout> = Vec::with_capacity(sections.len());
    for (sec, (_, mod_sec)) in sections.iter().zip(module.sections()) {
        let align_char = coff_align_characteristic(mod_sec.align)?;
        let chars = characteristics(sec) | align_char;
        let (raw_ptr, raw_size) = if sec.kind == SectionKind::Bss {
            (0, virtual_size(sec)?)
        } else if sec.data.is_empty() {
            (0, 0)
        } else {
            cursor = checked_align_up(cursor, 4, "COFF section raw pointer")?;
            let ptr = cursor;
            let sz = u32_of(sec.data.len(), "COFF section raw size")?;
            cursor = cursor
                .checked_add(sz)
                .ok_or(Error::ValueOutOfRange("COFF file size"))?;
            (ptr, sz)
        };
        let mut relocs = Vec::new();
        for (_, reloc) in module.relocations() {
            if Some(reloc.section) == sec.origin {
                if reloc.addend != 0 {
                    return Err(Error::Unsupported(
                        "COFF object relocation must encode addend implicitly in section bytes",
                    ));
                }
                let rva = u32::try_from(reloc.offset)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("COFF relocation offset"))?;
                let rtype = coff_reloc_type(machine, reloc.kind)?;
                relocs.push((rva, reloc.symbol.raw(), rtype));
            }
        }
        let reloc_count = u16::try_from(relocs.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("COFF relocation count"))?;
        let reloc_ptr = if reloc_count == 0 {
            0
        } else {
            cursor = checked_align_up(cursor, 4, "COFF relocation table")?;
            let ptr = cursor;
            let rel_bytes = u32::from(reloc_count)
                .checked_mul(RELOCATION_ENTRY_SIZE)
                .ok_or(Error::ValueOutOfRange("COFF relocation table"))?;
            cursor = cursor
                .checked_add(rel_bytes)
                .ok_or(Error::ValueOutOfRange("COFF file size"))?;
            ptr
        };
        sec_layouts.push(ObjSecLayout {
            raw_ptr,
            raw_size,
            reloc_ptr,
            reloc_count,
            chars,
            relocs,
        });
    }

    let has_sym_or_str = sym_count != 0 || string_bytes.len() > 4;
    let sym_ptr = if has_sym_or_str {
        checked_align_up(cursor, 4, "COFF symbol table")?
    } else {
        0
    };
    let total_size = if has_sym_or_str {
        u64::from(sym_ptr)
            .checked_add(u64::try_from(sym_bytes.len()).unwrap_or(0))
            .and_then(|v| v.checked_add(u64::try_from(string_bytes.len()).unwrap_or(0)))
            .ok_or(Error::ValueOutOfRange("COFF object size"))?
    } else {
        u64::from(cursor)
    };
    if total_size > MAX_MATERIALIZED_PE_BYTES {
        return Err(Error::ValueOutOfRange("COFF object size"));
    }

    let mut w = ByteWriter::new(Endianness::Little);
    w.try_reserve_exact(usize::try_from(total_size).unwrap_or(0))?;
    // 20-byte COFF header
    w.write_u16(machine);
    w.write_u16(section_count);
    w.write_u32(0); // TimeDateStamp
    w.write_u32(sym_ptr);
    w.write_u32(sym_count);
    w.write_u16(0); // SizeOfOptionalHeader = 0
    w.write_u16(if is_32bit {
        IMAGE_FILE_32BIT_MACHINE
    } else {
        0
    });

    // 40-byte section headers
    for (name_buf, sl) in encoded_sec_names.iter().zip(&sec_layouts) {
        w.write_bytes(name_buf);
        w.write_u32(0); // VirtualSize = 0 in COFF .obj
        w.write_u32(0); // VirtualAddress = 0 in COFF .obj
        w.write_u32(sl.raw_size);
        w.write_u32(sl.raw_ptr);
        w.write_u32(sl.reloc_ptr);
        w.write_u32(0); // PointerToLinenumbers
        w.write_u16(sl.reloc_count);
        w.write_u16(0); // NumberOfLinenumbers
        w.write_u32(sl.chars);
    }

    // Section raw bytes + per-section relocation records
    for (sec, sl) in sections.iter().zip(&sec_layouts) {
        if sl.raw_ptr != 0 {
            pad_to(&mut w, sl.raw_ptr)?;
            w.write_bytes(&sec.data);
        }
        if sl.reloc_ptr != 0 {
            pad_to(&mut w, sl.reloc_ptr)?;
            for &(rva, sym_idx, rtype) in &sl.relocs {
                w.write_u32(rva);
                w.write_u32(sym_idx);
                w.write_u16(rtype);
            }
        }
    }

    if has_sym_or_str {
        pad_to(&mut w, sym_ptr)?;
        w.write_bytes(&sym_bytes);
        w.write_bytes(&string_bytes);
    }
    w.finish()
}

fn reject_unrepresentable_metadata(module: &ObjectModule) -> Result<()> {
    if module.symbols().any(|(_, symbol)| {
        matches!(
            symbol.kind,
            SymbolKind::IndirectFunction | SymbolKind::Common | SymbolKind::File
        ) || symbol.binding == SymbolBinding::Unique
    }) {
        return Err(Error::Unsupported("PE ELF-specific symbol semantics"));
    }
    let computed_tls = compute_pe_tls_template(module);
    if let Some(tpl) = module.tls_template()
        && computed_tls != Some(tpl)
    {
        return Err(Error::Unsupported("PE TLS metadata"));
    }
    if module
        .symbols()
        .any(|(_, symbol)| symbol.flags.visibility != SymbolVisibility::Default)
    {
        return Err(Error::Unsupported("PE symbol visibility"));
    }
    if !module.segments().is_empty() {
        return Err(Error::Unsupported("PE segment metadata"));
    }
    validate_pe_debug_projection(module)?;
    let has_pdb_projection = module
        .debug()
        .external_files()
        .iter()
        .any(|file| file.format() == DebugFileFormat::Pdb);
    let has_tls_projection = computed_tls.is_some();
    for (_, section) in module.sections() {
        let name = module.resolve(section.name)?;
        reject_nul(name, "PE section name contains NUL")?;
        if matches!(name, ".idata") && module.imports().is_empty()
            || matches!(name, ".edata") && module.exports().is_empty()
            || matches!(name, ".cvdbg") && !has_pdb_projection
            || matches!(name, ".tlsdir") && !has_tls_projection
        {
            return Err(Error::Unsupported("orphan PE projection section"));
        }
        let is_tls_name = is_tls_section_name(name);
        if section.flags.tls != is_tls_name
            || (section.flags.tls && !matches!(section.kind, SectionKind::Data | SectionKind::Bss))
        {
            return Err(Error::Unsupported("PE TLS metadata"));
        }
        if section.align > 1
            && (!section.align.is_power_of_two()
                || section.align > u64::from(SECTION_ALIGNMENT)
                || section.address % section.align != 0)
        {
            return Err(Error::Malformed(
                "PE section alignment is not representable",
            ));
        }
        if projected_pe_section_kind(name, section) != section.kind {
            return Err(Error::Unsupported("PE section kind/name combination"));
        }
    }
    for (_, symbol) in module.symbols() {
        let name = module.resolve(symbol.name)?;
        reject_nul(name, "PE symbol name contains NUL")?;
        if name.is_empty() {
            return Err(Error::Unsupported("empty PE symbol name"));
        }
        validate_pe_symbol_projection(module, symbol)?;
    }
    for import in module.imports() {
        let library = module.resolve(import.library)?;
        let name = module.resolve(import.name)?;
        reject_nul(library, "PE import library contains NUL")?;
        reject_nul(name, "PE import name contains NUL")?;
        if library.is_empty() {
            return Err(Error::Malformed("PE import library is empty"));
        }
        match import.ordinal {
            Some(_) if !name.is_empty() || import.hint != Some(0) => {
                return Err(Error::Unsupported("PE ordinal import projection"));
            }
            None if name.is_empty() || import.hint.is_none() => {
                return Err(Error::Unsupported("PE named import projection"));
            }
            _ => {}
        }
    }
    for export in module.exports() {
        let name = module.resolve(export.name)?;
        reject_nul(name, "PE export name contains NUL")?;
        if name.is_empty() {
            return Err(Error::Malformed("PE export name is empty"));
        }
        if export.ordinal.is_none() {
            return Err(Error::Unsupported("PE export without ordinal"));
        }
    }
    Ok(())
}

fn validate_opaque_base_relocations(module: &ObjectModule, machine: u16) -> Result<()> {
    let mut relocation_section = None;
    let mut regions = Vec::new();
    regions
        .try_reserve_exact(module.section_count())
        .ok()
        .ok_or(Error::ValueOutOfRange("PE base-relocation regions"))?;
    for (_, section) in module.sections() {
        let name = module.resolve(section.name)?;
        if name == ".reloc" && relocation_section.replace(section).is_some() {
            return Err(Error::Unsupported(
                "multiple PE base-relocation projection sections",
            ));
        }
        let address = u32::try_from(section.address)
            .ok()
            .ok_or(Error::ValueOutOfRange("PE section RVA"))?;
        let file_size = u32::try_from(section.data.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("PE section data"))?;
        regions.push((address, file_size));
    }
    if let Some(section) = relocation_section {
        if section.data.is_empty() {
            return Err(Error::Malformed("empty PE base-relocation section"));
        }
        crate::read::validate_base_relocation_bytes(&section.data, machine, &regions)?;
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

fn projected_pe_section_kind(name: &str, section: &Section) -> SectionKind {
    if section.kind == SectionKind::Bss {
        SectionKind::Bss
    } else if section.flags.execute {
        SectionKind::Text
    } else if name.starts_with(".rdata") || name.starts_with(".edata") {
        SectionKind::ReadOnlyData
    } else if name.starts_with(".debug") || name == ".cvdbg" {
        SectionKind::Debug
    } else if name.starts_with(".data") || name.starts_with(".idata") || is_tls_section_name(name) {
        SectionKind::Data
    } else {
        SectionKind::Other
    }
}

fn validate_pe_debug_projection(module: &ObjectModule) -> Result<()> {
    let debug = module.debug();
    let structured_bits = debug.lines().len()
        | debug.functions().len()
        | debug.sources().len()
        | debug.compile_units().len()
        | debug.types().len()
        | debug.symbols().len()
        | debug.scopes().len();
    if structured_bits != 0
        || debug
            .external_files()
            .iter()
            .any(|file| file.format() != DebugFileFormat::Pdb)
    {
        return Err(Error::Unsupported("PE structured debug metadata"));
    }
    for file in debug.external_files() {
        reject_nul(file.path(), "PE debug path contains NUL")?;
    }
    Ok(())
}

fn validate_pe_symbol_projection(module: &ObjectModule, symbol: &SymbolEntry) -> Result<()> {
    if symbol.flags.elf_type.is_some() || symbol.flags.elf_other != 0 {
        return Err(Error::Unsupported("ELF-specific symbol metadata"));
    }
    if symbol.binding == SymbolBinding::Weak {
        return Err(Error::Unsupported("COFF weak external symbol"));
    }
    if symbol.flags.common {
        if symbol.flags != SymbolFlags::common()
            || symbol.section.is_some()
            || symbol.binding != SymbolBinding::Global
            || symbol.value != 1
            || symbol.size == 0
            || symbol.kind != SymbolKind::Object
        {
            return Err(Error::Unsupported("COFF common symbol projection"));
        }
        return Ok(());
    }
    if symbol.flags.imported {
        return Err(Error::Unsupported(
            "PE dynamic imports must use the import table",
        ));
    }
    if symbol.flags.undefined {
        if symbol.flags != SymbolFlags::undefined()
            || symbol.section.is_some()
            || symbol.binding != SymbolBinding::Global
            || symbol.value != 0
            || symbol.size != 0
            || !matches!(symbol.kind, SymbolKind::Function | SymbolKind::None)
        {
            return Err(Error::Unsupported("undefined COFF symbol projection"));
        }
        return Ok(());
    }
    if symbol.flags.exported {
        return Err(Error::Unsupported("defined COFF symbol flags"));
    }
    if symbol.size != 0 {
        return Err(Error::Unsupported("defined COFF symbol size"));
    }
    let name = module.resolve(symbol.name)?;
    let in_tls_section = symbol
        .section
        .is_some_and(|sid| module.section(sid).flags.tls);
    let projected_kind = if symbol.section.is_none() {
        if symbol.kind == SymbolKind::Function {
            SymbolKind::Function
        } else {
            SymbolKind::None
        }
    } else if symbol.kind == SymbolKind::Function {
        SymbolKind::Function
    } else if in_tls_section {
        SymbolKind::Tls
    } else if symbol.value == 0 && name.starts_with('.') {
        SymbolKind::Section
    } else {
        SymbolKind::Object
    };
    if symbol.kind != projected_kind {
        return Err(Error::Unsupported("COFF symbol kind projection"));
    }
    Ok(())
}

fn validate_relocations(module: &ObjectModule, machine: u16) -> Result<()> {
    let mut fields = Vec::new();
    for (id, relocation) in module.relocations() {
        validate_relocation(module, id, relocation, machine)?;
        let raw = coff_reloc_type(machine, relocation.kind)?;
        let width = u64::from(
            coff_reloc_width(machine, raw).ok_or(Error::Unsupported("COFF relocation type"))?,
        );
        let end = relocation
            .offset
            .checked_add(width)
            .ok_or(Error::ValueOutOfRange("relocation field"))?;
        if fields.iter().any(|(section, start, previous_end)| {
            *section == relocation.section
                && ranges_overlap_u64(relocation.offset, end, *start, *previous_end)
        }) {
            return Err(Error::Malformed("overlapping COFF relocation fields"));
        }
        fields.push((relocation.section, relocation.offset, end));
    }
    Ok(())
}

const fn ranges_overlap_u64(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

fn validate_relocation(
    module: &ObjectModule,
    id: stratum_oir::RelocationId,
    relocation: &Relocation,
    machine: u16,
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
    let raw = coff_reloc_type(machine, relocation.kind)?;
    let width = coff_reloc_width(machine, raw).ok_or(Error::Unsupported("COFF relocation type"))?;
    if module.relocation_width(id) != Some(width) {
        return Err(Error::Malformed("COFF relocation width"));
    }
    if module.relocation_explicit_addend(id) == Some(true) {
        return Err(Error::Unsupported("explicit COFF relocation addend"));
    }
    if let RelocKind::Other(_) = relocation.kind {
        let expected = coff_reloc_pc_relative(machine, raw)
            .ok_or(Error::Unsupported("COFF relocation type"))?;
        if module.relocation_pc_relative(id) != Some(expected) {
            return Err(Error::Malformed("COFF relocation PC-relative metadata"));
        }
    }
    let end = relocation
        .offset
        .checked_add(u64::from(width))
        .ok_or(Error::ValueOutOfRange("relocation field"))?;
    if section.kind == SectionKind::Bss || end > section.file_size() {
        return Err(Error::Malformed("relocation field exceeds section data"));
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

fn validate_entry_point(module: &ObjectModule) -> Result<()> {
    let Some(entry) = module.entry() else {
        return Ok(());
    };
    if module.sections().any(|(_, section)| {
        section.flags.execute
            && entry
                .checked_sub(section.address)
                .is_some_and(|offset| offset < section.size.max(section.file_size()))
    }) {
        Ok(())
    } else {
        Err(Error::Malformed(
            "PE entry point is outside executable sections",
        ))
    }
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

fn validate_virtual_section_layout(placements: &[Placement], size_of_headers: u32) -> Result<()> {
    let minimum_rva = checked_align_up(size_of_headers, SECTION_ALIGNMENT, "PE header RVA")?;
    let mut ranges = Vec::with_capacity(placements.len());
    for placement in placements {
        if placement.virtual_size == 0 {
            continue;
        }
        if placement.rva < minimum_rva || !placement.rva.is_multiple_of(SECTION_ALIGNMENT) {
            return Err(Error::Malformed(
                "PE section RVA is not aligned after headers",
            ));
        }
        let end = placement
            .rva
            .checked_add(placement.virtual_size)
            .ok_or(Error::ValueOutOfRange("PE section RVA"))?;
        ranges.push((
            placement.rva,
            checked_align_up(end, SECTION_ALIGNMENT, "PE section RVA")?,
        ));
    }
    ranges.sort_unstable_by_key(|range| range.0);
    for (previous, next) in ranges.iter().zip(ranges.iter().skip(1)) {
        if next.0 < previous.1 {
            return Err(Error::Malformed("PE section RVAs overlap"));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct DataDir {
    rva: u32,
    size: u32,
}

fn data_directories(
    sections: &[OutputSection],
    placements: &[Placement],
    is_pe32_plus: bool,
) -> Result<[DataDir; 16]> {
    let mut dirs = [DataDir { rva: 0, size: 0 }; 16];
    for (section, placement) in sections.iter().zip(placements) {
        let (slot, fixed_size) = match section.name.as_str() {
            ".edata" => (&mut dirs[DIRECTORY_EXPORT], None),
            ".idata" => (&mut dirs[DIRECTORY_IMPORT], None),
            ".reloc" => (&mut dirs[DIRECTORY_BASERELOC], None),
            ".cvdbg" => (&mut dirs[DIRECTORY_DEBUG], Some(DEBUG_DIRECTORY_SIZE)),
            ".tlsdir" => (
                &mut dirs[DIRECTORY_TLS],
                Some(if is_pe32_plus {
                    TLS_DIRECTORY_SIZE_PE32PLUS
                } else {
                    TLS_DIRECTORY_SIZE_PE32
                }),
            ),
            _ => continue,
        };
        let size = match fixed_size {
            Some(sz) => sz,
            None => u32_of(section.data.len(), "data directory size")?,
        };
        *slot = DataDir {
            rva: placement.rva,
            size,
        };
    }
    Ok(dirs)
}

fn patch_debug_sections(sections: &mut [OutputSection], placements: &[Placement]) -> Result<()> {
    for (section, placement) in sections.iter_mut().zip(placements) {
        if section.name != ".cvdbg" || section.data.len() < DEBUG_DIRECTORY_SIZE_USIZE {
            continue;
        }
        let debug_type = section
            .data
            .get(12..16)
            .and_then(|bytes| bytes.try_into().ok())
            .map_or(0, u32::from_le_bytes);
        if debug_type != IMAGE_DEBUG_TYPE_CODEVIEW {
            continue;
        }
        let raw_rva = placement
            .rva
            .checked_add(DEBUG_DIRECTORY_SIZE)
            .ok_or(Error::ValueOutOfRange("debug data RVA"))?;
        let raw_ptr = placement
            .file_offset
            .checked_add(DEBUG_DIRECTORY_SIZE)
            .ok_or(Error::ValueOutOfRange("debug raw pointer"))?;
        let rva_slot = section
            .data
            .get_mut(20..24)
            .ok_or(Error::Malformed("debug directory patch"))?;
        rva_slot.copy_from_slice(&raw_rva.to_le_bytes());
        let ptr_slot = section
            .data
            .get_mut(24..28)
            .ok_or(Error::Malformed("debug directory patch"))?;
        ptr_slot.copy_from_slice(&raw_ptr.to_le_bytes());
    }
    Ok(())
}

fn coff_reloc_type(machine: u16, kind: RelocKind) -> Result<u16> {
    if let RelocKind::Other(raw) = kind {
        let raw = u16::try_from(raw)
            .ok()
            .ok_or(Error::ValueOutOfRange("COFF relocation type"))?;
        let allowed = match machine {
            IMAGE_FILE_MACHINE_AMD64 => {
                (PE_RELOC_AMD64_REL32_1..=PE_RELOC_AMD64_REL32_5).contains(&raw)
                    || raw == PE_RELOC_AMD64_SECREL
            }
            IMAGE_FILE_MACHINE_I386 => raw == PE_RELOC_I386_SECREL,
            IMAGE_FILE_MACHINE_ARM64 => matches!(
                raw,
                PE_RELOC_ARM64_BRANCH26
                    | PE_RELOC_ARM64_PAGEBASE_REL21
                    | PE_RELOC_ARM64_PAGEOFFSET_12A
                    | PE_RELOC_ARM64_SECREL
            ),
            _ => false,
        };
        if !allowed {
            return Err(Error::Unsupported("COFF relocation type"));
        }
        return Ok(raw);
    }
    match (machine, kind) {
        (IMAGE_FILE_MACHINE_AMD64, RelocKind::Absolute64) => Ok(PE_RELOC_AMD64_ADDR64),
        (IMAGE_FILE_MACHINE_AMD64, RelocKind::Absolute32) => Ok(PE_RELOC_AMD64_ADDR32),
        (IMAGE_FILE_MACHINE_AMD64, RelocKind::Relative32 | RelocKind::PltRelative) => {
            Ok(PE_RELOC_AMD64_REL32)
        }
        (IMAGE_FILE_MACHINE_ARM64, RelocKind::Absolute64) => Ok(PE_RELOC_ARM64_ADDR64),
        (IMAGE_FILE_MACHINE_ARM64, RelocKind::Absolute32) => Ok(PE_RELOC_ARM64_ADDR32),
        (IMAGE_FILE_MACHINE_ARM64, RelocKind::Relative32 | RelocKind::PltRelative) => {
            Ok(PE_RELOC_ARM64_REL32)
        }
        (IMAGE_FILE_MACHINE_I386, RelocKind::Absolute32) => Ok(PE_RELOC_I386_DIR32),
        (IMAGE_FILE_MACHINE_I386, RelocKind::Relative32 | RelocKind::PltRelative) => {
            Ok(PE_RELOC_I386_REL32)
        }
        (IMAGE_FILE_MACHINE_ARMNT, RelocKind::Absolute32) => Ok(PE_RELOC_ARM_ADDR32),
        (IMAGE_FILE_MACHINE_ARMNT, RelocKind::Relative32 | RelocKind::PltRelative) => {
            Ok(PE_RELOC_ARM_REL32)
        }
        _ => Err(Error::Unsupported("PE relocation kind")),
    }
}

struct CoffSymbols {
    bytes: Vec<u8>,
    pointer: u32,
    count: u32,
}

impl CoffSymbols {
    fn new(module: &ObjectModule, sections: &[OutputSection], pointer: u32) -> Result<Self> {
        if module.symbol_count() == 0 {
            return Ok(Self {
                bytes: Vec::new(),
                pointer: 0,
                count: 0,
            });
        }

        let mut entries = ByteWriter::new(module.target().endian);
        let mut strings = ByteWriter::new(module.target().endian);
        strings.write_u32(4);
        let mut count = 0u32;
        for (_, symbol) in module.symbols() {
            let name = module.resolve(symbol.name)?;
            write_symbol_name(&mut entries, &mut strings, name)?;
            let fields = coff_symbol_fields(sections, symbol)?;
            entries.write_u32(fields.value);
            entries.write_u16(fields.section_number);
            let ty = if symbol.kind == SymbolKind::Function {
                SYM_DTYPE_FUNCTION
            } else {
                0
            };
            entries.write_u16(ty);
            entries.write_u8(fields.storage_class);
            entries.write_u8(0);
            count = count
                .checked_add(1)
                .ok_or(Error::ValueOutOfRange("symbol count"))?;
        }
        let string_bytes = strings.finish()?;
        let mut bytes = entries.finish()?;
        bytes.extend_from_slice(&string_bytes);
        let pointer = checked_align_up(pointer, 4, "COFF symbol table")?;
        Ok(Self {
            bytes,
            pointer,
            count,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CoffSymbolFields {
    value: u32,
    section_number: u16,
    storage_class: u8,
}

fn coff_symbol_fields(
    sections: &[OutputSection],
    symbol: &SymbolEntry,
) -> Result<CoffSymbolFields> {
    if symbol.binding == SymbolBinding::Weak {
        return Err(Error::Unsupported("COFF weak external symbol"));
    }
    if symbol.flags.common {
        if symbol.section.is_some()
            || symbol.binding != SymbolBinding::Global
            || symbol.flags.undefined
            || symbol.flags.imported
            || symbol.flags.exported
            || symbol.value != 1
            || symbol.size == 0
        {
            return Err(Error::Unsupported("COFF common symbol shape"));
        }
        return Ok(CoffSymbolFields {
            value: u32::try_from(symbol.size)
                .ok()
                .ok_or(Error::ValueOutOfRange("common symbol size"))?,
            section_number: SYM_SECTION_UNDEFINED,
            storage_class: SYM_CLASS_EXTERNAL,
        });
    }
    if symbol.flags.imported {
        return Err(Error::Unsupported(
            "PE dynamic imports must use the import table",
        ));
    }
    if symbol.flags.undefined {
        if symbol.flags != SymbolFlags::undefined()
            || symbol.section.is_some()
            || symbol.binding == SymbolBinding::Local
            || symbol.value != 0
            || symbol.size != 0
        {
            return Err(Error::Malformed("undefined COFF symbol shape"));
        }
        return Ok(CoffSymbolFields {
            value: 0,
            section_number: SYM_SECTION_UNDEFINED,
            storage_class: SYM_CLASS_EXTERNAL,
        });
    }
    let value = u32::try_from(symbol.value)
        .ok()
        .ok_or(Error::ValueOutOfRange("symbol value"))?;
    let section_number = symbol_section_number(sections, symbol)?;
    Ok(CoffSymbolFields {
        value,
        section_number,
        storage_class: if symbol.binding == SymbolBinding::Local {
            SYM_CLASS_STATIC
        } else {
            SYM_CLASS_EXTERNAL
        },
    })
}

fn section_number(sections: &[OutputSection], id: SectionId) -> Option<u16> {
    for (index, section) in sections.iter().enumerate() {
        if section.origin == Some(id) {
            let one_based = index.checked_add(1)?;
            return u16::try_from(one_based).ok();
        }
    }
    None
}

fn symbol_section_number(sections: &[OutputSection], symbol: &SymbolEntry) -> Result<u16> {
    let Some(id) = symbol.section else {
        if symbol.size != 0 {
            return Err(Error::Unsupported("absolute COFF symbol size"));
        }
        return Ok(SYM_SECTION_ABSOLUTE);
    };
    let section = sections
        .iter()
        .find(|section| section.origin == Some(id))
        .ok_or(Error::Malformed("symbol references missing section"))?;
    let end = symbol
        .value
        .checked_add(symbol.size)
        .ok_or(Error::ValueOutOfRange("symbol range"))?;
    if end > section.vm_size() {
        return Err(Error::ValueOutOfRange("symbol range"));
    }
    section_number(sections, id).ok_or(Error::ValueOutOfRange("symbol section number"))
}

fn write_symbol_name(entries: &mut ByteWriter, strings: &mut ByteWriter, name: &str) -> Result<()> {
    let raw = name.as_bytes();
    if raw.len() <= 8 {
        entries.write_bytes(raw);
        entries.write_zeros(8usize.saturating_sub(raw.len()))?;
        return Ok(());
    }
    let offset = u32_of(strings.position(), "COFF string offset")?;
    entries.write_u32(0);
    entries.write_u32(offset);
    strings.write_bytes(raw);
    strings.write_u8(0);
    let len = u32_of(strings.position(), "COFF string table")?;
    strings.patch_u32(0, len)?;
    Ok(())
}

struct Layout {
    machine: u16,
    is_pe32_plus: bool,
    optional_size: u16,
    section_count: u16,
    size_of_headers: u32,
    size_of_image: u32,
    entry: u32,
    directories: [DataDir; 16],
    section_data_end: u32,
    symbols: CoffSymbols,
}

fn emit(
    module: &ObjectModule,
    sections: &[OutputSection],
    placements: &[Placement],
    layout: &Layout,
) -> Result<Vec<u8>> {
    let endian = module.target().endian;
    let mut w = ByteWriter::new(endian);
    let expected_size = materialized_image_size(layout)?;
    w.try_reserve_exact(expected_size)?;

    w.write_u16(DOS_MAGIC);
    w.write_zeros(E_LFANEW_OFFSET - 2)?;
    w.write_u32(DOS_HEADER_SIZE);

    w.write_u32(PE_SIGNATURE);
    write_coff_header(&mut w, layout);
    write_optional_header(&mut w, sections, placements, layout);
    for (section, placement) in sections.iter().zip(placements) {
        write_section_header(&mut w, section, placement)?;
    }

    for (section, placement) in sections.iter().zip(placements) {
        if placement.raw_size == 0 {
            continue;
        }
        pad_to(&mut w, placement.file_offset)?;
        w.write_bytes(&section.data);
        pad_to(&mut w, placement.file_offset + placement.raw_size)?;
    }
    pad_to(&mut w, layout.section_data_end)?;
    if layout.symbols.count != 0 {
        pad_to(&mut w, layout.symbols.pointer)?;
        w.write_bytes(&layout.symbols.bytes);
    }

    w.finish()
}

fn materialized_image_size(layout: &Layout) -> Result<usize> {
    let size = if layout.symbols.count == 0 {
        u64::from(layout.section_data_end)
    } else {
        u64::from(layout.symbols.pointer)
            .checked_add(
                u64::try_from(layout.symbols.bytes.len())
                    .ok()
                    .ok_or(Error::ValueOutOfRange("PE image size"))?,
            )
            .ok_or(Error::ValueOutOfRange("PE image size"))?
    };
    if size > MAX_MATERIALIZED_PE_BYTES {
        return Err(Error::ValueOutOfRange("PE image size"));
    }
    usize::try_from(size)
        .ok()
        .ok_or(Error::ValueOutOfRange("PE image size"))
}

fn write_coff_header(w: &mut ByteWriter, layout: &Layout) {
    w.write_u16(layout.machine);
    w.write_u16(layout.section_count);
    w.write_u32(0);
    w.write_u32(layout.symbols.pointer);
    w.write_u32(layout.symbols.count);
    w.write_u16(layout.optional_size);
    let mut chars = IMAGE_FILE_EXECUTABLE_IMAGE;
    if layout.is_pe32_plus {
        chars |= IMAGE_FILE_LARGE_ADDRESS_AWARE;
    } else {
        chars |= IMAGE_FILE_32BIT_MACHINE;
    }
    w.write_u16(chars);
}

fn write_optional_header(
    w: &mut ByteWriter,
    sections: &[OutputSection],
    placements: &[Placement],
    layout: &Layout,
) {
    let mut size_of_code = 0u32;
    let mut size_of_init = 0u32;
    let mut size_of_uninit = 0u32;
    let mut base_of_code = 0u32;
    let mut base_of_data = 0u32;
    for (section, placement) in sections.iter().zip(placements) {
        match section.kind {
            SectionKind::Text => {
                size_of_code = size_of_code.saturating_add(placement.raw_size);
                if base_of_code == 0 {
                    base_of_code = placement.rva;
                }
            }
            SectionKind::Bss => {
                size_of_uninit = size_of_uninit.saturating_add(placement.virtual_size);
            }
            _ => {
                size_of_init = size_of_init.saturating_add(placement.raw_size);
                if base_of_data == 0 {
                    base_of_data = placement.rva;
                }
            }
        }
    }

    if layout.is_pe32_plus {
        w.write_u16(OPTIONAL_MAGIC_PE32PLUS);
    } else {
        w.write_u16(OPTIONAL_MAGIC_PE32);
    }
    w.write_u8(0);
    w.write_u8(0);
    w.write_u32(size_of_code);
    w.write_u32(size_of_init);
    w.write_u32(size_of_uninit);
    w.write_u32(layout.entry);
    w.write_u32(base_of_code);
    if layout.is_pe32_plus {
        w.write_u64(IMAGE_BASE64);
    } else {
        w.write_u32(base_of_data);
        w.write_u32(IMAGE_BASE32);
    }
    w.write_u32(SECTION_ALIGNMENT);
    w.write_u32(FILE_ALIGNMENT);
    w.write_u16(6);
    w.write_u16(0);
    w.write_u16(0);
    w.write_u16(0);
    w.write_u16(6);
    w.write_u16(0);
    w.write_u32(0);
    w.write_u32(layout.size_of_image);
    w.write_u32(layout.size_of_headers);
    w.write_u32(0);
    w.write_u16(SUBSYSTEM_WINDOWS_CUI);
    w.write_u16(0);
    if layout.is_pe32_plus {
        w.write_u64(0x0010_0000);
        w.write_u64(0x0000_1000);
        w.write_u64(0x0010_0000);
        w.write_u64(0x0000_1000);
    } else {
        w.write_u32(0x0010_0000);
        w.write_u32(0x0000_1000);
        w.write_u32(0x0010_0000);
        w.write_u32(0x0000_1000);
    }
    w.write_u32(0);
    w.write_u32(NUMBER_OF_DIRECTORIES);
    write_data_directories(w, layout);
}

fn write_data_directories(w: &mut ByteWriter, layout: &Layout) {
    for dir in &layout.directories {
        w.write_u32(dir.rva);
        w.write_u32(dir.size);
    }
}

fn write_section_header(
    w: &mut ByteWriter,
    section: &OutputSection,
    placement: &Placement,
) -> Result<()> {
    w.write_bytes(&name_bytes(section)?);
    w.write_u32(placement.virtual_size);
    w.write_u32(placement.rva);
    w.write_u32(placement.raw_size);
    w.write_u32(placement.file_offset);
    w.write_u32(0);
    w.write_u32(0);
    w.write_u16(0);
    w.write_u16(0);
    w.write_u32(characteristics(section));
    Ok(())
}

fn pad_to(w: &mut ByteWriter, target: u32) -> Result<()> {
    let current = u32::try_from(w.position())
        .ok()
        .ok_or(Error::ValueOutOfRange("position"))?;
    if target < current {
        return Err(Error::Malformed("PE layout went backwards"));
    }
    let count = usize::try_from(target - current)
        .ok()
        .ok_or(Error::ValueOutOfRange("padding"))?;
    w.write_zeros(count)?;
    Ok(())
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use stratum_oir::{
        BinaryFormat, Endianness, Export, SectionFlags, SymbolEntry, SymbolFlags, SymbolId,
        TargetSpec,
    };

    fn module(target: TargetSpec) -> ObjectModule {
        ObjectModule::new(BinaryFormat::Pe, target)
    }

    #[test]
    fn rejects_elf_specific_symbol_semantics() {
        for (kind, binding) in [
            (SymbolKind::IndirectFunction, SymbolBinding::Global),
            (SymbolKind::File, SymbolBinding::Local),
            (SymbolKind::Object, SymbolBinding::Unique),
        ] {
            let mut module = module(TargetSpec::x86_64());
            let name = module.intern("special").unwrap();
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
                Err(Error::Unsupported("PE ELF-specific symbol semantics"))
            ));
        }
    }

    fn add_section(
        module: &mut ObjectModule,
        name: &str,
        kind: SectionKind,
        flags: SectionFlags,
        data: Vec<u8>,
        size: u64,
    ) -> SectionId {
        let symbol = module.intern(name).unwrap();
        let ordinal = u64::try_from(module.section_count())
            .unwrap()
            .checked_add(1)
            .unwrap();
        module
            .add_section(Section {
                name: symbol,
                kind,
                address: ordinal.checked_mul(u64::from(SECTION_ALIGNMENT)).unwrap(),
                align: SECTION_ALIGNMENT.into(),
                flags,
                data,
                size,
            })
            .unwrap()
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "helper edge cases include the complete materialized-size policy"
    )]
    fn helper_edges_are_covered() {
        assert_eq!(checked_align_up(7, 1, "alignment").unwrap(), 7);
        assert_eq!(checked_align_up(7, 1, "alignment").unwrap(), 7);
        assert_eq!(checked_align_up(8, 4, "alignment").unwrap(), 8);
        assert!(u32_of(usize::MAX, "huge").is_err());
        assert!(aligned_section_file_size(usize::MAX).is_err());
        assert!(machine(Architecture::Wasm32).is_err());
        assert!(ensure_section_size(1, 2, "section").is_err());

        let bss = OutputSection {
            origin: None,
            name: ".bss".to_string(),
            kind: SectionKind::Bss,
            address: 0,
            flags: SectionFlags::data(),
            data: Vec::new(),
            size: 4,
        };
        assert_eq!(
            characteristics(&bss) & SCN_CNT_UNINITIALIZED_DATA,
            SCN_CNT_UNINITIALIZED_DATA
        );

        let unread = OutputSection {
            origin: None,
            name: ".debug".to_string(),
            kind: SectionKind::Debug,
            address: 0,
            flags: SectionFlags {
                read: false,
                write: false,
                execute: false,
                tls: false,
            },
            data: Vec::new(),
            size: 0,
        };
        assert_eq!(characteristics(&unread) & SCN_MEM_READ, 0);

        let projection = OutputSection::synthetic(
            ".idata",
            SectionKind::Data,
            SECTION_ALIGNMENT,
            SectionFlags::read_only(),
            alloc::vec![1],
        );
        assert!(unique_section_index(&[projection.clone(), projection], ".idata").is_err());

        let mut bss_projection = alloc::vec![OutputSection::synthetic(
            ".idata",
            SectionKind::Bss,
            SECTION_ALIGNMENT,
            SectionFlags::data(),
            Vec::new(),
        )];
        assert!(
            install_projection_section(
                &mut bss_projection,
                Some(0),
                ".idata",
                SectionKind::Data,
                SECTION_ALIGNMENT,
                SectionFlags::read_only(),
                alloc::vec![1],
            )
            .is_err()
        );

        let mut layout = Layout {
            machine: IMAGE_FILE_MACHINE_AMD64,
            is_pe32_plus: true,
            optional_size: OPTIONAL_HEADER_SIZE_PE32PLUS,
            section_count: 0,
            size_of_headers: 0,
            size_of_image: 0,
            entry: 0,
            directories: [DataDir { rva: 0, size: 0 }; 16],
            section_data_end: u32::try_from(MAX_MATERIALIZED_PE_BYTES).unwrap(),
            symbols: CoffSymbols {
                bytes: Vec::new(),
                pointer: 0,
                count: 0,
            },
        };
        assert_eq!(
            materialized_image_size(&layout).unwrap(),
            usize::try_from(MAX_MATERIALIZED_PE_BYTES).unwrap()
        );
        layout.section_data_end = u32::try_from(MAX_MATERIALIZED_PE_BYTES + 1).unwrap();
        assert!(materialized_image_size(&layout).is_err());

        assert!(
            validate_virtual_section_layout(
                &[Placement {
                    rva: 1,
                    virtual_size: 1,
                    file_offset: 0,
                    raw_size: 0,
                }],
                FILE_ALIGNMENT,
            )
            .is_err()
        );
        layout.symbols = CoffSymbols {
            bytes: alloc::vec![0],
            pointer: u32::try_from(MAX_MATERIALIZED_PE_BYTES).unwrap(),
            count: 1,
        };
        assert!(materialized_image_size(&layout).is_err());
    }

    #[test]
    fn multiple_text_sections_keep_the_first_code_base() {
        let mut module = module(TargetSpec::x86_64());
        add_section(
            &mut module,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0xC3],
            1,
        );
        add_section(
            &mut module,
            ".text2",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0xC3],
            1,
        );
        assert_ne!(write(&module).unwrap(), [] as [u8; 0]);
    }

    #[test]
    fn writer_and_symbol_validation_errors_are_covered() {
        let mut non_executable = module(TargetSpec::x86_64());
        non_executable.set_kind(ObjectKind::Shared);
        assert!(write(&non_executable).is_err());

        let mut explicit_zero = module(TargetSpec::x86_64());
        explicit_zero.set_entry(0);
        assert!(write(&explicit_zero).is_err());

        assert!(write(&module(TargetSpec::aarch64_be())).is_err());

        let mut initialized_bss = module(TargetSpec::x86_64());
        add_section(
            &mut initialized_bss,
            ".bss",
            SectionKind::Bss,
            SectionFlags::data(),
            alloc::vec![1],
            1,
        );
        assert!(reject_initialized_bss(&initialized_bss).is_err());

        let mut symbols = module(TargetSpec::x86_64());
        let name = symbols.intern("symbol").unwrap();
        let mut symbol = SymbolEntry {
            name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::Object,
            binding: SymbolBinding::Weak,
            flags: SymbolFlags::none(),
        };
        assert!(coff_symbol_fields(&[], &symbol).is_err());

        symbol.binding = SymbolBinding::Global;
        symbol.value = 1;
        symbol.size = 64;
        symbol.flags = SymbolFlags::common();
        let common = coff_symbol_fields(&[], &symbol).unwrap();
        assert_eq!(common.value, 64);
        assert_eq!(common.section_number, SYM_SECTION_UNDEFINED);
        assert_eq!(common.storage_class, SYM_CLASS_EXTERNAL);

        symbol.section = Some(SectionId::from_raw(0));
        assert!(coff_symbol_fields(&[], &symbol).is_err());
        symbol.section = None;
        symbol.size = u64::MAX;
        assert!(coff_symbol_fields(&[], &symbol).is_err());

        symbol.value = 0;
        symbol.size = 0;
        symbol.flags = SymbolFlags::imported();
        assert!(coff_symbol_fields(&[], &symbol).is_err());
        symbol.flags = SymbolFlags::undefined();
        let undefined = coff_symbol_fields(&[], &symbol).unwrap();
        assert_eq!(undefined.value, 0);
        assert_eq!(undefined.section_number, SYM_SECTION_UNDEFINED);
        assert_eq!(undefined.storage_class, SYM_CLASS_EXTERNAL);

        symbol.binding = SymbolBinding::Local;
        assert!(coff_symbol_fields(&[], &symbol).is_err());
    }

    #[test]
    fn remaining_metadata_rejection_edges_are_covered() {
        let mut empty_library = module(TargetSpec::x86_64());
        let library = empty_library.intern("").unwrap();
        let name = empty_library.intern("f").unwrap();
        empty_library.add_import(Import {
            library,
            name,
            ordinal: None,
            hint: Some(0),
        });
        assert!(reject_unrepresentable_metadata(&empty_library).is_err());

        let mut bad_ordinal = module(TargetSpec::x86_64());
        let library = bad_ordinal.intern("x.dll").unwrap();
        let name = bad_ordinal.intern("named").unwrap();
        bad_ordinal.add_import(Import {
            library,
            name,
            ordinal: Some(1),
            hint: Some(0),
        });
        assert!(reject_unrepresentable_metadata(&bad_ordinal).is_err());

        for (name, ordinal) in [("", Some(1)), ("named", None)] {
            let mut bad_export = module(TargetSpec::x86_64());
            let name = bad_export.intern(name).unwrap();
            bad_export.add_export(Export {
                name,
                address: SECTION_ALIGNMENT.into(),
                ordinal,
            });
            assert!(reject_unrepresentable_metadata(&bad_export).is_err());
        }

        let mut duplicate_reloc = module(TargetSpec::x86_64());
        for _ in 0..2 {
            add_section(
                &mut duplicate_reloc,
                ".reloc",
                SectionKind::Other,
                SectionFlags::read_only(),
                alloc::vec![1],
                1,
            );
        }
        assert!(
            validate_opaque_base_relocations(&duplicate_reloc, IMAGE_FILE_MACHINE_AMD64).is_err()
        );

        let mut empty_reloc = module(TargetSpec::x86_64());
        add_section(
            &mut empty_reloc,
            ".reloc",
            SectionKind::Other,
            SectionFlags::read_only(),
            Vec::new(),
            0,
        );
        assert!(validate_opaque_base_relocations(&empty_reloc, IMAGE_FILE_MACHINE_AMD64).is_err());

        let mut symbols = module(TargetSpec::x86_64());
        let name = symbols.intern("symbol").unwrap();
        let mut symbol = SymbolEntry {
            name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        };
        validate_pe_symbol_projection(&symbols, &symbol).unwrap();
        symbol.kind = SymbolKind::Object;
        assert!(validate_pe_symbol_projection(&symbols, &symbol).is_err());
        symbol.kind = SymbolKind::None;
        symbol.flags = SymbolFlags::exported();
        assert!(validate_pe_symbol_projection(&symbols, &symbol).is_err());
        symbol.flags = SymbolFlags::undefined();
        symbol.flags.exported = true;
        assert!(validate_pe_symbol_projection(&symbols, &symbol).is_err());
        symbol.flags = SymbolFlags {
            elf_type: Some(13),
            ..SymbolFlags::none()
        };
        assert!(validate_pe_symbol_projection(&symbols, &symbol).is_err());
        symbol.flags = SymbolFlags {
            elf_other: 0x40,
            ..SymbolFlags::none()
        };
        assert!(validate_pe_symbol_projection(&symbols, &symbol).is_err());
    }

    #[test]
    fn synthetic_directory_sections_are_built_from_metadata() {
        let mut module = module(TargetSpec::x86());
        let text = add_section(
            &mut module,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0xC3; 16],
            16,
        );
        let lib = module.intern("kernel32.dll").unwrap();
        let proc = module.intern("ExitProcess").unwrap();
        module.add_import(Import {
            library: lib,
            name: proc,
            ordinal: None,
            hint: Some(0),
        });
        let ordinal_name = module.intern("").unwrap();
        module.add_import(Import {
            library: lib,
            name: ordinal_name,
            ordinal: Some(7),
            hint: None,
        });

        let export_name = module.intern("entry").unwrap();
        module.add_export(Export {
            name: export_name,
            address: u64::from(SECTION_ALIGNMENT),
            ordinal: Some(1),
        });
        let symbol_name = module.intern("target").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 8,
                section: Some(text),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        for offset in [0, 8] {
            module
                .add_relocation(Relocation {
                    section: text,
                    offset,
                    symbol,
                    kind: RelocKind::Absolute32,
                    addend: 0,
                })
                .unwrap();
        }
        module.debug_mut().add_external_file(
            ExternalDebugFile::new(
                DebugFileFormat::Other(7),
                "sidecar.debug".to_string(),
                alloc::vec![7],
                None,
            )
            .unwrap(),
        );
        module.debug_mut().add_external_file(ExternalDebugFile::pdb(
            "app.pdb".to_string(),
            [1; 16],
            1,
        ));

        let sections = output_sections(&module, false).unwrap();

        for name in [".idata", ".edata", ".cvdbg"] {
            assert!(
                sections.iter().any(|section| section.name == name),
                "{name}"
            );
        }
        assert!(!sections.iter().any(|section| section.name == ".reloc"));
    }

    #[test]
    fn import_helpers_cover_pe32_thunks_and_empty_names() {
        let mut bad = module(TargetSpec::x86());
        let library = bad.intern("kernel32.dll").unwrap();
        let empty = bad.intern("").unwrap();
        bad.add_import(Import {
            library,
            name: empty,
            ordinal: None,
            hint: None,
        });
        assert!(build_import_section(&bad, SECTION_ALIGNMENT, false).is_err());

        let group = ImportGroup {
            library: "kernel32.dll".to_string(),
            imports: alloc::vec![
                ImportSpec {
                    name: "ExitProcess".to_string(),
                    ordinal: None,
                    hint: 0,
                },
                ImportSpec {
                    name: String::new(),
                    ordinal: Some(7),
                    hint: 0,
                },
            ],
        };
        let layout = ImportGroupLayout {
            lookup_off: 0,
            addr_off: 0,
            dll_off: 0,
            name_offsets: alloc::vec![0x20, 0],
        };
        let mut w = ByteWriter::new(Endianness::Little);
        write_import_thunks(&mut w, SECTION_ALIGNMENT, &group, &layout, false).unwrap();
        let bytes = w.finish().unwrap();

        assert_eq!(bytes.len(), 12);
        assert_eq!(
            u32::from_le_bytes(bytes.get(4..8).unwrap().try_into().unwrap()),
            0x8000_0007
        );
        assert_eq!(bytes.get(8..12), Some(&[0, 0, 0, 0][..]));

        let group = ImportGroup {
            library: "kernel32.dll".to_string(),
            imports: alloc::vec![
                ImportSpec {
                    name: "AB".to_string(),
                    ordinal: None,
                    hint: 0,
                },
                ImportSpec {
                    name: String::new(),
                    ordinal: Some(7),
                    hint: 0,
                },
            ],
        };
        let layout = ImportGroupLayout {
            lookup_off: 0,
            addr_off: 0,
            dll_off: 0,
            name_offsets: alloc::vec![0x20, 0],
        };
        let mut w = ByteWriter::new(Endianness::Little);
        write_import_thunks(&mut w, SECTION_ALIGNMENT, &group, &layout, true).unwrap();
        let bytes = w.finish().unwrap();
        assert_eq!(bytes.len(), 24);
        assert_eq!(
            u64::from_le_bytes(bytes.get(8..16).unwrap().try_into().unwrap()),
            0x8000_0000_0000_0007
        );
        assert_eq!(bytes.get(16..24), Some(&[0; 8][..]));

        let mut padded = module(TargetSpec::x86_64());
        let library = padded.intern("kernel32.dll").unwrap();
        let name = padded.intern("AB").unwrap();
        padded.add_import(Import {
            library,
            name,
            ordinal: None,
            hint: Some(0),
        });
        let bytes = build_import_section(&padded, SECTION_ALIGNMENT, true).unwrap();
        assert_eq!(bytes.get(72..78), Some(&[0, 0, b'A', b'B', 0, 0][..]));
        assert_eq!(bytes.get(78..91), Some(&b"kernel32.dll\0"[..]));
    }

    #[test]
    fn export_helpers_cover_sparse_and_duplicate_ordinals() {
        let mut sparse = module(TargetSpec::x86_64());
        add_section(
            &mut sparse,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0xc3],
            1,
        );
        let auto = sparse.intern("auto").unwrap();
        let one = sparse.intern("one").unwrap();
        let two = sparse.intern("two").unwrap();
        sparse.add_export(Export {
            name: auto,
            address: 0x1000,
            ordinal: None,
        });
        sparse.add_export(Export {
            name: one,
            address: 0x1000,
            ordinal: Some(1),
        });
        sparse.add_export(Export {
            name: two,
            address: 0x1000,
            ordinal: Some(2),
        });
        let specs = export_specs(&sparse).unwrap();
        assert_eq!(specs.first().unwrap().ordinal, 3);
        let layout = export_layout(&specs).unwrap();
        let bytes = build_export_section(&sparse, SECTION_ALIGNMENT).unwrap();
        assert_eq!(
            u32_of(bytes.len(), "export test").unwrap(),
            layout.section_size
        );

        let mut duplicate = module(TargetSpec::x86_64());
        let a = duplicate.intern("a").unwrap();
        let b = duplicate.intern("b").unwrap();
        duplicate.add_export(Export {
            name: a,
            address: 0x1000,
            ordinal: Some(1),
        });
        duplicate.add_export(Export {
            name: b,
            address: 0x1000,
            ordinal: Some(1),
        });
        assert!(export_specs(&duplicate).is_err());
    }

    #[test]
    fn debug_patch_skips_non_codeview_directories() {
        let mut sections = alloc::vec![OutputSection {
            origin: None,
            name: ".cvdbg".to_string(),
            kind: SectionKind::Debug,
            address: u64::from(SECTION_ALIGNMENT),
            flags: SectionFlags::read_only(),
            data: alloc::vec![0; DEBUG_DIRECTORY_SIZE_USIZE],
            size: u64::from(DEBUG_DIRECTORY_SIZE),
        }];
        let placements = alloc::vec![Placement {
            rva: SECTION_ALIGNMENT,
            virtual_size: DEBUG_DIRECTORY_SIZE,
            file_offset: FILE_ALIGNMENT,
            raw_size: FILE_ALIGNMENT,
        }];

        patch_debug_sections(&mut sections, &placements).unwrap();

        assert_eq!(
            sections.first().unwrap().data.get(20..28),
            Some(&[0; 8][..])
        );
    }

    #[test]
    fn debug_directory_entries_are_patched_and_reported() {
        let mut data = alloc::vec![0; DEBUG_DIRECTORY_SIZE_USIZE + 4];
        data.get_mut(12..16)
            .unwrap()
            .copy_from_slice(&IMAGE_DEBUG_TYPE_CODEVIEW.to_le_bytes());
        let mut sections = alloc::vec![OutputSection {
            origin: None,
            name: ".cvdbg".to_string(),
            kind: SectionKind::Debug,
            address: u64::from(SECTION_ALIGNMENT),
            flags: SectionFlags::read_only(),
            data,
            size: u64::from(DEBUG_DIRECTORY_SIZE + 4),
        }];
        let placements = alloc::vec![Placement {
            rva: SECTION_ALIGNMENT,
            virtual_size: DEBUG_DIRECTORY_SIZE + 4,
            file_offset: FILE_ALIGNMENT,
            raw_size: FILE_ALIGNMENT,
        }];

        patch_debug_sections(&mut sections, &placements).unwrap();
        let dirs = data_directories(&sections, &placements, true).unwrap();

        assert_eq!(dirs[DIRECTORY_DEBUG].rva, SECTION_ALIGNMENT);
        assert_eq!(dirs[DIRECTORY_DEBUG].size, DEBUG_DIRECTORY_SIZE);
        assert_eq!(
            u32::from_le_bytes(
                sections
                    .first()
                    .unwrap()
                    .data
                    .get(20..24)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
            SECTION_ALIGNMENT + DEBUG_DIRECTORY_SIZE
        );
        assert_eq!(
            u32::from_le_bytes(
                sections
                    .first()
                    .unwrap()
                    .data
                    .get(24..28)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
            FILE_ALIGNMENT + DEBUG_DIRECTORY_SIZE
        );
    }

    #[test]
    fn existing_debug_projection_round_trips_in_the_unit_linkage() {
        let mut module = module(TargetSpec::x86_64());
        module.debug_mut().add_external_file(ExternalDebugFile::pdb(
            "target/unit-linkage.pdb".to_string(),
            [0x5A; 16],
            3,
        ));

        let bytes = write(&module).unwrap();
        let parsed = crate::read::read(&bytes).unwrap();

        assert_eq!(write(&parsed).unwrap(), bytes);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table-driven coverage keeps every supported COFF machine mapping visible"
    )]
    fn coff_relocation_helpers_cover_all_machine_mappings() {
        for (machine, raw, width) in [
            (IMAGE_FILE_MACHINE_AMD64, PE_RELOC_AMD64_ADDR64, 8),
            (IMAGE_FILE_MACHINE_AMD64, PE_RELOC_AMD64_REL32_1, 4),
            (IMAGE_FILE_MACHINE_AMD64, PE_RELOC_AMD64_REL32_5, 4),
            (IMAGE_FILE_MACHINE_I386, PE_RELOC_I386_DIR32, 4),
            (IMAGE_FILE_MACHINE_I386, PE_RELOC_I386_REL32, 4),
            (IMAGE_FILE_MACHINE_ARMNT, PE_RELOC_ARM_ADDR32, 4),
            (IMAGE_FILE_MACHINE_ARMNT, PE_RELOC_ARM_REL32, 4),
            (IMAGE_FILE_MACHINE_ARM64, PE_RELOC_ARM64_ADDR64, 8),
            (IMAGE_FILE_MACHINE_ARM64, PE_RELOC_ARM64_ADDR32, 4),
            (IMAGE_FILE_MACHINE_ARM64, PE_RELOC_ARM64_REL32, 4),
        ] {
            assert_eq!(coff_reloc_width(machine, raw), Some(width));
        }
        assert_eq!(coff_reloc_width(IMAGE_FILE_MACHINE_AMD64, u16::MAX), None);
        assert_eq!(
            coff_reloc_pc_relative(IMAGE_FILE_MACHINE_ARM64, PE_RELOC_ARM64_ADDR64),
            Some(false)
        );
        assert_eq!(coff_reloc_pc_relative(u16::MAX, u16::MAX), None);
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_AMD64, RelocKind::Absolute64).unwrap(),
            PE_RELOC_AMD64_ADDR64
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_AMD64, RelocKind::Absolute32).unwrap(),
            PE_RELOC_AMD64_ADDR32
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_AMD64, RelocKind::Relative32).unwrap(),
            PE_RELOC_AMD64_REL32
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_AMD64, RelocKind::PltRelative).unwrap(),
            PE_RELOC_AMD64_REL32
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_ARM64, RelocKind::Absolute64).unwrap(),
            PE_RELOC_ARM64_ADDR64
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_ARM64, RelocKind::Absolute32).unwrap(),
            PE_RELOC_ARM64_ADDR32
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_ARM64, RelocKind::Relative32).unwrap(),
            PE_RELOC_ARM64_REL32
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_I386, RelocKind::Absolute32).unwrap(),
            PE_RELOC_I386_DIR32
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_I386, RelocKind::Relative32).unwrap(),
            PE_RELOC_I386_REL32
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_ARMNT, RelocKind::Absolute32).unwrap(),
            PE_RELOC_ARM_ADDR32
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_ARMNT, RelocKind::Relative32).unwrap(),
            PE_RELOC_ARM_REL32
        );
        assert_eq!(
            coff_reloc_type(IMAGE_FILE_MACHINE_AMD64, RelocKind::Other(7)).unwrap(),
            7
        );
        assert!(coff_reloc_type(IMAGE_FILE_MACHINE_AMD64, RelocKind::Other(u32::MAX)).is_err());
        assert!(coff_reloc_type(IMAGE_FILE_MACHINE_I386, RelocKind::Other(7)).is_err());
        assert!(coff_reloc_type(IMAGE_FILE_MACHINE_AMD64, RelocKind::Other(1)).is_err());
        assert!(coff_reloc_type(IMAGE_FILE_MACHINE_AMD64, RelocKind::GotRelative).is_err());
        let mut module = module(TargetSpec::x86_64());
        let text = add_section(
            &mut module,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0; 4],
            4,
        );
        let name = module.intern("target").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let reloc = Relocation {
            section: text,
            offset: 0,
            symbol,
            kind: RelocKind::Absolute64,
            addend: 0,
        };
        let dangling = Relocation {
            symbol: SymbolId::from_raw(99),
            ..reloc
        };
        assert!(
            validate_relocation(
                &module,
                stratum_oir::RelocationId::from_raw(0),
                &dangling,
                IMAGE_FILE_MACHINE_AMD64,
            )
            .is_err()
        );

        let explicit_id = module
            .add_relocation(Relocation {
                kind: RelocKind::Absolute32,
                ..reloc
            })
            .unwrap();
        module
            .set_relocation_explicit_addend(explicit_id, true)
            .unwrap();
        assert!(
            validate_relocation(
                &module,
                explicit_id,
                module.relocations().last().unwrap().1,
                IMAGE_FILE_MACHINE_AMD64,
            )
            .is_err()
        );

        let raw_id = module
            .add_relocation_with_width(
                Relocation {
                    kind: RelocKind::Other(7),
                    ..reloc
                },
                4,
            )
            .unwrap();
        assert!(
            validate_relocation(
                &module,
                raw_id,
                module.relocations().last().unwrap().1,
                IMAGE_FILE_MACHINE_AMD64,
            )
            .is_err()
        );
        assert!(
            validate_relocation(
                &module,
                stratum_oir::RelocationId::from_raw(0),
                &reloc,
                IMAGE_FILE_MACHINE_AMD64,
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "relocation layout, overlap, and emission share one constructed module"
    )]
    fn relocation_validation_and_emit_path_are_covered() {
        let mut module = module(TargetSpec::x86_64());
        let text = add_section(
            &mut module,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0xC3; 12],
            12,
        );
        add_section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            alloc::vec![1; 4],
            4,
        );
        let name = module.intern("target").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name,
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
                offset: 4,
                symbol,
                kind: RelocKind::Absolute64,
                addend: 0,
            })
            .unwrap();
        module
            .add_relocation(Relocation {
                section: text,
                offset: 0,
                symbol,
                kind: RelocKind::Relative32,
                addend: 0,
            })
            .unwrap();

        let mut overlap = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let overlap_section = add_section(
            &mut overlap,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            alloc::vec![0; 8],
            8,
        );
        let name = overlap.intern("target").unwrap();
        let overlap_symbol = overlap
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: Some(overlap_section),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        for offset in [0, 2] {
            overlap
                .add_relocation(Relocation {
                    section: overlap_section,
                    offset,
                    symbol: overlap_symbol,
                    kind: RelocKind::Absolute32,
                    addend: 0,
                })
                .unwrap();
        }
        assert!(validate_relocations(&overlap, IMAGE_FILE_MACHINE_AMD64).is_err());

        let emitted_sections = [OutputSection {
            origin: None,
            name: ".text".to_string(),
            kind: SectionKind::Text,
            address: u64::from(SECTION_ALIGNMENT),
            flags: SectionFlags::code(),
            data: alloc::vec![0xc3],
            size: 1,
        }];
        let emitted_placements = [Placement {
            rva: SECTION_ALIGNMENT,
            virtual_size: 1,
            file_offset: FILE_ALIGNMENT,
            raw_size: FILE_ALIGNMENT,
        }];
        let emitted_layout = Layout {
            machine: IMAGE_FILE_MACHINE_AMD64,
            is_pe32_plus: true,
            optional_size: OPTIONAL_HEADER_SIZE_PE32PLUS,
            section_count: 1,
            size_of_headers: FILE_ALIGNMENT,
            size_of_image: SECTION_ALIGNMENT * 2,
            entry: SECTION_ALIGNMENT,
            directories: [DataDir { rva: 0, size: 0 }; 16],
            section_data_end: FILE_ALIGNMENT * 2,
            symbols: CoffSymbols {
                bytes: Vec::new(),
                pointer: 0,
                count: 0,
            },
        };
        assert!(
            emit(
                &ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64()),
                &emitted_sections,
                &emitted_placements,
                &emitted_layout,
            )
            .is_ok()
        );

        let (id, relocation) = module
            .relocations()
            .next()
            .map(|(id, relocation)| (id, *relocation))
            .unwrap();
        module.section_mut(text).data.clear();
        assert!(validate_relocation(&module, id, &relocation, IMAGE_FILE_MACHINE_AMD64).is_err());
        assert!(write(&module).is_err());
    }

    #[test]
    fn rejects_unsupported_and_long_section_names() {
        let unsupported = module(TargetSpec::wasm32());
        assert!(write(&unsupported).is_err());

        let mut named = module(TargetSpec::x86_64());
        add_section(
            &mut named,
            ".too-long",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0xC3],
            1,
        );
        assert!(write(&named).is_err());
    }

    #[test]
    fn writes_empty_bss_and_no_sections() {
        let empty = module(TargetSpec::x86_64());
        let bytes = write(&empty).unwrap();
        assert_ne!(bytes, [] as [u8; 0]);

        let mut with_bss = module(TargetSpec::x86());
        add_section(
            &mut with_bss,
            ".bss",
            SectionKind::Bss,
            SectionFlags::data(),
            Vec::new(),
            16,
        );
        let bytes = write(&with_bss).unwrap();
        assert_ne!(bytes, [] as [u8; 0]);
    }

    #[test]
    fn writes_non_function_local_and_long_symbols() {
        let mut module = module(TargetSpec::x86_64());
        let section = add_section(
            &mut module,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            alloc::vec![1, 2, 3],
            3,
        );
        let local_name = module.intern("local_object").unwrap();
        module
            .add_symbol(SymbolEntry {
                name: local_name,
                value: 1,
                size: 0,
                section: Some(section),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let external_name = module.intern("external_long_symbol_name").unwrap();
        module
            .add_symbol(SymbolEntry {
                name: external_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let bytes = write(&module).unwrap();
        assert_ne!(bytes, [] as [u8; 0]);
    }

    #[test]
    fn section_number_and_padding_error_edges() {
        let mut module = module(TargetSpec::x86_64());
        let id = add_section(
            &mut module,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0xC3],
            1,
        );
        let sections = output_sections(&module, true).unwrap();
        assert_eq!(section_number(&sections, id), Some(1));

        assert_eq!(section_number(&sections, SectionId::from_raw(99)), None);

        let name = module.intern("inside").unwrap();
        let mut symbol = SymbolEntry {
            name,
            value: 1,
            size: 0,
            section: Some(id),
            kind: SymbolKind::Object,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        };
        assert_eq!(symbol_section_number(&sections, &symbol).unwrap(), 1);
        symbol.value = 2;
        assert!(symbol_section_number(&sections, &symbol).is_err());
        symbol.value = u64::MAX;
        symbol.size = 1;
        assert!(symbol_section_number(&sections, &symbol).is_err());
        symbol.value = 0;
        symbol.size = 0;
        symbol.section = Some(SectionId::from_raw(99));
        assert!(symbol_section_number(&sections, &symbol).is_err());
        symbol.section = None;
        symbol.size = 1;
        assert!(symbol_section_number(&sections, &symbol).is_err());
        symbol.size = 0;
        assert_eq!(
            symbol_section_number(&sections, &symbol).unwrap(),
            SYM_SECTION_ABSOLUTE
        );

        let mut writer = ByteWriter::new(Endianness::Little);
        writer.write_u8(1);
        assert!(pad_to(&mut writer, 0).is_err());
    }

    #[test]
    fn u32_and_u16_range_overflow_edges() {
        let wide = u64::from(u32::MAX) + 1;

        // `rva` and `virtual_size` overflow u32
        let mut out_section = OutputSection {
            origin: None,
            name: ".bss".to_string(),
            kind: SectionKind::Bss,
            address: wide,
            flags: SectionFlags::data(),
            data: Vec::new(),
            size: wide,
        };
        assert!(rva(&out_section).is_err());
        assert!(virtual_size(&out_section).is_err());
        out_section.address = u64::from(SECTION_ALIGNMENT);
        assert_eq!(rva(&out_section).unwrap(), SECTION_ALIGNMENT);

        // `validate_opaque_base_relocations`: section RVA exceeds u32
        let mut high_rva = module(TargetSpec::x86_64());
        let name = high_rva.intern(".bss").unwrap();
        high_rva
            .add_section(Section {
                name,
                kind: SectionKind::Bss,
                address: wide,
                align: u64::from(SECTION_ALIGNMENT),
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 16,
            })
            .unwrap();
        assert!(write(&high_rva).is_err());

        // `export_specs`: export address exceeds u32 while mapped inside a wide BSS section
        let mut high_export = module(TargetSpec::x86_64());
        let bss_name = high_export.intern(".bss").unwrap();
        high_export
            .add_section(Section {
                name: bss_name,
                kind: SectionKind::Bss,
                address: u64::from(SECTION_ALIGNMENT),
                align: u64::from(SECTION_ALIGNMENT),
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: wide,
            })
            .unwrap();
        let exp_name = high_export.intern("far").unwrap();
        high_export.add_export(Export {
            name: exp_name,
            address: wide,
            ordinal: Some(1),
        });
        assert!(export_specs(&high_export).is_err());

        // `write`: entry point exceeds u32
        let mut high_entry = module(TargetSpec::x86_64());
        add_section(
            &mut high_entry,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0xC3],
            1,
        );
        high_entry.set_entry(wide);
        assert!(write(&high_entry).is_err());

        // `write`: absolute symbol value exceeds u32
        let mut high_symbol = module(TargetSpec::x86_64());
        add_section(
            &mut high_symbol,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0xC3],
            1,
        );
        let sym_name = high_symbol.intern("far_abs").unwrap();
        high_symbol
            .add_symbol(SymbolEntry {
                name: sym_name,
                value: wide,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(write(&high_symbol).is_err());

        // `write`: more than u16::MAX sections
        let mut too_many = module(TargetSpec::x86_64());
        let bss = too_many.intern(".bss").unwrap();
        for index in 0..=usize::from(u16::MAX) {
            too_many
                .add_section(Section {
                    name: bss,
                    kind: SectionKind::Bss,
                    address: u64::from(SECTION_ALIGNMENT)
                        .saturating_mul(u64::try_from(index + 1).unwrap()),
                    align: u64::from(SECTION_ALIGNMENT),
                    flags: SectionFlags::data(),
                    data: Vec::new(),
                    size: 1,
                })
                .unwrap();
        }
        assert!(write(&too_many).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "branch-completion test exercises all remaining writer validation outcomes together"
    )]
    fn writer_branch_outcomes_are_fully_exercised() {
        use stratum_oir::{
            CompileUnitRecord, DebugSymbolKind, DebugSymbolRecord, DebugTypeKind, DebugTypeRecord,
            FunctionRecord, LexicalScopeRecord, SourceFileRecord,
        };

        // Import projection edges: ordinal with bad hint (empty name) & named import with empty name
        let mut bad_ordinal_hint = module(TargetSpec::x86_64());
        let lib = bad_ordinal_hint.intern("kernel32.dll").unwrap();
        let empty = bad_ordinal_hint.intern("").unwrap();
        bad_ordinal_hint.add_import(Import {
            library: lib,
            name: empty,
            ordinal: Some(1),
            hint: None,
        });
        assert!(reject_unrepresentable_metadata(&bad_ordinal_hint).is_err());

        let mut empty_named_import = module(TargetSpec::x86_64());
        let lib = empty_named_import.intern("kernel32.dll").unwrap();
        let empty = empty_named_import.intern("").unwrap();
        empty_named_import.add_import(Import {
            library: lib,
            name: empty,
            ordinal: None,
            hint: Some(0),
        });
        assert!(reject_unrepresentable_metadata(&empty_named_import).is_err());

        // .rdata section classification
        let mut rdata_mod = module(TargetSpec::x86_64());
        add_section(
            &mut rdata_mod,
            ".rdata",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            alloc::vec![0x42],
            1,
        );
        reject_unrepresentable_metadata(&rdata_mod).unwrap();

        // Structured debug metadata rejection across each collection
        let mut dbg_fn = module(TargetSpec::x86_64());
        let fn_sym = dbg_fn.intern("f").unwrap();
        dbg_fn.debug_mut().add_function(FunctionRecord {
            name: fn_sym,
            address: 0x1000,
            length: 4,
        });
        assert!(validate_pe_debug_projection(&dbg_fn).is_err());

        let mut dbg_src = module(TargetSpec::x86_64());
        dbg_src.debug_mut().add_source(SourceFileRecord {
            file: 0,
            path: "a.c".to_string(),
            checksum_kind: 0,
            checksum: Vec::new(),
        });
        assert!(validate_pe_debug_projection(&dbg_src).is_err());

        let mut dbg_cu = module(TargetSpec::x86_64());
        dbg_cu.debug_mut().add_compile_unit(CompileUnitRecord {
            name: "a.c".to_string(),
            object: "a.obj".to_string(),
            files: Vec::new(),
        });
        assert!(validate_pe_debug_projection(&dbg_cu).is_err());

        let mut dbg_ty = module(TargetSpec::x86_64());
        dbg_ty.debug_mut().add_type(DebugTypeRecord {
            id: 1,
            kind: DebugTypeKind::Primitive,
            name: "i32".to_string(),
            size: 4,
            references: Vec::new(),
            fields: Vec::new(),
            raw_kind: 0,
            raw: Vec::new(),
        });
        assert!(validate_pe_debug_projection(&dbg_ty).is_err());

        let mut dbg_sym = module(TargetSpec::x86_64());
        dbg_sym.debug_mut().add_symbol(DebugSymbolRecord {
            name: "g".to_string(),
            address: 0x1000,
            length: 4,
            ty: None,
            kind: DebugSymbolKind::Global,
            raw_kind: 0,
            raw: Vec::new(),
        });
        assert!(validate_pe_debug_projection(&dbg_sym).is_err());

        let mut dbg_scope = module(TargetSpec::x86_64());
        dbg_scope.debug_mut().add_scope(LexicalScopeRecord {
            id: 0,
            parent: None,
            address: 0x1000,
            length: 4,
            variables: Vec::new(),
        });
        assert!(validate_pe_debug_projection(&dbg_scope).is_err());

        // validate_pe_symbol_projection: common & undefined symbol edge cases
        let mut sym_mod = module(TargetSpec::x86_64());
        let sec = add_section(
            &mut sym_mod,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            alloc::vec![0; 4],
            4,
        );
        let sym_name = sym_mod.intern("s").unwrap();
        let valid_common = SymbolEntry {
            name: sym_name,
            value: 1,
            size: 8,
            section: None,
            kind: SymbolKind::Object,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::common(),
        };
        assert!(
            validate_pe_symbol_projection(
                &sym_mod,
                &SymbolEntry {
                    flags: SymbolFlags {
                        exported: true,
                        ..SymbolFlags::common()
                    },
                    ..valid_common
                },
            )
            .is_err()
        );
        assert!(
            validate_pe_symbol_projection(
                &sym_mod,
                &SymbolEntry {
                    section: Some(sec),
                    ..valid_common
                },
            )
            .is_err()
        );
        assert!(
            validate_pe_symbol_projection(
                &sym_mod,
                &SymbolEntry {
                    size: 0,
                    ..valid_common
                },
            )
            .is_err()
        );
        assert!(
            validate_pe_symbol_projection(
                &sym_mod,
                &SymbolEntry {
                    kind: SymbolKind::Function,
                    ..valid_common
                },
            )
            .is_err()
        );

        let valid_undef = SymbolEntry {
            name: sym_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        };
        assert!(
            validate_pe_symbol_projection(
                &sym_mod,
                &SymbolEntry {
                    section: Some(sec),
                    ..valid_undef
                },
            )
            .is_err()
        );
        assert!(
            validate_pe_symbol_projection(
                &sym_mod,
                &SymbolEntry {
                    binding: SymbolBinding::Local,
                    ..valid_undef
                },
            )
            .is_err()
        );
        assert!(
            validate_pe_symbol_projection(
                &sym_mod,
                &SymbolEntry {
                    value: 1,
                    ..valid_undef
                },
            )
            .is_err()
        );
        assert!(
            validate_pe_symbol_projection(
                &sym_mod,
                &SymbolEntry {
                    size: 1,
                    ..valid_undef
                },
            )
            .is_err()
        );
        assert!(
            validate_pe_symbol_projection(
                &sym_mod,
                &SymbolEntry {
                    kind: SymbolKind::Object,
                    ..valid_undef
                },
            )
            .is_err()
        );

        // Relocations across two different sections & relocation targeting a BSS section
        let mut reloc_mod = module(TargetSpec::x86_64());
        let r_text = add_section(
            &mut reloc_mod,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            alloc::vec![0; 8],
            8,
        );
        let r_data = add_section(
            &mut reloc_mod,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            alloc::vec![0; 8],
            8,
        );
        let r_bss = add_section(
            &mut reloc_mod,
            ".bss",
            SectionKind::Bss,
            SectionFlags::data(),
            Vec::new(),
            8,
        );
        let target_name = reloc_mod.intern("target").unwrap();
        let target_sym = reloc_mod
            .add_symbol(SymbolEntry {
                name: target_name,
                value: 0,
                size: 0,
                section: Some(r_text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        reloc_mod
            .add_relocation(Relocation {
                section: r_text,
                offset: 0,
                symbol: target_sym,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        reloc_mod
            .add_relocation(Relocation {
                section: r_data,
                offset: 0,
                symbol: target_sym,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        validate_relocations(&reloc_mod, IMAGE_FILE_MACHINE_AMD64).unwrap();

        let bss_reloc_id = reloc_mod
            .add_relocation(Relocation {
                section: r_bss,
                offset: 0,
                symbol: target_sym,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        assert!(
            validate_relocation(
                &reloc_mod,
                bss_reloc_id,
                reloc_mod.relocations().last().unwrap().1,
                IMAGE_FILE_MACHINE_AMD64,
            )
            .is_err()
        );

        // validate_virtual_section_layout with rva >= minimum_rva and not aligned to SECTION_ALIGNMENT
        assert!(
            validate_virtual_section_layout(
                &[Placement {
                    rva: SECTION_ALIGNMENT + 1,
                    virtual_size: 1,
                    file_offset: 0,
                    raw_size: 0,
                }],
                FILE_ALIGNMENT,
            )
            .is_err()
        );

        // patch_debug_sections with short .cvdbg section (< DEBUG_DIRECTORY_SIZE_USIZE)
        let mut short_dbg_sections = alloc::vec![OutputSection {
            origin: None,
            name: ".cvdbg".to_string(),
            kind: SectionKind::Debug,
            address: u64::from(SECTION_ALIGNMENT),
            flags: SectionFlags::read_only(),
            data: alloc::vec![0; 4],
            size: 4,
        }];
        let short_dbg_placements = [Placement {
            rva: SECTION_ALIGNMENT,
            virtual_size: 4,
            file_offset: FILE_ALIGNMENT,
            raw_size: FILE_ALIGNMENT,
        }];
        patch_debug_sections(&mut short_dbg_sections, &short_dbg_placements).unwrap();

        // coff_symbol_fields: remaining common and undefined symbol rejection conditions
        for bad_common in [
            SymbolEntry {
                binding: SymbolBinding::Local,
                ..valid_common
            },
            SymbolEntry {
                flags: SymbolFlags {
                    undefined: true,
                    ..SymbolFlags::common()
                },
                ..valid_common
            },
            SymbolEntry {
                flags: SymbolFlags {
                    imported: true,
                    ..SymbolFlags::common()
                },
                ..valid_common
            },
            SymbolEntry {
                flags: SymbolFlags {
                    exported: true,
                    ..SymbolFlags::common()
                },
                ..valid_common
            },
            SymbolEntry {
                value: 2,
                ..valid_common
            },
            SymbolEntry {
                size: 0,
                ..valid_common
            },
        ] {
            assert!(coff_symbol_fields(&[], &bad_common).is_err());
        }

        for bad_undef in [
            SymbolEntry {
                flags: SymbolFlags {
                    exported: true,
                    ..SymbolFlags::undefined()
                },
                ..valid_undef
            },
            SymbolEntry {
                section: Some(sec),
                ..valid_undef
            },
            SymbolEntry {
                value: 1,
                ..valid_undef
            },
            SymbolEntry {
                size: 1,
                ..valid_undef
            },
        ] {
            assert!(coff_symbol_fields(&[], &bad_undef).is_err());
        }
    }
}

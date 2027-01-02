//! Parses PE/COFF images into the shared object model.

use crate::consts::{
    COFF_HEADER_SIZE, DIRECTORY_BASERELOC, DIRECTORY_DEBUG, DIRECTORY_EXPORT, DIRECTORY_IMPORT,
    DIRECTORY_TLS, DOS_MAGIC, E_LFANEW_OFFSET, FILE_ALIGNMENT, IMAGE_BASE32, IMAGE_BASE64,
    IMAGE_DEBUG_TYPE_CODEVIEW, IMAGE_FILE_32BIT_MACHINE, IMAGE_FILE_EXECUTABLE_IMAGE,
    IMAGE_FILE_LARGE_ADDRESS_AWARE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_FILE_MACHINE_ARMNT, IMAGE_FILE_MACHINE_I386, NUMBER_OF_DIRECTORIES,
    OPTIONAL_HEADER_SIZE_PE32, OPTIONAL_HEADER_SIZE_PE32PLUS, OPTIONAL_MAGIC_PE32,
    OPTIONAL_MAGIC_PE32PLUS, PE_RELOC_AMD64_ADDR32, PE_RELOC_AMD64_ADDR64, PE_RELOC_AMD64_REL32,
    PE_RELOC_ARM_ADDR32, PE_RELOC_ARM_REL32, PE_RELOC_ARM64_ADDR32, PE_RELOC_ARM64_ADDR64,
    PE_RELOC_ARM64_REL32, PE_RELOC_I386_DIR32, PE_RELOC_I386_REL32, PE_SIGNATURE,
    RELOCATION_ENTRY_SIZE, SCN_ALIGN_MASK, SCN_CNT_CODE, SCN_CNT_INITIALIZED_DATA,
    SCN_CNT_UNINITIALIZED_DATA, SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE, SECTION_ALIGNMENT,
    SECTION_HEADER_SIZE, SUBSYSTEM_WINDOWS_CUI, SYM_CLASS_EXTERNAL, SYM_CLASS_STATIC,
    SYM_DTYPE_FUNCTION, SYM_SECTION_ABSOLUTE, SYM_SECTION_DEBUG, SYM_SECTION_UNDEFINED,
    SYMBOL_TABLE_ENTRY_SIZE, TLS_DIRECTORY_SIZE_PE32, TLS_DIRECTORY_SIZE_PE32PLUS,
    coff_reloc_pc_relative, coff_reloc_width,
};
use stratum_oir::{
    Architecture, BinaryFormat, ByteReader, Endianness, Error, Export, ExternalDebugFile, Import,
    ObjectKind, ObjectModule, PtrWidth, RelocKind, Relocation, Result, Section, SectionFlags,
    SectionId, SectionKind, SymbolBinding, SymbolEntry, SymbolFlags, SymbolId, SymbolKind,
    TargetSpec, TlsTemplate,
};

extern crate alloc;
use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;

const MAX_PROJECTED_SECTION_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PROJECTED_EXPORTS: u32 = 1_000_000;
const MAX_PROJECTED_IMPORTS: usize = 1_000_000;
const MAX_PROJECTED_IMPORT_NAME_BYTES: usize = 64 * 1024 * 1024;
const DOS_HEADER_SIZE: usize = 0x40;

#[derive(Clone)]
struct SectionHeader {
    name: String,
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
    reloc_ptr: u32,
    reloc_count: u16,
    characteristics: u32,
}

#[derive(Clone, Copy)]
struct Directory {
    rva: u32,
    size: u32,
}

struct Headers {
    machine: u16,
    sections: u16,
    symbol_ptr: u32,
    symbol_count: u32,
    optional_size: u16,
    size_of_code: u32,
    size_of_initialized_data: u32,
    size_of_uninitialized_data: u32,
    entry: u32,
    base_of_code: u32,
    base_of_data: Option<u32>,
    size_of_image: u32,
    header_size: u32,
    is_pe32_plus: bool,
    directories: [Directory; 16],
}

/// Parses a canonical PE32/PE32+ executable image or COFF relocatable `.obj` into an
/// [`ObjectModule`].
///
/// Recovers sections, entry point, import/export/TLS/debug directories, base-relocation validation,
/// COFF relocations, and COFF symbol/string tables so that images produced by [`crate::write()`]
/// round-trip byte-identically. Also accessible through [`crate::Pe`] via
/// [`stratum_oir::OirBridge::read`].
///
/// # Errors
///
/// Returns an error when a signature is invalid, the target machine is unsupported, or an RVA,
/// section, import/export/TLS/debug directory, relocation table, or COFF symbol table is malformed.
pub fn read(bytes: &[u8]) -> Result<ObjectModule> {
    let mut reader = ByteReader::new(bytes, Endianness::Little);
    let first = reader.read_u16()?;
    if first != DOS_MAGIC {
        if matches!(
            first,
            IMAGE_FILE_MACHINE_I386
                | IMAGE_FILE_MACHINE_ARMNT
                | IMAGE_FILE_MACHINE_AMD64
                | IMAGE_FILE_MACHINE_ARM64
        ) && bytes.len() >= usize::try_from(COFF_HEADER_SIZE).unwrap_or(20)
        {
            return read_coff_object(bytes);
        }
        return Err(Error::BadMagic);
    }
    let dos_padding = bytes_at(bytes, 2, E_LFANEW_OFFSET.saturating_sub(2))?;
    if dos_padding.iter().any(|byte| *byte != 0) {
        return Err(Error::Unsupported("noncanonical PE DOS stub"));
    }
    reader.seek(E_LFANEW_OFFSET)?;
    let pe_offset = usize::try_from(reader.read_u32()?)
        .ok()
        .ok_or(Error::ValueOutOfRange("PE header offset"))?;
    require_canonical(
        u64::try_from(pe_offset)
            .ok()
            .ok_or(Error::ValueOutOfRange("PE header offset"))?,
        u64::try_from(DOS_HEADER_SIZE)
            .ok()
            .ok_or(Error::ValueOutOfRange("PE header offset"))?,
        "unsupported PE DOS-header layout",
    )?;
    reader.seek(pe_offset)?;
    if reader.read_u32()? != PE_SIGNATURE {
        return Err(Error::BadMagic);
    }

    let headers = read_headers(&mut reader)?;
    let target = target_for(headers.machine, headers.is_pe32_plus)?;
    let mut module = ObjectModule::new(BinaryFormat::Pe, target);
    if headers.entry != 0 {
        module.set_entry(u64::from(headers.entry));
    }

    let section_headers = read_section_headers(&mut reader, headers.sections)?;
    validate_image_layout(&headers, &section_headers)?;
    validate_canonical_file_layout(bytes, &headers, &section_headers)?;
    validate_entry_point(headers.entry, &section_headers)?;
    let ids = add_sections(&mut module, bytes, &section_headers)?;
    parse_imports(
        &mut module,
        bytes,
        &section_headers,
        &headers.directories,
        headers.is_pe32_plus,
        MAX_PROJECTED_IMPORTS,
    )?;
    parse_exports(&mut module, bytes, &section_headers, &headers.directories)?;
    parse_relocs(
        bytes,
        &section_headers,
        &headers.directories,
        headers.machine,
    )?;
    parse_debug(&mut module, bytes, &section_headers, &headers.directories)?;
    parse_tls(
        &mut module,
        bytes,
        &section_headers,
        &headers.directories,
        headers.is_pe32_plus,
    )?;
    let _ = parse_symbols(&mut module, bytes, &section_headers, &ids, &headers)?;
    Ok(module)
}

fn is_tls_section_name(name: &str) -> bool {
    name == ".tls" || name.starts_with(".tls$")
}

fn coff_reloc_kind(machine: u16, raw: u16) -> Result<RelocKind> {
    match (machine, raw) {
        (IMAGE_FILE_MACHINE_AMD64, PE_RELOC_AMD64_ADDR64)
        | (IMAGE_FILE_MACHINE_ARM64, PE_RELOC_ARM64_ADDR64) => Ok(RelocKind::Absolute64),
        (IMAGE_FILE_MACHINE_AMD64, PE_RELOC_AMD64_ADDR32)
        | (IMAGE_FILE_MACHINE_I386, PE_RELOC_I386_DIR32)
        | (IMAGE_FILE_MACHINE_ARMNT, PE_RELOC_ARM_ADDR32)
        | (IMAGE_FILE_MACHINE_ARM64, PE_RELOC_ARM64_ADDR32) => Ok(RelocKind::Absolute32),
        (IMAGE_FILE_MACHINE_AMD64, PE_RELOC_AMD64_REL32)
        | (IMAGE_FILE_MACHINE_I386, PE_RELOC_I386_REL32)
        | (IMAGE_FILE_MACHINE_ARMNT, PE_RELOC_ARM_REL32)
        | (IMAGE_FILE_MACHINE_ARM64, PE_RELOC_ARM64_REL32) => Ok(RelocKind::Relative32),
        _ => {
            if coff_reloc_width(machine, raw).is_some() {
                Ok(RelocKind::Other(u32::from(raw)))
            } else {
                Err(Error::Unsupported("COFF relocation type"))
            }
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "parses canonical relocatable COFF .obj header, long section names, relocations, and symbols"
)]
fn read_coff_object(bytes: &[u8]) -> Result<ObjectModule> {
    let mut reader = ByteReader::new(bytes, Endianness::Little);
    let machine = reader.read_u16()?;
    let section_count = reader.read_u16()?;
    require_canonical(u64::from(reader.read_u32()?), 0, "COFF object timestamp")?;
    let symbol_ptr = reader.read_u32()?;
    let symbol_count = reader.read_u32()?;
    let optional_size = reader.read_u16()?;
    if optional_size != 0 {
        return Err(Error::BadMagic);
    }
    let characteristics = reader.read_u16()?;
    let is_pe32_plus = matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64);
    let expected_chars = if is_pe32_plus {
        0
    } else {
        IMAGE_FILE_32BIT_MACHINE
    };
    require_canonical(
        u64::from(characteristics),
        u64::from(expected_chars),
        "unsupported COFF object characteristics",
    )?;
    let target = target_for(machine, is_pe32_plus)?;

    // Locate optional COFF string table (present when symbols or long section names exist).
    let string_table: Option<(usize, usize)> = if symbol_ptr != 0 {
        let sym_off = usize::try_from(symbol_ptr)
            .ok()
            .ok_or(Error::ValueOutOfRange("COFF symtab"))?;
        let sym_bytes = usize::try_from(symbol_count)
            .ok()
            .and_then(|c| c.checked_mul(18))
            .ok_or(Error::ValueOutOfRange("COFF symtab"))?;
        let str_off = sym_off
            .checked_add(sym_bytes)
            .ok_or(Error::ValueOutOfRange("COFF string table"))?;
        let str_len = usize::try_from(read_u32_at(bytes, str_off)?)
            .ok()
            .ok_or(Error::ValueOutOfRange("COFF string table"))?;
        if str_len < 4 {
            return Err(Error::Malformed("COFF string table size"));
        }
        let str_end = str_off
            .checked_add(str_len)
            .ok_or(Error::ValueOutOfRange("COFF string table"))?;
        let _ = bytes_at(bytes, str_off, str_len)?;
        Some((str_off, str_end))
    } else {
        None
    };

    let mut section_headers = Vec::with_capacity(usize::from(section_count));
    for _ in 0..section_count {
        let raw_name = reader.read_bytes(8)?;
        let name_len = raw_name
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(raw_name.len());
        let raw_str = core::str::from_utf8(
            raw_name
                .get(..name_len)
                .ok_or(Error::Malformed("COFF section name"))?,
        )
        .ok()
        .ok_or(Error::Malformed("COFF section name is not UTF-8"))?;
        let name = if let Some(rest) = raw_str.strip_prefix('/') {
            let (str_base, str_end) = string_table.ok_or(Error::Malformed(
                "COFF long section name without string table",
            ))?;
            let off: usize = rest
                .parse()
                .ok()
                .ok_or(Error::Malformed("invalid COFF long section name offset"))?;
            let start = str_base
                .checked_add(off)
                .ok_or(Error::ValueOutOfRange("COFF long section name"))?;
            if start >= str_end {
                return Err(Error::Malformed("COFF long section name out of bounds"));
            }
            let tail = bytes_at(bytes, start, str_end - start)?;
            let nul = tail
                .iter()
                .position(|b| *b == 0)
                .ok_or(Error::Malformed("unterminated COFF long section name"))?;
            core::str::from_utf8(tail.get(..nul).ok_or(Error::Malformed("section name"))?)
                .ok()
                .ok_or(Error::Malformed("COFF long section name is not UTF-8"))?
                .to_owned()
        } else {
            raw_str.to_owned()
        };
        let virtual_size = reader.read_u32()?;
        let virtual_address = reader.read_u32()?;
        let raw_size = reader.read_u32()?;
        let data_ptr = reader.read_u32()?;
        let reloc_ptr = reader.read_u32()?;
        require_canonical(u64::from(reader.read_u32()?), 0, "COFF line numbers")?;
        let reloc_count = reader.read_u16()?;
        require_canonical(u64::from(reader.read_u16()?), 0, "COFF line numbers")?;
        let sec_chars = reader.read_u32()?;
        section_headers.push(SectionHeader {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_ptr: data_ptr,
            reloc_ptr,
            reloc_count,
            characteristics: sec_chars,
        });
    }

    let mut module = ObjectModule::new(BinaryFormat::Pe, target);
    module.set_kind(ObjectKind::Relocatable);
    let mut section_ids = Vec::with_capacity(section_headers.len());
    for header in &section_headers {
        let kind = classify_section(header);
        let flags = flags_for_section(&header.name, header.characteristics);
        let align_bits = (header.characteristics & SCN_ALIGN_MASK) >> 20;
        let align = if align_bits == 0 {
            1_u64
        } else {
            1_u64.checked_shl(align_bits - 1).unwrap_or(1)
        };
        let (data, size) = if kind == SectionKind::Bss {
            (
                Vec::new(),
                u64::from(header.raw_size.max(header.virtual_size)),
            )
        } else if header.raw_size == 0 {
            (Vec::new(), 0)
        } else {
            let start = usize::try_from(header.raw_ptr)
                .ok()
                .ok_or(Error::ValueOutOfRange("COFF raw pointer"))?;
            let len = usize::try_from(header.raw_size)
                .ok()
                .ok_or(Error::ValueOutOfRange("COFF raw size"))?;
            let slice = bytes_at(bytes, start, len)?;
            (slice.to_vec(), u64::from(header.raw_size))
        };
        let sname = module.intern(&header.name)?;
        let sid = module.add_section(Section {
            name: sname,
            kind,
            address: u64::from(header.virtual_address),
            align,
            flags,
            data,
            size,
        })?;
        section_ids.push(sid);
    }

    let dummy_headers = Headers {
        machine,
        sections: section_count,
        symbol_ptr,
        symbol_count,
        optional_size: 0,
        size_of_code: 0,
        size_of_initialized_data: 0,
        size_of_uninitialized_data: 0,
        entry: 0,
        base_of_code: 0,
        base_of_data: None,
        size_of_image: 0,
        header_size: 0,
        is_pe32_plus,
        directories: [Directory { rva: 0, size: 0 }; 16],
    };
    let symbol_ids = parse_symbols(
        &mut module,
        bytes,
        &section_headers,
        &section_ids,
        &dummy_headers,
    )?;

    // Parse 10-byte COFF relocation entries per section.
    for (header, &sid) in section_headers.iter().zip(&section_ids) {
        if header.reloc_count == 0 {
            continue;
        }
        let start = usize::try_from(header.reloc_ptr)
            .ok()
            .ok_or(Error::ValueOutOfRange("COFF reloc pointer"))?;
        let total_bytes = usize::from(header.reloc_count)
            .checked_mul(usize::try_from(RELOCATION_ENTRY_SIZE).unwrap_or(10))
            .ok_or(Error::ValueOutOfRange("COFF reloc size"))?;
        let slice = bytes_at(bytes, start, total_bytes)?;
        let mut rr = ByteReader::new(slice, Endianness::Little);
        for _ in 0..header.reloc_count {
            let offset = rr.read_u32()?;
            let sym_idx = usize::try_from(rr.read_u32()?)
                .ok()
                .ok_or(Error::ValueOutOfRange("COFF relocation symbol"))?;
            let rtype = rr.read_u16()?;
            let symbol = symbol_ids.get(sym_idx).copied().ok_or(Error::Malformed(
                "COFF relocation references missing symbol",
            ))?;
            let kind = coff_reloc_kind(machine, rtype)?;
            let width =
                coff_reloc_width(machine, rtype).ok_or(Error::Unsupported("COFF relocation"))?;
            let reloc = Relocation {
                section: sid,
                offset: u64::from(offset),
                symbol,
                kind,
                addend: 0,
            };
            let rid = if matches!(kind, RelocKind::Other(_)) {
                let pcrel = coff_reloc_pc_relative(machine, rtype).unwrap_or(false);
                module.add_format_relocation(reloc, width, pcrel)?
            } else {
                module.add_relocation_with_width(reloc, width)?
            };
            module.set_relocation_explicit_addend(rid, false)?;
        }
    }

    Ok(module)
}

fn parse_tls(
    module: &mut ObjectModule,
    bytes: &[u8],
    sections: &[SectionHeader],
    dirs: &[Directory; 16],
    is_pe32_plus: bool,
) -> Result<()> {
    let dir = dir_at(dirs, DIRECTORY_TLS)?;
    if dir.rva == 0 {
        return Ok(());
    }
    let expected_dir_sz = if is_pe32_plus {
        TLS_DIRECTORY_SIZE_PE32PLUS
    } else {
        TLS_DIRECTORY_SIZE_PE32
    };
    require_canonical(
        u64::from(dir.size),
        u64::from(expected_dir_sz),
        "unsupported PE TLS directory size",
    )?;
    let _tlsdir = sections
        .iter()
        .find(|s| s.name == ".tlsdir" && s.virtual_address == dir.rva)
        .ok_or(Error::Unsupported(
            "unsupported PE TLS directory projection",
        ))?;
    let off = mapped_rva_range(
        bytes,
        sections,
        dir.rva,
        usize::try_from(expected_dir_sz).unwrap_or(40),
        "TLS directory",
    )?;
    let mut r = reader_at(bytes, off)?;
    let (start_va, end_va) = if is_pe32_plus {
        let s = r.read_u64()?;
        let e = r.read_u64()?;
        let _idx = r.read_u64()?;
        let _cb = r.read_u64()?;
        (s, e)
    } else {
        let s = u64::from(r.read_u32()?);
        let e = u64::from(r.read_u32()?);
        let _idx = r.read_u32()?;
        let _cb = r.read_u32()?;
        (s, e)
    };
    let zero_fill = u64::from(r.read_u32()?);
    let chars = r.read_u32()?;
    let image_base = if is_pe32_plus {
        IMAGE_BASE64
    } else {
        u64::from(IMAGE_BASE32)
    };
    let address = start_va
        .checked_sub(image_base)
        .ok_or(Error::Malformed("PE TLS start below image base"))?;
    let file_size = end_va
        .checked_sub(start_va)
        .ok_or(Error::Malformed("PE TLS end before start"))?;
    let memory_size = file_size
        .checked_add(zero_fill)
        .ok_or(Error::ValueOutOfRange("PE TLS memory size"))?;
    let align_bits = (chars & SCN_ALIGN_MASK) >> 20;
    let align = if align_bits == 0 {
        u64::from(SECTION_ALIGNMENT)
    } else {
        1_u64.checked_shl(align_bits - 1).unwrap_or(1)
    };
    module.set_tls_template(TlsTemplate {
        address,
        file_size,
        memory_size,
        align,
    });
    Ok(())
}

fn validate_canonical_file_layout(
    bytes: &[u8],
    headers: &Headers,
    sections: &[SectionHeader],
) -> Result<()> {
    let section_bytes = usize::from(headers.sections)
        .checked_mul(
            usize::try_from(SECTION_HEADER_SIZE)
                .ok()
                .ok_or(Error::ValueOutOfRange("PE header size"))?,
        )
        .ok_or(Error::ValueOutOfRange("PE header size"))?;
    let header_end = DOS_HEADER_SIZE
        .checked_add(4 + 20)
        .and_then(|value| value.checked_add(usize::from(headers.optional_size)))
        .and_then(|value| value.checked_add(section_bytes))
        .ok_or(Error::ValueOutOfRange("PE header size"))?;
    let mut cursor = usize::try_from(headers.header_size)
        .ok()
        .ok_or(Error::ValueOutOfRange("PE header size"))?;
    let header_padding = cursor.saturating_sub(header_end);
    if bytes_at(bytes, header_end, header_padding)?
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(Error::Unsupported("nonzero PE header padding"));
    }

    for section in sections {
        if section.raw_size == 0 {
            continue;
        }
        if !section.raw_size.is_multiple_of(FILE_ALIGNMENT) {
            return Err(Error::Unsupported("noncanonical PE section raw size"));
        }
        let raw_ptr = usize::try_from(section.raw_ptr)
            .ok()
            .ok_or(Error::ValueOutOfRange("section raw pointer"))?;
        if raw_ptr != cursor {
            return Err(Error::Unsupported("noncanonical PE section file placement"));
        }
        let raw_size = usize::try_from(section.raw_size)
            .ok()
            .ok_or(Error::ValueOutOfRange("section raw size"))?;
        let _ = bytes_at(bytes, raw_ptr, raw_size)?;
        cursor = cursor
            .checked_add(raw_size)
            .ok_or(Error::ValueOutOfRange("PE file size"))?;
    }

    if headers.symbol_count != 0 {
        let symbol_ptr = usize::try_from(headers.symbol_ptr)
            .ok()
            .ok_or(Error::ValueOutOfRange("COFF symbol table"))?;
        if symbol_ptr != cursor {
            return Err(Error::Unsupported(
                "noncanonical COFF symbol-table placement",
            ));
        }
        let entries_len = usize::try_from(headers.symbol_count)
            .ok()
            .and_then(|count| count.checked_mul(18))
            .ok_or(Error::ValueOutOfRange("COFF symbol table"))?;
        let strings = symbol_ptr
            .checked_add(entries_len)
            .ok_or(Error::ValueOutOfRange("COFF string table"))?;
        let string_size = usize::try_from(read_u32_at(bytes, strings)?)
            .ok()
            .ok_or(Error::ValueOutOfRange("COFF string table"))?;
        if string_size < 4 {
            return Err(Error::Malformed("COFF string table size"));
        }
        cursor = strings
            .checked_add(string_size)
            .ok_or(Error::ValueOutOfRange("COFF string table"))?;
        let _ = bytes_at(bytes, strings, string_size)?;
    }

    if cursor != bytes.len() {
        return Err(Error::Unsupported("unmodeled PE file bytes"));
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "PE optional-header validation keeps all mutually dependent canonical policy fields together"
)]
fn read_headers(reader: &mut ByteReader<'_>) -> Result<Headers> {
    let machine = reader.read_u16()?;
    let sections = reader.read_u16()?;
    require_canonical(
        u64::from(reader.read_u32()?),
        0,
        "noncanonical PE timestamp",
    )?;
    let symbol_ptr = reader.read_u32()?;
    let symbol_count = reader.read_u32()?;
    if (symbol_ptr == 0) != (symbol_count == 0) {
        return Err(Error::Malformed("incomplete COFF symbol table"));
    }
    let optional_size = reader.read_u16()?;
    let characteristics = reader.read_u16()?;
    let magic = reader.read_u16()?;
    let is_pe32_plus = match magic {
        OPTIONAL_MAGIC_PE32 => false,
        OPTIONAL_MAGIC_PE32PLUS => true,
        _ => return Err(Error::Unsupported("PE optional header magic")),
    };
    let expected_optional_size = if is_pe32_plus {
        OPTIONAL_HEADER_SIZE_PE32PLUS
    } else {
        OPTIONAL_HEADER_SIZE_PE32
    };
    require_canonical(
        u64::from(optional_size),
        u64::from(expected_optional_size),
        "noncanonical PE optional-header size",
    )?;
    require_canonical(
        u64::from(characteristics),
        u64::from(if is_pe32_plus {
            IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE
        } else {
            IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE
        }),
        "unsupported PE COFF characteristics",
    )?;

    require_canonical(
        u64::from(reader.read_u8()?),
        0,
        "noncanonical PE linker version",
    )?;
    require_canonical(
        u64::from(reader.read_u8()?),
        0,
        "noncanonical PE linker version",
    )?;
    let size_of_code = reader.read_u32()?;
    let size_of_initialized_data = reader.read_u32()?;
    let size_of_uninitialized_data = reader.read_u32()?;
    let entry = reader.read_u32()?;
    let base_of_code = reader.read_u32()?;
    let base_of_data;
    if is_pe32_plus {
        base_of_data = None;
        require_canonical(
            reader.read_u64()?,
            IMAGE_BASE64,
            "unsupported PE image base",
        )?;
    } else {
        base_of_data = Some(reader.read_u32()?);
        require_canonical(
            u64::from(reader.read_u32()?),
            u64::from(IMAGE_BASE32),
            "unsupported PE image base",
        )?;
    }
    require_canonical(
        u64::from(reader.read_u32()?),
        u64::from(SECTION_ALIGNMENT),
        "unsupported PE section alignment",
    )?;
    require_canonical(
        u64::from(reader.read_u32()?),
        u64::from(FILE_ALIGNMENT),
        "unsupported PE file alignment",
    )?;
    for (expected, message) in [
        (6, "unsupported PE operating-system version"),
        (0, "unsupported PE operating-system version"),
        (0, "unsupported PE image version"),
        (0, "unsupported PE image version"),
        (6, "unsupported PE subsystem version"),
        (0, "unsupported PE subsystem version"),
    ] {
        require_canonical(u64::from(reader.read_u16()?), expected, message)?;
    }
    require_canonical(
        u64::from(reader.read_u32()?),
        0,
        "unsupported PE Win32 version",
    )?;
    let size_of_image = reader.read_u32()?;
    let header_size = reader.read_u32()?;
    require_canonical(u64::from(reader.read_u32()?), 0, "unsupported PE checksum")?;
    require_canonical(
        u64::from(reader.read_u16()?),
        u64::from(SUBSYSTEM_WINDOWS_CUI),
        "unsupported PE subsystem",
    )?;
    require_canonical(
        u64::from(reader.read_u16()?),
        0,
        "unsupported PE DLL characteristics",
    )?;
    if is_pe32_plus {
        for expected in [0x0010_0000, 0x0000_1000, 0x0010_0000, 0x0000_1000] {
            require_canonical(
                reader.read_u64()?,
                expected,
                "unsupported PE stack/heap policy",
            )?;
        }
    } else {
        for expected in [0x0010_0000, 0x0000_1000, 0x0010_0000, 0x0000_1000] {
            require_canonical(
                u64::from(reader.read_u32()?),
                expected,
                "unsupported PE stack/heap policy",
            )?;
        }
    }
    require_canonical(
        u64::from(reader.read_u32()?),
        0,
        "unsupported PE loader flags",
    )?;
    let directory_count = reader.read_u32()?;
    require_canonical(
        u64::from(directory_count),
        u64::from(NUMBER_OF_DIRECTORIES),
        "unsupported PE data-directory count",
    )?;
    let mut directories = [Directory { rva: 0, size: 0 }; 16];
    for slot in &mut directories {
        *slot = Directory {
            rva: reader.read_u32()?,
            size: reader.read_u32()?,
        };
    }
    for (index, directory) in directories.iter().enumerate() {
        if (directory.rva == 0) != (directory.size == 0) {
            return Err(Error::Malformed("incomplete PE data directory"));
        }
        if !matches!(
            index,
            DIRECTORY_EXPORT
                | DIRECTORY_IMPORT
                | DIRECTORY_BASERELOC
                | DIRECTORY_DEBUG
                | DIRECTORY_TLS
        ) && directory.rva != 0
        {
            return Err(Error::Unsupported("unsupported PE data directory"));
        }
    }
    Ok(Headers {
        machine,
        sections,
        symbol_ptr,
        symbol_count,
        optional_size,
        size_of_code,
        size_of_initialized_data,
        size_of_uninitialized_data,
        entry,
        base_of_code,
        base_of_data,
        size_of_image,
        header_size,
        is_pe32_plus,
        directories,
    })
}

fn require_canonical(actual: u64, expected: u64, message: &'static str) -> Result<()> {
    if actual != expected {
        return Err(Error::Unsupported(message));
    }
    Ok(())
}

fn target_for(machine: u16, is_pe32_plus: bool) -> Result<TargetSpec> {
    let (arch, ptr_width) = match machine {
        IMAGE_FILE_MACHINE_I386 => (Architecture::X86, PtrWidth::W32),
        IMAGE_FILE_MACHINE_ARMNT => (Architecture::Arm, PtrWidth::W32),
        IMAGE_FILE_MACHINE_AMD64 => (Architecture::X86_64, PtrWidth::W64),
        IMAGE_FILE_MACHINE_ARM64 => (Architecture::Aarch64, PtrWidth::W64),
        _ => return Err(Error::Unsupported("PE machine")),
    };
    if (ptr_width == PtrWidth::W64) != is_pe32_plus {
        return Err(Error::Malformed(
            "machine and optional-header class disagree",
        ));
    }
    Ok(TargetSpec {
        arch,
        endian: Endianness::Little,
        ptr_width,
    })
}

fn read_section_headers(reader: &mut ByteReader<'_>, count: u16) -> Result<Vec<SectionHeader>> {
    let mut sections = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let raw_name = reader.read_bytes(8)?;
        let name_len = raw_name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(raw_name.len());
        if raw_name
            .get(name_len.saturating_add(1)..)
            .is_some_and(|padding| padding.iter().any(|byte| *byte != 0))
        {
            return Err(Error::Unsupported(
                "nonzero bytes after PE section-name terminator",
            ));
        }
        let name = core::str::from_utf8(
            raw_name
                .get(0..name_len)
                .ok_or(Error::Malformed("section name"))?,
        )
        .ok()
        .ok_or(Error::Malformed("section name is not UTF-8"))?
        .to_owned();
        let virtual_size = reader.read_u32()?;
        let virtual_address = reader.read_u32()?;
        let raw_size = reader.read_u32()?;
        let raw_ptr = reader.read_u32()?;
        if raw_size == 0 && raw_ptr != 0 {
            return Err(Error::Unsupported(
                "empty PE section has a raw-data pointer",
            ));
        }
        let reloc_ptr = reader.read_u32()?;
        require_canonical(
            u64::from(reader.read_u32()?),
            0,
            "unsupported COFF line-number table",
        )?;
        let reloc_count = reader.read_u16()?;
        require_canonical(
            u64::from(reader.read_u16()?),
            0,
            "unsupported COFF line-number table",
        )?;
        let characteristics = reader.read_u32()?;
        sections.push(SectionHeader {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_ptr,
            reloc_ptr,
            reloc_count,
            characteristics,
        });
    }
    Ok(sections)
}

fn add_sections(
    module: &mut ObjectModule,
    bytes: &[u8],
    headers: &[SectionHeader],
) -> Result<Vec<SectionId>> {
    validate_section_materialization(bytes, headers)?;
    let mut ids = Vec::new();
    ids.try_reserve_exact(headers.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("PE projected sections"))?;
    for header in headers {
        let file_bytes = projected_file_bytes(header);
        let data_len = usize::try_from(file_bytes)
            .ok()
            .ok_or(Error::ValueOutOfRange("section raw size"))?;
        let data = if data_len == 0 {
            Vec::new()
        } else {
            let start = usize::try_from(header.raw_ptr)
                .ok()
                .ok_or(Error::ValueOutOfRange("section raw pointer"))?;
            let source = bytes_at(bytes, start, data_len)?;
            let mut data = Vec::new();
            data.try_reserve_exact(source.len())
                .ok()
                .ok_or(Error::ValueOutOfRange("PE projected section data"))?;
            data.extend_from_slice(source);
            data
        };
        let name = module.intern(&header.name)?;
        let kind = classify_section(header);
        let flags = flags_for_section(&header.name, header.characteristics);
        let size = u64::from(
            header
                .virtual_size
                .max(u32::try_from(data.len()).unwrap_or(0)),
        );
        let section = Section {
            name,
            kind,
            address: u64::from(header.virtual_address),
            align: u64::from(SECTION_ALIGNMENT),
            flags,
            data,
            size,
        };
        let id = module.add_section(section)?;
        ids.push(id);
    }
    Ok(ids)
}

#[expect(
    clippy::too_many_lines,
    reason = "PE aggregate fields and section layout must be validated as one policy"
)]
fn validate_image_layout(headers: &Headers, sections: &[SectionHeader]) -> Result<()> {
    for (name, directory_index) in [
        (".edata", DIRECTORY_EXPORT),
        (".idata", DIRECTORY_IMPORT),
        (".reloc", DIRECTORY_BASERELOC),
        (".cvdbg", DIRECTORY_DEBUG),
        (".tlsdir", DIRECTORY_TLS),
    ] {
        let section_count = sections
            .iter()
            .filter(|section| section.name == name)
            .count();
        let directory_present = headers
            .directories
            .get(directory_index)
            .is_some_and(|directory| directory.rva != 0);
        if section_count != usize::from(directory_present) {
            return Err(Error::Unsupported(
                "reserved PE projection section does not match its directory",
            ));
        }
    }
    let section_bytes = u32::from(headers.sections)
        .checked_mul(SECTION_HEADER_SIZE)
        .ok_or(Error::ValueOutOfRange("PE header size"))?;
    let header_end = u32::try_from(DOS_HEADER_SIZE)
        .ok()
        .ok_or(Error::ValueOutOfRange("PE header size"))?
        .checked_add(4 + 20)
        .and_then(|value| value.checked_add(u32::from(headers.optional_size)))
        .and_then(|value| value.checked_add(section_bytes))
        .ok_or(Error::ValueOutOfRange("PE header size"))?;
    let expected_headers = align_up(header_end, FILE_ALIGNMENT, "PE header size")?;
    require_canonical(
        u64::from(headers.header_size),
        u64::from(expected_headers),
        "noncanonical PE SizeOfHeaders",
    )?;

    let mut size_of_code = 0_u32;
    let mut size_of_initialized_data = 0_u32;
    let mut size_of_uninitialized_data = 0_u32;
    let mut base_of_code = 0_u32;
    let mut base_of_data = 0_u32;
    let minimum_rva = align_up(expected_headers, SECTION_ALIGNMENT, "PE header RVA")?;
    let mut image_size = minimum_rva;
    let mut virtual_ranges = Vec::new();
    virtual_ranges
        .try_reserve_exact(sections.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("PE section ranges"))?;

    for section in sections {
        validate_section_characteristics(section)?;
        if section.reloc_count != 0 || section.reloc_ptr != 0 {
            return Err(Error::Unsupported(
                "PE executable contains unresolved COFF relocations",
            ));
        }
        let kind = classify_section(section);
        match kind {
            SectionKind::Text => {
                size_of_code = size_of_code
                    .checked_add(section.raw_size)
                    .ok_or(Error::ValueOutOfRange("PE SizeOfCode"))?;
                if base_of_code == 0 {
                    base_of_code = section.virtual_address;
                }
            }
            SectionKind::Bss => {
                size_of_uninitialized_data = size_of_uninitialized_data
                    .checked_add(section.virtual_size)
                    .ok_or(Error::ValueOutOfRange("PE SizeOfUninitializedData"))?;
            }
            _ => {
                size_of_initialized_data =
                    size_of_initialized_data
                        .checked_add(section.raw_size)
                        .ok_or(Error::ValueOutOfRange("PE SizeOfInitializedData"))?;
                if base_of_data == 0 {
                    base_of_data = section.virtual_address;
                }
            }
        }

        if section.virtual_size == 0 {
            continue;
        }
        if section.virtual_address < minimum_rva
            || !section.virtual_address.is_multiple_of(SECTION_ALIGNMENT)
        {
            return Err(Error::Unsupported("noncanonical PE section RVA"));
        }
        let end = section
            .virtual_address
            .checked_add(section.virtual_size)
            .ok_or(Error::ValueOutOfRange("PE section RVA"))?;
        let aligned_end = align_up(end, SECTION_ALIGNMENT, "PE section RVA")?;
        virtual_ranges.push((section.virtual_address, aligned_end));
        image_size = image_size.max(aligned_end);
    }
    virtual_ranges.sort_unstable_by_key(|range| range.0);
    if virtual_ranges
        .windows(2)
        .any(|pair| matches!(pair, [previous, next] if next.0 < previous.1))
    {
        return Err(Error::Unsupported("overlapping PE section RVA ranges"));
    }

    for (actual, expected, message) in [
        (
            headers.size_of_code,
            size_of_code,
            "noncanonical PE SizeOfCode",
        ),
        (
            headers.size_of_initialized_data,
            size_of_initialized_data,
            "noncanonical PE SizeOfInitializedData",
        ),
        (
            headers.size_of_uninitialized_data,
            size_of_uninitialized_data,
            "noncanonical PE SizeOfUninitializedData",
        ),
        (
            headers.base_of_code,
            base_of_code,
            "noncanonical PE BaseOfCode",
        ),
        (
            headers.size_of_image,
            image_size,
            "noncanonical PE SizeOfImage",
        ),
    ] {
        require_canonical(u64::from(actual), u64::from(expected), message)?;
    }
    if let Some(actual) = headers.base_of_data {
        require_canonical(
            u64::from(actual),
            u64::from(base_of_data),
            "noncanonical PE BaseOfData",
        )?;
    }
    Ok(())
}

fn align_up(value: u32, align: u32, what: &'static str) -> Result<u32> {
    let mask = align.checked_sub(1).ok_or(Error::ValueOutOfRange(what))?;
    value
        .checked_add(mask)
        .map(|value| value & !mask)
        .ok_or(Error::ValueOutOfRange(what))
}

fn validate_section_characteristics(header: &SectionHeader) -> Result<()> {
    let flags = flags_for(header.characteristics);
    let mut expected = if classify_section(header) == SectionKind::Bss {
        SCN_CNT_UNINITIALIZED_DATA
    } else if flags.execute {
        SCN_CNT_CODE
    } else {
        SCN_CNT_INITIALIZED_DATA
    };
    if flags.read {
        expected |= SCN_MEM_READ;
    }
    if flags.write {
        expected |= SCN_MEM_WRITE;
    }
    if flags.execute {
        expected |= SCN_MEM_EXECUTE;
    }
    require_canonical(
        u64::from(header.characteristics),
        u64::from(expected),
        "unsupported PE section characteristics",
    )
}

fn validate_entry_point(entry: u32, sections: &[SectionHeader]) -> Result<()> {
    if entry == 0 {
        return Ok(());
    }
    if sections.iter().any(|section| {
        section.characteristics & SCN_MEM_EXECUTE != 0
            && entry
                .checked_sub(section.virtual_address)
                .is_some_and(|offset| {
                    offset < section.virtual_size.max(projected_file_bytes(section))
                })
    }) {
        Ok(())
    } else {
        Err(Error::Malformed(
            "PE entry point is outside executable sections",
        ))
    }
}

fn projected_file_bytes(header: &SectionHeader) -> u32 {
    if header.virtual_size == 0 {
        header.raw_size
    } else {
        header.raw_size.min(header.virtual_size)
    }
}

fn validate_section_materialization(bytes: &[u8], headers: &[SectionHeader]) -> Result<()> {
    validate_section_materialization_with_limit(bytes, headers, MAX_PROJECTED_SECTION_BYTES)
}

fn validate_section_materialization_with_limit(
    bytes: &[u8],
    headers: &[SectionHeader],
    limit: u64,
) -> Result<()> {
    let mut ranges = Vec::new();
    let mut total = 0_u64;
    for header in headers {
        if header.characteristics & SCN_CNT_UNINITIALIZED_DATA != 0 && header.raw_size != 0 {
            return Err(Error::Unsupported("initialized bytes in PE BSS section"));
        }
        if header.characteristics & SCN_CNT_UNINITIALIZED_DATA == 0
            && header.virtual_size > header.raw_size
        {
            return Err(Error::Unsupported(
                "initialized PE section has an unmaterialized virtual tail",
            ));
        }
        if header.raw_size == 0 {
            continue;
        }
        let start = usize::try_from(header.raw_ptr)
            .ok()
            .ok_or(Error::ValueOutOfRange("section raw pointer"))?;
        let raw_size = usize::try_from(header.raw_size)
            .ok()
            .ok_or(Error::ValueOutOfRange("section raw size"))?;
        let end = start
            .checked_add(raw_size)
            .ok_or(Error::ValueOutOfRange("section raw range"))?;
        let raw = bytes_at(bytes, start, raw_size)?;
        if header.virtual_size != 0 && header.raw_size > header.virtual_size {
            let padding_start = usize::try_from(header.virtual_size)
                .ok()
                .ok_or(Error::ValueOutOfRange("section virtual size"))?;
            if raw
                .get(padding_start..)
                .ok_or(Error::Malformed("section raw padding"))?
                .iter()
                .any(|byte| *byte != 0)
            {
                return Err(Error::Unsupported("nonzero PE section raw padding"));
            }
        }
        if ranges
            .iter()
            .any(|(previous_start, previous_end)| start < *previous_end && *previous_start < end)
        {
            return Err(Error::Unsupported("overlapping PE section file ranges"));
        }
        ranges.push((start, end));
        total = total
            .checked_add(u64::from(projected_file_bytes(header)))
            .ok_or(Error::ValueOutOfRange("PE projected section data"))?;
        if total > limit {
            return Err(Error::ValueOutOfRange("PE projected section data"));
        }
    }
    Ok(())
}

fn classify_section(header: &SectionHeader) -> SectionKind {
    if header.characteristics & SCN_CNT_UNINITIALIZED_DATA != 0 {
        SectionKind::Bss
    } else if header.characteristics & SCN_CNT_CODE != 0
        || header.characteristics & SCN_MEM_EXECUTE != 0
    {
        SectionKind::Text
    } else if header.name.starts_with(".rdata") || header.name.starts_with(".edata") {
        SectionKind::ReadOnlyData
    } else if header.name.starts_with(".debug") || header.name == ".cvdbg" {
        SectionKind::Debug
    } else if header.name.starts_with(".data")
        || header.name.starts_with(".idata")
        || is_tls_section_name(&header.name)
    {
        SectionKind::Data
    } else {
        SectionKind::Other
    }
}

const fn flags_for(chars: u32) -> SectionFlags {
    SectionFlags {
        read: chars & SCN_MEM_READ != 0,
        write: chars & SCN_MEM_WRITE != 0,
        execute: chars & SCN_MEM_EXECUTE != 0,
        tls: false,
    }
}

fn flags_for_section(name: &str, chars: u32) -> SectionFlags {
    let mut flags = flags_for(chars);
    flags.tls = is_tls_section_name(name);
    flags
}

#[expect(
    clippy::too_many_lines,
    reason = "descriptor validation and the aggregate import budgets share one projection loop"
)]
fn parse_imports(
    module: &mut ObjectModule,
    bytes: &[u8],
    sections: &[SectionHeader],
    dirs: &[Directory; 16],
    is_pe32_plus: bool,
    projection_limit: usize,
) -> Result<()> {
    let dir = dir_at(dirs, DIRECTORY_IMPORT)?;
    if dir.rva == 0 {
        return Ok(());
    }
    let section = sections
        .iter()
        .find(|section| section.name == ".idata" && section.virtual_address == dir.rva)
        .ok_or(Error::Unsupported("unsupported PE import projection"))?;
    require_canonical(
        u64::from(dir.size),
        u64::from(section.virtual_size),
        "unsupported PE import range",
    )?;
    let directory_len = usize::try_from(dir.size)
        .ok()
        .ok_or(Error::ValueOutOfRange("import directory"))?;
    let mut offset = mapped_rva_range(bytes, sections, dir.rva, directory_len, "import directory")?;
    let end = offset
        .checked_add(directory_len)
        .ok_or(Error::ValueOutOfRange("import dir"))?;
    let mut descriptor_count = 0_usize;
    let mut import_count = 0_usize;
    let mut import_name_bytes = 0_usize;
    loop {
        if offset
            .checked_add(20)
            .ok_or(Error::ValueOutOfRange("import descriptor"))?
            > end
        {
            return Err(Error::Malformed("unterminated import descriptor table"));
        }
        let mut r = reader_at(bytes, offset)?;
        let original_first_thunk = r.read_u32()?;
        let timestamp = r.read_u32()?;
        let forwarder_chain = r.read_u32()?;
        let name_rva = r.read_u32()?;
        let first_thunk = r.read_u32()?;
        if original_first_thunk == 0
            && timestamp == 0
            && forwarder_chain == 0
            && name_rva == 0
            && first_thunk == 0
        {
            return Ok(());
        }
        descriptor_count = descriptor_count
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("PE import descriptor count"))?;
        if descriptor_count > projection_limit {
            return Err(Error::ValueOutOfRange("PE import descriptor count"));
        }
        require_canonical(u64::from(timestamp), 0, "unsupported PE import timestamp")?;
        require_canonical(
            u64::from(forwarder_chain),
            0,
            "unsupported PE import forwarder chain",
        )?;
        let library = c_string_in_mapped_section(bytes, sections, name_rva, "import library")?;
        if library.is_empty() {
            return Err(Error::Malformed("empty PE import library"));
        }
        let thunk_rva = if original_first_thunk == 0 {
            first_thunk
        } else {
            if first_thunk == 0 {
                return Err(Error::Malformed("PE import descriptor has no IAT"));
            }
            original_first_thunk
        };
        let remaining = projection_limit
            .checked_sub(import_count)
            .ok_or(Error::ValueOutOfRange("PE import count"))?;
        if original_first_thunk != 0 {
            validate_import_thunk_mirror(
                bytes,
                sections,
                original_first_thunk,
                first_thunk,
                is_pe32_plus,
                remaining,
            )?;
        }
        let parsed = parse_import_thunks_with_budget(
            module,
            bytes,
            sections,
            thunk_rva,
            &library,
            is_pe32_plus,
            remaining,
            &mut import_name_bytes,
            MAX_PROJECTED_IMPORT_NAME_BYTES,
        )?;
        if parsed == 0 {
            return Err(Error::Unsupported("empty PE import descriptor"));
        }
        import_count = import_count
            .checked_add(parsed)
            .ok_or(Error::ValueOutOfRange("PE import count"))?;
        offset = offset
            .checked_add(20)
            .ok_or(Error::ValueOutOfRange("import descriptor"))?;
    }
}

#[cfg(test)]
fn parse_import_thunks(
    module: &mut ObjectModule,
    bytes: &[u8],
    sections: &[SectionHeader],
    thunk_rva: u32,
    library: &str,
    is_pe32_plus: bool,
    remaining_imports: usize,
) -> Result<usize> {
    let mut import_name_bytes = 0;
    parse_import_thunks_with_budget(
        module,
        bytes,
        sections,
        thunk_rva,
        library,
        is_pe32_plus,
        remaining_imports,
        &mut import_name_bytes,
        MAX_PROJECTED_IMPORT_NAME_BYTES,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the bounded import projection keeps its shared file view and aggregate budget explicit"
)]
fn parse_import_thunks_with_budget(
    module: &mut ObjectModule,
    bytes: &[u8],
    sections: &[SectionHeader],
    thunk_rva: u32,
    library: &str,
    is_pe32_plus: bool,
    remaining_imports: usize,
    import_name_bytes: &mut usize,
    import_name_byte_limit: usize,
) -> Result<usize> {
    let (start, entry_count, thunk_size) =
        bounded_import_thunk_table(bytes, sections, thunk_rva, is_pe32_plus, remaining_imports)?;
    let library_symbol = module.intern(library)?;
    let empty_name_symbol = module.intern("")?;
    for index in 0..entry_count {
        let offset = start
            .checked_add(
                index
                    .checked_mul(thunk_size)
                    .ok_or(Error::ValueOutOfRange("import thunk"))?,
            )
            .ok_or(Error::ValueOutOfRange("import thunk"))?;
        let value = if is_pe32_plus {
            read_u64_at(bytes, offset)?
        } else {
            u64::from(read_u32_at(bytes, offset)?)
        };
        let ordinal_flag = if is_pe32_plus {
            0x8000_0000_0000_0000_u64
        } else {
            0x8000_0000_u64
        };
        let (name_symbol, ordinal, hint) = if value & ordinal_flag != 0 {
            if value & !(ordinal_flag | 0xffff) != 0 {
                return Err(Error::Unsupported("reserved PE ordinal thunk bits"));
            }
            let ordinal = (value & 0xffff) as u16;
            (empty_name_symbol, Some(ordinal), 0)
        } else {
            let name_rva = u32::try_from(value)
                .ok()
                .ok_or(Error::ValueOutOfRange("hint/name RVA"))?;
            let (name_offset, available) =
                mapped_rva_tail(bytes, sections, name_rva, "import hint/name")?;
            if available < 3 {
                return Err(Error::Malformed("truncated import hint/name"));
            }
            let mut name_reader = reader_at(bytes, name_offset)?;
            let hint = name_reader.read_u16()?;
            let name = c_string_in_mapped_section(
                bytes,
                sections,
                name_rva
                    .checked_add(2)
                    .ok_or(Error::ValueOutOfRange("import name"))?,
                "import name",
            )?;
            if name.is_empty() {
                return Err(Error::Malformed("empty PE named import"));
            }
            *import_name_bytes = import_name_bytes
                .checked_add(name.len())
                .ok_or(Error::ValueOutOfRange("PE import name bytes"))?;
            if *import_name_bytes > import_name_byte_limit {
                return Err(Error::ValueOutOfRange("PE import name bytes"));
            }
            (module.intern(&name)?, None, hint)
        };
        module.add_import(Import {
            library: library_symbol,
            name: name_symbol,
            ordinal,
            hint: Some(hint),
        });
    }
    Ok(entry_count)
}

fn bounded_import_thunk_table(
    bytes: &[u8],
    sections: &[SectionHeader],
    thunk_rva: u32,
    is_pe32_plus: bool,
    remaining_imports: usize,
) -> Result<(usize, usize, usize)> {
    let (start, available) = mapped_rva_tail(bytes, sections, thunk_rva, "import thunk table")?;
    let thunk_size = if is_pe32_plus { 8usize } else { 4usize };
    let slots = available / thunk_size;
    let scan_slots = slots.min(
        remaining_imports
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("PE import count"))?,
    );
    for index in 0..scan_slots {
        let offset = start
            .checked_add(
                index
                    .checked_mul(thunk_size)
                    .ok_or(Error::ValueOutOfRange("import thunk"))?,
            )
            .ok_or(Error::ValueOutOfRange("import thunk"))?;
        let value = if is_pe32_plus {
            read_u64_at(bytes, offset)?
        } else {
            u64::from(read_u32_at(bytes, offset)?)
        };
        if value == 0 {
            return Ok((start, index, thunk_size));
        }
    }
    Err(if slots > remaining_imports {
        Error::ValueOutOfRange("PE import count")
    } else {
        Error::Malformed("unterminated PE import thunk table")
    })
}

fn validate_import_thunk_mirror(
    bytes: &[u8],
    sections: &[SectionHeader],
    lookup_rva: u32,
    iat_rva: u32,
    is_pe32_plus: bool,
    remaining_imports: usize,
) -> Result<()> {
    if lookup_rva == iat_rva {
        return Err(Error::Unsupported("PE ILT and IAT overlap"));
    }
    let (lookup, lookup_count, thunk_size) =
        bounded_import_thunk_table(bytes, sections, lookup_rva, is_pe32_plus, remaining_imports)?;
    let (iat, iat_count, _) =
        bounded_import_thunk_table(bytes, sections, iat_rva, is_pe32_plus, remaining_imports)?;
    if lookup_count != iat_count {
        return Err(Error::Unsupported("PE ILT and IAT shapes differ"));
    }
    let table_len = lookup_count
        .checked_add(1)
        .and_then(|count| count.checked_mul(thunk_size))
        .ok_or(Error::ValueOutOfRange("PE import thunk table"))?;
    if bytes_at(bytes, lookup, table_len)? != bytes_at(bytes, iat, table_len)? {
        return Err(Error::Unsupported("PE ILT and IAT differ"));
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "export directory bounds, aliases, and projection checks share preflight state"
)]
fn parse_exports(
    module: &mut ObjectModule,
    bytes: &[u8],
    sections: &[SectionHeader],
    dirs: &[Directory; 16],
) -> Result<()> {
    let dir = dir_at(dirs, DIRECTORY_EXPORT)?;
    if dir.rva == 0 {
        return Ok(());
    }
    let section = sections
        .iter()
        .find(|section| section.name == ".edata" && section.virtual_address == dir.rva)
        .ok_or(Error::Unsupported("unsupported PE export projection"))?;
    require_canonical(
        u64::from(dir.size),
        u64::from(section.virtual_size),
        "unsupported PE export range",
    )?;
    let directory_len = usize::try_from(dir.size)
        .ok()
        .ok_or(Error::ValueOutOfRange("export directory"))?;
    if directory_len < 40 {
        return Err(Error::Malformed("export directory size"));
    }
    let offset = mapped_rva_range(bytes, sections, dir.rva, directory_len, "export directory")?;
    let mut r = reader_at(bytes, offset)?;
    require_canonical(
        u64::from(r.read_u32()?),
        0,
        "unsupported PE export characteristics",
    )?;
    require_canonical(
        u64::from(r.read_u32()?),
        0,
        "unsupported PE export timestamp",
    )?;
    require_canonical(u64::from(r.read_u16()?), 0, "unsupported PE export version")?;
    require_canonical(u64::from(r.read_u16()?), 0, "unsupported PE export version")?;
    let dll_name_rva = r.read_u32()?;
    let ordinal_base = r.read_u32()?;
    let address_count = r.read_u32()?;
    let name_count = r.read_u32()?;
    let address_table = r.read_u32()?;
    let name_table = r.read_u32()?;
    let ordinal_table = r.read_u32()?;
    let directory_end_rva = dir
        .rva
        .checked_add(dir.size)
        .ok_or(Error::ValueOutOfRange("export directory"))?;
    let dll_name = c_string_in_rva_range(
        bytes,
        sections,
        dll_name_rva,
        dir.rva,
        directory_end_rva,
        "export DLL name",
    )?;
    if dll_name != "stratum.exe" {
        return Err(Error::Unsupported("unsupported PE export DLL name"));
    }
    if address_count == 0 || name_count == 0 || name_count > address_count {
        return Err(Error::Unsupported("unsupported PE export table shape"));
    }
    if address_count > MAX_PROJECTED_EXPORTS {
        return Err(Error::ValueOutOfRange("PE export count"));
    }
    let address_bytes = table_byte_len(address_count, 4, "export address table")?;
    let name_bytes = table_byte_len(name_count, 4, "export name pointer table")?;
    let ordinal_bytes = table_byte_len(name_count, 2, "export ordinal table")?;
    let address_offset = mapped_rva_range(
        bytes,
        sections,
        address_table,
        address_bytes,
        "export address table",
    )?;
    let name_offset = mapped_rva_range(
        bytes,
        sections,
        name_table,
        name_bytes,
        "export name pointer table",
    )?;
    let ordinal_offset = mapped_rva_range(
        bytes,
        sections,
        ordinal_table,
        ordinal_bytes,
        "export ordinal table",
    )?;
    let named_len = usize::try_from(address_count)
        .ok()
        .ok_or(Error::ValueOutOfRange("PE export count"))?;
    let mut named_ordinals = Vec::new();
    named_ordinals
        .try_reserve_exact(named_len)
        .ok()
        .ok_or(Error::ValueOutOfRange("PE export count"))?;
    named_ordinals.resize(named_len, false);
    for index in 0..name_count {
        let name_slot = indexed_table_offset(name_offset, index, 4, "export name table")?;
        let name_rva = read_u32_at(bytes, name_slot)?;
        let ordinal_slot = indexed_table_offset(ordinal_offset, index, 2, "export ordinal table")?;
        let ordinal_index = read_u16_at(bytes, ordinal_slot)?;
        if u32::from(ordinal_index) >= address_count {
            return Err(Error::Malformed("export ordinal out of range"));
        }
        let ordinal_index_usize = usize::from(ordinal_index);
        let named = named_ordinals
            .get_mut(ordinal_index_usize)
            .ok_or(Error::Malformed("export ordinal out of range"))?;
        if *named {
            return Err(Error::Unsupported("PE export aliases are unsupported"));
        }
        *named = true;
        let address_slot =
            address_offset.saturating_add(usize::from(ordinal_index).saturating_mul(4));
        let address = read_u32_at(bytes, address_slot)?;
        if address >= dir.rva && address < directory_end_rva {
            return Err(Error::Unsupported("PE forwarded exports are unsupported"));
        }
        if !mapped_export_target(sections, address) {
            return Err(Error::Malformed(
                "PE export target is outside mapped sections",
            ));
        }
        let export_name = c_string_in_rva_range(
            bytes,
            sections,
            name_rva,
            dir.rva,
            directory_end_rva,
            "export name",
        )?;
        if export_name.is_empty() {
            return Err(Error::Malformed("empty PE export name"));
        }
        let export_symbol = module.intern(&export_name)?;
        let ordinal = ordinal_base
            .checked_add(u32::from(ordinal_index))
            .and_then(|value| u16::try_from(value).ok())
            .ok_or(Error::ValueOutOfRange("export ordinal"))?;
        module.add_export(Export {
            name: export_symbol,
            address: u64::from(address),
            ordinal: Some(ordinal),
        });
    }
    for index in 0..address_count {
        let address_slot = indexed_table_offset(address_offset, index, 4, "export address table")?;
        let address = read_u32_at(bytes, address_slot)?;
        if address >= dir.rva && address < directory_end_rva {
            return Err(Error::Unsupported("PE forwarded exports are unsupported"));
        }
        let is_named = named_ordinals
            .get(
                usize::try_from(index)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("PE export count"))?,
            )
            .copied()
            .ok_or(Error::Malformed("export address table"))?;
        if address != 0 && !is_named {
            return Err(Error::Unsupported(
                "ordinal-only PE exports are unsupported",
            ));
        }
    }
    Ok(())
}

fn mapped_export_target(sections: &[SectionHeader], rva: u32) -> bool {
    rva != 0
        && sections.iter().any(|section| {
            let mapped_size = section.virtual_size.max(projected_file_bytes(section));
            rva.checked_sub(section.virtual_address)
                .is_some_and(|offset| offset < mapped_size)
        })
}

fn parse_relocs(
    bytes: &[u8],
    sections: &[SectionHeader],
    dirs: &[Directory; 16],
    machine: u16,
) -> Result<()> {
    let dir = dir_at(dirs, DIRECTORY_BASERELOC)?;
    if dir.rva == 0 {
        return Ok(());
    }
    let section = sections
        .iter()
        .find(|section| section.name == ".reloc" && section.virtual_address == dir.rva)
        .ok_or(Error::Unsupported(
            "unsupported PE base-relocation projection",
        ))?;
    require_canonical(
        u64::from(dir.size),
        u64::from(section.virtual_size),
        "unsupported PE base-relocation range",
    )?;
    let directory_len = usize::try_from(dir.size)
        .ok()
        .ok_or(Error::ValueOutOfRange("reloc directory"))?;
    let offset = mapped_rva_range(bytes, sections, dir.rva, directory_len, "reloc directory")?;
    let data = bytes_at(bytes, offset, directory_len)?;
    let mut regions = Vec::new();
    regions
        .try_reserve_exact(sections.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("PE base-relocation regions"))?;
    for section in sections {
        regions.push((section.virtual_address, projected_file_bytes(section)));
    }
    validate_base_relocation_bytes(data, machine, &regions)
}

pub(crate) fn validate_base_relocation_bytes(
    data: &[u8],
    machine: u16,
    regions: &[(u32, u32)],
) -> Result<()> {
    let mut offset = 0_usize;
    let end = data.len();
    let mut previous_page = None;
    while offset < end {
        let mut r = reader_at(data, offset)?;
        let page_rva = r.read_u32()?;
        let block_size = r.read_u32()?;
        if block_size <= 8 || block_size % 4 != 0 || !page_rva.is_multiple_of(0x1000) {
            return Err(Error::Malformed("base relocation block size"));
        }
        if let Some(previous) = previous_page
            && page_rva <= previous
        {
            return Err(Error::Unsupported(
                "noncanonical PE base-relocation page order",
            ));
        }
        previous_page = Some(page_rva);
        let block_end = offset
            .checked_add(
                usize::try_from(block_size)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("reloc block"))?,
            )
            .ok_or(Error::ValueOutOfRange("reloc block"))?;
        if block_end > end {
            return Err(Error::Malformed("base relocation block overruns directory"));
        }
        let entry_count = usize::try_from((block_size - 8) / 2)
            .ok()
            .ok_or(Error::ValueOutOfRange("base relocation block"))?;
        let mut previous_entry = None;
        for index in 0..entry_count {
            let entry = r.read_u16()?;
            let kind = entry >> 12;
            let page_offset = entry & 0x0fff;
            if kind == 0 {
                if entry != 0 || index + 1 != entry_count {
                    return Err(Error::Unsupported(
                        "noncanonical PE base-relocation padding",
                    ));
                }
                continue;
            }
            let width = match (machine, kind) {
                (IMAGE_FILE_MACHINE_I386 | IMAGE_FILE_MACHINE_ARMNT, 3) => 4_u32,
                (IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64, 10) => 8_u32,
                _ => {
                    return Err(Error::Unsupported("unsupported PE base-relocation type"));
                }
            };
            if let Some(previous) = previous_entry
                && page_offset <= previous
            {
                return Err(Error::Unsupported("noncanonical PE base-relocation order"));
            }
            previous_entry = Some(page_offset);
            let field_rva = page_rva
                .checked_add(u32::from(page_offset))
                .ok_or(Error::ValueOutOfRange("PE base-relocation RVA"))?;
            let field_end = field_rva
                .checked_add(width)
                .ok_or(Error::ValueOutOfRange("PE base-relocation field"))?;
            if !regions.iter().any(|(start, size)| {
                start
                    .checked_add(*size)
                    .is_some_and(|region_end| field_rva >= *start && field_end <= region_end)
            }) {
                return Err(Error::Malformed(
                    "PE base relocation references unmapped field",
                ));
            }
        }
        offset = block_end;
    }
    Ok(())
}

fn parse_debug(
    module: &mut ObjectModule,
    bytes: &[u8],
    sections: &[SectionHeader],
    dirs: &[Directory; 16],
) -> Result<()> {
    let dir = dir_at(dirs, DIRECTORY_DEBUG)?;
    if dir.rva == 0 {
        return Ok(());
    }
    require_canonical(
        u64::from(dir.size),
        28,
        "unsupported PE debug directory shape",
    )?;
    let section = sections
        .iter()
        .find(|section| {
            section.name == ".cvdbg"
                && section.virtual_address == dir.rva
                && section.virtual_size >= dir.size
        })
        .ok_or(Error::Unsupported(
            "unsupported PE debug section projection",
        ))?;
    let offset = mapped_rva_range(bytes, sections, dir.rva, 28, "debug directory")?;
    let mut r = reader_at(bytes, offset)?;
    require_canonical(
        u64::from(r.read_u32()?),
        0,
        "unsupported PE debug characteristics",
    )?;
    require_canonical(
        u64::from(r.read_u32()?),
        0,
        "unsupported PE debug timestamp",
    )?;
    require_canonical(u64::from(r.read_u16()?), 0, "unsupported PE debug version")?;
    require_canonical(u64::from(r.read_u16()?), 0, "unsupported PE debug version")?;
    require_canonical(
        u64::from(r.read_u32()?),
        u64::from(IMAGE_DEBUG_TYPE_CODEVIEW),
        "unsupported PE debug type",
    )?;
    let size_of_data = r.read_u32()?;
    if size_of_data == 0 {
        return Err(Error::Malformed("empty CodeView debug record"));
    }
    let address_of_raw_data = r.read_u32()?;
    let pointer_to_raw_data = r.read_u32()?;
    let expected_rva = dir
        .rva
        .checked_add(28)
        .ok_or(Error::ValueOutOfRange("debug data RVA"))?;
    let expected_pointer = section
        .raw_ptr
        .checked_add(28)
        .ok_or(Error::ValueOutOfRange("debug raw pointer"))?;
    require_canonical(
        u64::from(address_of_raw_data),
        u64::from(expected_rva),
        "unsupported PE debug data RVA",
    )?;
    require_canonical(
        u64::from(pointer_to_raw_data),
        u64::from(expected_pointer),
        "unsupported PE debug raw pointer",
    )?;
    let data_len = usize::try_from(size_of_data)
        .ok()
        .ok_or(Error::ValueOutOfRange("debug raw size"))?;
    let data_offset =
        mapped_rva_range(bytes, sections, address_of_raw_data, data_len, "debug data")?;
    parse_codeview_debug(module, bytes_at(bytes, data_offset, data_len)?)?;
    Ok(())
}

fn parse_codeview_debug(module: &mut ObjectModule, data: &[u8]) -> Result<()> {
    if !data.starts_with(b"RSDS") {
        return Err(Error::Unsupported("unsupported CodeView debug record"));
    }
    if data.len() < 25 || data.last() != Some(&0) {
        return Err(Error::Malformed("RSDS debug record"));
    }
    let mut guid = [0u8; 16];
    guid.copy_from_slice(data.get(4..20).ok_or(Error::Malformed("RSDS GUID"))?);
    let age = read_u32_at(data, 20)?;
    let path_bytes = data
        .get(24..data.len() - 1)
        .ok_or(Error::Malformed("RSDS path"))?;
    if path_bytes.contains(&0) {
        return Err(Error::Malformed("RSDS path contains trailing data"));
    }
    let path = core::str::from_utf8(path_bytes)
        .map(str::to_owned)
        .ok()
        .ok_or(Error::Malformed("RSDS path is not UTF-8"))?;
    module
        .debug_mut()
        .upsert_external_file(ExternalDebugFile::pdb(path, guid, age));
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "COFF symbol decoding keeps table indexing, special sections, and projection together"
)]
fn parse_symbols(
    module: &mut ObjectModule,
    bytes: &[u8],
    sections: &[SectionHeader],
    ids: &[SectionId],
    headers: &Headers,
) -> Result<Vec<SymbolId>> {
    let _ = headers.optional_size;
    if headers.symbol_count == 0 {
        return Ok(Vec::new());
    }
    let table = usize::try_from(headers.symbol_ptr)
        .ok()
        .ok_or(Error::ValueOutOfRange("symtab"))?;
    let count = usize::try_from(headers.symbol_count)
        .ok()
        .ok_or(Error::ValueOutOfRange("symtab"))?;
    let table_bytes = count
        .checked_mul(
            usize::try_from(SYMBOL_TABLE_ENTRY_SIZE)
                .ok()
                .ok_or(Error::ValueOutOfRange("symtab"))?,
        )
        .ok_or(Error::ValueOutOfRange("symtab"))?;
    bytes_at(bytes, table, table_bytes)?;
    let strings = table
        .checked_add(table_bytes)
        .ok_or(Error::ValueOutOfRange("symtab"))?;
    let string_size = usize::try_from(read_u32_at(bytes, strings)?)
        .ok()
        .ok_or(Error::ValueOutOfRange("COFF string table"))?;
    if string_size < 4 {
        return Err(Error::Malformed("COFF string table size"));
    }
    let string_end = strings
        .checked_add(string_size)
        .ok_or(Error::ValueOutOfRange("COFF string table"))?;
    let _ = bytes_at(bytes, strings, string_size)?;
    let mut symbol_ids = Vec::with_capacity(count);
    let mut index = 0usize;
    while index < count {
        let entry_off = table
            .checked_add(
                index
                    .checked_mul(18)
                    .ok_or(Error::ValueOutOfRange("symtab"))?,
            )
            .ok_or(Error::ValueOutOfRange("symtab"))?;
        let mut r = reader_at(bytes, entry_off)?;
        let raw_name = r.read_bytes(8)?;
        let name = symbol_name(bytes, strings, string_end, raw_name)?;
        let value = r.read_u32()?;
        let section_number = r.read_u16()?;
        let ty = r.read_u16()?;
        let class = r.read_u8()?;
        let aux = usize::from(r.read_u8()?);
        if !matches!(class, SYM_CLASS_EXTERNAL | SYM_CLASS_STATIC) {
            return Err(Error::Unsupported("COFF symbol storage class"));
        }
        if !matches!(ty, 0 | SYM_DTYPE_FUNCTION) {
            return Err(Error::Unsupported("COFF symbol type"));
        }
        if aux != 0 {
            return Err(Error::Unsupported("COFF auxiliary symbol records"));
        }
        let section = coff_symbol_section(section_number, ids)?;
        let next = index
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("symtab"))?;
        let binding = if class == SYM_CLASS_EXTERNAL {
            SymbolBinding::Global
        } else {
            SymbolBinding::Local
        };
        let (section, value, size, kind, flags) = match section {
            CoffSymbolSection::Undefined if class != SYM_CLASS_EXTERNAL => {
                return Err(Error::Malformed("undefined COFF symbol storage class"));
            }
            CoffSymbolSection::Undefined if value != 0 && ty != 0 => {
                return Err(Error::Unsupported("COFF common symbol type"));
            }
            CoffSymbolSection::Undefined if value != 0 => (
                None,
                1,
                u64::from(value),
                SymbolKind::Object,
                SymbolFlags::common(),
            ),
            CoffSymbolSection::Undefined => (
                None,
                0,
                0,
                if ty & SYM_DTYPE_FUNCTION != 0 {
                    SymbolKind::Function
                } else {
                    SymbolKind::None
                },
                SymbolFlags::undefined(),
            ),
            CoffSymbolSection::Absolute => (
                None,
                u64::from(value),
                0,
                if ty & SYM_DTYPE_FUNCTION != 0 {
                    SymbolKind::Function
                } else {
                    SymbolKind::None
                },
                SymbolFlags::none(),
            ),
            CoffSymbolSection::Defined(section) => {
                let sec_hdr = ids
                    .iter()
                    .position(|id| *id == section)
                    .and_then(|index| sections.get(index))
                    .ok_or(Error::Malformed("symbol references missing section"))?;
                let section_size =
                    u64::from(sec_hdr.virtual_size.max(projected_file_bytes(sec_hdr)));
                if u64::from(value) > section_size {
                    return Err(Error::Malformed("COFF symbol value exceeds section"));
                }
                let kind = if ty & SYM_DTYPE_FUNCTION != 0 {
                    SymbolKind::Function
                } else if is_tls_section_name(&sec_hdr.name) {
                    SymbolKind::Tls
                } else if value == 0 && name.starts_with('.') {
                    SymbolKind::Section
                } else {
                    SymbolKind::Object
                };
                (
                    Some(section),
                    u64::from(value),
                    0,
                    kind,
                    SymbolFlags::none(),
                )
            }
        };
        let interned = module.intern(&name)?;
        let symbol = SymbolEntry {
            name: interned,
            value,
            size,
            section,
            kind,
            binding,
            flags,
        };
        symbol_ids.push(module.add_symbol(symbol)?);
        index = next;
    }
    Ok(symbol_ids)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoffSymbolSection {
    Undefined,
    Absolute,
    Defined(SectionId),
}

fn coff_symbol_section(raw: u16, sections: &[SectionId]) -> Result<CoffSymbolSection> {
    match raw {
        SYM_SECTION_UNDEFINED => Ok(CoffSymbolSection::Undefined),
        SYM_SECTION_ABSOLUTE => Ok(CoffSymbolSection::Absolute),
        SYM_SECTION_DEBUG => Err(Error::Unsupported("COFF debug symbol")),
        1..=0x7FFF => sections
            .get(usize::from(raw) - 1)
            .copied()
            .map(CoffSymbolSection::Defined)
            .ok_or(Error::Malformed("symbol references missing section")),
        _ => Err(Error::Malformed("invalid COFF symbol section number")),
    }
}

fn symbol_name(bytes: &[u8], strings: usize, string_end: usize, raw_name: &[u8]) -> Result<String> {
    let zeroes = raw_name.get(0..4).ok_or(Error::Malformed("symbol name"))?;
    if zeroes == [0, 0, 0, 0] {
        let offset_bytes: [u8; 4] = raw_name
            .get(4..8)
            .ok_or(Error::Malformed("symbol string offset"))?
            .try_into()
            .ok()
            .ok_or(Error::Malformed("symbol string offset"))?;
        let offset = usize::try_from(u32::from_le_bytes(offset_bytes))
            .ok()
            .ok_or(Error::ValueOutOfRange("symbol string offset"))?;
        if offset < 4 {
            return Err(Error::Malformed("symbol string offset"));
        }
        let absolute = strings
            .checked_add(offset)
            .ok_or(Error::ValueOutOfRange("symbol string offset"))?;
        let name = c_string_bounded(bytes, absolute, string_end, "symbol string")?;
        if name.is_empty() {
            return Err(Error::Unsupported("empty COFF symbol name"));
        }
        return Ok(name);
    }
    let len = raw_name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(raw_name.len());
    if raw_name
        .get(len..)
        .ok_or(Error::Malformed("symbol name"))?
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(Error::Unsupported("noncanonical inline COFF symbol name"));
    }
    let name = core::str::from_utf8(
        raw_name
            .get(0..len)
            .ok_or(Error::Malformed("symbol name"))?,
    )
    .ok()
    .ok_or(Error::Malformed("symbol name is not UTF-8"))?;
    Ok(name.to_owned())
}

fn dir_at(dirs: &[Directory; 16], index: usize) -> Result<Directory> {
    dirs.get(index)
        .copied()
        .ok_or(Error::Malformed("data directory"))
}

fn mapped_rva_range(
    bytes: &[u8],
    sections: &[SectionHeader],
    rva: u32,
    len: usize,
    what: &'static str,
) -> Result<usize> {
    let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
    for section in sections {
        if rva < section.virtual_address {
            continue;
        }
        let delta = u64::from(rva - section.virtual_address);
        let end = delta
            .checked_add(len_u64)
            .ok_or(Error::ValueOutOfRange(what))?;
        if end > u64::from(section.raw_size) {
            continue;
        }
        let start = u64::from(section.raw_ptr)
            .checked_add(delta)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or(Error::ValueOutOfRange(what))?;
        let _ = bytes_at(bytes, start, len)?;
        return Ok(start);
    }
    Err(Error::Malformed("RVA range outside section data"))
}

fn mapped_rva_tail(
    bytes: &[u8],
    sections: &[SectionHeader],
    rva: u32,
    what: &'static str,
) -> Result<(usize, usize)> {
    for section in sections {
        if rva < section.virtual_address {
            continue;
        }
        let delta = rva - section.virtual_address;
        if delta >= section.raw_size {
            continue;
        }
        let available = usize::try_from(section.raw_size - delta).unwrap_or(usize::MAX);
        let start = section
            .raw_ptr
            .checked_add(delta)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or(Error::ValueOutOfRange(what))?;
        let _ = bytes_at(bytes, start, available)?;
        return Ok((start, available));
    }
    Err(Error::Malformed("RVA outside mapped section data"))
}

fn table_byte_len(count: u32, stride: usize, what: &'static str) -> Result<usize> {
    usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(stride))
        .ok_or(Error::ValueOutOfRange(what))
}

fn indexed_table_offset(
    base: usize,
    index: u32,
    stride: usize,
    what: &'static str,
) -> Result<usize> {
    usize::try_from(index)
        .ok()
        .and_then(|index| index.checked_mul(stride))
        .and_then(|delta| base.checked_add(delta))
        .ok_or(Error::ValueOutOfRange(what))
}

fn c_string_in_rva_range(
    bytes: &[u8],
    sections: &[SectionHeader],
    rva: u32,
    range_start: u32,
    range_end: u32,
    what: &'static str,
) -> Result<String> {
    if rva < range_start || rva >= range_end {
        return Err(Error::Malformed("string RVA outside directory"));
    }
    let maximum = usize::try_from(range_end - rva).unwrap_or(usize::MAX);
    let offset = mapped_rva_range(bytes, sections, rva, maximum, what)?;
    let tail = bytes_at(bytes, offset, maximum)?;
    let len = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::Malformed("unterminated directory string"))?;
    let raw = tail
        .get(..len)
        .ok_or(Error::Malformed("directory string"))?;
    core::str::from_utf8(raw)
        .map(str::to_owned)
        .ok()
        .ok_or(Error::Malformed("directory string is not UTF-8"))
}

fn c_string_in_mapped_section(
    bytes: &[u8],
    sections: &[SectionHeader],
    rva: u32,
    what: &'static str,
) -> Result<String> {
    let (offset, available) = mapped_rva_tail(bytes, sections, rva, what)?;
    let tail = bytes_at(bytes, offset, available)?;
    let len = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::Malformed("unterminated section string"))?;
    let raw = tail.get(..len).ok_or(Error::Malformed("section string"))?;
    core::str::from_utf8(raw)
        .map(str::to_owned)
        .ok()
        .ok_or(Error::Malformed("section string is not UTF-8"))
}

fn bytes_at(bytes: &[u8], start: usize, len: usize) -> Result<&[u8]> {
    let end = start
        .checked_add(len)
        .ok_or(Error::ValueOutOfRange("slice"))?;
    bytes.get(start..end).ok_or(Error::UnexpectedEof {
        offset: start,
        needed: len,
        len: bytes.len(),
    })
}

fn reader_at(bytes: &[u8], offset: usize) -> Result<ByteReader<'_>> {
    // Use one bounds check: the previous bytes_at(..., 0) pre-check returned the same error first,
    // making this defensive out-of-range path unreachable to tests and coverage.
    let slice = bytes.get(offset..).ok_or(Error::UnexpectedEof {
        offset,
        needed: 0,
        len: bytes.len(),
    })?;
    Ok(ByteReader::new(slice, Endianness::Little))
}

fn read_u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    let mut r = reader_at(bytes, offset)?;
    r.read_u16()
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    let mut r = reader_at(bytes, offset)?;
    r.read_u32()
}

fn read_u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    let mut r = reader_at(bytes, offset)?;
    r.read_u64()
}

fn c_string_bounded(bytes: &[u8], offset: usize, end: usize, what: &'static str) -> Result<String> {
    if offset >= end {
        return Err(Error::Malformed("string offset outside table"));
    }
    let len = end
        .checked_sub(offset)
        .ok_or(Error::ValueOutOfRange(what))?;
    let tail = bytes_at(bytes, offset, len)?;
    let string_len = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::Malformed("unterminated bounded string"))?;
    let raw = tail
        .get(..string_len)
        .ok_or(Error::Malformed("bounded string"))?;
    core::str::from_utf8(raw)
        .map(str::to_owned)
        .ok()
        .ok_or(Error::Malformed("bounded string is not UTF-8"))
}

const _: u32 = SECTION_HEADER_SIZE;

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use crate::consts::{OPTIONAL_HEADER_SIZE_PE32PLUS, SCN_CNT_INITIALIZED_DATA};
    use crate::{samples, write};
    use stratum_oir::{BinaryFormat, ByteWriter};

    fn sample_bytes() -> Vec<u8> {
        write(&samples::hello_world_x86_64_windows().unwrap()).unwrap()
    }

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes
            .get_mut(offset..offset.saturating_add(2))
            .unwrap()
            .copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes
            .get_mut(offset..offset.saturating_add(4))
            .unwrap()
            .copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes
            .get_mut(offset..offset.saturating_add(8))
            .unwrap()
            .copy_from_slice(&value.to_le_bytes());
    }

    fn pe_offset(bytes: &[u8]) -> usize {
        let raw: [u8; 4] = bytes
            .get(E_LFANEW_OFFSET..E_LFANEW_OFFSET.saturating_add(4))
            .and_then(|slice| slice.try_into().ok())
            .unwrap();
        usize::try_from(u32::from_le_bytes(raw)).unwrap()
    }

    fn section() -> SectionHeader {
        SectionHeader {
            name: ".test".to_owned(),
            virtual_size: 0x100,
            virtual_address: 0x1000,
            raw_size: 0x100,
            raw_ptr: 0,
            reloc_ptr: 0,
            reloc_count: 0,
            characteristics: SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ,
        }
    }

    fn dirs_with(index: usize, rva: u32, size: u32) -> [Directory; 16] {
        let mut dirs = [Directory { rva: 0, size: 0 }; 16];
        let slot = dirs.get_mut(index).unwrap();
        *slot = Directory { rva, size };
        dirs
    }

    #[test]
    fn debug_directory_edges_are_covered_directly() {
        let sections = [SectionHeader {
            name: ".cvdbg".to_owned(),
            ..section()
        }];
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());

        assert!(
            parse_debug(
                &mut module,
                &[0; 128],
                &sections,
                &dirs_with(DIRECTORY_DEBUG, 0x1000, 1),
            )
            .is_err()
        );

        let mut bytes = alloc::vec![0u8; 0x100];
        put_u32(&mut bytes, 12, IMAGE_DEBUG_TYPE_CODEVIEW);
        put_u32(&mut bytes, 16, 4);
        put_u32(&mut bytes, 20, 0x101c);
        put_u32(&mut bytes, 24, 0x1c);
        bytes.get_mut(0x1c..0x20).unwrap().copy_from_slice(b"NOPE");
        assert!(
            parse_debug(
                &mut module,
                &bytes,
                &sections,
                &dirs_with(DIRECTORY_DEBUG, 0x1000, 28),
            )
            .is_err()
        );

        let mut non_codeview = alloc::vec![0u8; 0x100];
        put_u32(&mut non_codeview, 12, 0);
        put_u32(&mut non_codeview, 16, 4);
        assert!(
            parse_debug(
                &mut module,
                &non_codeview,
                &sections,
                &dirs_with(DIRECTORY_DEBUG, 0x1000, 28),
            )
            .is_err()
        );

        put_u32(&mut bytes, 16, 0);
        assert!(
            parse_debug(
                &mut module,
                &bytes,
                &sections,
                &dirs_with(DIRECTORY_DEBUG, 0x1000, 28),
            )
            .is_err()
        );

        assert!(parse_codeview_debug(&mut module, b"RSDS").is_err());
        let mut trailing_path_data = alloc::vec![0u8; 27];
        trailing_path_data
            .get_mut(..4)
            .unwrap()
            .copy_from_slice(b"RSDS");
        *trailing_path_data.get_mut(24).unwrap() = b'a';
        assert!(parse_codeview_debug(&mut module, &trailing_path_data).is_err());
    }

    #[test]
    fn debug_directory_accepts_exact_rsds_projection() {
        let sections = [SectionHeader {
            name: ".cvdbg".to_owned(),
            ..section()
        }];
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());

        let mut valid = alloc::vec![0u8; 0x100];
        put_u32(&mut valid, 12, IMAGE_DEBUG_TYPE_CODEVIEW);
        put_u32(&mut valid, 16, 30);
        put_u32(&mut valid, 20, 0x101c);
        put_u32(&mut valid, 24, 0x1c);
        valid.get_mut(0x1c..0x20).unwrap().copy_from_slice(b"RSDS");
        valid.get_mut(0x20..0x30).unwrap().copy_from_slice(&[7; 16]);
        put_u32(&mut valid, 0x30, 3);
        valid
            .get_mut(0x34..0x3a)
            .unwrap()
            .copy_from_slice(b"a.pdb\0");
        parse_debug(
            &mut module,
            &valid,
            &sections,
            &dirs_with(DIRECTORY_DEBUG, 0x1000, 28),
        )
        .unwrap();
        assert_eq!(last_external_path(&module), Some("a.pdb"));

        let mut bad_pointer = valid;
        put_u32(&mut bad_pointer, 24, 0);
        assert!(
            parse_debug(
                &mut module,
                &bad_pointer,
                &sections,
                &dirs_with(DIRECTORY_DEBUG, 0x1000, 28),
            )
            .is_err()
        );
    }

    fn last_external_path(module: &ObjectModule) -> Option<&str> {
        module
            .debug()
            .external_files()
            .last()
            .map(ExternalDebugFile::path)
    }

    #[test]
    fn symbol_auxiliary_overrun_is_rejected_directly() {
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let mut bytes = alloc::vec![0u8; 4 + 18 + 4];
        bytes
            .get_mut(4..12)
            .unwrap()
            .copy_from_slice(b"sym\0\0\0\0\0");
        bytes
            .get_mut(16..18)
            .unwrap()
            .copy_from_slice(&SYM_SECTION_ABSOLUTE.to_le_bytes());
        *bytes.get_mut(4 + 17).unwrap() = 1;
        put_u32(&mut bytes, 4 + 18, 4);
        let headers = Headers {
            machine: IMAGE_FILE_MACHINE_AMD64,
            sections: 0,
            symbol_ptr: 4,
            symbol_count: 1,
            optional_size: OPTIONAL_HEADER_SIZE_PE32PLUS,
            size_of_code: 0,
            size_of_initialized_data: 0,
            size_of_uninitialized_data: 0,
            entry: 0,
            base_of_code: 0,
            base_of_data: None,
            size_of_image: 0,
            header_size: 0,
            is_pe32_plus: true,
            directories: [Directory { rva: 0, size: 0 }; 16],
        };

        assert!(parse_symbols(&mut module, &bytes, &[], &[], &headers).is_err());

        let mut weak = bytes;
        *weak.get_mut(20).unwrap() = 105;
        *weak.get_mut(21).unwrap() = 0;
        assert!(parse_symbols(&mut module, &weak, &[], &[], &headers).is_err());

        let mut local_undefined = weak;
        local_undefined
            .get_mut(16..18)
            .unwrap()
            .copy_from_slice(&0i16.to_le_bytes());
        *local_undefined.get_mut(20).unwrap() = SYM_CLASS_STATIC;
        assert!(parse_symbols(&mut module, &local_undefined, &[], &[], &headers).is_err());
    }

    #[test]
    fn rejects_header_class_and_signature_errors() {
        let mut missing_pe_offset = alloc::vec![0u8; E_LFANEW_OFFSET];
        put_u16(&mut missing_pe_offset, 0, DOS_MAGIC);
        assert!(read(&missing_pe_offset).is_err());

        let mut pe_offset_out_of_bounds = alloc::vec![0u8; E_LFANEW_OFFSET + 4];
        put_u16(&mut pe_offset_out_of_bounds, 0, DOS_MAGIC);
        put_u32(&mut pe_offset_out_of_bounds, E_LFANEW_OFFSET, 0x100);
        assert!(read(&pe_offset_out_of_bounds).is_err());

        let mut missing_pe_signature = alloc::vec![0u8; E_LFANEW_OFFSET + 4];
        put_u16(&mut missing_pe_signature, 0, DOS_MAGIC);
        put_u32(
            &mut missing_pe_signature,
            E_LFANEW_OFFSET,
            u32::try_from(E_LFANEW_OFFSET + 4).unwrap(),
        );
        assert!(read(&missing_pe_signature).is_err());

        let mut bad_sig = sample_bytes();
        let pe = pe_offset(&bad_sig);
        put_u32(&mut bad_sig, pe, 0);
        assert!(read(&bad_sig).is_err());

        let mut bad_magic = sample_bytes();
        let pe = pe_offset(&bad_magic);
        put_u16(&mut bad_magic, pe + 4 + 20, 0);
        assert!(read(&bad_magic).is_err());

        let mut optional_overrun = sample_bytes();
        let pe = pe_offset(&optional_overrun);
        put_u16(&mut optional_overrun, pe + 4 + 16, 2);
        assert!(read(&optional_overrun).is_err());

        let mut unsupported_machine = sample_bytes();
        let pe = pe_offset(&unsupported_machine);
        put_u16(&mut unsupported_machine, pe + 4, 0xffff);
        assert!(read(&unsupported_machine).is_err());

        let mut mismatched_class = sample_bytes();
        let pe = pe_offset(&mismatched_class);
        put_u16(&mut mismatched_class, pe + 4, IMAGE_FILE_MACHINE_I386);
        assert!(read(&mismatched_class).is_err());

        let mut dll = sample_bytes();
        let pe = pe_offset(&dll);
        let characteristics = read_u16_at(&dll, pe + 4 + 18).unwrap() | 0x2000;
        put_u16(&mut dll, pe + 4 + 18, characteristics);
        assert!(read(&dll).is_err());

        let pe32 = write(&samples::pe32_import_fixture().unwrap()).unwrap();
        assert_eq!(read(&pe32).unwrap().target().arch, Architecture::X86);
        for arch in [Architecture::Arm, Architecture::Aarch64] {
            let module = samples::machine_fixture(arch).unwrap();
            let bytes = write(&module).unwrap();
            assert_eq!(read(&bytes).unwrap().target().arch, arch);
        }

        let mut bad_import = sample_bytes();
        let pe = pe_offset(&bad_import);
        let import_size_off = pe + 4 + 20 + 112 + 8 + 4;
        put_u32(&mut bad_import, import_size_off, 20);
        assert!(read(&bad_import).is_err());
    }

    #[test]
    fn section_helpers_cover_empty_bss_debug_and_rva_errors() {
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let raw_only = SectionHeader {
            name: ".raw".to_owned(),
            virtual_size: 0,
            virtual_address: 0x1000,
            raw_size: 1,
            raw_ptr: 0,
            reloc_ptr: 0,
            reloc_count: 0,
            characteristics: SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ,
        };
        let empty = SectionHeader {
            name: ".empty".to_owned(),
            virtual_size: 0,
            virtual_address: 0x2000,
            raw_size: 0,
            raw_ptr: 0,
            reloc_ptr: 0,
            reloc_count: 0,
            characteristics: SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ,
        };
        let ids = add_sections(&mut module, &[0xAA], &[raw_only.clone(), empty]).unwrap();
        assert_eq!(ids.len(), 2);
        assert!(
            validate_section_materialization_with_limit(
                &[0xAA],
                core::slice::from_ref(&raw_only),
                0,
            )
            .is_err()
        );
        let overlap = SectionHeader {
            name: ".overlap".to_owned(),
            ..raw_only
        };
        assert!(validate_section_materialization(&[0xAA], &[raw_only.clone(), overlap]).is_err());

        let bss = SectionHeader {
            characteristics: SCN_CNT_UNINITIALIZED_DATA,
            ..raw_only.clone()
        };
        assert_eq!(classify_section(&bss), SectionKind::Bss);
        let debug = SectionHeader {
            name: ".debug_info".to_owned(),
            ..raw_only
        };
        assert_eq!(classify_section(&debug), SectionKind::Debug);
        let rdata = SectionHeader {
            name: ".rdata".to_owned(),
            ..raw_only
        };
        assert_eq!(classify_section(&rdata), SectionKind::ReadOnlyData);
        assert!(mapped_rva_tail(&[], &[section()], 0x5000, "test").is_err());

        let dirs = [Directory { rva: 0, size: 0 }; 16];
        let mut no_imports = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        parse_imports(
            &mut no_imports,
            &[],
            &[],
            &dirs,
            true,
            MAX_PROJECTED_IMPORTS,
        )
        .unwrap();
        parse_relocs(&[], &[], &dirs, IMAGE_FILE_MACHINE_AMD64).unwrap();
        let headers = Headers {
            machine: IMAGE_FILE_MACHINE_AMD64,
            sections: 0,
            symbol_ptr: 0,
            symbol_count: 0,
            optional_size: OPTIONAL_HEADER_SIZE_PE32PLUS,
            size_of_code: 0,
            size_of_initialized_data: 0,
            size_of_uninitialized_data: 0,
            entry: 0,
            base_of_code: 0,
            base_of_data: None,
            size_of_image: 0,
            header_size: 0,
            is_pe32_plus: true,
            directories: dirs,
        };
        parse_symbols(&mut no_imports, &[], &[], &[], &headers).unwrap();
        assert!(reader_at(&[], 1).is_err());
        assert!(c_string_bounded(&[], 1, 2, "test").is_err());
        assert!(c_string_bounded(b"\xff\0", 0, 2, "test").is_err());
    }

    #[test]
    fn remaining_header_section_and_string_edges_are_rejected() {
        let canonical = sample_bytes();
        let pe = pe_offset(&canonical);

        let mut incomplete_symbols = canonical.clone();
        put_u32(&mut incomplete_symbols, pe + 4 + 8, 1);
        put_u32(&mut incomplete_symbols, pe + 4 + 12, 0);
        assert!(read(&incomplete_symbols).is_err());

        let mut incomplete_directory = canonical.clone();
        put_u32(&mut incomplete_directory, pe + 4 + 20 + 112, 1);
        assert!(read(&incomplete_directory).is_err());

        let optional_size = usize::from(read_u16_at(&canonical, pe + 4 + 16).unwrap());
        let section_table = pe + 4 + 20 + optional_size;
        let first_rva = read_u32_at(&canonical, section_table + 12).unwrap();

        let mut unaligned_rva = canonical.clone();
        put_u32(&mut unaligned_rva, section_table + 12, first_rva + 1);
        assert!(read(&unaligned_rva).is_err());

        let mut overlapping_rvas = canonical;
        put_u32(&mut overlapping_rvas, section_table + 40 + 12, first_rva);
        assert!(read(&overlapping_rvas).is_err());

        let mut pe32 = write(&samples::pe32_import_fixture().unwrap()).unwrap();
        let pe32_offset = pe_offset(&pe32);
        *pe32.get_mut(pe32_offset + 4 + 20 + 24).unwrap() ^= 1;
        assert!(read(&pe32).is_err());

        let bss_with_bytes = SectionHeader {
            characteristics: SCN_CNT_UNINITIALIZED_DATA,
            ..section()
        };
        assert!(validate_section_materialization(&[0], &[bss_with_bytes]).is_err());

        let after = SectionHeader {
            virtual_address: 0x2000,
            ..section()
        };
        let mapped = SectionHeader {
            raw_size: 1,
            virtual_size: 1,
            ..section()
        };
        assert_eq!(
            mapped_rva_range(&[0], &[after.clone(), mapped.clone()], 0x1000, 1, "test").unwrap(),
            0
        );
        let empty_first = SectionHeader {
            raw_size: 0,
            virtual_size: 0,
            ..section()
        };
        assert_eq!(
            mapped_rva_tail(&[0], &[empty_first, mapped.clone()], 0x1000, "test").unwrap(),
            (0, 1)
        );
        assert_eq!(
            mapped_rva_tail(&[0], &[after, mapped], 0x1000, "test").unwrap(),
            (0, 1)
        );
        assert!(
            c_string_in_rva_range(b"x\0", &[section()], 0x0fff, 0x1000, 0x1100, "test").is_err()
        );
        assert!(c_string_bounded(b"\0", 1, 1, "test").is_err());

        assert!(symbol_name(&[0, 0, 0, 0, 0], 0, 5, &[0, 0, 0, 0, 4, 0, 0, 0],).is_err());
        assert!(symbol_name(&[], 0, 0, b"a\0b\0\0\0\0\0").is_err());

        let mut undersized_strings =
            alloc::vec![0; 4 + usize::try_from(SYMBOL_TABLE_ENTRY_SIZE).unwrap()];
        undersized_strings.extend_from_slice(&3_u32.to_le_bytes());
        let headers = Headers {
            machine: IMAGE_FILE_MACHINE_AMD64,
            sections: 0,
            symbol_ptr: 4,
            symbol_count: 1,
            optional_size: OPTIONAL_HEADER_SIZE_PE32PLUS,
            size_of_code: 0,
            size_of_initialized_data: 0,
            size_of_uninitialized_data: 0,
            entry: 0,
            base_of_code: 0,
            base_of_data: None,
            size_of_image: 0,
            header_size: 0,
            is_pe32_plus: true,
            directories: [Directory { rva: 0, size: 0 }; 16],
        };
        let mut empty = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(parse_symbols(&mut empty, &undersized_strings, &[], &[], &headers,).is_err());
    }

    #[test]
    fn import_tables_cover_ordinal_and_bad_pe32_plus_name_rva() {
        let mut bytes = alloc::vec![0u8; 0x60];
        put_u32(&mut bytes, 12, 0x1030);
        put_u32(&mut bytes, 16, 0x1040);
        bytes
            .get_mut(0x30..0x34)
            .unwrap()
            .copy_from_slice(b"x\0\0\0");
        put_u32(&mut bytes, 0x40, 0x8000_0007);
        let sections = [SectionHeader {
            name: ".idata".to_owned(),
            virtual_size: 0x60,
            raw_size: 0x60,
            ..section()
        }];
        let dirs = dirs_with(DIRECTORY_IMPORT, 0x1000, 0x60);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86());
        parse_imports(
            &mut module,
            &bytes,
            &sections,
            &dirs,
            false,
            MAX_PROJECTED_IMPORTS,
        )
        .unwrap();
        let import = module.imports().first().unwrap();
        assert_eq!(import.ordinal, Some(7));

        let mut named_thunk = alloc::vec![0u8; 0x20];
        put_u64(&mut named_thunk, 0, 0x1010);
        put_u16(&mut named_thunk, 0x10, 3);
        named_thunk
            .get_mut(0x12..0x15)
            .unwrap()
            .copy_from_slice(b"Fn\0");
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let small_sections = [SectionHeader {
            virtual_size: 0x20,
            raw_size: 0x20,
            ..section()
        }];
        parse_import_thunks(
            &mut module,
            &named_thunk,
            &small_sections,
            0x1000,
            "x",
            true,
            MAX_PROJECTED_IMPORTS,
        )
        .unwrap();

        let mut bad_thunk = alloc::vec![0u8; 8];
        put_u64(&mut bad_thunk, 0, 0x0000_0001_0000_0000);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(
            parse_import_thunks(
                &mut module,
                &bad_thunk,
                &[SectionHeader {
                    virtual_size: 8,
                    raw_size: 8,
                    ..section()
                }],
                0x1000,
                "x",
                true,
                MAX_PROJECTED_IMPORTS,
            )
            .is_err()
        );
    }

    #[test]
    fn repeated_import_names_are_bounded_before_they_can_amplify() {
        let mut bytes = alloc::vec![0u8; 32];
        put_u64(&mut bytes, 0, 0x1018);
        put_u64(&mut bytes, 8, 0x1018);
        put_u16(&mut bytes, 24, 0);
        bytes.get_mut(26..31).unwrap().copy_from_slice(b"long\0");
        let sections = [SectionHeader {
            virtual_size: 32,
            raw_size: 32,
            ..section()
        }];
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let mut decoded_name_bytes = 0;
        assert!(
            parse_import_thunks_with_budget(
                &mut module,
                &bytes,
                &sections,
                0x1000,
                "x",
                true,
                2,
                &mut decoded_name_bytes,
                5,
            )
            .is_err()
        );
        assert_eq!(decoded_name_bytes, 8);
        assert_eq!(module.imports().len(), 1);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table mutations cover independent bounded-import rejection paths"
    )]
    fn remaining_import_table_edges_are_rejected() {
        let mut descriptor = alloc::vec![0u8; 0x60];
        put_u32(&mut descriptor, 12, 0x1030);
        put_u32(&mut descriptor, 16, 0x1040);
        descriptor
            .get_mut(0x30..0x32)
            .unwrap()
            .copy_from_slice(b"x\0");
        put_u32(&mut descriptor, 0x40, 0x8000_0007);
        let sections = [SectionHeader {
            name: ".idata".to_owned(),
            virtual_size: 0x60,
            raw_size: 0x60,
            ..section()
        }];
        let dirs = dirs_with(DIRECTORY_IMPORT, 0x1000, 0x60);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86());
        assert!(parse_imports(&mut module, &descriptor, &sections, &dirs, false, 0).is_err());

        let short_projection = [SectionHeader {
            virtual_size: 20,
            ..sections[0].clone()
        }];
        let short_dirs = dirs_with(DIRECTORY_IMPORT, 0x1000, 20);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86());
        assert!(
            parse_imports(
                &mut module,
                &descriptor,
                &short_projection,
                &short_dirs,
                false,
                MAX_PROJECTED_IMPORTS,
            )
            .is_err()
        );

        let mut empty_library = descriptor;
        *empty_library.get_mut(0x30).unwrap() = 0;
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86());
        assert!(
            parse_imports(
                &mut module,
                &empty_library,
                &sections,
                &dirs,
                false,
                MAX_PROJECTED_IMPORTS,
            )
            .is_err()
        );

        let mut bad_descriptor_thunk = empty_library;
        *bad_descriptor_thunk.get_mut(0x30).unwrap() = b'x';
        put_u32(&mut bad_descriptor_thunk, 0x40, 0x8001_0007);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86());
        assert!(
            parse_imports(
                &mut module,
                &bad_descriptor_thunk,
                &sections,
                &dirs,
                false,
                MAX_PROJECTED_IMPORTS,
            )
            .is_err()
        );

        let mut reserved = alloc::vec![0u8; 16];
        put_u64(&mut reserved, 0, 0x8000_0000_0001_0007);
        let section16 = [SectionHeader {
            virtual_size: 16,
            raw_size: 16,
            ..section()
        }];
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(
            parse_import_thunks(
                &mut module,
                &reserved,
                &section16,
                0x1000,
                "x",
                true,
                MAX_PROJECTED_IMPORTS,
            )
            .is_err()
        );

        let mut truncated = alloc::vec![0u8; 16];
        put_u64(&mut truncated, 0, 0x100e);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(
            parse_import_thunks(
                &mut module,
                &truncated,
                &section16,
                0x1000,
                "x",
                true,
                MAX_PROJECTED_IMPORTS,
            )
            .is_err()
        );

        let mut empty_name = alloc::vec![0u8; 24];
        put_u64(&mut empty_name, 0, 0x1010);
        let section24 = [SectionHeader {
            virtual_size: 24,
            raw_size: 24,
            ..section()
        }];
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(
            parse_import_thunks(
                &mut module,
                &empty_name,
                &section24,
                0x1000,
                "x",
                true,
                MAX_PROJECTED_IMPORTS,
            )
            .is_err()
        );

        let mut unterminated_name = alloc::vec![0u8; 20];
        put_u64(&mut unterminated_name, 0, 0x1010);
        unterminated_name
            .get_mut(18..20)
            .unwrap()
            .copy_from_slice(b"xx");
        let section20 = [SectionHeader {
            virtual_size: 20,
            raw_size: 20,
            ..section()
        }];
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(
            parse_import_thunks(
                &mut module,
                &unterminated_name,
                &section20,
                0x1000,
                "x",
                true,
                MAX_PROJECTED_IMPORTS,
            )
            .is_err()
        );

        let mut bounded = alloc::vec![0u8; 8];
        put_u64(&mut bounded, 0, 0x8000_0000_0000_0001);
        let bounded_section = [SectionHeader {
            virtual_size: 8,
            raw_size: 8,
            ..section()
        }];
        assert!(bounded_import_thunk_table(&bounded, &bounded_section, 0x1000, true, 0).is_err());
        assert!(
            validate_import_thunk_mirror(
                &bounded,
                &section16,
                0x1000,
                0x1000,
                true,
                MAX_PROJECTED_IMPORTS,
            )
            .is_err()
        );

        let mut different_shapes = alloc::vec![0u8; 24];
        put_u64(&mut different_shapes, 0, 0x8000_0000_0000_0001);
        let section_shapes = [SectionHeader {
            virtual_size: 24,
            raw_size: 24,
            ..section()
        }];
        assert!(
            validate_import_thunk_mirror(
                &different_shapes,
                &section_shapes,
                0x1000,
                0x1010,
                true,
                MAX_PROJECTED_IMPORTS,
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table mutations cover export and base-relocation rejection policy"
    )]
    fn export_and_reloc_malformed_paths_are_rejected() {
        let sections = [
            SectionHeader {
                name: ".edata".to_owned(),
                virtual_size: 0x60,
                raw_size: 0x60,
                ..section()
            },
            SectionHeader {
                name: ".text".to_owned(),
                virtual_address: 0x2000,
                virtual_size: 1,
                ..section()
            },
        ];
        let mut export_bytes = alloc::vec![0u8; 0x60];
        put_u32(&mut export_bytes, 12, 0x1028);
        put_u32(&mut export_bytes, 16, 1);
        put_u32(&mut export_bytes, 20, 0);
        put_u32(&mut export_bytes, 24, 1);
        put_u32(&mut export_bytes, 28, 0x1050);
        put_u32(&mut export_bytes, 32, 0x1040);
        put_u32(&mut export_bytes, 36, 0x1048);
        put_u32(&mut export_bytes, 0x40, 0x1058);
        put_u16(&mut export_bytes, 0x48, 0);
        export_bytes
            .get_mut(0x28..0x34)
            .unwrap()
            .copy_from_slice(b"stratum.exe\0");
        let dirs = dirs_with(DIRECTORY_EXPORT, 0x1000, 0x60);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(parse_exports(&mut module, &export_bytes, &sections, &dirs).is_err());

        put_u32(&mut export_bytes, 20, 1);
        put_u32(&mut export_bytes, 0x50, 0x2000);
        export_bytes
            .get_mut(0x58..0x5d)
            .unwrap()
            .copy_from_slice(b"main\0");
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        parse_exports(&mut module, &export_bytes, &sections, &dirs).unwrap();
        assert_eq!(module.exports().len(), 1);

        let mut characteristics = export_bytes.clone();
        put_u32(&mut characteristics, 0, 1);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(parse_exports(&mut module, &characteristics, &sections, &dirs).is_err());

        let short_sections = [
            SectionHeader {
                virtual_size: 20,
                ..sections[0].clone()
            },
            sections[1].clone(),
        ];
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(
            parse_exports(
                &mut module,
                &export_bytes,
                &short_sections,
                &dirs_with(DIRECTORY_EXPORT, 0x1000, 20),
            )
            .is_err()
        );

        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(
            parse_exports(
                &mut module,
                &export_bytes,
                &sections,
                &dirs_with(DIRECTORY_EXPORT, 0x1000, 0x50),
            )
            .is_err()
        );

        let unmapped_directory_sections = [
            SectionHeader {
                raw_size: 32,
                ..sections[0].clone()
            },
            sections[1].clone(),
        ];
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(
            parse_exports(
                &mut module,
                &export_bytes,
                &unmapped_directory_sections,
                &dirs,
            )
            .is_err()
        );

        for field in [12_usize, 28, 32, 36] {
            let mut malformed = export_bytes.clone();
            put_u32(&mut malformed, field, 0);
            let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
            assert!(parse_exports(&mut module, &malformed, &sections, &dirs).is_err());
        }

        let mut bad_ordinal = export_bytes.clone();
        put_u16(&mut bad_ordinal, 0x48, 1);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(parse_exports(&mut module, &bad_ordinal, &sections, &dirs).is_err());

        let mut bad_export_name = export_bytes.clone();
        put_u32(&mut bad_export_name, 0x40, 0);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(parse_exports(&mut module, &bad_export_name, &sections, &dirs).is_err());

        let mut empty_export_name = export_bytes.clone();
        *empty_export_name.get_mut(0x58).unwrap() = 0;
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(parse_exports(&mut module, &empty_export_name, &sections, &dirs).is_err());

        let mut second_forwarder = export_bytes.clone();
        put_u32(&mut second_forwarder, 20, 2);
        put_u32(&mut second_forwarder, 0x54, 0x1028);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(parse_exports(&mut module, &second_forwarder, &sections, &dirs).is_err());

        let mut bad_size = alloc::vec![0u8; 8];
        put_u32(&mut bad_size, 4, 7);
        let dirs = dirs_with(DIRECTORY_BASERELOC, 0x1000, 8);
        let reloc8 = [SectionHeader {
            name: ".reloc".to_owned(),
            virtual_size: 8,
            raw_size: 8,
            ..section()
        }];
        assert!(parse_relocs(&bad_size, &reloc8, &dirs, IMAGE_FILE_MACHINE_AMD64).is_err());

        let mut overrun = alloc::vec![0u8; 8];
        put_u32(&mut overrun, 4, 12);
        let dirs = dirs_with(DIRECTORY_BASERELOC, 0x1000, 8);
        assert!(parse_relocs(&overrun, &reloc8, &dirs, IMAGE_FILE_MACHINE_AMD64).is_err());

        let mut ok_block = alloc::vec![0u8; 12];
        put_u32(&mut ok_block, 0, 0x1000);
        put_u32(&mut ok_block, 4, 12);
        put_u16(&mut ok_block, 8, 0xa000);
        let dirs = dirs_with(DIRECTORY_BASERELOC, 0x1000, 12);
        let reloc12 = [SectionHeader {
            name: ".reloc".to_owned(),
            virtual_size: 12,
            raw_size: 12,
            ..section()
        }];
        parse_relocs(&ok_block, &reloc12, &dirs, IMAGE_FILE_MACHINE_AMD64).unwrap();
        let wrong_range = [SectionHeader {
            virtual_size: 8,
            ..reloc12[0].clone()
        }];
        assert!(parse_relocs(&ok_block, &wrong_range, &dirs, IMAGE_FILE_MACHINE_AMD64).is_err());

        let mut two_pages = alloc::vec![0u8; 24];
        for offset in [0_usize, 12] {
            put_u32(&mut two_pages, offset, 0x1000);
            put_u32(&mut two_pages, offset + 4, 12);
            put_u16(&mut two_pages, offset + 8, 0xa000);
        }
        assert!(
            validate_base_relocation_bytes(&two_pages, IMAGE_FILE_MACHINE_AMD64, &[(0x1000, 8)],)
                .is_err()
        );

        let mut bad_padding = alloc::vec![0u8; 12];
        put_u32(&mut bad_padding, 0, 0x1000);
        put_u32(&mut bad_padding, 4, 12);
        assert!(
            validate_base_relocation_bytes(&bad_padding, IMAGE_FILE_MACHINE_AMD64, &[(0x1000, 8)],)
                .is_err()
        );

        let mut pe32_reloc = alloc::vec![0u8; 12];
        put_u32(&mut pe32_reloc, 0, 0x1000);
        put_u32(&mut pe32_reloc, 4, 12);
        put_u16(&mut pe32_reloc, 8, 0x3000);
        validate_base_relocation_bytes(&pe32_reloc, IMAGE_FILE_MACHINE_I386, &[(0x1000, 4)])
            .unwrap();

        put_u16(&mut pe32_reloc, 8, 0x4000);
        assert!(
            validate_base_relocation_bytes(&pe32_reloc, IMAGE_FILE_MACHINE_I386, &[(0x1000, 4)],)
                .is_err()
        );

        let mut bad_order = alloc::vec![0u8; 16];
        put_u32(&mut bad_order, 0, 0x1000);
        put_u32(&mut bad_order, 4, 16);
        put_u16(&mut bad_order, 8, 0xa002);
        put_u16(&mut bad_order, 10, 0xa001);
        assert!(
            validate_base_relocation_bytes(&bad_order, IMAGE_FILE_MACHINE_AMD64, &[(0x1000, 16)],)
                .is_err()
        );
    }

    fn write_symbol_entry(
        w: &mut ByteWriter,
        name: &[u8],
        value: u32,
        section_number: u16,
        ty: u16,
        class: u8,
    ) {
        w.write_bytes(name);
        w.write_u32(value);
        w.write_u16(section_number);
        w.write_u16(ty);
        w.write_u8(class);
        w.write_u8(0);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table exercises every representable COFF symbol projection"
    )]
    fn symbol_table_covers_long_names_and_all_symbol_kinds() {
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let section_id = module
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0x1000,
                align: 1,
                flags: SectionFlags::code(),
                data: alloc::vec![0xC3],
                size: 1,
            })
            .unwrap();
        let ids = [section_id];
        let mut w = ByteWriter::new(Endianness::Little);
        w.write_zeros(4).unwrap();
        write_symbol_entry(
            &mut w,
            &[0, 0, 0, 0, 4, 0, 0, 0],
            0,
            0,
            SYM_DTYPE_FUNCTION,
            SYM_CLASS_EXTERNAL,
        );
        write_symbol_entry(
            &mut w,
            b"local\0\0\0",
            0,
            SYM_SECTION_ABSOLUTE,
            SYM_DTYPE_FUNCTION,
            SYM_CLASS_STATIC,
        );
        write_symbol_entry(
            &mut w,
            b"func\0\0\0\0",
            1,
            1,
            SYM_DTYPE_FUNCTION,
            SYM_CLASS_EXTERNAL,
        );
        write_symbol_entry(&mut w, b".text\0\0\0", 0, 1, 0, SYM_CLASS_STATIC);
        write_symbol_entry(&mut w, b"object\0\0", 1, 1, 0, SYM_CLASS_STATIC);
        write_symbol_entry(
            &mut w,
            b"common\0\0",
            16,
            SYM_SECTION_UNDEFINED,
            0,
            SYM_CLASS_EXTERNAL,
        );
        write_symbol_entry(
            &mut w,
            b"extern\0\0",
            0,
            SYM_SECTION_UNDEFINED,
            0,
            SYM_CLASS_EXTERNAL,
        );
        w.write_u32(14);
        w.write_bytes(b"long_name\0");
        let bytes = w.finish().unwrap();
        let headers = Headers {
            machine: IMAGE_FILE_MACHINE_AMD64,
            sections: 1,
            symbol_ptr: 4,
            symbol_count: 7,
            optional_size: OPTIONAL_HEADER_SIZE_PE32PLUS,
            size_of_code: 0,
            size_of_initialized_data: 0,
            size_of_uninitialized_data: 0,
            entry: 0,
            base_of_code: 0,
            base_of_data: None,
            size_of_image: 0,
            header_size: 0,
            is_pe32_plus: true,
            directories: [Directory { rva: 0, size: 0 }; 16],
        };
        parse_symbols(&mut module, &bytes, &[section()], &ids, &headers).unwrap();
        assert_eq!(module.symbol_count(), 7);
        let common = module
            .symbols()
            .find(|(_, symbol)| module.resolve(symbol.name).ok() == Some("common"))
            .unwrap()
            .1;
        assert!(common.flags.common);
        assert_eq!((common.value, common.size), (1, 16));

        assert_eq!(
            coff_symbol_section(SYM_SECTION_UNDEFINED, &ids).unwrap(),
            CoffSymbolSection::Undefined
        );
        assert_eq!(
            coff_symbol_section(SYM_SECTION_ABSOLUTE, &ids).unwrap(),
            CoffSymbolSection::Absolute
        );
        assert!(coff_symbol_section(SYM_SECTION_DEBUG, &ids).is_err());
        assert!(coff_symbol_section(2, &ids).is_err());
        assert!(coff_symbol_section(0xfffd, &ids).is_err());

        let mut typed_common = bytes.clone();
        put_u16(&mut typed_common, 4 + 5 * 18 + 14, SYM_DTYPE_FUNCTION);
        assert!(parse_symbols(&mut module, &typed_common, &[section()], &ids, &headers).is_err());
    }

    #[test]
    fn multiple_text_sections_and_wide_import_thunk_edges() {
        // Multiple executable sections exercise the second-text-section branch (`base_of_code != 0`)
        // and execute-only section exercises `flags.read == false` in `validate_section_characteristics`.
        let text1 = SectionHeader {
            name: ".text".to_owned(),
            virtual_size: 16,
            virtual_address: SECTION_ALIGNMENT,
            raw_size: FILE_ALIGNMENT,
            raw_ptr: FILE_ALIGNMENT,
            reloc_ptr: 0,
            reloc_count: 0,
            characteristics: SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ,
        };
        let text2 = SectionHeader {
            name: ".text2".to_owned(),
            virtual_size: 16,
            virtual_address: SECTION_ALIGNMENT * 2,
            raw_size: FILE_ALIGNMENT,
            raw_ptr: FILE_ALIGNMENT * 2,
            reloc_ptr: 0,
            reloc_count: 0,
            characteristics: SCN_CNT_CODE | SCN_MEM_EXECUTE,
        };
        let headers = Headers {
            machine: IMAGE_FILE_MACHINE_AMD64,
            sections: 2,
            symbol_ptr: 0,
            symbol_count: 0,
            optional_size: OPTIONAL_HEADER_SIZE_PE32PLUS,
            size_of_code: FILE_ALIGNMENT * 2,
            size_of_initialized_data: 0,
            size_of_uninitialized_data: 0,
            entry: SECTION_ALIGNMENT,
            base_of_code: SECTION_ALIGNMENT,
            base_of_data: None,
            size_of_image: SECTION_ALIGNMENT * 3,
            header_size: FILE_ALIGNMENT,
            is_pe32_plus: true,
            directories: [Directory { rva: 0, size: 0 }; 16],
        };
        validate_image_layout(&headers, &[text1, text2]).unwrap();

        // PE32+ import thunk with high 32-bit value (not ordinal) exceeds u32 RVA range
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let mut thunk_bytes = Vec::new();
        thunk_bytes.extend_from_slice(&0x0000_0001_0000_1000_u64.to_le_bytes());
        thunk_bytes.extend_from_slice(&0_u64.to_le_bytes());
        let thunk_section = SectionHeader {
            name: ".idata".to_owned(),
            virtual_size: 16,
            virtual_address: SECTION_ALIGNMENT,
            raw_size: 16,
            raw_ptr: 0,
            reloc_ptr: 0,
            reloc_count: 0,
            characteristics: SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ,
        };
        assert!(
            parse_import_thunks(
                &mut module,
                &thunk_bytes,
                &[thunk_section],
                SECTION_ALIGNMENT,
                "kernel32.dll",
                true,
                8,
            )
            .is_err()
        );
    }

    #[test]
    fn non_utf8_names_and_paths_are_rejected() {
        // Non-UTF-8 section name
        let mut raw_header = [0_u8; 40];
        raw_header[0] = 0xff;
        let mut header_reader = ByteReader::new(&raw_header, Endianness::Little);
        assert!(read_section_headers(&mut header_reader, 1).is_err());

        // Non-UTF-8 RSDS path
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let mut rsds = Vec::new();
        rsds.extend_from_slice(b"RSDS");
        rsds.extend_from_slice(&[0_u8; 16]);
        rsds.extend_from_slice(&1_u32.to_le_bytes());
        rsds.extend_from_slice(&[0xff, 0]);
        assert!(parse_codeview_debug(&mut module, &rsds).is_err());

        // Non-UTF-8 inline COFF symbol name
        assert!(symbol_name(&[], 0, 0, &[0xff, 0, 0, 0, 0, 0, 0, 0]).is_err());

        // Non-UTF-8 directory string and section string
        let bad_string_bytes = [0xff_u8, 0];
        let str_section = SectionHeader {
            name: ".rdata".to_owned(),
            virtual_size: 2,
            virtual_address: SECTION_ALIGNMENT,
            raw_size: 2,
            raw_ptr: 0,
            reloc_ptr: 0,
            reloc_count: 0,
            characteristics: SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ,
        };
        assert!(
            c_string_in_rva_range(
                &bad_string_bytes,
                core::slice::from_ref(&str_section),
                SECTION_ALIGNMENT,
                SECTION_ALIGNMENT,
                SECTION_ALIGNMENT + 2,
                "export name",
            )
            .is_err()
        );
        assert!(
            c_string_in_mapped_section(
                &bad_string_bytes,
                core::slice::from_ref(&str_section),
                SECTION_ALIGNMENT,
                "import name",
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "branch-completion test exercises all remaining reader condition outcomes together"
    )]
    fn reader_branch_outcomes_are_fully_exercised() {
        // Section header with reloc_count == 0 and reloc_ptr != 0, and virtual_address < minimum_rva
        let canonical = sample_bytes();
        let pe = pe_offset(&canonical);
        let optional_size = usize::from(read_u16_at(&canonical, pe + 4 + 16).unwrap());
        let section_table = pe + 4 + 20 + optional_size;

        let mut reloc_ptr_only = canonical.clone();
        put_u32(&mut reloc_ptr_only, section_table + 24, 1);
        put_u16(&mut reloc_ptr_only, section_table + 32, 0);
        assert!(read(&reloc_ptr_only).is_err());

        let mut low_rva = canonical;
        put_u32(&mut low_rva, section_table + 12, 0);
        assert!(read(&low_rva).is_err());

        // Exact virtual_size == raw_size (no trailing raw padding check)
        let exact_raw = SectionHeader {
            virtual_size: 4,
            raw_size: 4,
            ..section()
        };
        validate_section_materialization(&[0xaa; 4], &[exact_raw]).unwrap();

        // classify_section with SCN_MEM_EXECUTE without SCN_CNT_CODE
        let exec_data = SectionHeader {
            characteristics: SCN_CNT_INITIALIZED_DATA | SCN_MEM_EXECUTE | SCN_MEM_READ,
            ..section()
        };
        assert_eq!(classify_section(&exec_data), SectionKind::Text);

        // Import descriptors with original_first_thunk == 0 failing timestamp, forwarder_chain, and first_thunk checks
        let idata_sections = [SectionHeader {
            name: ".idata".to_owned(),
            virtual_size: 40,
            raw_size: 40,
            ..section()
        }];
        let idata_dirs = dirs_with(DIRECTORY_IMPORT, 0x1000, 40);
        for (field_offset, value) in [(4_usize, 1_u32), (8, 1), (16, 0x1028)] {
            let mut desc = alloc::vec![0u8; 40];
            put_u32(&mut desc, field_offset, value);
            let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86());
            assert!(
                parse_imports(
                    &mut module,
                    &desc,
                    &idata_sections,
                    &idata_dirs,
                    false,
                    MAX_PROJECTED_IMPORTS,
                )
                .is_err()
            );
        }

        // Export table: name_count == 0, name_count > address_count, and sparse unused slot (address == 0)
        let edata_sections = [
            SectionHeader {
                name: ".edata".to_owned(),
                virtual_size: 0x60,
                raw_size: 0x60,
                ..section()
            },
            SectionHeader {
                name: ".text".to_owned(),
                virtual_address: 0x2000,
                virtual_size: 1,
                ..section()
            },
        ];
        let mut export_bytes = alloc::vec![0u8; 0x60];
        put_u32(&mut export_bytes, 12, 0x1028);
        put_u32(&mut export_bytes, 16, 1);
        put_u32(&mut export_bytes, 20, 1);
        put_u32(&mut export_bytes, 24, 0);
        put_u32(&mut export_bytes, 28, 0x1050);
        put_u32(&mut export_bytes, 32, 0x1040);
        put_u32(&mut export_bytes, 36, 0x1048);
        put_u32(&mut export_bytes, 0x40, 0x1058);
        put_u16(&mut export_bytes, 0x48, 0);
        put_u32(&mut export_bytes, 0x50, 0x2000);
        export_bytes
            .get_mut(0x28..0x34)
            .unwrap()
            .copy_from_slice(b"stratum.exe\0");
        export_bytes
            .get_mut(0x58..0x5d)
            .unwrap()
            .copy_from_slice(b"main\0");
        let edata_dirs = dirs_with(DIRECTORY_EXPORT, 0x1000, 0x60);

        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(parse_exports(&mut module, &export_bytes, &edata_sections, &edata_dirs).is_err());

        let mut more_names = export_bytes.clone();
        put_u32(&mut more_names, 24, 2);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(parse_exports(&mut module, &more_names, &edata_sections, &edata_dirs).is_err());

        let mut sparse_exports = export_bytes;
        put_u32(&mut sparse_exports, 20, 2);
        put_u32(&mut sparse_exports, 24, 1);
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        parse_exports(&mut module, &sparse_exports, &edata_sections, &edata_dirs).unwrap();
        assert_eq!(module.exports().len(), 1);

        // Base relocation validation edges
        let mut unaligned_block = alloc::vec![0u8; 10];
        put_u32(&mut unaligned_block, 0, 0x1000);
        put_u32(&mut unaligned_block, 4, 10);
        assert!(
            validate_base_relocation_bytes(
                &unaligned_block,
                IMAGE_FILE_MACHINE_AMD64,
                &[(0x1000, 16)],
            )
            .is_err()
        );

        let mut unaligned_page = alloc::vec![0u8; 12];
        put_u32(&mut unaligned_page, 0, 0x1001);
        put_u32(&mut unaligned_page, 4, 12);
        put_u16(&mut unaligned_page, 8, 0xa000);
        assert!(
            validate_base_relocation_bytes(
                &unaligned_page,
                IMAGE_FILE_MACHINE_AMD64,
                &[(0x1000, 16)],
            )
            .is_err()
        );

        let mut nonzero_pad = alloc::vec![0u8; 12];
        put_u32(&mut nonzero_pad, 0, 0x1000);
        put_u32(&mut nonzero_pad, 4, 12);
        put_u16(&mut nonzero_pad, 8, 0xa000);
        put_u16(&mut nonzero_pad, 10, 0x0001);
        assert!(
            validate_base_relocation_bytes(&nonzero_pad, IMAGE_FILE_MACHINE_AMD64, &[(0x1000, 16)])
                .is_err()
        );

        // Strictly increasing pages and strictly increasing offsets within a block
        let mut multi_reloc = alloc::vec![0u8; 24];
        put_u32(&mut multi_reloc, 0, 0x1000);
        put_u32(&mut multi_reloc, 4, 12);
        put_u16(&mut multi_reloc, 8, 0xa000);
        put_u16(&mut multi_reloc, 10, 0xa008);
        put_u32(&mut multi_reloc, 12, 0x2000);
        put_u32(&mut multi_reloc, 16, 12);
        put_u16(&mut multi_reloc, 20, 0xa000);
        validate_base_relocation_bytes(
            &multi_reloc,
            IMAGE_FILE_MACHINE_AMD64,
            &[(0x1000, 16), (0x2000, 8)],
        )
        .unwrap();

        // Debug directory: .cvdbg with mismatched virtual_address, and RSDS missing NUL terminator
        let cvdbg_sections = [SectionHeader {
            name: ".cvdbg".to_owned(),
            virtual_address: 0x1000,
            ..section()
        }];
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        assert!(
            parse_debug(
                &mut module,
                &[0u8; 0x100],
                &cvdbg_sections,
                &dirs_with(DIRECTORY_DEBUG, 0x2000, 28),
            )
            .is_err()
        );

        let mut unterminated_rsds = alloc::vec![0u8; 26];
        unterminated_rsds
            .get_mut(..4)
            .unwrap()
            .copy_from_slice(b"RSDS");
        *unterminated_rsds.get_mut(25).unwrap() = b'a';
        assert!(parse_codeview_debug(&mut module, &unterminated_rsds).is_err());

        // Defined non-function symbol with value == 0 whose name does not start with '.'
        let mut sym_module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let data_name = sym_module.intern(".data").unwrap();
        let data_id = sym_module
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0x1000,
                align: 1,
                flags: SectionFlags::data(),
                data: alloc::vec![1],
                size: 1,
            })
            .unwrap();
        let mut w = ByteWriter::new(Endianness::Little);
        w.write_zeros(4).unwrap();
        write_symbol_entry(&mut w, b"zero_obj", 0, 1, 0, SYM_CLASS_STATIC);
        w.write_u32(4);
        let sym_bytes = w.finish().unwrap();
        let sym_headers = Headers {
            machine: IMAGE_FILE_MACHINE_AMD64,
            sections: 1,
            symbol_ptr: 4,
            symbol_count: 1,
            optional_size: OPTIONAL_HEADER_SIZE_PE32PLUS,
            size_of_code: 0,
            size_of_initialized_data: 0,
            size_of_uninitialized_data: 0,
            entry: 0,
            base_of_code: 0,
            base_of_data: None,
            size_of_image: 0,
            header_size: 0,
            is_pe32_plus: true,
            directories: [Directory { rva: 0, size: 0 }; 16],
        };
        parse_symbols(
            &mut sym_module,
            &sym_bytes,
            &[section()],
            &[data_id],
            &sym_headers,
        )
        .unwrap();
        let parsed_sym = sym_module.symbols().next().unwrap().1;
        assert_eq!(parsed_sym.kind, SymbolKind::Object);

        // c_string_in_rva_range with rva >= range_end
        assert!(
            c_string_in_rva_range(b"x\0", &[section()], 0x1100, 0x1000, 0x1100, "test").is_err()
        );
    }
}

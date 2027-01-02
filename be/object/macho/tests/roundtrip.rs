//! Round-trip fidelity tests for the Mach-O codec.

use stratum_macho::consts::{
    CPU_SUBTYPE_X86_64_ALL, CPU_TYPE_X86_64, LC_BUILD_VERSION, LC_CODE_SIGNATURE,
    LC_DYLD_INFO_ONLY, LC_DYSYMTAB, LC_LOAD_DYLIB, LC_LOAD_DYLINKER, LC_LOAD_WEAK_DYLIB, LC_MAIN,
    LC_REQ_DYLD, LC_SEGMENT_64, LC_SYMTAB, LC_UNIXTHREAD, MH_EXECUTE, MH_FLAGS, MH_MAGIC_64, N_EXT,
    N_UNDF, SECTION_TYPE_MASK, THREAD_COMMAND_HEADER_SIZE, X86_THREAD_STATE64,
    X86_THREAD_STATE64_COUNT,
};
use stratum_macho::{MachO, read, samples, write};
use stratum_oir::{
    BinaryFormat, Export, ExternalDebugFile, Import, ObjectKind, ObjectModule, OirBridge,
    RelocKind, Relocation, Section, SectionFlags, SectionKind, Segment, SymbolBinding, SymbolEntry,
    SymbolFlags, SymbolKind, SymbolVisibility, TargetSpec, TlsTemplate,
};

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(
        bytes.get(offset..end).and_then(|s| s.try_into().ok())?,
    ))
}

fn symtab_offset(bytes: &[u8]) -> Option<usize> {
    let command_count = usize::try_from(read_u32(bytes, 16)?).ok()?;
    let mut offset = 32usize;
    for _ in 0..command_count {
        let command = read_u32(bytes, offset)?;
        let size = usize::try_from(read_u32(bytes, offset.checked_add(4)?)?).ok()?;
        if command == LC_SYMTAB {
            return usize::try_from(read_u32(bytes, offset.checked_add(8)?)?).ok();
        }
        offset = offset.checked_add(size)?;
    }
    None
}

fn load_command_offset(bytes: &[u8], wanted: u32) -> Option<usize> {
    let command_count = usize::try_from(read_u32(bytes, 16)?).ok()?;
    let mut offset = if read_u32(bytes, 0)? == 0xFEED_FACF {
        32usize
    } else {
        28
    };
    for _ in 0..command_count {
        let command = read_u32(bytes, offset)?;
        let size = usize::try_from(read_u32(bytes, offset.checked_add(4)?)?).ok()?;
        if command == wanted {
            return Some(offset);
        }
        offset = offset.checked_add(size)?;
    }
    None
}

fn first_section_offset(bytes: &[u8]) -> Option<usize> {
    let command_count = usize::try_from(read_u32(bytes, 16)?).ok()?;
    let mut offset = 32usize;
    for _ in 0..command_count {
        let command = read_u32(bytes, offset)?;
        let size = usize::try_from(read_u32(bytes, offset.checked_add(4)?)?).ok()?;
        if command == LC_SEGMENT_64 && read_u32(bytes, offset.checked_add(64)?)? != 0 {
            return offset.checked_add(72);
        }
        offset = offset.checked_add(size)?;
    }
    None
}

fn self_round_trip(module: &ObjectModule) -> TestResult {
    let first = write(module)?;
    let reparsed = read(&first)?;
    let second = write(&reparsed)?;
    if first != second {
        return Err(std::io::Error::other("round-tripped bytes changed").into());
    }
    let rereparsed = read(&second)?;
    if reparsed.dump() != rereparsed.dump() {
        return Err(std::io::Error::other("round-tripped dump changed").into());
    }
    Ok(())
}

fn rich_x86_64_module() -> stratum_oir::Result<ObjectModule> {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let text_name = module.intern("__text")?;
    let data_name = module.intern("__data")?;
    let bss_name = module.intern("__bss")?;
    let text = module.add_section(Section {
        name: text_name,
        kind: SectionKind::Text,
        address: 0,
        align: 4,
        flags: SectionFlags::code(),
        data: vec![0x90, 0x90, 0x90, 0xC3],
        size: 4,
    })?;
    let data = module.add_section(Section {
        name: data_name,
        kind: SectionKind::Data,
        address: 0,
        align: 8,
        flags: SectionFlags::data(),
        data: vec![1, 2, 3, 4, 5, 6, 7, 8],
        size: 8,
    })?;
    module.add_section(Section {
        name: bss_name,
        kind: SectionKind::Bss,
        address: 0,
        align: 8,
        flags: SectionFlags::data(),
        data: Vec::new(),
        size: 16,
    })?;
    let start_name = module.intern("_start")?;
    let data_sym_name = module.intern("_global_data")?;
    let puts_name = module.intern("_puts")?;
    let lib_name = module.intern("/usr/lib/libSystem.B.dylib")?;
    module.add_symbol(SymbolEntry {
        name: start_name,
        value: 0,
        size: 0,
        section: Some(text),
        kind: SymbolKind::None,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::exported(),
    })?;
    module.add_export(Export {
        name: start_name,
        address: 0,
        ordinal: None,
    });
    module.add_symbol(SymbolEntry {
        name: data_sym_name,
        value: 0,
        size: 0,
        section: Some(data),
        kind: SymbolKind::None,
        binding: SymbolBinding::Local,
        flags: SymbolFlags::none(),
    })?;
    module.add_symbol(SymbolEntry {
        name: puts_name,
        value: 0,
        size: 0,
        section: None,
        kind: SymbolKind::None,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::imported(),
    })?;
    module.add_import(Import {
        library: lib_name,
        name: puts_name,
        ordinal: None,
        hint: None,
    });
    Ok(module)
}

#[test]
fn write_read_write_is_byte_idempotent() {
    let module = samples::hello_world_aarch64_macos().unwrap();
    self_round_trip(&module).unwrap();
}

#[test]
fn semantic_dump_stabilises_after_round_trip() {
    let module = samples::hello_world_aarch64_macos().unwrap();
    let bytes = MachO.write(&module).unwrap();
    let reparsed = MachO.read(&bytes).unwrap();
    let bytes2 = MachO.write(&reparsed).unwrap();
    let rereparsed = MachO.read(&bytes2).unwrap();
    assert_eq!(reparsed.dump(), rereparsed.dump());
}

#[test]
fn all_self_emitted_samples_are_byte_idempotent() {
    self_round_trip(&samples::hello_world_aarch64_macos().unwrap()).unwrap();
    self_round_trip(&samples::hello_world_x86_64_macos().unwrap()).unwrap();
    self_round_trip(&samples::empty_i386_macos().unwrap()).unwrap();
    self_round_trip(&samples::empty_arm_macos().unwrap()).unwrap();
}

#[test]
fn reader_rejects_noncanonical_dylib_command_flavors() {
    let mut bytes = write(&rich_x86_64_module().unwrap()).unwrap();
    let command = load_command_offset(&bytes, LC_LOAD_DYLIB).unwrap();
    bytes
        .get_mut(command..command + 4)
        .unwrap()
        .copy_from_slice(&LC_LOAD_WEAK_DYLIB.to_le_bytes());

    assert!(read(&bytes).is_err());
}

#[test]
fn reader_rejects_unknown_dyld_required_load_commands() {
    let mut bytes = write(&samples::hello_world_aarch64_macos().unwrap()).unwrap();
    let command = load_command_offset(&bytes, LC_BUILD_VERSION).unwrap();
    let unknown_required = LC_REQ_DYLD | 0x7FFF;
    bytes
        .get_mut(command..command + 4)
        .unwrap()
        .copy_from_slice(&unknown_required.to_le_bytes());

    assert!(read(&bytes).is_err());
}

#[test]
fn reader_rejects_noncanonical_header_and_segment_private_fields() {
    let canonical = write(&samples::hello_world_aarch64_macos().unwrap()).unwrap();
    for offset in [8_usize, 24, 28] {
        let mut mutated = canonical.clone();
        *mutated.get_mut(offset).unwrap() ^= 1;
        assert!(
            read(&mutated).is_err(),
            "accepted header mutation at {offset}"
        );
    }

    let segment = load_command_offset(&canonical, LC_SEGMENT_64).unwrap();
    for offset in [segment + 56, segment + 68] {
        let mut mutated = canonical.clone();
        *mutated.get_mut(offset).unwrap() ^= 1;
        assert!(
            read(&mutated).is_err(),
            "accepted segment mutation at {offset}"
        );
    }
}

#[test]
fn reader_rejects_noncanonical_runtime_load_command_payloads() {
    let canonical = write(&samples::hello_world_aarch64_macos().unwrap()).unwrap();
    for (command, field) in [
        (LC_LOAD_DYLINKER, 12_usize),
        (LC_BUILD_VERSION, 8),
        (LC_DYLD_INFO_ONLY, 8),
        (LC_DYSYMTAB, 32),
    ] {
        let mut mutated = canonical.clone();
        let command = load_command_offset(&mutated, command).unwrap();
        *mutated.get_mut(command + field).unwrap() ^= 1;
        assert!(read(&mutated).is_err());
    }

    let mut signature = canonical;
    let command = load_command_offset(&signature, LC_CODE_SIGNATURE).unwrap();
    let blob = usize::try_from(read_u32(&signature, command + 8).unwrap()).unwrap();
    *signature.last_mut().unwrap() ^= 1;
    assert!(blob < signature.len());
    assert!(read(&signature).is_err());
}

#[test]
fn reader_rejects_duplicate_singletons_and_missing_required_commands() {
    for (singleton, replacement) in [
        (LC_LOAD_DYLINKER, LC_LOAD_DYLIB),
        (LC_BUILD_VERSION, LC_MAIN),
        (LC_DYLD_INFO_ONLY, LC_DYSYMTAB),
    ] {
        let mut bytes = write(&rich_x86_64_module().unwrap()).unwrap();
        let replacement = load_command_offset(&bytes, replacement).unwrap();
        bytes
            .get_mut(replacement..replacement + 4)
            .unwrap()
            .copy_from_slice(&singleton.to_le_bytes());
        assert!(read(&bytes).is_err());
    }

    let mut missing_signature = write(&samples::hello_world_x86_64_macos().unwrap()).unwrap();
    let signature = load_command_offset(&missing_signature, LC_CODE_SIGNATURE).unwrap();
    let signature_command_size = read_u32(&missing_signature, signature + 4).unwrap();
    let command_count = read_u32(&missing_signature, 16).unwrap();
    let load_command_bytes = read_u32(&missing_signature, 20).unwrap();
    assert_eq!(
        signature + usize::try_from(signature_command_size).unwrap(),
        32 + usize::try_from(load_command_bytes).unwrap()
    );
    missing_signature
        .get_mut(16..20)
        .unwrap()
        .copy_from_slice(&(command_count - 1).to_le_bytes());
    missing_signature
        .get_mut(20..24)
        .unwrap()
        .copy_from_slice(&(load_command_bytes - signature_command_size).to_le_bytes());
    assert!(read(&missing_signature).is_err());
}

#[test]
fn reader_rejects_unrepresentable_section_types_flags_and_reserved_fields() {
    let canonical = write(&samples::hello_world_aarch64_macos().unwrap()).unwrap();
    let section = first_section_offset(&canonical).unwrap();

    let mut section_type = canonical.clone();
    let flags = read_u32(&section_type, section + 64).unwrap();
    section_type
        .get_mut(section + 64..section + 68)
        .unwrap()
        .copy_from_slice(&((flags & !SECTION_TYPE_MASK) | 2).to_le_bytes());
    assert!(read(&section_type).is_err());

    let mut reserved = canonical;
    *reserved.get_mut(section + 68).unwrap() = 1;
    assert!(read(&reserved).is_err());
}

#[test]
fn x86_section_image_round_trips() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86());
    let text_name = module.intern("__text").unwrap();
    module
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

    self_round_trip(&module).unwrap();
}

#[test]
fn rich_module_preserves_symbols_imports_and_sections() {
    let first = write(&rich_x86_64_module().unwrap()).unwrap();
    let parsed = read(&first).unwrap();
    assert_eq!(parsed.section_count(), 3);
    assert_eq!(parsed.symbol_count(), 3);
    assert_eq!(parsed.relocation_count(), 0);
    assert_eq!(parsed.imports().len(), 1);
    assert_eq!(parsed.exports().len(), 1);
    let symbol_names = parsed
        .symbols()
        .map(|(_, symbol)| parsed.resolve(symbol.name).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(symbol_names, ["_global_data", "_start", "_puts"]);
    let second = write(&parsed).unwrap();
    assert_eq!(first, second);
}

#[test]
fn bss_vm_range_does_not_overlap_file_backed_data() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let bss_name = module.intern("__bss").unwrap();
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
    let data_name = module.intern("__data").unwrap();
    module
        .add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: 0,
            align: 8,
            flags: SectionFlags::data(),
            data: vec![1; 8],
            size: 8,
        })
        .unwrap();

    let parsed = read(&write(&module).unwrap()).unwrap();
    let (_, data) = parsed
        .sections()
        .find(|(_, section)| parsed.resolve(section.name).unwrap() == "__data")
        .unwrap();
    let (_, bss) = parsed
        .sections()
        .find(|(_, section)| parsed.resolve(section.name).unwrap() == "__bss")
        .unwrap();
    assert!(data.address + data.size <= bss.address);
    assert_eq!(data.data, [1; 8]);
    assert_eq!(bss.data, [] as [u8; 0]);
    assert_eq!(bss.size, 16);
}

#[test]
fn executable_writer_rejects_unlinked_implicit_addends() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let data_name = module.intern("__data").unwrap();
    let data = module
        .add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: 0,
            align: 8,
            flags: SectionFlags::data(),
            data: vec![0; 16],
            size: 16,
        })
        .unwrap();
    let symbol_name = module.intern("_external").unwrap();
    let symbol = module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags {
                undefined: true,
                ..SymbolFlags::none()
            },
        })
        .unwrap();
    module
        .add_relocation(Relocation {
            section: data,
            offset: 0,
            symbol,
            kind: RelocKind::Absolute64,
            addend: -8,
        })
        .unwrap();
    module
        .add_relocation(Relocation {
            section: data,
            offset: 8,
            symbol,
            kind: RelocKind::Relative32,
            addend: -4,
        })
        .unwrap();

    assert!(write(&module).is_err());
}

#[test]
fn executable_writer_rejects_zero_addend_and_overlapping_relocations() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let section_name = module.intern("__data").unwrap();
    let section = module
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Data,
            address: 0,
            align: 4,
            flags: SectionFlags::data(),
            data: vec![0x78, 0x56, 0x34, 0x12],
            size: 4,
        })
        .unwrap();
    let symbol_name = module.intern("_external_zero").unwrap();
    let symbol = module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags {
                undefined: true,
                ..SymbolFlags::none()
            },
        })
        .unwrap();
    module
        .add_relocation(Relocation {
            section,
            offset: 0,
            symbol,
            kind: RelocKind::Absolute32,
            addend: 0,
        })
        .unwrap();

    assert!(write(&module).is_err());

    module
        .add_relocation(Relocation {
            section,
            offset: 0,
            symbol,
            kind: RelocKind::Relative32,
            addend: 0,
        })
        .unwrap();
    assert!(write(&module).is_err());
}

#[test]
fn writer_rejects_lossy_names_debug_segments_and_32_bit_values() {
    let mut nul = samples::hello_world_x86_64_macos().unwrap();
    let bad_name = nul.intern("__bad\0name").unwrap();
    let section = nul.sections().next().unwrap().0;
    nul.section_mut(section).name = bad_name;
    assert!(write(&nul).is_err());

    let mut debug = samples::hello_world_x86_64_macos().unwrap();
    debug
        .debug_mut()
        .add_external_file(ExternalDebugFile::pdb("debug.pdb".into(), [1; 16], 1));
    assert!(write(&debug).is_err());

    let mut segment = samples::hello_world_x86_64_macos().unwrap();
    let segment_name = segment.intern("__TEXT").unwrap();
    segment.add_segment(Segment {
        name: segment_name,
        address: 1,
        vm_size: 1,
        flags: SectionFlags::read_only(),
        sections: Vec::new(),
    });
    assert!(write(&segment).is_err());

    let mut exact = samples::hello_world_x86_64_macos().unwrap();
    let exact_name = exact.intern("abcdefghijklmnop").unwrap();
    let exact_section = exact.sections().next().unwrap().0;
    exact.section_mut(exact_section).name = exact_name;
    assert!(write(&exact).is_ok());
    let long_name = exact.intern("abcdefghijklmnopq").unwrap();
    exact.section_mut(exact_section).name = long_name;
    assert!(write(&exact).is_err());

    for target in [TargetSpec::x86(), TargetSpec::arm()] {
        let mut narrow = ObjectModule::new(BinaryFormat::MachO, target);
        let name = narrow.intern("oversized").unwrap();
        narrow
            .add_symbol(SymbolEntry {
                name,
                value: u64::from(u32::MAX) + 1,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(write(&narrow).is_err());
    }
}

#[test]
fn initialized_bss_is_rejected() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let name = module.intern("__bss").unwrap();
    module
        .add_section(Section {
            name,
            kind: SectionKind::Bss,
            address: 0,
            align: 1,
            flags: SectionFlags::data(),
            data: vec![1],
            size: 1,
        })
        .unwrap();
    assert!(write(&module).is_err());
}

#[test]
fn oversized_initialized_section_data_is_rejected_instead_of_truncated() {
    for (name, kind, flags) in [
        ("__text", SectionKind::Text, SectionFlags::code()),
        ("__data", SectionKind::Data, SectionFlags::data()),
        (
            "__debug_info",
            SectionKind::Debug,
            SectionFlags::read_only(),
        ),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        let name = module.intern(name).unwrap();
        module
            .add_section(Section {
                name,
                kind,
                address: 0,
                align: 1,
                flags,
                data: vec![0xAA, 0xBB],
                size: 1,
            })
            .unwrap();

        assert!(write(&module).is_err(), "{kind:?} must not be truncated");
    }
}

#[test]
fn undersized_initialized_sections_are_rejected_instead_of_overlapping() {
    for (name, kind, flags) in [
        ("__text", SectionKind::Text, SectionFlags::code()),
        ("__data", SectionKind::Data, SectionFlags::data()),
        (
            "__debug_info",
            SectionKind::Debug,
            SectionFlags::read_only(),
        ),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        let name = module.intern(name).unwrap();
        module
            .add_section(Section {
                name,
                kind,
                address: 0,
                align: 1,
                flags,
                data: vec![0xAA],
                size: 8,
            })
            .unwrap();

        assert!(write(&module).is_err(), "{kind:?} must not grow implicitly");
    }
}

#[test]
fn exact_declared_section_size_round_trips_every_byte() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let name = module.intern("__debug_info").unwrap();
    module
        .add_section(Section {
            name,
            kind: SectionKind::Debug,
            address: 0,
            align: 1,
            flags: SectionFlags::read_only(),
            data: vec![0xAA, 0xBB],
            size: 2,
        })
        .unwrap();

    let parsed = read(&write(&module).unwrap()).unwrap();
    let (_, section) = parsed.sections().next().unwrap();
    assert_eq!(section.data, [0xAA, 0xBB]);
    assert_eq!(section.size, 2);
}

#[test]
fn unrepresentable_symbol_visibility_and_tls_metadata_are_rejected() {
    for visibility in [
        SymbolVisibility::Internal,
        SymbolVisibility::Hidden,
        SymbolVisibility::Protected,
    ] {
        let mut module = samples::hello_world_x86_64_macos().unwrap();
        let name = module.intern("_visible_only_in_oir").unwrap();
        let mut flags = SymbolFlags::none();
        flags.visibility = visibility;
        module
            .add_symbol(SymbolEntry {
                name,
                value: 1,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    let mut template = samples::hello_world_x86_64_macos().unwrap();
    template.set_tls_template(TlsTemplate {
        address: 0,
        file_size: 0,
        memory_size: 1,
        align: 1,
    });
    assert!(write(&template).is_err());

    let mut section = samples::hello_world_x86_64_macos().unwrap();
    let id = section.sections().next().map(|(id, _)| id).unwrap();
    section.section_mut(id).flags.tls = true;
    assert!(write(&section).is_err());

    let mut symbol = samples::hello_world_x86_64_macos().unwrap();
    let name = symbol.intern("_tls").unwrap();
    symbol
        .add_symbol(SymbolEntry {
            name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::Tls,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    assert!(write(&symbol).is_err());
}

#[test]
fn reader_rejects_unrepresentable_common_symbols() {
    let mut bytes = write(&rich_x86_64_module().unwrap()).unwrap();
    let symbol = symtab_offset(&bytes).unwrap();
    *bytes.get_mut(symbol + 4).unwrap() = N_EXT | N_UNDF;
    *bytes.get_mut(symbol + 5).unwrap() = 0;
    bytes
        .get_mut(symbol + 6..symbol + 8)
        .unwrap()
        .copy_from_slice(&(4_u16 << 8).to_le_bytes());
    bytes
        .get_mut(symbol + 8..symbol + 16)
        .unwrap()
        .copy_from_slice(&64_u64.to_le_bytes());

    assert!(read(&bytes).is_err());
}

#[test]
fn reader_rejects_canonical_llvm_relocatable_object_boundary() {
    // Header captured from `llvm-mc -triple x86_64-apple-macosx -filetype=obj`
    // for a one-byte `nop` object. The modeled reader/writer contract is executable-only.
    let header = [
        0xcf, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x98, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    assert!(read(&header).is_err());
}

#[test]
fn executable_writer_rejects_common_symbols_explicitly() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let name = module.intern("_common").unwrap();
    module
        .add_symbol(SymbolEntry {
            name,
            value: 16,
            size: 64,
            section: None,
            kind: SymbolKind::Object,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::common(),
        })
        .unwrap();
    assert!(write(&module).is_err());
}

#[test]
fn writer_rejects_relocations_invalidated_after_insertion() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let section_name = module.intern("__data").unwrap();
    let section = module
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Data,
            address: 0,
            align: 4,
            flags: SectionFlags::data(),
            data: vec![0; 4],
            size: 4,
        })
        .unwrap();
    let symbol_name = module.intern("_target").unwrap();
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
    module
        .add_relocation(Relocation {
            section,
            offset: 0,
            symbol,
            kind: RelocKind::Absolute32,
            addend: 0,
        })
        .unwrap();
    module.section_mut(section).data.clear();

    assert!(write(&module).is_err());
}

#[test]
fn writer_rejects_section_alignment_and_layout_overflow() {
    for (align, size) in [(u64::MAX, 1), (1, u64::MAX)] {
        let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        let name = module.intern("__data").unwrap();
        module
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    let mut data_alignment = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    for (name, kind, align) in [
        ("__text", SectionKind::Text, 1_u64 << 63),
        ("__data", SectionKind::Data, 1_u64 << 63),
    ] {
        let name = data_alignment.intern(name).unwrap();
        data_alignment
            .add_section(Section {
                name,
                kind,
                address: 0,
                align,
                flags: if kind == SectionKind::Text {
                    SectionFlags::code()
                } else {
                    SectionFlags::data()
                },
                data: vec![0],
                size: 1,
            })
            .unwrap();
    }
    assert!(write(&data_alignment).is_err());

    let mut unmaterializable_alignment =
        ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let name = unmaterializable_alignment.intern("__data").unwrap();
    unmaterializable_alignment
        .add_section(Section {
            name,
            kind: SectionKind::Data,
            address: 0,
            align: 1_u64 << 31,
            flags: SectionFlags::data(),
            data: vec![0],
            size: 1,
        })
        .unwrap();
    assert!(write(&unmaterializable_alignment).is_err());

    let mut bss_alignment = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let data = bss_alignment.intern("__data").unwrap();
    bss_alignment
        .add_section(Section {
            name: data,
            kind: SectionKind::Data,
            address: 0,
            align: 1,
            flags: SectionFlags::data(),
            data: Vec::new(),
            size: (1_u64 << 63) + 1,
        })
        .unwrap();
    let bss = bss_alignment.intern("__bss").unwrap();
    bss_alignment
        .add_section(Section {
            name: bss,
            kind: SectionKind::Bss,
            address: 0,
            align: 1_u64 << 63,
            flags: SectionFlags::data(),
            data: Vec::new(),
            size: 1,
        })
        .unwrap();
    assert!(write(&bss_alignment).is_err());
}

#[test]
fn non_executable_object_kinds_are_rejected() {
    for kind in [ObjectKind::Shared, ObjectKind::Core] {
        let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
        module.set_kind(kind);
        assert!(write(&module).is_err());
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies relocatable MH_OBJECT and TLS Mach-O executable round-trips"
)]
fn relocatable_mh_object_and_tls_roundtrip_byte_identically() {
    // 1. Relocatable MH_OBJECT with code, data, TLS (__thread_data + __thread_bss),
    //    defined + undefined symbols, and relocations.
    for target in [TargetSpec::aarch64(), TargetSpec::x86_64()] {
        let mut obj = ObjectModule::new(BinaryFormat::MachO, target);
        obj.set_kind(ObjectKind::Relocatable);
        let text_n = obj.intern("__text").unwrap();
        let text_sec = obj
            .add_section(Section {
                name: text_n,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0x00, 0x00, 0x00, 0x94, 0xC0, 0x03, 0x5F, 0xD6],
                size: 8,
            })
            .unwrap();
        let tdata_n = obj.intern("__thread_data").unwrap();
        let tdata_sec = obj
            .add_section(Section {
                name: tdata_n,
                kind: SectionKind::Data,
                address: 0,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: 42_u64.to_le_bytes().to_vec(),
                size: 8,
            })
            .unwrap();
        let tbss_n = obj.intern("__thread_bss").unwrap();
        let tbss_sec = obj
            .add_section(Section {
                name: tbss_n,
                kind: SectionKind::Bss,
                address: 0,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: Vec::new(),
                size: 16,
            })
            .unwrap();

        let fn_n = obj.intern("_caller").unwrap();
        let _fn_sym = obj
            .add_symbol(SymbolEntry {
                name: fn_n,
                value: 0,
                size: 0,
                section: Some(text_sec),
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let ext_n = obj.intern("_callee").unwrap();
        let ext_sym = obj
            .add_symbol(SymbolEntry {
                name: ext_n,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let tv_n = obj.intern("_tls_init").unwrap();
        let _tv_sym = obj
            .add_symbol(SymbolEntry {
                name: tv_n,
                value: 0,
                size: 0,
                section: Some(tdata_sec),
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let tls_zero_n = obj.intern("_tls_zero").unwrap();
        let _tls_zero_sym = obj
            .add_symbol(SymbolEntry {
                name: tls_zero_n,
                value: 0,
                size: 0,
                section: Some(tbss_sec),
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        obj.add_relocation_with_width(
            Relocation {
                section: text_sec,
                offset: 0,
                symbol: ext_sym,
                kind: RelocKind::PltRelative,
                addend: if target.arch == stratum_oir::Architecture::X86_64 {
                    -4
                } else {
                    0
                },
            },
            4,
        )
        .unwrap();

        let bytes1 = write(&obj).unwrap();
        let parsed = read(&bytes1).unwrap();
        assert_eq!(parsed.kind(), ObjectKind::Relocatable);
        assert_eq!(parsed.section_count(), 3);
        assert_eq!(parsed.symbol_count(), 4);
        assert_eq!(parsed.relocation_count(), 1);
        let bytes2 = write(&parsed).unwrap();
        assert_eq!(bytes1, bytes2, "MH_OBJECT must round-trip byte-identically");
    }

    // 2. Mach-O executable with __thread_data and __thread_bss TLS sections.
    let mut exe = ObjectModule::new(BinaryFormat::MachO, TargetSpec::aarch64());
    exe.set_kind(ObjectKind::Executable);
    let tn = exe.intern("__text").unwrap();
    let _tsec = exe
        .add_section(Section {
            name: tn,
            kind: SectionKind::Text,
            address: 0,
            align: 4,
            flags: SectionFlags::code(),
            data: vec![0xC0, 0x03, 0x5F, 0xD6],
            size: 4,
        })
        .unwrap();
    let tdn = exe.intern("__thread_data").unwrap();
    let _tdsec = exe
        .add_section(Section {
            name: tdn,
            kind: SectionKind::Data,
            address: 0,
            align: 8,
            flags: SectionFlags::data().with_tls(),
            data: 99_u64.to_le_bytes().to_vec(),
            size: 8,
        })
        .unwrap();
    let tbn = exe.intern("__thread_bss").unwrap();
    let _tbsec = exe
        .add_section(Section {
            name: tbn,
            kind: SectionKind::Bss,
            address: 0,
            align: 8,
            flags: SectionFlags::data().with_tls(),
            data: Vec::new(),
            size: 16,
        })
        .unwrap();
    let bytes1 = write(&exe).unwrap();
    let parsed = read(&bytes1).unwrap();
    let tpl = parsed.tls_template().unwrap();
    assert_eq!(tpl.file_size, 8);
    assert_eq!(tpl.memory_size, 24);
    let bytes2 = write(&parsed).unwrap();
    assert_eq!(
        bytes1, bytes2,
        "Mach-O TLS executable must round-trip byte-identically"
    );
}

#[test]
fn reader_accepts_only_the_modeled_executable_file_type() {
    for raw in [1_u32, 4, 6] {
        let mut bytes = write(&samples::hello_world_x86_64_macos().unwrap()).unwrap();
        bytes
            .get_mut(12..16)
            .unwrap()
            .copy_from_slice(&raw.to_le_bytes());
        assert!(read(&bytes).is_err());
    }

    let bytes = write(&samples::hello_world_x86_64_macos().unwrap()).unwrap();
    assert_eq!(read(&bytes).unwrap().kind(), ObjectKind::Executable);

    let mut bytes = write(&samples::hello_world_x86_64_macos().unwrap()).unwrap();
    bytes.get_mut(12..16).unwrap().fill(0);
    assert!(read(&bytes).is_err());
}

#[test]
fn executable_writer_rejects_every_relocation_variant() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let text_name = module.intern("__text").unwrap();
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
    let const_name = module.intern("__const").unwrap();
    let const_section = module
        .add_section(Section {
            name: const_name,
            kind: SectionKind::ReadOnlyData,
            address: 0,
            align: 4,
            flags: SectionFlags::read_only(),
            data: vec![0; 32],
            size: 32,
        })
        .unwrap();
    let debug_name = module.intern("__debug_info").unwrap();
    module
        .add_section(Section {
            name: debug_name,
            kind: SectionKind::Debug,
            address: 0,
            align: 4,
            flags: SectionFlags::read_only(),
            data: vec![1, 2, 3, 4],
            size: 4,
        })
        .unwrap();
    let custom_name = module.intern("__custom").unwrap();
    module
        .add_section(Section {
            name: custom_name,
            kind: SectionKind::Other,
            address: 0,
            align: 4,
            flags: SectionFlags::read_only(),
            data: vec![5, 6, 7, 8],
            size: 4,
        })
        .unwrap();
    let target_name = module.intern("_target").unwrap();
    let target = module
        .add_symbol(SymbolEntry {
            name: target_name,
            value: 0,
            size: 0,
            section: Some(text),
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::exported(),
        })
        .unwrap();
    module.add_export(Export {
        name: target_name,
        address: 0,
        ordinal: None,
    });
    for (offset, kind) in [
        (0, RelocKind::Absolute32),
        (4, RelocKind::PltRelative),
        (12, RelocKind::GotRelative),
        (20, RelocKind::Other(7)),
    ] {
        let relocation = Relocation {
            section: const_section,
            offset,
            symbol: target,
            kind,
            addend: 0,
        };
        if matches!(kind, RelocKind::Other(_)) {
            module.add_format_relocation(relocation, 4, false).unwrap();
        } else {
            module.add_relocation(relocation).unwrap();
        }
    }

    assert!(write(&module).is_err());
}

#[test]
fn executable_writer_rejects_raw_format_relocations() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let data_name = module.intern("__data").unwrap();
    let data = module
        .add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: 0,
            align: 8,
            flags: SectionFlags::data(),
            data: vec![0; 16],
            size: 16,
        })
        .unwrap();
    let target_name = module.intern("_target").unwrap();
    let target = module
        .add_symbol(SymbolEntry {
            name: target_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    for (offset, raw, width, pc_relative) in [
        (0, 1, 1, false),
        (2, 3, 2, true),
        (4, 5, 4, true),
        (8, 7, 8, false),
    ] {
        module
            .add_format_relocation(
                Relocation {
                    section: data,
                    offset,
                    symbol: target,
                    kind: RelocKind::Other(raw),
                    addend: 0,
                },
                width,
                pc_relative,
            )
            .unwrap();
    }

    let metadata = module
        .relocations()
        .map(|(id, relocation)| {
            (
                relocation.kind,
                module.relocation_width(id),
                module.relocation_pc_relative(id),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        metadata,
        [
            (RelocKind::Other(1), Some(1), Some(false)),
            (RelocKind::Other(3), Some(2), Some(true)),
            (RelocKind::Other(5), Some(4), Some(true)),
            (RelocKind::Other(7), Some(8), Some(false)),
        ]
    );
    assert!(write(&module).is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one closure fixture covers text, data, embedded pointers, and canonical replay"
)]
fn noncanonical_source_coordinates_are_rejected_and_canonical_addresses_close() {
    let source_address = 0x5000_0000;
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let text_name = module.intern("__text").unwrap();
    let text = module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: source_address,
            align: 16,
            flags: SectionFlags::code(),
            data: vec![0x90, 0x90, 0x90, 0xC3],
            size: 4,
        })
        .unwrap();
    let symbol_name = module.intern("_inside").unwrap();
    module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: source_address + 3,
            size: 0,
            section: Some(text),
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::exported(),
        })
        .unwrap();
    module.add_export(Export {
        name: symbol_name,
        address: source_address + 3,
        ordinal: None,
    });
    module.set_entry(source_address + 2);
    assert!(write(&module).is_err());

    let mut embedded_pointer = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let text_name = embedded_pointer.intern("__text").unwrap();
    embedded_pointer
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
    let data_name = embedded_pointer.intern("__data").unwrap();
    embedded_pointer
        .add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: source_address,
            align: 8,
            flags: SectionFlags::data(),
            data: source_address.to_le_bytes().to_vec(),
            size: 8,
        })
        .unwrap();
    assert!(write(&embedded_pointer).is_err());

    let mut unplaced = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let text_name = unplaced.intern("__text").unwrap();
    unplaced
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
    let data_name = unplaced.intern("__data").unwrap();
    unplaced
        .add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: 0,
            align: 8,
            flags: SectionFlags::data(),
            data: vec![0; 8],
            size: 8,
        })
        .unwrap();

    let mut placed = read(&write(&unplaced).unwrap()).unwrap();
    let (text, text_address) = placed
        .sections()
        .find_map(|(id, section)| {
            (section.kind == SectionKind::Text).then_some((id, section.address))
        })
        .unwrap();
    let (data, data_address) = placed
        .sections()
        .find_map(|(id, section)| {
            (section.kind == SectionKind::Data).then_some((id, section.address))
        })
        .unwrap();
    placed
        .section_mut(data)
        .data
        .copy_from_slice(&text_address.to_le_bytes());
    let reparsed = read(&write(&placed).unwrap()).unwrap();
    assert_eq!(reparsed.section(text).address, text_address);
    assert_eq!(reparsed.section(data).address, data_address);
    assert_eq!(
        reparsed.section(data).data,
        text_address.to_le_bytes().as_slice()
    );
}

#[test]
fn implicit_entry_selects_code_not_other_text_segment_sections() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let rodata_name = module.intern("__const").unwrap();
    module
        .add_section(Section {
            name: rodata_name,
            kind: SectionKind::ReadOnlyData,
            address: 0,
            align: 256,
            flags: SectionFlags::read_only(),
            data: vec![0xAA; 32],
            size: 32,
        })
        .unwrap();
    let text_name = module.intern("__text").unwrap();
    module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0,
            align: 16,
            flags: SectionFlags::code(),
            data: vec![0xC3],
            size: 1,
        })
        .unwrap();

    let parsed = read(&write(&module).unwrap()).unwrap();
    let (_, text) = parsed
        .sections()
        .find(|(_, section)| section.kind == SectionKind::Text)
        .unwrap();
    assert_eq!(parsed.entry(), Some(text.address));

    let mut rodata_only = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let rodata_name = rodata_only.intern("__const").unwrap();
    rodata_only
        .add_section(Section {
            name: rodata_name,
            kind: SectionKind::ReadOnlyData,
            address: 0,
            align: 256,
            flags: SectionFlags::read_only(),
            data: vec![0xBB; 32],
            size: 32,
        })
        .unwrap();
    let first = write(&rodata_only).unwrap();
    let parsed = read(&first).unwrap();
    assert_eq!(parsed.entry(), None);
    assert_eq!(write(&parsed).unwrap(), first);
}

#[test]
fn absolute_and_weak_symbols_round_trip_without_reclassification() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let text_name = module.intern("__text").unwrap();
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
    let absolute_name = module.intern("_absolute").unwrap();
    module
        .add_symbol(SymbolEntry {
            name: absolute_name,
            value: 0x1234,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::exported(),
        })
        .unwrap();
    module.add_export(Export {
        name: absolute_name,
        address: 0x1234,
        ordinal: None,
    });
    let weak_name = module.intern("_weak_definition").unwrap();
    module
        .add_symbol(SymbolEntry {
            name: weak_name,
            value: 0,
            size: 0,
            section: Some(text),
            kind: SymbolKind::None,
            binding: SymbolBinding::Weak,
            flags: SymbolFlags::exported(),
        })
        .unwrap();
    module.add_export(Export {
        name: weak_name,
        address: 0,
        ordinal: None,
    });
    let weak_ref_name = module.intern("_weak_reference").unwrap();
    module
        .add_symbol(SymbolEntry {
            name: weak_ref_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Weak,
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

    let first = write(&module).unwrap();
    let parsed = read(&first).unwrap();
    let absolute = parsed
        .symbols()
        .find_map(|(_, symbol)| {
            (parsed.resolve(symbol.name).unwrap() == "_absolute").then_some(symbol)
        })
        .unwrap();
    assert_eq!(absolute.section, None);
    assert_eq!(absolute.value, 0x1234);
    assert!(!absolute.flags.undefined);
    for name in ["_weak_definition", "_weak_reference"] {
        let symbol = parsed
            .symbols()
            .find_map(|(_, symbol)| {
                (parsed.resolve(symbol.name).unwrap() == name).then_some(symbol)
            })
            .unwrap();
        assert_eq!(symbol.binding, SymbolBinding::Weak);
    }
    assert_eq!(write(&parsed).unwrap(), first);
}

#[test]
fn required_load_commands_are_present() {
    let bytes = write(&rich_x86_64_module().unwrap()).unwrap();
    let ncmds = read_u32(&bytes, 16).unwrap();
    let sizeofcmds = read_u32(&bytes, 20).unwrap();
    let mut offset = 32_usize;
    let commands_end = offset
        .checked_add(usize::try_from(sizeofcmds).unwrap())
        .unwrap();
    let mut commands = Vec::new();
    for _ in 0..ncmds {
        let cmd = read_u32(&bytes, offset).unwrap();
        let cmdsize = read_u32(&bytes, offset + 4).unwrap();
        commands.push(cmd);
        offset = offset
            .checked_add(usize::try_from(cmdsize).unwrap())
            .unwrap();
    }
    assert_eq!(offset, commands_end);
    for required in [
        0x19_u32,
        0x2,
        0xB,
        0x8000_0022,
        0xE,
        0xC,
        0x32,
        0x8000_0028,
        0x1D,
    ] {
        assert!(
            commands.contains(&required),
            "missing load command {required:#x}"
        );
    }
}

#[test]
fn rejects_truncated_header() {
    let module = samples::hello_world_aarch64_macos().unwrap();
    let bytes = write(&module).unwrap();
    let head = bytes.get(..8).unwrap();
    assert!(read(head).is_err());
}

#[test]
fn rejects_bad_magic() {
    let mut bytes = write(&samples::hello_world_aarch64_macos().unwrap()).unwrap();
    *bytes.first_mut().unwrap() = 0x00;
    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_empty_input() {
    assert!(read(&[]).is_err());
}

#[test]
fn rejects_truncated_body() {
    let bytes = write(&samples::hello_world_aarch64_macos().unwrap()).unwrap();
    let partial = bytes.get(..200).unwrap();
    assert!(read(partial).is_err());
}

#[test]
fn rejects_malformed_load_command_size() {
    let mut bytes = write(&samples::hello_world_aarch64_macos().unwrap()).unwrap();
    let size_field = bytes.get_mut(36..40).unwrap();
    size_field.copy_from_slice(&0_u32.to_le_bytes());
    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_load_command_string_offset_at_command_end() {
    fn push_u32(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    let mut bytes = Vec::new();
    push_u32(&mut bytes, 0xFEED_FACF);
    push_u32(&mut bytes, 0x0100_0007);
    push_u32(&mut bytes, 3);
    push_u32(&mut bytes, 2);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 24);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 0xC);
    push_u32(&mut bytes, 24);
    push_u32(&mut bytes, 24);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 0);

    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_segment_with_inconsistent_section_count() {
    fn push_u32(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(bytes: &mut Vec<u8>, value: u64) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    let mut bytes = Vec::new();
    push_u32(&mut bytes, 0xFEED_FACF);
    push_u32(&mut bytes, 0x0100_0007);
    push_u32(&mut bytes, 3);
    push_u32(&mut bytes, 2);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 72);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 0x19);
    push_u32(&mut bytes, 72);
    let mut segname = [0u8; 16];
    segname.get_mut(..6).unwrap().copy_from_slice(b"__TEXT");
    bytes.extend_from_slice(&segname);
    push_u64(&mut bytes, 0);
    push_u64(&mut bytes, 0);
    push_u64(&mut bytes, 0);
    push_u64(&mut bytes, 0);
    push_u32(&mut bytes, 5);
    push_u32(&mut bytes, 5);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 0);

    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_symbol_string_index_at_string_table_end() {
    fn push_u32(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(bytes: &mut Vec<u8>, value: u64) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    let mut bytes = Vec::new();
    push_u32(&mut bytes, 0xFEED_FACF);
    push_u32(&mut bytes, 0x0100_0007);
    push_u32(&mut bytes, 3);
    push_u32(&mut bytes, 2);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 24);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 0);
    push_u32(&mut bytes, 0x2);
    push_u32(&mut bytes, 24);
    push_u32(&mut bytes, 56);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 72);
    push_u32(&mut bytes, 1);
    push_u32(&mut bytes, 1);
    bytes.push(0);
    bytes.push(0);
    bytes.extend_from_slice(&0_u16.to_le_bytes());
    push_u64(&mut bytes, 0);
    bytes.push(0);

    assert!(read(&bytes).is_err());
}

#[test]
fn round_trips_multiple_custom_dylib_imports_with_synthesized_libsystem() {
    let mut module = ObjectModule::new(BinaryFormat::MachO, TargetSpec::x86_64());
    let text_name = module.intern("__text").unwrap();
    module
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
    for (sym, lib) in [
        ("_alpha", "/custom/libalpha.dylib"),
        ("_beta", "/custom/libbeta.dylib"),
    ] {
        let name = module.intern(sym).unwrap();
        let library = module.intern(lib).unwrap();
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
        module.add_import(Import {
            library,
            name,
            ordinal: None,
            hint: None,
        });
    }
    self_round_trip(&module).unwrap();
}

#[test]
fn rejects_unixthread_executable_through_public_reader() {
    let state_size = X86_THREAD_STATE64_COUNT * 4;
    let cmdsize = THREAD_COMMAND_HEADER_SIZE + state_size;
    let mut bytes = Vec::new();
    for word in [
        MH_MAGIC_64,
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        MH_EXECUTE,
        1,
        cmdsize,
        MH_FLAGS,
        0,
        LC_UNIXTHREAD,
        cmdsize,
        X86_THREAD_STATE64,
        X86_THREAD_STATE64_COUNT,
    ] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.resize(bytes.len() + usize::try_from(state_size).unwrap(), 0);
    assert!(read(&bytes).is_err());
}

//! Round-trip fidelity tests for the PE codec.

use stratum_oir::{
    Architecture, BinaryFormat, DebugFileFormat, Endianness, Export, ExternalDebugFile, Import,
    ObjectKind, ObjectModule, OirBridge, PtrWidth, RelocKind, Relocation, Section, SectionFlags,
    SectionKind, Segment, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind, SymbolVisibility,
    TargetSpec, TlsTemplate,
};
use stratum_pe::{Pe, read, samples, write};

fn assert_idempotent(module: &ObjectModule) -> stratum_oir::Result<()> {
    let first = write(module)?;
    let reparsed = read(&first)?;
    let second = write(&reparsed)?;
    if first != second {
        return Err(stratum_oir::Error::Malformed("round-tripped bytes changed"));
    }
    Ok(())
}

#[test]
fn all_sample_builders_are_reachable_in_this_binary() {
    for module in [
        samples::hello_world_aarch64_windows().unwrap(),
        samples::pe32_import_fixture().unwrap(),
        samples::directory_fixture().unwrap(),
    ] {
        assert_idempotent(&module).unwrap();
    }
    assert_ne!(samples::image_base64(), 0);
}

#[test]
fn unrepresentable_symbol_visibility_and_tls_metadata_are_rejected() {
    for visibility in [
        SymbolVisibility::Internal,
        SymbolVisibility::Hidden,
        SymbolVisibility::Protected,
    ] {
        let mut module = samples::hello_world_x86_64_windows().unwrap();
        let name = module.intern("visibility_only_in_oir").unwrap();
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

    let mut template = samples::hello_world_x86_64_windows().unwrap();
    template.set_tls_template(TlsTemplate {
        address: 0,
        file_size: 0,
        memory_size: 1,
        align: 1,
    });
    assert!(write(&template).is_err());

    let mut section = samples::hello_world_x86_64_windows().unwrap();
    let id = section.sections().next().map(|(id, _)| id).unwrap();
    section.section_mut(id).flags.tls = true;
    assert!(write(&section).is_err());

    let mut symbol = samples::hello_world_x86_64_windows().unwrap();
    let name = symbol.intern("tls").unwrap();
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
fn write_read_write_is_byte_idempotent() {
    let module = samples::hello_world_x86_64_windows().unwrap();
    assert_idempotent(&module).unwrap();
}

#[test]
fn absolute_and_common_symbols_round_trip_without_becoming_undefined() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    for (name, value, binding) in [
        ("global_absolute", 0x1234, SymbolBinding::Global),
        ("local_absolute", 0x5678, SymbolBinding::Local),
    ] {
        let name = module.intern(name).unwrap();
        module
            .add_symbol(SymbolEntry {
                name,
                value,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding,
                flags: SymbolFlags::none(),
            })
            .unwrap();
    }
    let common_name = module.intern("global_common").unwrap();
    module
        .add_symbol(SymbolEntry {
            name: common_name,
            value: 1,
            size: 64,
            section: None,
            kind: SymbolKind::Object,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::common(),
        })
        .unwrap();

    let first = write(&module).unwrap();
    let parsed = read(&first).unwrap();
    for (name, value, binding) in [
        ("global_absolute", 0x1234, SymbolBinding::Global),
        ("local_absolute", 0x5678, SymbolBinding::Local),
    ] {
        let symbol = parsed
            .symbols()
            .find(|(_, symbol)| parsed.resolve(symbol.name).ok() == Some(name))
            .unwrap()
            .1;
        assert_eq!(symbol.value, value);
        assert_eq!(symbol.binding, binding);
        assert!(symbol.section.is_none());
        assert!(!symbol.flags.undefined);
        assert!(!symbol.flags.imported);
        assert!(!symbol.flags.common);
    }
    let common = parsed
        .symbols()
        .find(|(_, symbol)| parsed.resolve(symbol.name).ok() == Some("global_common"))
        .unwrap()
        .1;
    assert!(common.flags.common);
    assert_eq!(common.value, 1);
    assert_eq!(common.size, 64);
    assert_eq!(write(&parsed).unwrap(), first);
}

#[test]
fn nonrepresentable_common_and_weak_symbols_are_rejected() {
    for (binding, value, size, flags) in [
        (SymbolBinding::Global, 16, 8, SymbolFlags::common()),
        (SymbolBinding::Local, 1, 8, SymbolFlags::common()),
        (SymbolBinding::Weak, 0, 0, SymbolFlags::none()),
        (SymbolBinding::Global, 1, 0, SymbolFlags::imported()),
        (SymbolBinding::Global, 0, 1, SymbolFlags::none()),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let name = module.intern("symbol").unwrap();
        module
            .add_symbol(SymbolEntry {
                name,
                value,
                size,
                section: None,
                kind: SymbolKind::Object,
                binding,
                flags,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    let mut dynamic_symbol = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let name = dynamic_symbol
        .intern("dynamic_import_must_use_idata")
        .unwrap();
    dynamic_symbol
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
    assert!(write(&dynamic_symbol).is_err());
}

#[test]
fn raw_coff_relocations_are_rejected_for_executable_images() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let section_name = module.intern(".text").unwrap();
    let section = module
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Text,
            address: 0x1000,
            align: 4,
            flags: SectionFlags::code(),
            data: vec![0; 4],
            size: 4,
        })
        .unwrap();
    let symbol_name = module.intern("target").unwrap();
    let symbol = module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: Some(section),
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    module
        .add_format_relocation(
            Relocation {
                section,
                offset: 0,
                symbol,
                kind: RelocKind::Other(7),
                addend: -4,
            },
            4,
            true,
        )
        .unwrap();

    assert!(write(&module).is_err());
}

#[test]
fn writer_rejects_relocations_invalidated_after_insertion() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let section_name = module.intern(".data").unwrap();
    let section = module
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Data,
            address: 0x1000,
            align: 4,
            flags: SectionFlags::data(),
            data: vec![0; 4],
            size: 4,
        })
        .unwrap();
    let symbol_name = module.intern("target").unwrap();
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
fn unresolved_and_overlapping_relocations_are_rejected() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let section_name = module.intern(".data").unwrap();
    let section = module
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Data,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::data(),
            data: vec![0x78, 0x56, 0x34, 0x12],
            size: 4,
        })
        .unwrap();
    let symbol_name = module.intern("external_zero").unwrap();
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
fn writer_rejects_lossy_names_debug_segments_kinds_and_linkage_shapes() {
    let mut nul = samples::hello_world_x86_64_windows().unwrap();
    let bad_name = nul.intern(".bad\0name").unwrap();
    let section = nul.sections().next().unwrap().0;
    nul.section_mut(section).name = bad_name;
    assert!(write(&nul).is_err());

    let mut empty_symbol = samples::hello_world_x86_64_windows().unwrap();
    let empty = empty_symbol.intern("").unwrap();
    empty_symbol
        .add_symbol(SymbolEntry {
            name: empty,
            value: 1,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    assert!(write(&empty_symbol).is_err());

    let mut debug = samples::hello_world_x86_64_windows().unwrap();
    debug.debug_mut().add_external_file(
        ExternalDebugFile::new(
            DebugFileFormat::Other(1),
            "debug.sidecar".into(),
            Vec::new(),
            None,
        )
        .unwrap(),
    );
    assert!(write(&debug).is_err());

    let mut segmented = samples::hello_world_x86_64_windows().unwrap();
    let name = segmented.intern("LOAD").unwrap();
    segmented.add_segment(Segment {
        name,
        address: 0x1000,
        vm_size: 1,
        flags: SectionFlags::code(),
        sections: Vec::new(),
    });
    assert!(write(&segmented).is_err());

    let mut kind = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let section_name = kind.intern(".not_data").unwrap();
    let section = kind
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Data,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::data(),
            data: vec![1],
            size: 1,
        })
        .unwrap();
    let symbol_name = kind.intern("sized").unwrap();
    kind.add_symbol(SymbolEntry {
        name: symbol_name,
        value: 0,
        size: 1,
        section: Some(section),
        kind: SymbolKind::Object,
        binding: SymbolBinding::Local,
        flags: SymbolFlags::none(),
    })
    .unwrap();
    assert!(write(&kind).is_err());

    let mut bad_import = samples::hello_world_x86_64_windows().unwrap();
    let library = bad_import.intern("kernel32.dll").unwrap();
    let name = bad_import.intern("GetTickCount").unwrap();
    bad_import.add_import(Import {
        library,
        name,
        ordinal: None,
        hint: None,
    });
    assert!(write(&bad_import).is_err());
}

#[test]
fn writer_rejects_image_end_and_alignment_overflow() {
    for (address, size) in [(u64::from(u32::MAX), 1), (u64::from(u32::MAX - 1), 1)] {
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let name = module.intern(".data").unwrap();
        module
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address,
                align: 1,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    let mut synthetic_overflow = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let name = synthetic_overflow.intern(".text").unwrap();
    synthetic_overflow
        .add_section(Section {
            name,
            kind: SectionKind::Text,
            address: u64::from(u32::MAX - 1),
            align: 1,
            flags: SectionFlags::code(),
            data: vec![0xC3],
            size: 1,
        })
        .unwrap();
    let library = synthetic_overflow.intern("kernel32.dll").unwrap();
    let name = synthetic_overflow.intern("ExitProcess").unwrap();
    synthetic_overflow.add_import(Import {
        library,
        name,
        ordinal: None,
        hint: None,
    });
    assert!(write(&synthetic_overflow).is_err());
}

#[test]
fn writer_rejects_overlapping_unaligned_and_mismatched_sections() {
    for data_rva in [0x1000_u64, 0x2001] {
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        for (name, kind, address, flags, byte) in [
            (
                ".text",
                SectionKind::Text,
                0x1000,
                SectionFlags::code(),
                0xC3,
            ),
            (
                ".data",
                SectionKind::Data,
                data_rva,
                SectionFlags::data(),
                0xAA,
            ),
        ] {
            let name = module.intern(name).unwrap();
            module
                .add_section(Section {
                    name,
                    kind,
                    address,
                    align: 0x1000,
                    flags,
                    data: vec![byte],
                    size: 1,
                })
                .unwrap();
        }
        assert!(write(&module).is_err());
    }

    for (data, size) in [(vec![0xAA], 8), (vec![0xAA, 0xBB], 1)] {
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let name = module.intern(".data").unwrap();
        module
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x1000,
                align: 0x1000,
                flags: SectionFlags::data(),
                data,
                size,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    for align in [3, 0x2000] {
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let name = module.intern(".data").unwrap();
        module
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x1000,
                align,
                flags: SectionFlags::data(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }
}

#[test]
fn zero_entry_rva_round_trips_as_no_entry_point() {
    let module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    assert_eq!(module.entry(), None);
    let bytes = write(&module).unwrap();
    let reparsed = read(&bytes).unwrap();
    assert_eq!(reparsed.entry(), None);
    assert_eq!(write(&reparsed).unwrap(), bytes);

    let mut explicit_zero = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    explicit_zero.set_entry(0);
    assert!(write(&explicit_zero).is_err());
}

#[test]
fn entry_points_must_resolve_inside_executable_sections() {
    let canonical_module = samples::hello_world_x86_64_windows().unwrap();
    let (_, text) = canonical_module
        .sections()
        .find(|(_, section)| canonical_module.resolve(section.name).ok() == Some(".text"))
        .unwrap();
    let text_end = text.address + text.size.max(text.file_size());
    let data_address = canonical_module
        .sections()
        .find(|(_, section)| !section.flags.execute && section.size != 0)
        .map(|(_, section)| section.address)
        .unwrap();
    for entry in [data_address, text_end, 0xdead_beef] {
        let mut invalid = samples::hello_world_x86_64_windows().unwrap();
        invalid.set_entry(entry);
        assert!(write(&invalid).is_err());
    }

    let canonical = write(&canonical_module).unwrap();
    let pe = pe_header_offset(&canonical).unwrap();
    let optional = pe + 4 + 20;
    for entry in [
        u32::try_from(data_address).unwrap(),
        u32::try_from(text_end).unwrap(),
        0xdead_beef,
    ] {
        let mut invalid = canonical.clone();
        put_u32(&mut invalid, optional + 16, entry).unwrap();
        assert!(read(&invalid).is_err());
    }
}

#[test]
fn semantic_dump_survives_round_trip() {
    let module = samples::hello_world_x86_64_windows().unwrap();
    let bytes = Pe.write(&module).unwrap();
    let reparsed = Pe.read(&bytes).unwrap();
    assert_eq!(module.dump(), reparsed.dump());
}

#[test]
fn pdb_external_file_round_trips_through_rsds_debug_directory() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let text_name = module.intern(".text").unwrap();
    module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::code(),
            data: std::vec![0xC3],
            size: 1,
        })
        .unwrap();
    let reference = ExternalDebugFile::pdb("target/stratum.pdb".to_owned(), [0xA5; 16], 9);
    module.debug_mut().add_external_file(reference.clone());

    let bytes = write(&module).unwrap();
    let parsed = read(&bytes).unwrap();

    assert_eq!(
        parsed.debug().external_files(),
        core::slice::from_ref(&reference)
    );
    assert!(
        parsed.sections().any(
            |(_, section)| parsed.resolve(section.name).unwrap() == ".cvdbg"
                && section.kind == SectionKind::Debug
        )
    );
    assert_eq!(write(&parsed).unwrap(), bytes);
}

#[test]
fn pdb_projection_edits_conflicting_with_existing_debug_section_are_rejected() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let reference = ExternalDebugFile::pdb("target/stratum.pdb".to_owned(), [0x11; 16], 1);
    module.debug_mut().add_external_file(reference);
    let mut parsed = read(&write(&module).unwrap()).unwrap();

    parsed
        .debug_mut()
        .upsert_pdb_file("target/stratum.pdb".to_owned(), [0x22; 16], 7);
    assert!(matches!(
        write(&parsed),
        Err(stratum_oir::Error::Malformed(
            "PE semantic metadata disagrees with projection section"
        ))
    ));

    parsed.debug_mut().add_external_file(ExternalDebugFile::pdb(
        "target/other.pdb".to_owned(),
        [0x33; 16],
        1,
    ));
    assert!(matches!(
        write(&parsed),
        Err(stratum_oir::Error::Malformed(
            "multiple PDB debug projections"
        ))
    ));
}

#[test]
fn all_supported_machines_round_trip() {
    for arch in [
        Architecture::X86,
        Architecture::Arm,
        Architecture::X86_64,
        Architecture::Aarch64,
    ] {
        let module = samples::machine_fixture(arch).unwrap();
        assert_idempotent(&module).unwrap();
        let bytes = write(&module).unwrap();
        let parsed = read(&bytes).unwrap();
        assert_eq!(parsed.target().arch, arch);
    }
}

#[test]
fn pe32_import_table_round_trips() {
    let module = samples::pe32_import_fixture().unwrap();
    let bytes = write(&module).unwrap();
    let parsed = read(&bytes).unwrap();
    assert_eq!(parsed.target().arch, Architecture::X86);
    assert_eq!(parsed.imports().len(), 3);
    assert_idempotent(&parsed).unwrap();
}

#[test]
fn import_export_and_reloc_directories_are_validated() {
    let module = samples::directory_fixture().unwrap();
    let bytes = write(&module).unwrap();
    let parsed = read(&bytes).unwrap();
    assert_eq!(parsed.imports().len(), 3);
    assert_eq!(parsed.exports().len(), 1);
    assert_idempotent(&parsed).unwrap();
}

#[test]
fn semantic_import_edits_conflicting_with_existing_import_section_are_rejected() {
    let mut parsed =
        read(&write(&samples::hello_world_x86_64_windows().unwrap()).unwrap()).unwrap();
    let library = parsed.intern("user32.dll").unwrap();
    let name = parsed.intern("MessageBoxA").unwrap();
    parsed.add_import(Import {
        library,
        name,
        ordinal: None,
        hint: Some(17),
    });

    assert!(matches!(
        write(&parsed),
        Err(stratum_oir::Error::Malformed(
            "PE semantic metadata disagrees with projection section"
        ))
    ));
}

#[test]
fn semantic_export_edits_conflicting_with_existing_export_section_are_rejected() {
    let mut parsed = read(&write(&samples::directory_fixture().unwrap()).unwrap()).unwrap();
    let name = parsed.intern("secondary").unwrap();
    parsed.add_export(Export {
        name,
        address: 0x1001,
        ordinal: Some(2),
    });

    assert!(matches!(
        write(&parsed),
        Err(stratum_oir::Error::Malformed(
            "PE semantic metadata disagrees with projection section"
        ))
    ));
}

#[test]
fn conflicting_base_relocation_projection_is_rejected() {
    let mut parsed = read(&write(&samples::directory_fixture().unwrap()).unwrap()).unwrap();
    let (text, _) = parsed
        .sections()
        .find(|(_, section)| parsed.resolve(section.name).unwrap() == ".text")
        .unwrap();
    let (main, _) = parsed
        .symbols()
        .find(|(_, symbol)| parsed.resolve(symbol.name).unwrap() == "main")
        .unwrap();
    parsed
        .add_relocation(Relocation {
            section: text,
            offset: 8,
            symbol: main,
            kind: RelocKind::Absolute64,
            addend: 0,
        })
        .unwrap();

    assert!(matches!(
        write(&parsed),
        Err(stratum_oir::Error::Unsupported(_))
    ));
}

#[test]
fn writer_synthesizes_import_and_export_directories_from_oir_metadata() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let text_name = module.intern(".text").unwrap();
    module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::code(),
            data: std::vec![0xC3],
            size: 1,
        })
        .unwrap();
    module.set_entry(0x1000);

    let library = module.intern("kernel32.dll").unwrap();
    let named_import = module.intern("GetTickCount").unwrap();
    module.add_import(Import {
        library,
        name: named_import,
        ordinal: None,
        hint: Some(0),
    });
    let ordinal_name = module.intern("").unwrap();
    module.add_import(Import {
        library,
        name: ordinal_name,
        ordinal: Some(7),
        hint: Some(0),
    });

    let export_name = module.intern("entry").unwrap();
    module.add_export(Export {
        name: export_name,
        address: 0x1000,
        ordinal: Some(1),
    });

    let bytes = write(&module).unwrap();
    let parsed = read(&bytes).unwrap();

    assert_eq!(parsed.imports().len(), 2);
    assert!(
        parsed
            .imports()
            .iter()
            .any(|import| import.ordinal == Some(7))
    );
    assert_eq!(parsed.exports().len(), 1);
    assert!(
        parsed
            .sections()
            .any(|(_, section)| parsed.resolve(section.name).unwrap() == ".idata")
    );
    assert!(
        parsed
            .sections()
            .any(|(_, section)| parsed.resolve(section.name).unwrap() == ".edata")
    );
    assert_eq!(write(&parsed).unwrap(), bytes);
}

#[test]
fn defined_symbol_relocations_are_rejected_instead_of_emitting_unlinked_bytes() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let text_name = module.intern(".text").unwrap();
    let text = module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::code(),
            data: std::vec![0; 16],
            size: 16,
        })
        .unwrap();
    let data_name = module.intern(".data").unwrap();
    let data = module
        .add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: 0x2000,
            align: 0x1000,
            flags: SectionFlags::data(),
            data: std::vec![0; 8],
            size: 8,
        })
        .unwrap();
    let symbol_name = module.intern("global_value").unwrap();
    let symbol = module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: Some(data),
            kind: SymbolKind::Object,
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
            addend: 7,
        })
        .unwrap();
    module
        .add_relocation(Relocation {
            section: text,
            offset: 8,
            symbol,
            kind: RelocKind::Relative32,
            addend: -4,
        })
        .unwrap();

    assert!(matches!(
        write(&module),
        Err(stratum_oir::Error::Unsupported(_))
    ));
}

#[test]
fn initialized_bss_is_rejected() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let name = module.intern(".bss").unwrap();
    module
        .add_section(Section {
            name,
            kind: SectionKind::Bss,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::data(),
            data: std::vec![1],
            size: 1,
        })
        .unwrap();
    assert!(write(&module).is_err());
}

#[test]
fn big_endian_targets_are_rejected() {
    let module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::aarch64_be());
    assert!(write(&module).is_err());
}

#[test]
fn incompatible_pe_architecture_and_pointer_widths_are_rejected() {
    for (arch, ptr_width) in [
        (Architecture::X86, PtrWidth::W64),
        (Architecture::Arm, PtrWidth::W64),
        (Architecture::X86_64, PtrWidth::W32),
        (Architecture::Aarch64, PtrWidth::W32),
    ] {
        let target = TargetSpec::new(arch, Endianness::Little, ptr_width);
        assert!(write(&ObjectModule::new(BinaryFormat::Pe, target)).is_err());
    }
}

#[test]
fn non_executable_object_kinds_are_rejected() {
    for kind in [ObjectKind::Shared, ObjectKind::Core] {
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        module.set_kind(kind);
        assert!(write(&module).is_err());
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies relocatable COFF .obj and TLS PE executable round-trips"
)]
fn relocatable_coff_object_and_pe_tls_roundtrip_byte_identically() {
    // 1. Relocatable COFF .obj with long section names, TLS, undefined symbols, and relocations.
    for target in [
        TargetSpec::x86_64(),
        TargetSpec::aarch64(),
        TargetSpec::x86(),
    ] {
        let mut obj = ObjectModule::new(BinaryFormat::Pe, target);
        obj.set_kind(ObjectKind::Relocatable);
        let text_n = obj.intern(".text").unwrap();
        let text_sec = obj
            .add_section(Section {
                name: text_n,
                kind: SectionKind::Text,
                address: 0,
                align: 16,
                flags: SectionFlags::code(),
                data: vec![0xE8, 0, 0, 0, 0, 0xC3],
                size: 6,
            })
            .unwrap();
        let tls_n = obj.intern(".tls").unwrap();
        let tls_sec = obj
            .add_section(Section {
                name: tls_n,
                kind: SectionKind::Data,
                address: 0,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: 77_u64.to_le_bytes().to_vec(),
                size: 8,
            })
            .unwrap();
        let stk_n = obj.intern(".llvm_stackmaps").unwrap();
        let _stk_sec = obj
            .add_section(Section {
                name: stk_n,
                kind: SectionKind::Other,
                address: 0,
                align: 8,
                flags: SectionFlags::read_only(),
                data: vec![3, 0, 0, 0, 0, 0, 0, 0],
                size: 8,
            })
            .unwrap();

        let fn_n = obj.intern("caller_fn_long_name").unwrap();
        let _fn_sym = obj
            .add_symbol(SymbolEntry {
                name: fn_n,
                value: 0,
                size: 0,
                section: Some(text_sec),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let ext_n = obj.intern("external_callee").unwrap();
        let ext_sym = obj
            .add_symbol(SymbolEntry {
                name: ext_n,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let tv_n = obj.intern("tls_counter").unwrap();
        let _tv_sym = obj
            .add_symbol(SymbolEntry {
                name: tv_n,
                value: 0,
                size: 0,
                section: Some(tls_sec),
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let rid = obj
            .add_relocation_with_width(
                Relocation {
                    section: text_sec,
                    offset: 1,
                    symbol: ext_sym,
                    kind: RelocKind::Relative32,
                    addend: 0,
                },
                4,
            )
            .unwrap();
        obj.set_relocation_explicit_addend(rid, false).unwrap();

        let bytes1 = write(&obj).unwrap();
        let parsed = read(&bytes1).unwrap();
        assert_eq!(parsed.kind(), ObjectKind::Relocatable);
        assert_eq!(parsed.section_count(), 3);
        assert_eq!(parsed.symbol_count(), 3);
        assert_eq!(parsed.relocation_count(), 1);
        let bytes2 = write(&parsed).unwrap();
        assert_eq!(bytes1, bytes2, "COFF .obj must round-trip byte-identically");
    }

    // 2. PE executable with .tls section and synthesized IMAGE_DIRECTORY_ENTRY_TLS (.tlsdir).
    let mut exe = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    exe.set_kind(ObjectKind::Executable);
    let tn = exe.intern(".text").unwrap();
    let _tsec = exe
        .add_section(Section {
            name: tn,
            kind: SectionKind::Text,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::code(),
            data: vec![0xC3],
            size: 1,
        })
        .unwrap();
    let tlsn = exe.intern(".tls").unwrap();
    let _tlssec = exe
        .add_section(Section {
            name: tlsn,
            kind: SectionKind::Data,
            address: 0x2000,
            align: 0x1000,
            flags: SectionFlags::data().with_tls(),
            data: 123_u64.to_le_bytes().to_vec(),
            size: 8,
        })
        .unwrap();
    exe.set_entry(0x1000);
    let bytes1 = write(&exe).unwrap();
    let parsed = read(&bytes1).unwrap();
    let tpl = parsed.tls_template().unwrap();
    assert_eq!(tpl.address, 0x2000);
    assert_eq!(tpl.file_size, 8);
    assert_eq!(tpl.memory_size, 8);
    let bytes2 = write(&parsed).unwrap();
    assert_eq!(
        bytes1, bytes2,
        "PE TLS executable must round-trip byte-identically"
    );
}

#[test]
fn reader_rejects_unrepresentable_dll_characteristics() {
    let mut bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe_offset = usize::try_from(read_u32(&bytes, 0x3c).unwrap()).unwrap();
    let characteristics_offset = pe_offset + 22;
    let characteristics = bytes
        .get(characteristics_offset..characteristics_offset + 2)
        .and_then(|raw| raw.try_into().ok())
        .map(u16::from_le_bytes)
        .unwrap();
    bytes
        .get_mut(characteristics_offset..characteristics_offset + 2)
        .unwrap()
        .copy_from_slice(&(characteristics | 0x2000).to_le_bytes());
    assert!(read(&bytes).is_err());
}

#[test]
fn reader_rejects_noncanonical_optional_header_policy() {
    let canonical = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe = pe_header_offset(&canonical).unwrap();
    let optional = pe + 4 + 20;
    for offset in [
        pe + 8,       // COFF timestamp
        optional + 2, // linker version
        optional + 3,
        optional + 24,
        optional + 32,
        optional + 36,
        optional + 40,
        optional + 44,
        optional + 48,
        optional + 52,
        optional + 64,
        optional + 68,
        optional + 70,
        optional + 72,
        optional + 80,
        optional + 88,
        optional + 96,
        optional + 104,
        optional + 108,
    ] {
        let mut mutated = canonical.clone();
        *mutated.get_mut(offset).unwrap() ^= 1;
        assert!(read(&mutated).is_err(), "accepted mutation at {offset:#x}");
    }
}

#[test]
fn pe32_reader_rejects_noncanonical_image_base_and_stack_policy() {
    let canonical = write(&samples::pe32_import_fixture().unwrap()).unwrap();
    let pe = pe_header_offset(&canonical).unwrap();
    let optional = pe + 4 + 20;
    for offset in [optional + 28, optional + 72] {
        let mut mutated = canonical.clone();
        *mutated.get_mut(offset).unwrap() ^= 1;
        assert!(read(&mutated).is_err(), "accepted mutation at {offset:#x}");
    }
}

#[test]
fn reader_rejects_exception_and_tls_directories_it_cannot_preserve() {
    let canonical = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe = pe_header_offset(&canonical).unwrap();
    let directories = pe + 4 + 20 + 112;
    for index in [3_usize, 9] {
        let mut mutated = canonical.clone();
        put_u32(&mut mutated, directories + index * 8, 0x1000).unwrap();
        put_u32(&mut mutated, directories + index * 8 + 4, 8).unwrap();
        assert!(read(&mutated).is_err(), "accepted directory {index}");
    }
}

#[test]
fn reader_rejects_lossy_section_shapes_characteristics_and_padding() {
    let canonical = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let text = section_header_by_name(&canonical, ".text").unwrap();
    let raw_size = read_u32(&canonical, text + 16).unwrap();
    let raw_ptr = usize::try_from(read_u32(&canonical, text + 20).unwrap()).unwrap();
    let virtual_size = read_u32(&canonical, text + 8).unwrap();
    let characteristics = read_u32(&canonical, text + 36).unwrap();

    let mut hidden_name_suffix = canonical.clone();
    *hidden_name_suffix.get_mut(text + 6).unwrap() = 1;
    assert!(read(&hidden_name_suffix).is_err());

    let mut empty_with_raw_pointer = canonical.clone();
    put_u32(&mut empty_with_raw_pointer, text + 16, 0).unwrap();
    assert!(read(&empty_with_raw_pointer).is_err());

    let mut virtual_tail = canonical.clone();
    put_u32(&mut virtual_tail, text + 8, raw_size + 1).unwrap();
    assert!(read(&virtual_tail).is_err());

    let mut unsupported_flags = canonical.clone();
    put_u32(
        &mut unsupported_flags,
        text + 36,
        characteristics | 0x0200_0000,
    )
    .unwrap();
    assert!(read(&unsupported_flags).is_err());

    let mut contradictory_kind = canonical.clone();
    put_u32(&mut contradictory_kind, text + 36, characteristics | 0x40).unwrap();
    assert!(read(&contradictory_kind).is_err());

    let mut initialized_bss = canonical.clone();
    let memory_flags = characteristics & 0xe000_0000;
    put_u32(&mut initialized_bss, text + 36, memory_flags | 0x80).unwrap();
    assert!(read(&initialized_bss).is_err());

    let mut line_pointer = canonical.clone();
    put_u32(&mut line_pointer, text + 28, 1).unwrap();
    assert!(read(&line_pointer).is_err());
    let mut line_count = canonical.clone();
    put_u16(&mut line_count, text + 34, 1).unwrap();
    assert!(read(&line_count).is_err());

    let mut unresolved_relocation = canonical.clone();
    put_u32(&mut unresolved_relocation, text + 24, 1).unwrap();
    put_u16(&mut unresolved_relocation, text + 32, 1).unwrap();
    assert!(read(&unresolved_relocation).is_err());

    assert!(virtual_size < raw_size);
    let mut nonzero_padding = canonical;
    *nonzero_padding
        .get_mut(raw_ptr + usize::try_from(virtual_size).unwrap())
        .unwrap() = 1;
    assert!(read(&nonzero_padding).is_err());
}

#[test]
fn reader_rejects_overlapping_section_files_and_noncanonical_aggregates() {
    let canonical = write(&samples::directory_fixture().unwrap()).unwrap();
    let text = section_header_by_name(&canonical, ".text").unwrap();
    let idata = section_header_by_name(&canonical, ".idata").unwrap();
    let mut overlap = canonical.clone();
    let text_raw = read_u32(&overlap, text + 20).unwrap();
    put_u32(&mut overlap, idata + 20, text_raw).unwrap();
    assert!(read(&overlap).is_err());

    let optional = pe_header_offset(&canonical).unwrap() + 4 + 20;
    for field in [4_usize, 8, 12, 20, 56, 60] {
        let mut mutated = canonical.clone();
        *mutated.get_mut(optional + field).unwrap() ^= 1;
        assert!(read(&mutated).is_err(), "accepted aggregate at {field}");
    }
}

#[test]
fn reader_rejects_unrepresentable_export_tables() {
    let canonical = write(&samples::directory_fixture().unwrap()).unwrap();
    let directories = data_directories_offset(&canonical).unwrap();
    let export_rva = read_u32(&canonical, directories).unwrap();
    let export = rva_to_file_offset(&canonical, export_rva).unwrap();

    let mut renamed = canonical.clone();
    let edata = section_header_by_name(&renamed, ".edata").unwrap();
    renamed
        .get_mut(edata..edata + 8)
        .unwrap()
        .copy_from_slice(b".other\0\0");
    assert!(read(&renamed).is_err());

    let mut timestamp = canonical.clone();
    put_u32(&mut timestamp, export + 4, 1).unwrap();
    assert!(read(&timestamp).is_err());

    let dll_name_rva = read_u32(&canonical, export + 12).unwrap();
    let dll_name = rva_to_file_offset(&canonical, dll_name_rva).unwrap();
    let mut dll = canonical.clone();
    *dll.get_mut(dll_name).unwrap() = b'x';
    assert!(read(&dll).is_err());

    let mut huge_count = canonical.clone();
    put_u32(&mut huge_count, export + 20, u32::MAX).unwrap();
    assert!(read(&huge_count).is_err());

    let address_table_rva = read_u32(&canonical, export + 28).unwrap();
    let address_table = rva_to_file_offset(&canonical, address_table_rva).unwrap();
    let mut zero_target = canonical.clone();
    put_u32(&mut zero_target, address_table, 0).unwrap();
    assert!(read(&zero_target).is_err());

    let mut unmapped_target = canonical.clone();
    put_u32(&mut unmapped_target, address_table, 0xdead_beef).unwrap();
    assert!(read(&unmapped_target).is_err());

    let mut forwarder = canonical;
    put_u32(&mut forwarder, address_table, export_rva + 40).unwrap();
    assert!(read(&forwarder).is_err());

    for address in [0, 0xdead_beef] {
        let mut invalid = samples::hello_world_x86_64_windows().unwrap();
        let name = invalid.intern("invalid_export").unwrap();
        invalid.add_export(Export {
            name,
            address,
            ordinal: Some(1),
        });
        assert!(write(&invalid).is_err());
    }

    let mut sparse = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let text_name = sparse.intern(".text").unwrap();
    sparse
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::code(),
            data: std::vec![0xc3],
            size: 1,
        })
        .unwrap();
    for (name, ordinal) in [("one", 1), ("three", 3)] {
        let name = sparse.intern(name).unwrap();
        sparse.add_export(Export {
            name,
            address: 0x1000,
            ordinal: Some(ordinal),
        });
    }
    let sparse = write(&sparse).unwrap();
    let directories = data_directories_offset(&sparse).unwrap();
    let export_rva = read_u32(&sparse, directories).unwrap();
    let export = rva_to_file_offset(&sparse, export_rva).unwrap();
    let address_table =
        rva_to_file_offset(&sparse, read_u32(&sparse, export + 28).unwrap()).unwrap();
    let ordinal_table =
        rva_to_file_offset(&sparse, read_u32(&sparse, export + 36).unwrap()).unwrap();

    let mut ordinal_only = sparse.clone();
    put_u32(&mut ordinal_only, address_table + 4, 0x1000).unwrap();
    assert!(read(&ordinal_only).is_err());

    let mut alias = sparse;
    put_u16(&mut alias, ordinal_table + 2, 0).unwrap();
    assert!(read(&alias).is_err());
}

#[test]
fn reader_rejects_unrepresentable_import_and_base_relocation_metadata() {
    let canonical = write(&samples::pe32_import_fixture().unwrap()).unwrap();
    let directories = data_directories_offset(&canonical).unwrap();
    let import_rva = read_u32(&canonical, directories + 8).unwrap();
    let import = rva_to_file_offset(&canonical, import_rva).unwrap();

    let mut renamed = canonical.clone();
    let idata = section_header_by_name(&renamed, ".idata").unwrap();
    renamed
        .get_mut(idata..idata + 8)
        .unwrap()
        .copy_from_slice(b".other\0\0");
    assert!(read(&renamed).is_err());

    for field in [4_usize, 8] {
        let mut mutated = canonical.clone();
        put_u32(&mut mutated, import + field, 1).unwrap();
        assert!(read(&mutated).is_err());
    }

    let mut missing_iat = canonical.clone();
    put_u32(&mut missing_iat, import + 16, 0).unwrap();
    assert!(read(&missing_iat).is_err());

    let iat_rva = read_u32(&canonical, import + 16).unwrap();
    let iat = rva_to_file_offset(&canonical, iat_rva).unwrap();
    let lookup_rva = read_u32(&canonical, import).unwrap();
    let lookup = rva_to_file_offset(&canonical, lookup_rva).unwrap();
    let mut empty_descriptor = canonical.clone();
    put_u32(&mut empty_descriptor, lookup, 0).unwrap();
    put_u32(&mut empty_descriptor, iat, 0).unwrap();
    assert!(read(&empty_descriptor).is_err());

    let mut divergent_iat = canonical.clone();
    *divergent_iat.get_mut(iat).unwrap() ^= 1;
    assert!(read(&divergent_iat).is_err());

    let first_thunk_rva = read_u32(&canonical, import).unwrap();
    let first_thunk = rva_to_file_offset(&canonical, first_thunk_rva).unwrap();
    let mut reserved_ordinal = canonical;
    put_u32(&mut reserved_ordinal, first_thunk, 0x8001_0007).unwrap();
    assert!(read(&reserved_ordinal).is_err());

    let mut reloc = write(&samples::directory_fixture().unwrap()).unwrap();
    let reloc_header = section_header_by_name(&reloc, ".reloc").unwrap();
    let reloc_raw = usize::try_from(read_u32(&reloc, reloc_header + 20).unwrap()).unwrap();
    let mut wrong_type = reloc.clone();
    put_u16(&mut wrong_type, reloc_raw + 8, 0x3000).unwrap();
    assert!(read(&wrong_type).is_err());
    let mut stale_field = reloc.clone();
    put_u16(&mut stale_field, reloc_raw + 8, 0xafff).unwrap();
    assert!(read(&stale_field).is_err());
    reloc
        .get_mut(reloc_header..reloc_header + 8)
        .unwrap()
        .copy_from_slice(b".other\0\0");
    assert!(read(&reloc).is_err());
}

#[test]
fn writer_revalidates_opaque_base_relocations_after_section_edits() {
    let mut parsed = read(&write(&samples::directory_fixture().unwrap()).unwrap()).unwrap();
    let text = parsed
        .sections()
        .find(|(_, section)| parsed.resolve(section.name).unwrap() == ".text")
        .map(|(id, _)| id)
        .unwrap();
    parsed.section_mut(text).address = 0x5000;
    assert!(write(&parsed).is_err());
}

#[test]
fn reader_rejects_unrepresentable_debug_directory_fields() {
    let mut module = samples::hello_world_x86_64_windows().unwrap();
    module
        .debug_mut()
        .add_external_file(ExternalDebugFile::pdb("main.pdb".into(), [7; 16], 3));
    let canonical = write(&module).unwrap();
    let directories = data_directories_offset(&canonical).unwrap();
    let debug_rva = read_u32(&canonical, directories + 6 * 8).unwrap();
    let debug = rva_to_file_offset(&canonical, debug_rva).unwrap();

    for field in [0_usize, 4, 8, 10, 12, 20, 24] {
        let mut mutated = canonical.clone();
        *mutated.get_mut(debug + field).unwrap() ^= 1;
        assert!(read(&mutated).is_err(), "accepted debug field {field}");
    }

    let data_rva = read_u32(&canonical, debug + 20).unwrap();
    let data = rva_to_file_offset(&canonical, data_rva).unwrap();
    let mut signature = canonical;
    signature
        .get_mut(data..data + 4)
        .unwrap()
        .copy_from_slice(b"NOPE");
    assert!(read(&signature).is_err());
}

#[test]
fn reader_rejects_unrepresentable_coff_symbol_records_and_string_tables() {
    let canonical = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe = pe_header_offset(&canonical).unwrap();
    let symbol_table = usize::try_from(read_u32(&canonical, pe + 12).unwrap()).unwrap();
    let symbol_count = usize::try_from(read_u32(&canonical, pe + 16).unwrap()).unwrap();
    assert!(symbol_count != 0);

    let mut class = canonical.clone();
    *class.get_mut(symbol_table + 16).unwrap() = 1;
    assert!(read(&class).is_err());
    let mut ty = canonical.clone();
    put_u16(&mut ty, symbol_table + 14, 1).unwrap();
    assert!(read(&ty).is_err());
    let mut auxiliary = canonical.clone();
    *auxiliary.get_mut(symbol_table + 17).unwrap() = 1;
    assert!(read(&auxiliary).is_err());

    let section_count = read_u16(&canonical, pe + 6).unwrap();
    let defined = (0..symbol_count)
        .map(|index| symbol_table + index * 18)
        .find(|offset| {
            read_u16(&canonical, *offset + 12)
                .is_some_and(|section| (1..=section_count).contains(&section))
        })
        .unwrap();
    let mut out_of_section = canonical.clone();
    put_u32(&mut out_of_section, defined + 8, u32::MAX).unwrap();
    assert!(read(&out_of_section).is_err());

    let strings = symbol_table + symbol_count * 18;
    let mut short_table = canonical.clone();
    put_u32(&mut short_table, strings, 3).unwrap();
    assert!(read(&short_table).is_err());
    let mut bad_offset = canonical;
    put_u32(&mut bad_offset, symbol_table, 0).unwrap();
    put_u32(&mut bad_offset, symbol_table + 4, 1).unwrap();
    assert!(read(&bad_offset).is_err());
}

#[test]
fn imported_symbol_relative_relocations_are_rejected_as_unresolved() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let text_name = module.intern(".text").unwrap();
    let text = module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::code(),
            data: std::vec![0; 4],
            size: 4,
        })
        .unwrap();
    let target_name = module.intern("target").unwrap();
    let target = module
        .add_symbol(SymbolEntry {
            name: target_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::imported(),
        })
        .unwrap();
    module
        .add_relocation(Relocation {
            section: text,
            offset: 0,
            symbol: target,
            kind: RelocKind::Relative32,
            addend: 0,
        })
        .unwrap();

    assert!(matches!(
        write(&module),
        Err(stratum_oir::Error::Unsupported(_))
    ));
}

#[test]
fn rejects_truncated_header() {
    let module = samples::hello_world_x86_64_windows().unwrap();
    let bytes = write(&module).unwrap();
    let head = bytes.get(..2).unwrap();
    assert!(read(head).is_err());
}

#[test]
fn rejects_bad_dos_magic() {
    let mut bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    *bytes.first_mut().unwrap() = 0x00;
    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_empty_input() {
    assert!(read(&[]).is_err());
}

#[test]
fn rejects_truncated_body() {
    let bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let half = bytes.len() / 2;
    let partial = bytes.get(..half).unwrap();
    assert!(read(partial).is_err());
}

#[test]
fn rejects_unterminated_import_descriptors() {
    let mut bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe_off = pe_header_offset(&bytes).unwrap();
    let import_size_off = pe_off + 4 + 20 + 112 + 8 + 4;
    bytes
        .get_mut(import_size_off..import_size_off + 4)
        .unwrap()
        .copy_from_slice(&20u32.to_le_bytes());
    assert!(read(&bytes).is_err());
}

#[test]
fn native_reader_accepts_self_emitted_image() {
    let bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let parsed = read(&bytes).unwrap();

    assert_eq!(parsed.imports().len(), 3);
    assert_eq!(parsed.exports().len(), 0);
    assert_eq!(write(&parsed).unwrap(), bytes);
}

#[test]
fn reader_rejects_unmodeled_file_bytes_and_noncanonical_placement() {
    let canonical = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();

    let mut dos_stub = canonical.clone();
    *dos_stub.get_mut(2).unwrap() = 1;
    assert!(read(&dos_stub).is_err());

    let pe = pe_header_offset(&canonical).unwrap();
    let section_count = usize::from(read_u16(&canonical, pe + 6).unwrap());
    let optional_size = usize::from(read_u16(&canonical, pe + 20).unwrap());
    let header_end = pe + 4 + 20 + optional_size + section_count * 40;
    let size_of_headers = usize::try_from(read_u32(&canonical, pe + 4 + 20 + 60).unwrap()).unwrap();
    assert!(header_end < size_of_headers);
    let mut header_padding = canonical.clone();
    *header_padding.get_mut(header_end).unwrap() = 1;
    assert!(read(&header_padding).is_err());

    let first_section = section_table_offset(&canonical).unwrap();
    let raw_pointer = read_u32(&canonical, first_section + 20).unwrap();
    let raw_size = read_u32(&canonical, first_section + 16).unwrap();
    let mut unaligned_raw_size = canonical.clone();
    put_u32(&mut unaligned_raw_size, first_section + 16, raw_size - 1).unwrap();
    put_u32(&mut unaligned_raw_size, pe + 4 + 20 + 4, raw_size - 1).unwrap();
    assert!(read(&unaligned_raw_size).is_err());

    let mut displaced_section = canonical.clone();
    put_u32(
        &mut displaced_section,
        first_section + 20,
        raw_pointer + 0x200,
    )
    .unwrap();
    assert!(read(&displaced_section).is_err());

    let symbol_pointer = read_u32(&canonical, pe + 12).unwrap();
    assert_ne!(symbol_pointer, 0);
    let mut displaced_symbols = canonical.clone();
    put_u32(&mut displaced_symbols, pe + 12, symbol_pointer + 4).unwrap();
    assert!(read(&displaced_symbols).is_err());

    let mut overlay = canonical;
    overlay.push(0xaa);
    assert!(read(&overlay).is_err());
}

#[test]
fn writer_rejects_orphan_reserved_projection_sections() {
    for (name, kind, flags) in [
        (".idata", SectionKind::Data, SectionFlags::data()),
        (
            ".edata",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
        ),
        (".cvdbg", SectionKind::Debug, SectionFlags::read_only()),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
        let name = module.intern(name).unwrap();
        module
            .add_section(Section {
                name,
                kind,
                address: 0x1000,
                align: 0x1000,
                flags,
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }
}

fn pe_header_offset(bytes: &[u8]) -> Option<usize> {
    let raw: [u8; 4] = bytes
        .get(0x3C..0x40)
        .and_then(|slice| slice.try_into().ok())?;
    usize::try_from(u32::from_le_bytes(raw)).ok()
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw: [u8; 2] = bytes
        .get(offset..offset.checked_add(2)?)
        .and_then(|slice| slice.try_into().ok())?;
    Some(u16::from_le_bytes(raw))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes
        .get(offset..offset.checked_add(4)?)
        .and_then(|slice| slice.try_into().ok())?;
    Some(u32::from_le_bytes(raw))
}

fn rva_to_file_offset(bytes: &[u8], rva: u32) -> Option<usize> {
    let pe = pe_header_offset(bytes)?;
    let section_count = usize::from(read_u16(bytes, pe + 4 + 2)?);
    let optional_size = usize::from(read_u16(bytes, pe + 4 + 16)?);
    let section_table = pe + 4 + 20 + optional_size;
    for index in 0..section_count {
        let section = section_table + index.checked_mul(40)?;
        let virtual_size = read_u32(bytes, section + 8)?;
        let virtual_address = read_u32(bytes, section + 12)?;
        let raw_size = read_u32(bytes, section + 16)?;
        let raw_ptr = read_u32(bytes, section + 20)?;
        let span = virtual_size.max(raw_size).max(1);
        if rva >= virtual_address && rva < virtual_address.saturating_add(span) {
            return usize::try_from(raw_ptr.saturating_add(rva - virtual_address)).ok();
        }
    }
    None
}

fn section_table_offset(bytes: &[u8]) -> Option<usize> {
    let pe = pe_header_offset(bytes)?;
    let optional_size: [u8; 2] = bytes
        .get(pe + 4 + 16..pe + 4 + 18)
        .and_then(|slice| slice.try_into().ok())?;
    Some(pe + 4 + 20 + usize::from(u16::from_le_bytes(optional_size)))
}

fn data_directories_offset(bytes: &[u8]) -> Option<usize> {
    let pe = pe_header_offset(bytes)?;
    let magic = read_u16(bytes, pe + 4 + 20)?;
    Some(pe + 4 + 20 + if magic == 0x20b { 112 } else { 96 })
}

fn section_header_by_name(bytes: &[u8], wanted: &str) -> Option<usize> {
    let pe = pe_header_offset(bytes)?;
    let count = usize::from(read_u16(bytes, pe + 4 + 2)?);
    let table = section_table_offset(bytes)?;
    for index in 0..count {
        let offset = table.checked_add(index.checked_mul(40)?)?;
        let name = bytes.get(offset..offset.checked_add(8)?)?;
        let end = name.iter().position(|byte| *byte == 0).unwrap_or(8);
        if core::str::from_utf8(name.get(..end)?).ok()? == wanted {
            return Some(offset);
        }
    }
    None
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) -> Option<()> {
    bytes
        .get_mut(offset..offset.checked_add(2)?)
        .map(|slot| slot.copy_from_slice(&value.to_le_bytes()))
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) -> Option<()> {
    bytes
        .get_mut(offset..offset.checked_add(4)?)
        .map(|slot| slot.copy_from_slice(&value.to_le_bytes()))
}

#[test]
fn malformed_images_are_rejected_or_written() {
    let mut bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe = pe_header_offset(&bytes).unwrap();
    put_u32(&mut bytes, pe, 0).unwrap();
    assert!(read(&bytes).is_err());

    let mut bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe = pe_header_offset(&bytes).unwrap();
    put_u16(&mut bytes, pe + 4 + 20, 0).unwrap();
    assert!(read(&bytes).is_err());

    let mut bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe = pe_header_offset(&bytes).unwrap();
    put_u16(&mut bytes, pe + 4 + 16, 2).unwrap();
    assert!(read(&bytes).is_err());

    let mut bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe = pe_header_offset(&bytes).unwrap();
    put_u16(&mut bytes, pe + 4, 0xffff).unwrap();
    assert!(read(&bytes).is_err());

    let mut bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe = pe_header_offset(&bytes).unwrap();
    put_u16(&mut bytes, pe + 4, 0x014c).unwrap();
    assert!(read(&bytes).is_err());

    let unsupported = ObjectModule::new(BinaryFormat::Pe, TargetSpec::wasm32());
    assert!(write(&unsupported).is_err());

    let mut long_name = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let name = long_name.intern(".too-long").unwrap();
    long_name
        .add_section(Section {
            name,
            kind: SectionKind::Text,
            address: 0x1000,
            align: 1,
            flags: SectionFlags::code(),
            data: std::vec![0xC3],
            size: 1,
        })
        .unwrap();
    assert!(write(&long_name).is_err());
}

#[test]
fn symbol_table_edges_round_trip_through_public_reader() {
    let mut symbols = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let section_name = symbols.intern(".data").unwrap();
    let section = symbols
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Data,
            address: 0x1000,
            align: 1,
            flags: SectionFlags::data(),
            data: std::vec![1, 2, 3],
            size: 3,
        })
        .unwrap();
    let symbol_name = symbols.intern("very_long_local_symbol").unwrap();
    symbols
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 1,
            size: 0,
            section: Some(section),
            kind: SymbolKind::Object,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    let section_symbol_name = symbols.intern(".data").unwrap();
    symbols
        .add_symbol(SymbolEntry {
            name: section_symbol_name,
            value: 0,
            size: 0,
            section: Some(section),
            kind: SymbolKind::Section,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    let local_absolute = symbols.intern("local_absolute_symbol").unwrap();
    symbols
        .add_symbol(SymbolEntry {
            name: local_absolute,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    let imported = symbols.intern("global_undefined_symbol").unwrap();
    symbols
        .add_symbol(SymbolEntry {
            name: imported,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
    let parsed = read(&write(&symbols).unwrap()).unwrap();
    let mut saw_object = false;
    let mut saw_section = false;
    let mut saw_local_absolute = false;
    let mut saw_undefined = false;
    for (_, symbol) in parsed.symbols() {
        match parsed.resolve(symbol.name).unwrap() {
            "very_long_local_symbol" => {
                saw_object = symbol.kind == SymbolKind::Object;
            }
            ".data" => {
                saw_section = symbol.kind == SymbolKind::Section;
            }
            "local_absolute_symbol" => {
                saw_local_absolute =
                    symbol.kind == SymbolKind::None && symbol.binding == SymbolBinding::Local;
            }
            "global_undefined_symbol" => {
                saw_undefined = symbol.kind == SymbolKind::None
                    && symbol.flags.undefined
                    && !symbol.flags.imported;
            }
            _ => {}
        }
    }
    assert!(saw_object);
    assert!(saw_section);
    assert!(saw_local_absolute);
    assert!(saw_undefined);
}

#[test]
fn reads_zero_virtual_size_and_empty_raw_sections() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let data_name = module.intern(".data").unwrap();
    module
        .add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::data(),
            data: std::vec![0xAA],
            size: 1,
        })
        .unwrap();
    let empty_name = module.intern(".empty").unwrap();
    module
        .add_section(Section {
            name: empty_name,
            kind: SectionKind::Other,
            address: 0x2000,
            align: 0x1000,
            flags: SectionFlags::read_only(),
            data: std::vec![],
            size: 0,
        })
        .unwrap();

    let mut bytes = write(&module).unwrap();
    let first_section = section_table_offset(&bytes).unwrap();
    put_u32(&mut bytes, first_section + 8, 0).unwrap();
    let optional = pe_header_offset(&bytes).unwrap() + 4 + 20;
    put_u32(&mut bytes, optional + 56, 0x1000).unwrap();

    let parsed = read(&bytes).unwrap();

    assert_eq!(parsed.section_count(), 2);
}

#[test]
fn bss_debug_and_bad_import_rva_are_read_through_public_api() {
    let mut module = ObjectModule::new(BinaryFormat::Pe, TargetSpec::x86_64());
    let bss_name = module.intern(".bss").unwrap();
    module
        .add_section(Section {
            name: bss_name,
            kind: SectionKind::Bss,
            address: 0x1000,
            align: 0x1000,
            flags: SectionFlags::data(),
            data: Vec::new(),
            size: 16,
        })
        .unwrap();
    let debug_name = module.intern(".debug").unwrap();
    module
        .add_section(Section {
            name: debug_name,
            kind: SectionKind::Debug,
            address: 0x2000,
            align: 0x1000,
            flags: SectionFlags::read_only(),
            data: std::vec![1],
            size: 1,
        })
        .unwrap();

    let parsed = read(&write(&module).unwrap()).unwrap();

    assert!(
        parsed
            .sections()
            .any(|(_, section)| section.kind == SectionKind::Bss)
    );
    assert!(
        parsed
            .sections()
            .any(|(_, section)| section.kind == SectionKind::Debug)
    );

    let mut bytes = write(&samples::hello_world_x86_64_windows().unwrap()).unwrap();
    let pe = pe_header_offset(&bytes).unwrap();
    put_u32(&mut bytes, pe + 4 + 20 + 112 + 8, 0xffff_0000).unwrap();
    assert!(read(&bytes).is_err());
}

#[test]
fn ordinal_import_uses_first_thunk_when_lookup_table_is_absent() {
    let mut bytes = write(&samples::pe32_import_fixture().unwrap()).unwrap();
    let pe = pe_header_offset(&bytes).unwrap();
    let optional_magic = read_u16(&bytes, pe + 4 + 20).unwrap();
    let directories = if optional_magic == 0x20b {
        pe + 4 + 20 + 112
    } else {
        pe + 4 + 20 + 96
    };
    let import_rva = read_u32(&bytes, directories + 8).unwrap();
    let import = rva_to_file_offset(&bytes, import_rva).unwrap();
    put_u32(&mut bytes, import, 0).unwrap();
    let first_thunk = read_u32(&bytes, import + 16).unwrap();
    let thunk = rva_to_file_offset(&bytes, first_thunk).unwrap();
    put_u32(&mut bytes, thunk, 0x8000_0007).unwrap();

    let parsed = read(&bytes).unwrap();

    assert!(
        parsed
            .imports()
            .iter()
            .any(|import| import.ordinal == Some(7))
    );
}

//! Round-trip fidelity tests for the WebAssembly codec.

use stratum_oir::{
    Architecture, BinaryFormat, Endianness, Export, FormatFacts, FunctionRecord, Import,
    ObjectKind, ObjectModule, OirBridge, PtrWidth, RelocKind, Relocation, Section, SectionFlags,
    SectionId, SectionKind, Segment, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind,
    TargetSpec, TlsTemplate, WasmFacts, WasmSection,
};
use stratum_wasm::{Wasm, read, samples, write};

fn self_emitted_samples() -> stratum_oir::Result<[ObjectModule; 2]> {
    Ok([
        samples::hello_world_wasm32_wasi()?,
        samples::full_featured_module()?,
    ])
}

fn add_section(
    module: &mut ObjectModule,
    name: &str,
    kind: SectionKind,
    data: Vec<u8>,
) -> stratum_oir::Result<()> {
    let name = module.intern(name)?;
    let flags = match kind {
        SectionKind::Text => SectionFlags::code(),
        SectionKind::Data => SectionFlags::data(),
        _ => SectionFlags::read_only(),
    };
    let section = Section {
        name,
        kind,
        address: 0,
        align: 1,
        flags,
        size: u64::try_from(data.len())
            .map_err(|_| stratum_oir::Error::ValueOutOfRange("section size"))?,
        data,
    };
    module.add_section(section).map(|_| ())
}

fn raw_type_module() -> stratum_oir::Result<ObjectModule> {
    let mut module = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(&mut module, "wasm.type", SectionKind::Other, std::vec![0])?;
    Ok(module)
}

fn legacy_module() -> stratum_oir::Result<ObjectModule> {
    let mut module = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(&mut module, ".text", SectionKind::Text, std::vec![0, 0x0B])?;
    add_section(&mut module, ".data", SectionKind::Data, std::vec![1, 2, 3])?;
    Ok(module)
}

#[derive(Clone, Copy, Debug)]
enum GenericEdit {
    Entry,
    Symbol,
    Import,
    Export,
    Segment,
    Relocation,
    Tls,
    Debug,
}

fn add_generic_symbol(module: &mut ObjectModule) -> stratum_oir::Result<stratum_oir::SymbolId> {
    let name = module.intern("generic_symbol")?;
    module.add_symbol(SymbolEntry {
        name,
        value: 0,
        size: 0,
        section: None,
        kind: SymbolKind::Function,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::none(),
    })
}

fn apply_generic_edit(module: &mut ObjectModule, edit: GenericEdit) -> stratum_oir::Result<()> {
    match edit {
        GenericEdit::Entry => module.set_entry(0),
        GenericEdit::Symbol => {
            let _ = add_generic_symbol(module)?;
        }
        GenericEdit::Import => {
            let library = module.intern("env")?;
            let name = module.intern("imported")?;
            module.add_import(Import {
                library,
                name,
                ordinal: None,
                hint: None,
            });
        }
        GenericEdit::Export => {
            let name = module.intern("exported")?;
            module.add_export(Export {
                name,
                address: 0,
                ordinal: None,
            });
        }
        GenericEdit::Segment => {
            let section = module
                .sections()
                .next()
                .map(|(id, _)| id)
                .ok_or(stratum_oir::Error::Malformed("missing section"))?;
            let name = module.intern("segment")?;
            module.add_segment(Segment {
                name,
                address: 0,
                vm_size: 0,
                flags: SectionFlags::read_only(),
                sections: std::vec![section],
            });
        }
        GenericEdit::Relocation => {
            let section = module
                .sections()
                .next()
                .map(|(id, _)| id)
                .ok_or(stratum_oir::Error::Malformed("missing section"))?;
            let symbol = add_generic_symbol(module)?;
            let _ = module.add_relocation(Relocation {
                section,
                offset: 0,
                symbol,
                kind: RelocKind::Other(0),
                addend: 0,
            })?;
        }
        GenericEdit::Tls => module.set_tls_template(TlsTemplate {
            address: 0,
            file_size: 0,
            memory_size: 1,
            align: 1,
        }),
        GenericEdit::Debug => {
            let name = module.intern("debug_function")?;
            module.debug_mut().add_function(FunctionRecord {
                name,
                address: 0,
                length: 1,
            });
        }
    }
    Ok(())
}

#[test]
fn write_read_write_is_byte_idempotent_for_all_samples() {
    for module in self_emitted_samples().unwrap() {
        let first = write(&module).unwrap();
        let reparsed = read(&first).unwrap();
        let second = write(&reparsed).unwrap();
        assert_eq!(first, second, "round-tripped bytes must be identical");
    }
}

#[test]
fn semantic_dump_survives_round_trip_for_all_samples() {
    for module in self_emitted_samples().unwrap() {
        let bytes = Wasm.write(&module).unwrap();
        let reparsed = Wasm.read(&bytes).unwrap();
        assert_eq!(module.dump(), reparsed.dump());
    }
}

#[test]
fn fact_roundtrip_preserves_table_and_memory_import_descriptors() {
    let payload = std::vec![
        3, 3, b'e', b'n', b'v', 5, b't', b'a', b'b', b'l', b'e', 1, 0x70, 1, 1, 2, 3, b'e', b'n',
        b'v', 6, b'm', b'e', b'm', b'o', b'r', b'y', 2, 0, 1, 3, b'e', b'n', b'v', 6, b'g', b'l',
        b'o', b'b', b'a', b'l', 3, 0x7f, 0,
    ];
    let mut bytes = std::vec![0, b'a', b's', b'm', 1, 0, 0, 0, 2];
    bytes.push(u8::try_from(payload.len()).unwrap());
    bytes.extend_from_slice(&payload);

    let parsed = read(&bytes).unwrap();
    assert_eq!(parsed.imports().len(), 3);
    assert_eq!(write(&parsed).unwrap(), bytes);

    let shared_memory_import = [
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x02, 0x0d, 0x01, 0x03, 0x65, 0x6e, 0x76,
        0x03, 0x6d, 0x65, 0x6d, 0x02, 0x03, 0x01, 0x01,
    ];
    let parsed = read(&shared_memory_import).unwrap();
    assert_eq!(write(&parsed).unwrap(), shared_memory_import);
}

fn wasm_section(bytes: &mut Vec<u8>, id: u8, payload: &[u8]) {
    assert!(payload.len() < 0x80);
    bytes.push(id);
    bytes.push(payload.len().to_le_bytes()[0]);
    bytes.extend_from_slice(payload);
}

fn wasm_header() -> Vec<u8> {
    std::vec![0, b'a', b's', b'm', 1, 0, 0, 0]
}

fn one_function_module(element: &[u8]) -> Vec<u8> {
    let mut bytes = std::vec![0, b'a', b's', b'm', 1, 0, 0, 0];
    wasm_section(&mut bytes, 1, &[1, 0x60, 0, 0]);
    wasm_section(&mut bytes, 3, &[1, 0]);
    wasm_section(&mut bytes, 9, element);
    wasm_section(&mut bytes, 10, &[1, 2, 0, 0x0b]);
    bytes
}

#[test]
fn bulk_memory_element_segments_round_trip_and_bound_ref_func_indices() {
    // One declarative segment (flags=3), funcref element kind, one reference to function 0.
    let valid = one_function_module(&[1, 3, 0, 1, 0]);
    let parsed = read(&valid).unwrap();
    assert_eq!(write(&parsed).unwrap(), valid);

    // One passive expression segment (flags=5) containing ref.func 1, but this module has only
    // function index 0.
    let dangling_ref_func = one_function_module(&[1, 5, 0x70, 1, 0xd2, 1, 0x0b]);
    assert!(read(&dangling_ref_func).is_err());

    // A global.get initializer cannot reference a global when the module imports none.
    let mut dangling_global = std::vec![0, b'a', b's', b'm', 1, 0, 0, 0];
    wasm_section(&mut dangling_global, 6, &[1, 0x7f, 0, 0x23, 0, 0x0b]);
    assert!(read(&dangling_global).is_err());
}

#[test]
fn reader_validates_constant_expression_mutability_type_and_arity() {
    let immutable_i32_import = [1, 3, b'e', b'n', b'v', 1, b'g', 3, 0x7f, 0];
    let mutable_i32_import = [1, 3, b'e', b'n', b'v', 1, b'g', 3, 0x7f, 1];
    let global_get_i32 = [1, 0x7f, 0, 0x23, 0, 0x0b];

    let mut valid_global_get = wasm_header();
    wasm_section(&mut valid_global_get, 2, &immutable_i32_import);
    wasm_section(&mut valid_global_get, 6, &global_get_i32);
    assert!(read(&valid_global_get).is_ok());

    let mut mutable_global_get = wasm_header();
    wasm_section(&mut mutable_global_get, 2, &mutable_i32_import);
    wasm_section(&mut mutable_global_get, 6, &global_get_i32);
    assert!(read(&mutable_global_get).is_err());

    let mut mismatched_global = wasm_header();
    wasm_section(
        &mut mismatched_global,
        6,
        &[1, 0x7f, 0, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b],
    );
    assert!(read(&mismatched_global).is_err());

    let mut extra_global_value = wasm_header();
    wasm_section(
        &mut extra_global_value,
        6,
        &[1, 0x7f, 0, 0x41, 0, 0x41, 1, 0x0b],
    );
    assert!(read(&extra_global_value).is_err());
}

#[test]
fn reader_requires_typed_offsets_and_element_expressions() {
    let f64_zero = [0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b];

    let mut bad_data_offset = wasm_header();
    wasm_section(&mut bad_data_offset, 5, &[1, 0, 1]);
    let mut data = std::vec![1, 0];
    data.extend_from_slice(&f64_zero);
    data.push(0);
    wasm_section(&mut bad_data_offset, 11, &data);
    assert!(read(&bad_data_offset).is_err());

    let mut bad_element_offset = wasm_header();
    wasm_section(&mut bad_element_offset, 4, &[1, 0x70, 0, 1]);
    let mut element = std::vec![1, 0];
    element.extend_from_slice(&f64_zero);
    element.push(0);
    wasm_section(&mut bad_element_offset, 9, &element);
    assert!(read(&bad_element_offset).is_err());

    // A passive externref segment cannot contain a funcref-producing expression.
    let mut bad_element_value = wasm_header();
    wasm_section(
        &mut bad_element_value,
        9,
        &[1, 5, 0x6f, 1, 0xd0, 0x70, 0x0b],
    );
    assert!(read(&bad_element_value).is_err());
}

fn module_with_fact_section(
    id: u8,
    name: &str,
    kind: SectionKind,
    payload: Vec<u8>,
) -> stratum_oir::Result<ObjectModule> {
    let mut module = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(&mut module, name, kind, payload.clone())?;
    let name = module.intern(name)?;
    module.set_format_facts(FormatFacts::Wasm(WasmFacts {
        sections: std::vec![WasmSection { id, name, payload }],
        entry: None,
    }));
    Ok(module)
}

#[test]
fn fact_writer_reparses_native_payloads_before_returning_bytes() {
    let malformed = [
        (1, "wasm.type", SectionKind::Other, std::vec![1, 0]),
        (
            6,
            "wasm.global",
            SectionKind::Other,
            std::vec![1, 0x7f, 0, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b],
        ),
        (10, "wasm.code", SectionKind::Text, std::vec![1, 2, 0, 0x0b]),
        (
            11,
            "wasm.data",
            SectionKind::Data,
            std::vec![1, 0, 0x41, 0, 0x0b, 0],
        ),
    ];

    for (id, name, kind, payload) in malformed {
        let module = module_with_fact_section(id, name, kind, payload).unwrap();
        assert!(write(&module).is_err(), "writer accepted malformed {name}");
    }
}

#[test]
fn raw_writer_rejects_generic_state_that_raw_sections_do_not_project() {
    assert!(write(&raw_type_module().unwrap()).is_ok());
    for edit in [
        GenericEdit::Entry,
        GenericEdit::Symbol,
        GenericEdit::Import,
        GenericEdit::Export,
        GenericEdit::Segment,
        GenericEdit::Relocation,
        GenericEdit::Tls,
        GenericEdit::Debug,
    ] {
        let mut module = raw_type_module().unwrap();
        apply_generic_edit(&mut module, edit).unwrap();
        assert!(
            write(&module).is_err(),
            "raw writer silently accepted {edit:?}"
        );
    }
}

#[test]
fn raw_writer_rejects_duplicate_out_of_order_and_malformed_sections() {
    let mut duplicate = raw_type_module().unwrap();
    add_section(
        &mut duplicate,
        "wasm.type",
        SectionKind::Other,
        std::vec![0],
    )
    .unwrap();
    assert!(write(&duplicate).is_err());

    let mut out_of_order = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(
        &mut out_of_order,
        "wasm.data",
        SectionKind::Data,
        std::vec![0],
    )
    .unwrap();
    add_section(
        &mut out_of_order,
        "wasm.type",
        SectionKind::Other,
        std::vec![0],
    )
    .unwrap();
    assert!(write(&out_of_order).is_err());

    let mut malformed = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(
        &mut malformed,
        "wasm.type",
        SectionKind::Other,
        std::vec![1],
    )
    .unwrap();
    assert!(write(&malformed).is_err());
}

#[test]
fn no_facts_legacy_modules_are_rejected_for_every_previously_dropped_state() {
    assert!(write(&legacy_module().unwrap()).is_err());
    for edit in [
        GenericEdit::Entry,
        GenericEdit::Symbol,
        GenericEdit::Import,
        GenericEdit::Export,
        GenericEdit::Segment,
        GenericEdit::Relocation,
        GenericEdit::Tls,
        GenericEdit::Debug,
    ] {
        let mut module = legacy_module().unwrap();
        apply_generic_edit(&mut module, edit).unwrap();
        assert!(
            write(&module).is_err(),
            "legacy writer silently accepted {edit:?}"
        );
    }

    for mutate in 0_u8..5 {
        let mut module = legacy_module().unwrap();
        let section = module.sections().next().map(|(id, _)| id).unwrap();
        match mutate {
            0 => module.section_mut(section).name = module.intern("renamed").unwrap(),
            1 => module.section_mut(section).flags = SectionFlags::read_only(),
            2 => module.section_mut(section).address = 1,
            3 => module.section_mut(section).size = 1,
            _ => add_section(&mut module, ".extra", SectionKind::Other, std::vec![1]).unwrap(),
        }
        assert!(
            write(&module).is_err(),
            "legacy mutation {mutate} was accepted"
        );
    }
}

#[test]
fn writer_reports_public_projection_and_legacy_errors() {
    let wrong_format = ObjectModule::new(BinaryFormat::Elf, TargetSpec::wasm32());
    assert!(write(&wrong_format).is_err());

    let mut wrong_kind = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    wrong_kind.set_kind(ObjectKind::Relocatable);
    assert!(write(&wrong_kind).is_err());

    let mut raw = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(&mut raw, "wasm.type", SectionKind::Other, std::vec![0]).unwrap();
    assert!(write(&raw).is_ok());

    let mut mixed = raw;
    add_section(&mut mixed, ".semantic", SectionKind::Other, Vec::new()).unwrap();
    assert!(write(&mixed).is_err());

    let mut duplicate = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(&mut duplicate, ".text", SectionKind::Text, Vec::new()).unwrap();
    add_section(&mut duplicate, ".text.2", SectionKind::Text, Vec::new()).unwrap();
    assert!(write(&duplicate).is_err());

    let mut out_of_order = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(
        &mut out_of_order,
        "wasm.data",
        SectionKind::Data,
        Vec::new(),
    )
    .unwrap();
    add_section(
        &mut out_of_order,
        "wasm.type",
        SectionKind::Other,
        Vec::new(),
    )
    .unwrap();
    let data_name = out_of_order.intern("wasm.data").unwrap();
    let type_name = out_of_order.intern("wasm.type").unwrap();
    out_of_order.set_format_facts(FormatFacts::Wasm(WasmFacts {
        sections: std::vec![
            WasmSection {
                id: 11,
                name: data_name,
                payload: Vec::new(),
            },
            WasmSection {
                id: 1,
                name: type_name,
                payload: Vec::new(),
            },
        ],
        entry: None,
    }));
    assert!(write(&out_of_order).is_err());

    let import_payload = std::vec![1, 3, b'e', b'n', b'v', 4, b'f', b'u', b'n', b'c', 0, 0];
    assert!(
        write(
            &module_with_fact_section(2, "wasm.import", SectionKind::Other, import_payload,)
                .unwrap()
        )
        .is_err()
    );

    let export_payload = std::vec![1, 5, b'v', b'a', b'l', b'u', b'e', 0, 0];
    assert!(
        write(
            &module_with_fact_section(7, "wasm.export", SectionKind::Other, export_payload,)
                .unwrap()
        )
        .is_err()
    );

    assert!(
        write(
            &module_with_fact_section(7, "wasm.export", SectionKind::Other, std::vec![0, 0],)
                .unwrap()
        )
        .is_err()
    );

    let bad_import = std::vec![1, 3, b'e', b'n', b'v', 3, b'b', b'a', b'd', 0xff];
    assert!(
        write(
            &module_with_fact_section(2, "wasm.import", SectionKind::Other, bad_import,).unwrap()
        )
        .is_err()
    );
}

#[test]
fn fact_writer_rejects_a_malformed_export_descriptor() {
    let payload = std::vec![1, 3, b'b', b'a', b'd', 0xff, 0];
    let mut module = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(
        &mut module,
        "wasm.export",
        SectionKind::Other,
        payload.clone(),
    )
    .unwrap();
    let name = module.intern("wasm.export").unwrap();
    module.set_format_facts(FormatFacts::Wasm(WasmFacts {
        sections: std::vec![WasmSection {
            id: 7,
            name,
            payload,
        }],
        entry: None,
    }));

    assert!(matches!(
        write(&module),
        Err(stratum_oir::Error::Malformed("bad export descriptor"))
    ));

    let payload = std::vec![1, 3, b'e', b'n', b'v', 3, b'm', b'e', b'm', 2, 0xff];
    let mut module = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(
        &mut module,
        "wasm.import",
        SectionKind::Other,
        payload.clone(),
    )
    .unwrap();
    let name = module.intern("wasm.import").unwrap();
    module.set_format_facts(FormatFacts::Wasm(WasmFacts {
        sections: std::vec![WasmSection {
            id: 2,
            name,
            payload,
        }],
        entry: None,
    }));

    assert!(matches!(
        write(&module),
        Err(stratum_oir::Error::Malformed("bad limits flags"))
    ));
}

fn parsed_full_featured_module() -> stratum_oir::Result<ObjectModule> {
    let bytes = samples::full_featured_bytes()?;
    read(&bytes)
}

#[derive(Clone, Copy)]
enum ProjectionEdit {
    Remove,
    Reorder,
    Rename,
    Value,
    Size,
    Section,
    Kind,
    Binding,
    Flags,
    ImportOrdinal,
    ImportHint,
    ImportLibrary,
    ExportOrdinal,
    ExportAddress,
}

fn copy_sections(
    source: &ObjectModule,
    rebuilt: &mut ObjectModule,
) -> stratum_oir::Result<Option<SectionId>> {
    let mut first = None;
    for (_, section) in source.sections() {
        let mut copied = section.clone();
        copied.name = rebuilt.intern(source.resolve(section.name)?)?;
        let id = rebuilt.add_section(copied)?;
        first.get_or_insert(id);
    }
    Ok(first)
}

fn copy_linkage(
    source: &ObjectModule,
    rebuilt: &mut ObjectModule,
    edit: ProjectionEdit,
) -> stratum_oir::Result<()> {
    for import in source.imports() {
        let library = if matches!(edit, ProjectionEdit::ImportLibrary) {
            rebuilt.intern("other_lib")?
        } else {
            rebuilt.intern(source.resolve(import.library)?)?
        };
        let name = rebuilt.intern(source.resolve(import.name)?)?;
        rebuilt.add_import(Import {
            library,
            name,
            ordinal: if matches!(edit, ProjectionEdit::ImportOrdinal) {
                Some(1)
            } else {
                import.ordinal
            },
            hint: if matches!(edit, ProjectionEdit::ImportHint) {
                Some(1)
            } else {
                import.hint
            },
        });
    }
    for export in source.exports() {
        let name = rebuilt.intern(source.resolve(export.name)?)?;
        rebuilt.add_export(Export {
            name,
            address: if matches!(edit, ProjectionEdit::ExportAddress) {
                export.address.saturating_add(1)
            } else {
                export.address
            },
            ordinal: if matches!(edit, ProjectionEdit::ExportOrdinal) {
                Some(1)
            } else {
                export.ordinal
            },
        });
    }
    Ok(())
}

fn copy_symbols(
    source: &ObjectModule,
    rebuilt: &mut ObjectModule,
) -> stratum_oir::Result<Vec<SymbolEntry>> {
    let mut symbols = Vec::new();
    for (_, symbol) in source.symbols() {
        let mut copied = symbol.clone();
        copied.name = rebuilt.intern(source.resolve(symbol.name)?)?;
        copied.section = None;
        symbols.push(copied);
    }
    Ok(symbols)
}

fn apply_symbol_edit(
    edit: ProjectionEdit,
    rebuilt: &mut ObjectModule,
    first_section: Option<SectionId>,
    symbols: &mut Vec<SymbolEntry>,
) -> stratum_oir::Result<()> {
    match edit {
        ProjectionEdit::Remove => {
            let _ = symbols.pop();
        }
        ProjectionEdit::Reorder => {
            let (first, rest) = symbols
                .split_first_mut()
                .ok_or(stratum_oir::Error::Malformed("missing Wasm symbol"))?;
            let second = rest
                .first_mut()
                .ok_or(stratum_oir::Error::Malformed("missing second Wasm symbol"))?;
            core::mem::swap(first, second);
        }
        ProjectionEdit::Rename => {
            symbols
                .first_mut()
                .ok_or(stratum_oir::Error::Malformed("missing Wasm symbol"))?
                .name = rebuilt.intern("renamed")?;
        }
        ProjectionEdit::Value => {
            symbols
                .first_mut()
                .ok_or(stratum_oir::Error::Malformed("missing Wasm symbol"))?
                .value += 1;
        }
        ProjectionEdit::Size => {
            symbols
                .first_mut()
                .ok_or(stratum_oir::Error::Malformed("missing Wasm symbol"))?
                .size = 1;
        }
        ProjectionEdit::Section => {
            symbols
                .first_mut()
                .ok_or(stratum_oir::Error::Malformed("missing Wasm symbol"))?
                .section = first_section;
        }
        ProjectionEdit::Kind => {
            symbols
                .first_mut()
                .ok_or(stratum_oir::Error::Malformed("missing Wasm symbol"))?
                .kind = SymbolKind::Object;
        }
        ProjectionEdit::Binding => {
            symbols
                .first_mut()
                .ok_or(stratum_oir::Error::Malformed("missing Wasm symbol"))?
                .binding = SymbolBinding::Local;
        }
        ProjectionEdit::Flags => {
            symbols
                .first_mut()
                .ok_or(stratum_oir::Error::Malformed("missing Wasm symbol"))?
                .flags = SymbolFlags::exported();
        }
        ProjectionEdit::ImportOrdinal
        | ProjectionEdit::ImportHint
        | ProjectionEdit::ImportLibrary
        | ProjectionEdit::ExportOrdinal
        | ProjectionEdit::ExportAddress => {}
    }
    Ok(())
}

fn copy_facts(source: &ObjectModule, rebuilt: &mut ObjectModule) -> stratum_oir::Result<()> {
    let source_facts = source
        .wasm()
        .ok_or(stratum_oir::Error::Malformed("missing Wasm facts"))?;
    let mut facts = WasmFacts {
        sections: Vec::new(),
        entry: source_facts.entry,
    };
    for section in &source_facts.sections {
        facts.sections.push(WasmSection {
            id: section.id,
            name: rebuilt.intern(source.resolve(section.name)?)?,
            payload: section.payload.clone(),
        });
    }
    rebuilt.set_format_facts(FormatFacts::Wasm(facts));
    Ok(())
}

fn rebuild_with_projection_edit(edit: ProjectionEdit) -> stratum_oir::Result<ObjectModule> {
    let source = parsed_full_featured_module()?;
    let mut rebuilt = ObjectModule::new(source.format(), source.target());
    rebuilt.set_kind(source.kind());
    let first_section = copy_sections(&source, &mut rebuilt)?;
    copy_linkage(&source, &mut rebuilt, edit)?;
    if let Some(entry) = source.entry() {
        rebuilt.set_entry(entry);
    }
    let mut symbols = copy_symbols(&source, &mut rebuilt)?;
    apply_symbol_edit(edit, &mut rebuilt, first_section, &mut symbols)?;
    for symbol in symbols {
        let _ = rebuilt.add_symbol(symbol)?;
    }
    copy_facts(&source, &mut rebuilt)?;
    Ok(rebuilt)
}

#[test]
fn fact_writer_rejects_added_generic_symbol_projection() {
    let mut module = parsed_full_featured_module().unwrap();
    let name = module.intern("added_symbol").unwrap();
    let _ = module
        .add_symbol(SymbolEntry {
            name,
            value: 7,
            size: 0,
            section: None,
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        })
        .unwrap();

    assert!(write(&module).is_err());
}

#[test]
fn fact_writer_rejects_removed_reordered_or_mutated_symbols() {
    for edit in [
        ProjectionEdit::Remove,
        ProjectionEdit::Reorder,
        ProjectionEdit::Rename,
        ProjectionEdit::Value,
        ProjectionEdit::Size,
        ProjectionEdit::Section,
        ProjectionEdit::Kind,
        ProjectionEdit::Binding,
        ProjectionEdit::Flags,
    ] {
        let module = rebuild_with_projection_edit(edit).unwrap();
        assert!(write(&module).is_err());
    }
}

#[test]
fn fact_writer_rejects_wasm_linkage_metadata() {
    for edit in [
        ProjectionEdit::ImportOrdinal,
        ProjectionEdit::ImportHint,
        ProjectionEdit::ImportLibrary,
        ProjectionEdit::ExportOrdinal,
        ProjectionEdit::ExportAddress,
    ] {
        let module = rebuild_with_projection_edit(edit).unwrap();
        assert!(write(&module).is_err());
    }
}

#[test]
fn fact_writer_rejects_entry_metadata_diverging_from_sections() {
    let mut module = parsed_full_featured_module().unwrap();
    module.set_entry(7);
    module.wasm_mut().entry = Some(7);

    assert!(write(&module).is_err());
}

#[test]
fn writer_rejects_noncanonical_wasm32_targets() {
    for target in [
        TargetSpec::new(Architecture::Wasm32, Endianness::Big, PtrWidth::W32),
        TargetSpec::new(Architecture::Wasm32, Endianness::Little, PtrWidth::W64),
    ] {
        let module = ObjectModule::new(BinaryFormat::Wasm, target);
        assert!(write(&module).is_err());
    }
}

#[test]
fn fact_writer_rejects_unrepresented_generic_state() {
    let mut with_segment = parsed_full_featured_module().unwrap();
    let section = with_segment.sections().next().map(|(id, _)| id).unwrap();
    let name = with_segment.intern("segment").unwrap();
    with_segment.add_segment(Segment {
        name,
        address: 0,
        vm_size: 0,
        flags: SectionFlags::read_only(),
        sections: std::vec![section],
    });
    assert!(write(&with_segment).is_err());

    let mut with_relocation = parsed_full_featured_module().unwrap();
    let section = with_relocation.sections().next().map(|(id, _)| id).unwrap();
    let symbol = with_relocation.symbols().next().map(|(id, _)| id).unwrap();
    let _ = with_relocation
        .add_relocation(Relocation {
            section,
            offset: 0,
            symbol,
            kind: RelocKind::Other(0),
            addend: 0,
        })
        .unwrap();
    assert!(write(&with_relocation).is_err());

    let mut with_tls = parsed_full_featured_module().unwrap();
    with_tls.set_tls_template(TlsTemplate {
        address: 0,
        file_size: 0,
        memory_size: 1,
        align: 1,
    });
    assert!(write(&with_tls).is_err());

    let mut with_debug = parsed_full_featured_module().unwrap();
    let name = with_debug.intern("debug_function").unwrap();
    with_debug.debug_mut().add_function(FunctionRecord {
        name,
        address: 0,
        length: 1,
    });
    assert!(write(&with_debug).is_err());
}

#[test]
fn fact_writer_rejects_mutated_generic_section_projection() {
    let mut module = parsed_full_featured_module().unwrap();
    let section = module.sections().next().map(|(id, _)| id).unwrap();
    module.section_mut(section).data.clear();

    assert!(write(&module).is_err());
}

#[test]
fn fact_writer_rejects_removed_section_projection() {
    let mut module = parsed_full_featured_module().unwrap();
    let _ = module.wasm_mut().sections.pop();

    assert!(write(&module).is_err());
}

#[test]
fn fact_writer_rejects_duplicate_section_projection() {
    let mut module = parsed_full_featured_module().unwrap();
    let duplicate = module
        .sections()
        .next()
        .map(|(_, section)| section.clone())
        .unwrap();
    let _ = module.add_section(duplicate).unwrap();

    assert!(write(&module).is_err());
}

#[test]
fn fact_writer_rejects_reordered_section_projection() {
    let mut module = parsed_full_featured_module().unwrap();
    module.wasm_mut().sections.swap(0, 1);

    assert!(write(&module).is_err());
}

#[test]
fn legacy_kind_based_writer_is_rejected_instead_of_synthesizing_state() {
    let mut module = ObjectModule::new(BinaryFormat::Wasm, TargetSpec::wasm32());
    add_section(&mut module, ".text", SectionKind::Text, std::vec![0, 0x0B]).unwrap();
    add_section(&mut module, ".data", SectionKind::Data, std::vec![1, 2, 3]).unwrap();
    assert!(write(&module).is_err());
}

#[test]
fn rejects_truncated_header() {
    let module = samples::hello_world_wasm32_wasi().unwrap();
    let bytes = write(&module).unwrap();
    let head = bytes.get(..4).unwrap();
    assert!(read(head).is_err());
}

#[test]
fn rejects_bad_magic() {
    let mut bytes = write(&samples::hello_world_wasm32_wasi().unwrap()).unwrap();
    *bytes.first_mut().unwrap() = 0xFF;
    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_bad_version() {
    let mut bytes = write(&samples::hello_world_wasm32_wasi().unwrap()).unwrap();
    let version = bytes.get_mut(4).unwrap();
    *version = 0x02;
    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_empty_input() {
    assert!(read(&[]).is_err());
}

#[test]
fn rejects_truncated_body() {
    let bytes = write(&samples::hello_world_wasm32_wasi().unwrap()).unwrap();
    let half = bytes.len() / 2;
    let partial = bytes.get(..half).unwrap();
    assert!(read(partial).is_err());
}

#[test]
fn rejects_truncated_leb128_section_size() {
    let mut bytes = std::vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
    bytes.push(1);
    bytes.push(0x80);
    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_bad_section_id() {
    let mut bytes = std::vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
    bytes.push(13);
    bytes.push(0);
    assert!(read(&bytes).is_err());
}

#[test]
fn fact_writer_rejects_section_metadata_divergences() {
    let mut bad_fact_name = parsed_full_featured_module().unwrap();
    let wrong = bad_fact_name.intern("wasm.wrong").unwrap();
    bad_fact_name.wasm_mut().sections.first_mut().unwrap().name = wrong;
    assert!(write(&bad_fact_name).is_err());

    let mut bad_kind = parsed_full_featured_module().unwrap();
    let first = bad_kind.sections().next().map(|(id, _)| id).unwrap();
    bad_kind.section_mut(first).kind = SectionKind::Text;
    assert!(write(&bad_kind).is_err());

    let mut bad_flags = parsed_full_featured_module().unwrap();
    let first = bad_flags.sections().next().map(|(id, _)| id).unwrap();
    bad_flags.section_mut(first).flags = SectionFlags::code();
    assert!(write(&bad_flags).is_err());

    let mut bad_align = parsed_full_featured_module().unwrap();
    let first = bad_align.sections().next().map(|(id, _)| id).unwrap();
    bad_align.section_mut(first).align = 4;
    assert!(write(&bad_align).is_err());

    let mut bad_address = parsed_full_featured_module().unwrap();
    let first = bad_address.sections().next().map(|(id, _)| id).unwrap();
    bad_address.section_mut(first).address = 16;
    assert!(write(&bad_address).is_err());
}

#[test]
fn round_trips_control_bulk_simd_and_atomic_instructions() {
    let mut bytes = wasm_header();
    // Non-"name" custom section.
    wasm_section(&mut bytes, 0, &[4, b'n', b'o', b't', b'e', 0]);
    // Type 0: () -> ()
    wasm_section(&mut bytes, 1, &[1, 0x60, 0, 0]);
    // Function 0: type 0
    wasm_section(&mut bytes, 3, &[1, 0]);
    // Table 0: funcref, min 1
    wasm_section(&mut bytes, 4, &[1, 0x70, 0x00, 1]);
    // Memory 0: shared, min 1, max 2
    wasm_section(&mut bytes, 5, &[1, 0x03, 1, 2]);
    // Global 0: immutable i32 initialized with extended const expr (1 + 2)
    wasm_section(&mut bytes, 6, &[1, 0x7F, 0, 0x41, 1, 0x41, 2, 0x6A, 0x0B]);
    // Passive element expression segment: 1 funcref expression (ref.func 0)
    wasm_section(&mut bytes, 9, &[1, 5, 0x70, 1, 0xD2, 0, 0x0B]);
    // Data count: 1
    wasm_section(&mut bytes, 12, &[1]);

    // Function body exercising locals, control flow, select, i64, unary/binary/ternary,
    // memarg, 0xFC bulk memory/table ops, 0xFD SIMD shuffle/bitselect/extract_lane, and 0xFE atomics.
    let mut body = std::vec![
        1, 1, 0x7F, // 1 local of type i32
        0x20, 0, 0x1A, // local.get 0; drop
        0x42, 1, 0x1A, // i64.const 1; drop
        0x41, 1, 0x45, 0x1A, // i32.const 1; i32.eqz; drop
        0x41, 1, 0x41, 2, 0x6A, 0x1A, // i32.const 1; i32.const 2; i32.add; drop
        0x41, 1, 0x41, 2, 0x41, 1, 0x1B, 0x1A, // select i32; drop
        0x02, 0x40, 0x0C, 0, 0x0B, // block; br 0; end
        0x41, 0, 0x28, 2, 0, 0x1A, // i32.load; drop
        0x41, 0, 0x41, 0, 0x41, 0, 0xFC, 8, 0, 0, // memory.init 0 0
        0x41, 0, 0x41, 0, 0x41, 0, 0xFC, 12, 0, 0, // table.init 0 0
        0x41, 0, 0xFD, 0x0F, // i8x16.splat
        0x41, 0, 0xFD, 0x0F, // i8x16.splat
        0xFD, 0x0D, // i8x16.shuffle
    ];
    body.extend_from_slice(&[0; 16]);
    body.extend_from_slice(&[
        0x41, 0, 0xFD, 0x0F, // i8x16.splat
        0x41, 0, 0xFD, 0x0F, // i8x16.splat
        0xFD, 0x52, // v128.bitselect (ternary)
        0xFD, 0x15, 0, 0x1A, // i8x16.extract_lane_s 0; drop
        0x41, 0, 0xFE, 0x10, 2, 0, 0x1A, // i32.atomic.load; drop
        0x0B, // end
    ]);
    let mut code = std::vec![1, u8::try_from(body.len()).unwrap()];
    code.extend_from_slice(&body);
    wasm_section(&mut bytes, 10, &code);
    // Passive data segment 0 (empty)
    wasm_section(&mut bytes, 11, &[1, 1, 0]);

    let module = read(&bytes).unwrap();
    assert_eq!(write(&module).unwrap(), bytes);
}

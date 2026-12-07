//! Round-trip fidelity tests for the ELF codec.

mod support;

use stratum_asm::{AsmBridge, ObjectLowering};
use stratum_elf::{
    Elf, ElfFile, ElfHeaderFlags, ElfMachine, ElfMipsOptionKind, ElfOsAbi,
    ElfSectionFlags as NativeSectionFlags, ElfSectionIndex, ElfSectionType, ElfSegmentFlags,
    ElfSegmentType, ElfSymbolBind, ElfSymbolType, ElfSymbolVisibility, read, samples, write,
};
use stratum_oir::{
    Architecture, BinaryFormat, ElfFacts, ElfSectionAttributesFact, ElfSectionGroupFact,
    ElfSectionTypeFact, Endianness as ByteOrder, Export, ExternalDebugFile, FormatFacts, Import,
    ObjectKind, ObjectModule, OirBridge, PtrWidth, RelocKind, Relocation, Section, SectionFlags,
    SectionId, SectionKind, Segment, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind,
    SymbolVisibility, TargetSpec, TlsTemplate,
};

#[test]
fn arcv2_hs_headers_survive_read_write_raise_and_lower() {
    for (target, nop) in [
        (TargetSpec::arc(), [0x4a, 0x26, 0x00, 0x70]),
        (TargetSpec::arceb(), [0x26, 0x4a, 0x70, 0x00]),
    ] {
        let mut object = ObjectModule::new(BinaryFormat::Elf, target);
        object.set_kind(ObjectKind::Relocatable);
        let text_name = object.intern(".text").unwrap();
        object
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: nop.to_vec(),
                size: 4,
            })
            .unwrap();

        let bytes = write(&object).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(native.header.machine, ElfMachine::ArcCompact2);
        assert_eq!(
            u64::from(native.header.flags),
            ElfHeaderFlags::EF_ARC_CPU_ARCV2HS.raw()
        );

        let projected = read(&bytes).unwrap();
        assert_eq!(projected.target(), target);
        assert_eq!(projected.elf().unwrap().header_flags, 6);

        let bridge = ObjectLowering::new(stratum_asm_arc::backend());
        let raised = bridge.raise_from_oir(&projected).unwrap();
        assert_eq!(raised.elf_header_flags(), 6);
        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        assert_eq!(lowered.target(), target);
        assert_eq!(lowered.elf().unwrap().header_flags, 6);
        assert_eq!(write(&lowered).unwrap(), bytes);

        let mut explicit = lowered;
        explicit.set_format_facts(FormatFacts::Elf(ElfFacts {
            header_flags: 0x106,
            section_types: Vec::new(),
            section_attributes: Vec::new(),
            section_groups: Vec::new(),
        }));
        let explicit_bytes = write(&explicit).unwrap();
        assert_eq!(ElfFile::parse(&explicit_bytes).unwrap().header.flags, 0x106);

        explicit.set_format_facts(FormatFacts::Elf(ElfFacts::new()));
        let explicit_zero = write(&explicit).unwrap();
        assert_eq!(ElfFile::parse(&explicit_zero).unwrap().header.flags, 0);
    }
}

#[test]
fn kvx_modes_survive_native_elf_and_assembly_round_trips() {
    let bridge = ObjectLowering::new(stratum_asm_kvx::backend());
    for (mode, expected_flags) in [("kv3-v1", 0x1308), ("kv3-v2", 0x2308)] {
        let mut assembly = stratum_asm::AsmModule::from_target_spec(TargetSpec::kvx());
        let mode = assembly.intern(mode).unwrap();
        assembly.target_mut().mode = Some(mode);

        let lowered = bridge.lower_to_oir(&assembly, BinaryFormat::Elf).unwrap();
        assert_eq!(lowered.elf().unwrap().header_flags, expected_flags);
        let bytes = write(&lowered).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(native.header.machine, ElfMachine::Kvx);
        assert_eq!(native.header.flags, expected_flags);

        let projected = read(&bytes).unwrap();
        assert_eq!(projected.target(), TargetSpec::kvx());
        assert_eq!(projected.elf().unwrap().header_flags, expected_flags);
        let raised = bridge.raise_from_oir(&projected).unwrap();
        assert_eq!(raised.elf_header_flags(), expected_flags);
        let raised_mode = raised.target().mode.unwrap();
        assert_eq!(
            raised.resolve(raised_mode).unwrap(),
            if expected_flags == 0x1308 {
                "kv3-v1"
            } else {
                "kv3-v2"
            }
        );
        let relowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        assert_eq!(relowered.elf().unwrap().header_flags, expected_flags);
        assert_eq!(write(&relowered).unwrap(), bytes);
    }
}

#[test]
fn avr_profiles_survive_native_elf_and_assembly_round_trips() {
    let bridge = ObjectLowering::new(stratum_asm_avr::backend());
    for (mode, expected_flags, raised_mode) in [
        (None, 2, "avr2"),
        (Some("avr3"), 3, "avr3"),
        (Some("avr5"), 5, "avr5"),
    ] {
        let mut assembly = stratum_asm::AsmModule::from_target_spec(TargetSpec::avr());
        if let Some(mode) = mode {
            let mode = assembly.intern(mode).unwrap();
            assembly.target_mut().mode = Some(mode);
        }
        let lowered = bridge.lower_to_oir(&assembly, BinaryFormat::Elf).unwrap();
        assert_eq!(lowered.elf().unwrap().header_flags, expected_flags);
        let bytes = write(&lowered).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(native.header.machine, ElfMachine::Avr);
        assert_eq!(native.header.flags, expected_flags);

        let projected = read(&bytes).unwrap();
        let raised = bridge.raise_from_oir(&projected).unwrap();
        assert_eq!(raised.elf_header_flags(), expected_flags);
        assert_eq!(
            raised.resolve(raised.target().mode.unwrap()).unwrap(),
            raised_mode
        );
        let relowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        assert_eq!(relowered.elf().unwrap().header_flags, expected_flags);
        assert_eq!(write(&relowered).unwrap(), bytes);
    }
}

#[test]
fn riscv_align_relocation_is_idempotent_across_elf_and_asm_bridges() {
    let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
    object.set_kind(ObjectKind::Relocatable);
    let text_name = object.intern(".text").unwrap();
    let text = object
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0,
            align: 8,
            flags: SectionFlags::code(),
            data: vec![
                0x13, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00,
            ],
            size: 12,
        })
        .unwrap();
    let empty_name = object.intern("").unwrap();
    let section_symbol = object
        .add_symbol(SymbolEntry {
            name: empty_name,
            value: 0,
            size: 0,
            section: Some(text),
            kind: SymbolKind::Section,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    let relocation = object
        .add_relocation(Relocation {
            section: text,
            offset: 4,
            symbol: section_symbol,
            kind: RelocKind::Other(43),
            addend: 4,
        })
        .unwrap();
    object
        .set_relocation_explicit_addend(relocation, true)
        .unwrap();

    let original = write(&object).unwrap();
    let native = ElfFile::parse(&original).unwrap();
    let raw = native.relocations.first().unwrap();
    assert_eq!(
        (raw.symbol, raw.relocation_type.raw(), raw.addend),
        (0, 43, Some(4))
    );

    let projected = read(&original).unwrap();
    let (relocation_id, projected_relocation) = projected.relocations().next().unwrap();
    assert_eq!(projected.relocation_width(relocation_id), None);
    let projected_symbol = projected.symbol(projected_relocation.symbol);
    assert_eq!(
        (projected_symbol.section, projected_symbol.kind),
        (Some(projected_relocation.section), SymbolKind::Section)
    );

    let bridge = ObjectLowering::new(stratum_asm_riscv::backend());
    let raised = bridge.raise_from_oir(&projected).unwrap();
    let (fixup_id, fixup) = raised.fixups().next().unwrap();
    assert_eq!(
        (fixup.width, fixup.target.clone(), fixup.kind, fixup.addend),
        (0, stratum_asm::Expr::Integer(0), RelocKind::Other(43), 4)
    );
    assert_eq!(raised.fixup_explicit_addend(fixup_id), Some(true));

    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    let (lowered_id, lowered_relocation) = lowered.relocations().next().unwrap();
    assert_eq!(lowered.relocation_width(lowered_id), None);
    assert_eq!(
        lowered.symbol(lowered_relocation.symbol).section,
        Some(lowered_relocation.section)
    );
    assert_eq!(write(&lowered).unwrap(), original);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one integration test verifies every IA-64 unwind invariant across both bridge directions and native ELF"
)]
fn ia64_unwind_sections_survive_asm_oir_elf_read_and_raise() {
    let assembled = stratum_gas_directives::assemble(
        concat!(
            ".text\n",
            ".proc foo#\n",
            "foo#:\n",
            ".prologue\n",
            ".save ar.pfs,r40\n",
            ".zero 16\n",
            ".body\n",
            ".restore sp\n",
            ".zero 16\n",
            ".endp foo#\n",
        ),
        stratum_asm::AsmTarget::from_spec(TargetSpec::ia64()),
    );
    assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);

    let bridge = ObjectLowering::new(stratum_asm_ia64::backend());
    let object = bridge
        .lower_to_oir(&assembled.module, BinaryFormat::Elf)
        .unwrap();
    let bytes = write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    let text = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".text"))
        .unwrap();
    let table = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".IA_64.unwind"))
        .unwrap();
    assert_eq!(table.section_type.raw(), 0x7000_0001);
    assert_eq!(
        table.flags,
        NativeSectionFlags::SHF_ALLOC | NativeSectionFlags::SHF_LINK_ORDER
    );
    assert_eq!(table.link, text.index);
    assert_eq!(table.info, text.index);
    assert_eq!(table.address_align, 8);
    let relocation_sections: Vec<_> = native
        .section_headers
        .iter()
        .filter(|header| header.section_type == ElfSectionType::Rela && header.info == table.index)
        .collect();
    assert_eq!(relocation_sections.len(), 1);
    let relocation_section = relocation_sections.first().unwrap();
    assert_eq!(
        relocation_section.name.as_deref(),
        Some(b".rela.IA_64.unwind".as_slice())
    );
    assert_eq!(relocation_section.size, 3 * 24);
    let unwind_relocations: Vec<_> = native
        .relocations
        .iter()
        .filter(|relocation| {
            native
                .section_headers
                .iter()
                .find(|header| header.index == relocation.table_section)
                .is_some_and(|header| header.info == table.index)
        })
        .collect();
    assert_eq!(unwind_relocations.len(), 3);
    assert!(
        unwind_relocations
            .iter()
            .all(|relocation| relocation.relocation_type.raw() == 0x5f)
    );

    let projected = read(&bytes).unwrap();
    let (text_id, _) = projected
        .sections()
        .find(|(_, section)| projected.resolve(section.name).ok() == Some(".text"))
        .unwrap();
    let (table_id, _) = projected
        .sections()
        .find(|(_, section)| projected.resolve(section.name).ok() == Some(".IA_64.unwind"))
        .unwrap();
    let facts = projected.elf().unwrap();
    assert!(
        facts
            .section_types
            .iter()
            .any(|fact| { fact.section == table_id && fact.section_type == 0x7000_0001 })
    );
    let attributes = facts
        .section_attributes
        .iter()
        .find(|attributes| attributes.section == table_id)
        .unwrap();
    assert_eq!(attributes.link_order, Some(text_id));
    assert_eq!(attributes.info_link, Some(text_id));

    let raised = bridge.raise_from_oir(&projected).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    let (_, lowered_table) = lowered
        .sections()
        .find(|(_, section)| lowered.resolve(section.name).ok() == Some(".IA_64.unwind"))
        .unwrap();
    assert_eq!(lowered_table.data, vec![0; 24]);
    assert_eq!(
        lowered.relocations().count(),
        projected.relocations().count()
    );
    let (_, lowered_table_id) = lowered
        .sections()
        .find(|(_, section)| lowered.resolve(section.name).ok() == Some(".IA_64.unwind"))
        .map(|(id, section)| (section, id))
        .unwrap();
    let lowered_attributes = lowered
        .elf()
        .unwrap()
        .section_attributes
        .iter()
        .find(|attributes| attributes.section == lowered_table_id)
        .unwrap();
    assert_eq!(lowered_attributes.link_order, lowered_attributes.info_link);
}

#[expect(
    clippy::unwrap_used,
    reason = "the helper builds a known-valid fixture for byte-level corruption tests"
)]
fn symbol_fixture() -> Vec<u8> {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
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
    let symbol_name = module.intern("value").unwrap();
    module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 8,
            section: Some(section),
            kind: SymbolKind::Object,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    write(&module).unwrap()
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one round trip covers every GNU symbol binding and type projection"
)]
fn gnu_symbol_variants_survive_elf_and_assembly_round_trips() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
    for (name, kind, binding, flags) in [
        (
            "resolver",
            SymbolKind::IndirectFunction,
            SymbolBinding::Global,
            SymbolFlags::none(),
        ),
        (
            "singleton",
            SymbolKind::Object,
            SymbolBinding::Unique,
            SymbolFlags::none(),
        ),
        (
            "tentative",
            SymbolKind::Common,
            SymbolBinding::Global,
            SymbolFlags::common(),
        ),
        (
            "source.c",
            SymbolKind::File,
            SymbolBinding::Local,
            SymbolFlags::none(),
        ),
    ] {
        let name = module.intern(name).unwrap();
        module
            .add_symbol(SymbolEntry {
                name,
                value: u64::from(flags.common) * 8,
                size: u64::from(flags.common) * 16,
                section: None,
                kind,
                binding,
                flags,
            })
            .unwrap();
    }

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(native.ident.os_abi, ElfOsAbi::Gnu);
    let symbol = |name: &str| {
        native
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(name.as_bytes()))
            .unwrap()
    };
    assert_eq!(symbol("resolver").symbol_type, ElfSymbolType::GnuIfunc);
    assert_eq!(symbol("resolver").bind, ElfSymbolBind::Global);
    assert_eq!(symbol("singleton").symbol_type, ElfSymbolType::Object);
    assert_eq!(symbol("singleton").bind, ElfSymbolBind::GnuUnique);
    assert_eq!(symbol("tentative").symbol_type, ElfSymbolType::Common);
    assert_eq!(
        symbol("tentative").section_index,
        ElfSectionIndex::Common.raw()
    );
    assert_eq!(symbol("source.c").symbol_type, ElfSymbolType::File);
    assert_eq!(symbol("source.c").bind, ElfSymbolBind::Local);
    assert_eq!(symbol("source.c").section_index, ElfSectionIndex::Abs.raw());

    let projected = read(&bytes).unwrap();
    let rewritten = write(&projected).unwrap();
    let reparsed = ElfFile::parse(&rewritten).unwrap();
    assert_eq!(reparsed.ident.os_abi, ElfOsAbi::Gnu);
    assert_eq!(
        reparsed
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"resolver"))
            .unwrap()
            .symbol_type,
        ElfSymbolType::GnuIfunc
    );
    assert_eq!(
        reparsed
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"singleton"))
            .unwrap()
            .bind,
        ElfSymbolBind::GnuUnique
    );
    let bridge = ObjectLowering::new(stratum_asm_x86::backend());
    let raised = bridge.raise_from_oir(&projected).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    for (name, kind, binding) in [
        (
            "resolver",
            SymbolKind::IndirectFunction,
            SymbolBinding::Global,
        ),
        ("singleton", SymbolKind::Object, SymbolBinding::Unique),
        ("tentative", SymbolKind::Common, SymbolBinding::Global),
        ("source.c", SymbolKind::File, SymbolBinding::Local),
    ] {
        let (_, symbol) = lowered
            .symbols()
            .find(|(_, symbol)| lowered.resolve(symbol.name).ok() == Some(name))
            .unwrap();
        assert_eq!(symbol.kind, kind, "{name}");
        assert_eq!(symbol.binding, binding, "{name}");
    }
}

#[test]
fn each_gnu_abi_trigger_round_trips_independently() {
    for (name, section_name, kind, binding, section_kind, section_flags) in [
        (
            "resolver",
            ".text",
            SymbolKind::IndirectFunction,
            SymbolBinding::Global,
            SectionKind::Text,
            SectionFlags::code(),
        ),
        (
            "singleton",
            ".data",
            SymbolKind::Object,
            SymbolBinding::Unique,
            SectionKind::Data,
            SectionFlags::data(),
        ),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        module.set_kind(ObjectKind::Relocatable);
        let section_name = module.intern(section_name).unwrap();
        let section = module
            .add_section(Section {
                name: section_name,
                kind: section_kind,
                address: 0,
                align: 1,
                flags: section_flags,
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let name = module.intern(name).unwrap();
        module
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 1,
                section: Some(section),
                kind,
                binding,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert_gnu_abi_read_write_read(&module);
    }

    let mut retained = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    retained.set_kind(ObjectKind::Relocatable);
    let name = retained.intern(".retained").unwrap();
    let section = retained
        .add_section(Section {
            name,
            kind: SectionKind::Other,
            address: 0,
            align: 1,
            flags: SectionFlags::none(),
            data: vec![0],
            size: 1,
        })
        .unwrap();
    retained.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_attributes: vec![ElfSectionAttributesFact {
            section,
            merge: false,
            strings: false,
            entry_size: 0,
            link_order: None,
            info_link: None,
            link: None,
            info: 0,
            exclude: false,
            retain: true,
            large: false,
            processor_flags: 0,
        }],
        ..ElfFacts::default()
    }));
    assert_gnu_abi_read_write_read(&retained);
}

#[expect(
    clippy::unwrap_used,
    reason = "the test helper requires every stage of a known-valid round trip to succeed"
)]
fn assert_gnu_abi_read_write_read(module: &ObjectModule) {
    let bytes = write(module).unwrap();
    assert_eq!(ElfFile::parse(&bytes).unwrap().ident.os_abi, ElfOsAbi::Gnu);
    let projected = read(&bytes).unwrap();
    let rewritten = write(&projected).unwrap();
    assert_eq!(
        ElfFile::parse(&rewritten).unwrap().ident.os_abi,
        ElfOsAbi::Gnu
    );
    assert!(read(&rewritten).is_ok());
}

#[test]
fn reader_rejects_file_symbol_outside_the_local_absolute_class() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    let name = module.intern("source.c").unwrap();
    module
        .add_symbol(SymbolEntry {
            name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::File,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    let mut bytes = write(&module).unwrap();
    patch_symbol_section_index(&mut bytes, "source.c", 0);
    assert!(read(&bytes).is_err());
}

#[expect(
    clippy::unwrap_used,
    reason = "the helper patches a symbol in a known-valid generated fixture"
)]
fn patch_symbol_section_index(bytes: &mut [u8], name: &str, section_index: u16) {
    let offset = {
        let file = ElfFile::parse(bytes).unwrap();
        let symbol = file
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(name.as_bytes()))
            .unwrap();
        let table = file
            .section_headers
            .iter()
            .find(|header| header.index == symbol.table_section)
            .unwrap();
        table.offset + u64::from(symbol.index) * table.entry_size + 6
    };
    let start = usize::try_from(offset).unwrap();
    let end = start.checked_add(2).unwrap();
    bytes
        .get_mut(start..end)
        .unwrap()
        .copy_from_slice(&section_index.to_le_bytes());
}

#[expect(
    clippy::unwrap_used,
    reason = "the helper patches a symbol in a known-valid generated fixture"
)]
fn patch_symbol_type(bytes: &mut [u8], name: &str, symbol_type: u8) {
    let offset = {
        let file = ElfFile::parse(bytes).unwrap();
        let symbol = file
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(name.as_bytes()))
            .unwrap();
        let table = file
            .section_headers
            .iter()
            .find(|header| header.index == symbol.table_section)
            .unwrap();
        table.offset + u64::from(symbol.index) * table.entry_size + 4
    };
    let info = bytes.get_mut(usize::try_from(offset).unwrap()).unwrap();
    *info = (*info & 0xf0) | (symbol_type & 0x0f);
}

#[expect(
    clippy::unwrap_used,
    reason = "the helper patches a known-valid ELF64 little-endian program header"
)]
fn patch_program_header_offset(bytes: &mut [u8], segment_type: ElfSegmentType, offset: u64) {
    let field = {
        let file = ElfFile::parse(bytes).unwrap();
        assert_eq!(file.ident.class, PtrWidth::W64);
        let header = file
            .program_headers
            .iter()
            .find(|header| header.segment_type == segment_type)
            .unwrap();
        file.header.program_header_offset
            + u64::from(header.index) * u64::from(file.header.program_header_entry_size)
            + 8
    };
    let start = usize::try_from(field).unwrap();
    bytes
        .get_mut(start..start + 8)
        .unwrap()
        .copy_from_slice(&offset.to_le_bytes());
}

#[expect(
    clippy::unwrap_used,
    reason = "the helper patches a known-valid ELF64 little-endian program header"
)]
fn patch_program_header_file_size(bytes: &mut [u8], segment_type: ElfSegmentType, file_size: u64) {
    let field = {
        let file = ElfFile::parse(bytes).unwrap();
        assert_eq!(file.ident.class, PtrWidth::W64);
        let header = file
            .program_headers
            .iter()
            .find(|header| header.segment_type == segment_type)
            .unwrap();
        file.header.program_header_offset
            + u64::from(header.index) * u64::from(file.header.program_header_entry_size)
            + 32
    };
    let start = usize::try_from(field).unwrap();
    bytes
        .get_mut(start..start + 8)
        .unwrap()
        .copy_from_slice(&file_size.to_le_bytes());
}

#[expect(
    clippy::unwrap_used,
    reason = "the helper patches a section in a known-valid generated fixture"
)]
fn patch_section_flags(bytes: &mut [u8], name: &str, flags: NativeSectionFlags) {
    let offset = {
        let file = ElfFile::parse(bytes).unwrap();
        let header = file
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(name.as_bytes()))
            .unwrap();
        file.header.section_header_offset
            + u64::from(header.index) * u64::from(file.header.section_header_entry_size)
            + 8
    };
    let start = usize::try_from(offset).unwrap();
    let end = start.checked_add(8).unwrap();
    bytes
        .get_mut(start..end)
        .unwrap()
        .copy_from_slice(&flags.raw().to_le_bytes());
}

#[test]
fn public_api_surface_is_covered() {
    support::exercise_public_api_surface();
}

fn assert_round_trip(module: &ObjectModule) -> stratum_oir::Result<()> {
    let first = write(module)?;
    let reparsed = read(&first)?;
    let second = write(&reparsed)?;
    if first != second {
        return Err(stratum_oir::Error::Malformed("round-tripped bytes changed"));
    }
    let rereparsed = read(&second)?;
    if reparsed.dump() != rereparsed.dump() {
        return Err(stratum_oir::Error::Malformed(
            "round-tripped object metadata changed",
        ));
    }
    Ok(())
}

#[test]
fn hello_world_write_read_write_is_byte_idempotent() {
    let module = samples::hello_world_x86_64_linux().unwrap();
    assert_round_trip(&module).unwrap();
}

#[test]
fn writer_rejects_lossy_names_debug_linkage_section_kinds_and_segment_coverage() {
    let mut nul = samples::hello_world_x86_64_linux().unwrap();
    let name = nul.intern(".bad\0name").unwrap();
    let section = nul.sections().next().unwrap().0;
    nul.section_mut(section).name = name;
    assert!(write(&nul).is_err());

    let mut debug = samples::hello_world_x86_64_linux().unwrap();
    debug
        .debug_mut()
        .add_external_file(ExternalDebugFile::pdb("debug.pdb".into(), [1; 16], 1));
    assert!(write(&debug).is_err());

    let mut import = samples::hello_world_x86_64_linux().unwrap();
    let library = import.intern("libc.so.6").unwrap();
    let name = import.intern("puts").unwrap();
    import.add_import(Import {
        library,
        name,
        ordinal: None,
        hint: None,
    });
    assert!(write(&import).is_err());

    let mut export = samples::hello_world_x86_64_linux().unwrap();
    let name = export.intern("exported").unwrap();
    export.add_export(Export {
        name,
        address: 0x40_1000,
        ordinal: None,
    });
    assert!(write(&export).is_err());

    let mut kind = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    let name = kind.intern(".data").unwrap();
    kind.add_section(Section {
        name,
        kind: SectionKind::Data,
        address: 0,
        align: 1,
        flags: SectionFlags::read_only(),
        data: vec![1],
        size: 1,
    })
    .unwrap();
    assert!(write(&kind).is_err());

    let mut incomplete = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    let text_name = incomplete.intern(".text").unwrap();
    let text = incomplete
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0x40_1000,
            align: 0x1000,
            flags: SectionFlags::code(),
            data: vec![0xc3],
            size: 1,
        })
        .unwrap();
    let data_name = incomplete.intern(".data").unwrap();
    incomplete
        .add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: 0x40_2000,
            align: 0x1000,
            flags: SectionFlags::data(),
            data: vec![1],
            size: 1,
        })
        .unwrap();
    let segment_name = incomplete.intern("PT_LOAD").unwrap();
    incomplete.add_segment(Segment {
        name: segment_name,
        address: 0x40_1000,
        vm_size: 1,
        flags: SectionFlags::code(),
        sections: vec![text],
    });
    assert!(write(&incomplete).is_err());
}

#[test]
fn ordinary_note_and_dynamic_names_remain_progbits_without_type_metadata() {
    for name in [".note.GNU-stack", ".dynamic"] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name_symbol = module.intern(name).unwrap();
        module
            .add_section(Section {
                name: name_symbol,
                kind: SectionKind::Other,
                address: 0,
                align: 1,
                flags: SectionFlags {
                    read: false,
                    write: false,
                    execute: false,
                    tls: false,
                },
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        let bytes = write(&module).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert!(native.section_headers.iter().any(|section| {
            section.name.as_deref() == Some(name.as_bytes())
                && section.section_type == ElfSectionType::Progbits
        }));
    }
}

#[test]
fn mips_dwarf_type_and_merge_metadata_survive_public_round_trip() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::mipsel());
    module.set_kind(ObjectKind::Relocatable);
    let name = module.intern(".debug_str").unwrap();
    let debug = module
        .add_section(Section {
            name,
            kind: SectionKind::Debug,
            address: 0,
            align: 1,
            flags: SectionFlags {
                read: false,
                write: false,
                execute: false,
                tls: false,
            },
            data: b"value\0".to_vec(),
            size: 6,
        })
        .unwrap();
    module.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_types: vec![ElfSectionTypeFact {
            section: debug,
            section_type: ElfSectionType::MipsDwarf.raw(),
        }],
        section_attributes: vec![ElfSectionAttributesFact {
            section: debug,
            merge: true,
            strings: true,
            entry_size: 1,
            link_order: None,
            info_link: None,
            link: None,
            info: 0,
            exclude: false,
            retain: false,
            large: false,
            processor_flags: 0,
        }],
        ..ElfFacts::default()
    }));

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    let header = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".debug_str"))
        .unwrap();
    assert_eq!(header.section_type, ElfSectionType::MipsDwarf);
    assert!(header.flags.contains(NativeSectionFlags::SHF_MERGE));
    assert!(header.flags.contains(NativeSectionFlags::SHF_STRINGS));
    assert_eq!(header.entry_size, 1);

    let reparsed = read(&bytes).unwrap();
    assert_eq!(write(&reparsed).unwrap(), bytes);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the table keeps every architecture-specific processor flag projection visible"
)]
fn overlapping_processor_section_flags_remain_target_specific() {
    for (target, name, kind, flags, size, processor_flags, section_type) in [
        (
            TargetSpec::arm(),
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            4,
            NativeSectionFlags::SHF_ARM_PURECODE.raw(),
            None,
        ),
        (
            TargetSpec::hexagon(),
            ".sbss.4",
            SectionKind::Bss,
            SectionFlags::data(),
            4,
            NativeSectionFlags::SHF_HEX_GPREL.raw(),
            None,
        ),
        (
            TargetSpec::mips64(),
            ".MIPS.options",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            40,
            NativeSectionFlags::SHF_MIPS_NOSTRIP.raw(),
            Some(ElfSectionType::MipsOptions.raw()),
        ),
        (
            TargetSpec::alpha(),
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            8,
            0x1000_0000,
            None,
        ),
        (
            TargetSpec::ia64(),
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            8,
            0x2000_0000,
            None,
        ),
        (
            TargetSpec::parisc(),
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            4,
            0x2000_0000,
            None,
        ),
        (
            TargetSpec::powerpc(),
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            4,
            0x1000_0000,
            None,
        ),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let name_symbol = module.intern(name).unwrap();
        let section = module
            .add_section(Section {
                name: name_symbol,
                kind,
                address: 0,
                align: if section_type.is_some() { 8 } else { 4 },
                flags,
                data: if kind == SectionKind::Bss {
                    Vec::new()
                } else {
                    vec![0; usize::try_from(size).unwrap()]
                },
                size,
            })
            .unwrap();
        module.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: section_type.map_or_default(|section_type| {
                vec![ElfSectionTypeFact {
                    section,
                    section_type,
                }]
            }),
            section_attributes: vec![ElfSectionAttributesFact {
                section,
                merge: false,
                strings: false,
                entry_size: u64::from(section_type.is_some()),
                link_order: None,
                info_link: None,
                link: None,
                info: 0,
                exclude: false,
                retain: false,
                large: false,
                processor_flags,
            }],
            ..ElfFacts::default()
        }));

        let bytes = write(&module).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        let header = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(name.as_bytes()))
            .unwrap();
        assert_eq!(
            header.flags.raw() & processor_flags,
            processor_flags,
            "{name}"
        );
        let reparsed = read(&bytes).unwrap();
        assert_eq!(write(&reparsed).unwrap(), bytes, "{name}");
    }
}

#[test]
fn llvm_addrsig_preserves_payload_exclusion_and_symtab_link() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
    let symbol_name = module.intern("significant").unwrap();
    module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
    let name = module.intern(".llvm_addrsig").unwrap();
    let addrsig = module
        .add_section(Section {
            name,
            kind: SectionKind::Other,
            address: 0,
            align: 1,
            flags: SectionFlags {
                read: false,
                write: false,
                execute: false,
                tls: false,
            },
            data: vec![1],
            size: 1,
        })
        .unwrap();
    module.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_types: vec![ElfSectionTypeFact {
            section: addrsig,
            section_type: ElfSectionType::LlvmAddrsig.raw(),
        }],
        section_attributes: vec![ElfSectionAttributesFact {
            section: addrsig,
            merge: false,
            strings: false,
            entry_size: 0,
            link_order: None,
            info_link: None,
            link: None,
            info: 0,
            exclude: true,
            retain: false,
            large: false,
            processor_flags: 0,
        }],
        ..ElfFacts::default()
    }));

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    let header = native
        .section_headers
        .iter()
        .find(|header| header.section_type == ElfSectionType::LlvmAddrsig)
        .unwrap();
    assert_eq!(header.flags, NativeSectionFlags::SHF_EXCLUDE);
    assert_eq!(
        native
            .section_headers
            .iter()
            .find(|candidate| candidate.index == header.link)
            .unwrap()
            .section_type,
        ElfSectionType::Symtab
    );
    let reparsed = read(&bytes).unwrap();
    assert_eq!(write(&reparsed).unwrap(), bytes);
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "the regression patches fixed ELF64 symbol entries and complete bounded ULEBs"
)]
fn llvm_addrsig_indices_are_validated_and_normalized_to_local_first_order() {
    fn addrsig_module(payload: Vec<u8>) -> ObjectModule {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        module.set_kind(ObjectKind::Relocatable);
        for (name, binding) in [
            ("global", SymbolBinding::Global),
            ("local", SymbolBinding::Local),
        ] {
            let name = module.intern(name).unwrap();
            module
                .add_symbol(SymbolEntry {
                    name,
                    value: 0,
                    size: 0,
                    section: None,
                    kind: SymbolKind::None,
                    binding,
                    flags: SymbolFlags::default(),
                })
                .unwrap();
        }
        let name = module.intern(".llvm_addrsig").unwrap();
        let size = u64::try_from(payload.len()).unwrap();
        let addrsig = module
            .add_section(Section {
                name,
                kind: SectionKind::Other,
                address: 0,
                align: 1,
                flags: SectionFlags::none(),
                data: payload,
                size,
            })
            .unwrap();
        module.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: addrsig,
                section_type: ElfSectionType::LlvmAddrsig.raw(),
            }],
            section_attributes: vec![ElfSectionAttributesFact {
                section: addrsig,
                merge: false,
                strings: false,
                entry_size: 0,
                link_order: None,
                info_link: None,
                link: None,
                info: 0,
                exclude: true,
                retain: false,
                large: false,
                processor_flags: 0,
            }],
            ..ElfFacts::default()
        }));
        module
    }

    fn assert_global_index_and_addrsig(bytes: &[u8], expected: u32) {
        let native = ElfFile::parse(bytes).unwrap();
        let global = native
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"global"))
            .unwrap();
        assert_eq!(global.index, expected);
        let addrsig = native
            .section_headers
            .iter()
            .find(|header| header.section_type == ElfSectionType::LlvmAddrsig)
            .unwrap();
        let offset = usize::try_from(addrsig.offset).unwrap();
        assert_eq!(bytes[offset], u8::try_from(expected).unwrap());
    }

    let mut reordered = write(&addrsig_module(vec![2])).unwrap();
    let (symtab_offset, symbol_size, addrsig_offset) = {
        let native = ElfFile::parse(&reordered).unwrap();
        let symtab = native
            .section_headers
            .iter()
            .find(|header| header.section_type == ElfSectionType::Symtab)
            .unwrap();
        let addrsig = native
            .section_headers
            .iter()
            .find(|header| header.section_type == ElfSectionType::LlvmAddrsig)
            .unwrap();
        (
            usize::try_from(symtab.offset).unwrap(),
            usize::try_from(symtab.entry_size).unwrap(),
            usize::try_from(addrsig.offset).unwrap(),
        )
    };
    let local = reordered[symtab_offset + symbol_size..symtab_offset + 2 * symbol_size].to_vec();
    let global =
        reordered[symtab_offset + 2 * symbol_size..symtab_offset + 3 * symbol_size].to_vec();
    reordered[symtab_offset + symbol_size..symtab_offset + 2 * symbol_size]
        .copy_from_slice(&global);
    reordered[symtab_offset + 2 * symbol_size..symtab_offset + 3 * symbol_size]
        .copy_from_slice(&local);
    reordered[addrsig_offset] = 1;
    assert_global_index_and_addrsig(&reordered, 1);

    let projected = read(&reordered).unwrap();
    let projected_addrsig = projected
        .sections()
        .find(|(_, section)| projected.resolve(section.name).unwrap() == ".llvm_addrsig")
        .unwrap()
        .1;
    assert_eq!(projected_addrsig.data, [2]);
    let rewritten = write(&projected).unwrap();
    assert_global_index_and_addrsig(&rewritten, 2);

    let null = write(&addrsig_module(vec![0])).unwrap();
    assert_eq!(write(&read(&null).unwrap()).unwrap(), null);

    let mut with_file = addrsig_module(vec![3]);
    let file_name = with_file.intern("source.c").unwrap();
    with_file
        .add_symbol(SymbolEntry {
            name: file_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::File,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    let file_ordered = write(&with_file).unwrap();
    let native = ElfFile::parse(&file_ordered).unwrap();
    let named: Vec<_> = native
        .symbols
        .iter()
        .filter(|symbol| symbol.index != 0)
        .filter_map(|symbol| {
            symbol
                .name
                .as_deref()
                .map(|name| (name, symbol.symbol_type))
        })
        .collect();
    assert_eq!(
        named.first(),
        Some(&(b"source.c".as_slice(), ElfSymbolType::File))
    );
    assert_eq!(
        named.get(1).map(|(name, _)| *name),
        Some(b"local".as_slice())
    );
    assert_global_index_and_addrsig(&file_ordered, 3);
    let reparsed = read(&file_ordered).unwrap();
    assert_eq!(write(&reparsed).unwrap(), file_ordered);

    for payload in [
        vec![1, 1, 1, 1, 0x80],
        vec![0x81, 0, 1, 1, 1],
        vec![0xff, 0xff, 0xff, 0xff, 0x10],
        vec![3, 1, 1, 1, 1],
    ] {
        assert!(write(&addrsig_module(payload.clone())).is_err());
        let mut malformed = write(&addrsig_module(vec![1; 5])).unwrap();
        let offset = {
            let native = ElfFile::parse(&malformed).unwrap();
            usize::try_from(
                native
                    .section_headers
                    .iter()
                    .find(|header| header.section_type == ElfSectionType::LlvmAddrsig)
                    .unwrap()
                    .offset,
            )
            .unwrap()
        };
        malformed[offset..offset + payload.len()].copy_from_slice(&payload);
        assert!(read(&malformed).is_err());
    }
}

#[test]
fn x86_64_unwind_section_type_survives_public_round_trip() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
    let name = module.intern(".eh_frame").unwrap();
    let unwind = module
        .add_section(Section {
            name,
            kind: SectionKind::ReadOnlyData,
            address: 0,
            align: 8,
            flags: SectionFlags::read_only(),
            data: vec![0; 8],
            size: 8,
        })
        .unwrap();
    module.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_types: vec![ElfSectionTypeFact {
            section: unwind,
            section_type: ElfSectionType::X8664Unwind.raw(),
        }],
        ..ElfFacts::default()
    }));

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    let header = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".eh_frame"))
        .unwrap();
    assert_eq!(header.section_type, ElfSectionType::X8664Unwind);
    let reparsed = read(&bytes).unwrap();
    assert_eq!(write(&reparsed).unwrap(), bytes);
}

#[test]
fn note_type_and_payload_survive_elf_oir_asm_round_trip() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
    let name = module.intern(".note.gnu.property").unwrap();
    let payload = vec![
        4, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, b'G', b'N', b'U', 0, 1, 2, 3, 4,
    ];
    let note = module
        .add_section(Section {
            name,
            kind: SectionKind::ReadOnlyData,
            address: 0,
            align: 8,
            flags: SectionFlags::read_only(),
            size: payload.len() as u64,
            data: payload.clone(),
        })
        .unwrap();
    module.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_types: vec![ElfSectionTypeFact {
            section: note,
            section_type: ElfSectionType::Note.raw(),
        }],
        ..ElfFacts::default()
    }));

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    let header = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".note.gnu.property"))
        .unwrap();
    assert_eq!(header.section_type, ElfSectionType::Note);
    let projected = read(&bytes).unwrap();
    let (projected_id, projected_note) = projected.sections().next().unwrap();
    assert_eq!(projected_note.data, payload);
    assert_eq!(
        projected.elf().unwrap().section_types,
        vec![ElfSectionTypeFact {
            section: projected_id,
            section_type: ElfSectionType::Note.raw(),
        }]
    );

    let bridge = ObjectLowering::new(stratum_asm_x86::backend());
    let raised = bridge.raise_from_oir(&projected).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    let round_trip = write(&lowered).unwrap();
    let native = ElfFile::parse(&round_trip).unwrap();
    let header = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".note.gnu.property"))
        .unwrap();
    assert_eq!(header.section_type, ElfSectionType::Note);
    assert_eq!(
        native
            .sections
            .iter()
            .find(|section| section.header_index == header.index)
            .unwrap()
            .data,
        payload
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the known linked fixture verifies exact load, note, property, symbol, bridge, and detached-range behavior together"
)]
fn linked_gnu_property_note_overlays_survive_elf_oir_asm_round_trip() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Executable);
    module.set_entry(0x40_1000);
    let note_payload = vec![
        4, 0, 0, 0, 32, 0, 0, 0, 5, 0, 0, 0, b'G', b'N', b'U', 0, 1, 0, 1, 0xc0, 4, 0, 0, 0, 1, 0,
        0, 0, 0, 0, 0, 0, 2, 0, 1, 0xc0, 4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
    ];
    let note_name = module.intern(".note.gnu.property").unwrap();
    let note = module
        .add_section(Section {
            name: note_name,
            kind: SectionKind::ReadOnlyData,
            address: 0x40_0120,
            align: 8,
            flags: SectionFlags::read_only(),
            size: note_payload.len() as u64,
            data: note_payload.clone(),
        })
        .unwrap();
    let text_name = module.intern(".text").unwrap();
    let text = module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0x40_1000,
            align: 1,
            flags: SectionFlags::code(),
            size: 12,
            data: vec![
                0x48, 0xc7, 0xc0, 0x3c, 0, 0, 0, 0x48, 0x31, 0xff, 0x0f, 0x05,
            ],
        })
        .unwrap();
    for (symbol_name, value) in [
        ("_start", 0x40_1000),
        ("__bss_start", 0x40_2000),
        ("_edata", 0x40_2000),
        ("_end", 0x40_2000),
    ] {
        let name = module.intern(symbol_name).unwrap();
        module
            .add_symbol(SymbolEntry {
                name,
                value,
                size: 0,
                section: Some(text),
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::default(),
            })
            .unwrap();
    }
    module.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_types: vec![ElfSectionTypeFact {
            section: note,
            section_type: ElfSectionType::Note.raw(),
        }],
        ..ElfFacts::default()
    }));

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(
        native
            .program_headers
            .iter()
            .map(|header| header.segment_type)
            .collect::<Vec<_>>(),
        [
            ElfSegmentType::Load,
            ElfSegmentType::Load,
            ElfSegmentType::Note,
            ElfSegmentType::GnuProperty,
        ]
    );
    let overlay_headers = native
        .program_headers
        .iter()
        .filter(|header| {
            matches!(
                header.segment_type,
                ElfSegmentType::Note | ElfSegmentType::GnuProperty
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(overlay_headers.len(), 2);
    assert!(overlay_headers.iter().all(|header| {
        header.offset == 0x120
            && header.virtual_address == 0x40_0120
            && header.physical_address == 0x40_0120
            && header.file_size == 0x30
            && header.memory_size == 0x30
            && header.flags == ElfSegmentFlags::PF_R
            && header.align == 8
    }));

    let projected = read(&bytes).unwrap();
    let bridge = ObjectLowering::new(stratum_asm_x86::backend());
    let raised = bridge.raise_from_oir(&projected).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    let round_trip = write(&lowered).unwrap();
    assert_eq!(round_trip, bytes);
    assert_eq!(
        lowered
            .sections()
            .find(|(_, section)| { lowered.resolve(section.name).unwrap() == ".note.gnu.property" })
            .unwrap()
            .1
            .data,
        note_payload
    );

    for segment_type in [ElfSegmentType::Note, ElfSegmentType::GnuProperty] {
        let mut detached = bytes.clone();
        patch_program_header_offset(&mut detached, segment_type, 0);
        assert!(read(&detached).is_err());
    }
}

#[test]
fn explicit_load_only_note_image_does_not_gain_overlay_program_headers() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Executable);
    module.set_entry(0x40_00a8);
    let note_payload = vec![
        4, 0, 0, 0, 32, 0, 0, 0, 5, 0, 0, 0, b'G', b'N', b'U', 0, 1, 0, 1, 0xc0, 4, 0, 0, 0, 1, 0,
        0, 0, 0, 0, 0, 0, 2, 0, 1, 0xc0, 4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
    ];
    let note = add_linked_fixture_section(
        &mut module,
        ".note.gnu.property",
        SectionKind::ReadOnlyData,
        0x40_0078,
        8,
        SectionFlags::read_only(),
        note_payload,
    );
    let text = add_linked_fixture_section(
        &mut module,
        ".text",
        SectionKind::Text,
        0x40_00a8,
        1,
        SectionFlags::code(),
        vec![0xc3],
    );
    let load = module.intern("PT_LOAD").unwrap();
    module.add_segment(Segment {
        name: load,
        address: 0x40_0000,
        vm_size: 0xa9,
        flags: SectionFlags::code(),
        sections: vec![note, text],
    });
    module.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_types: vec![ElfSectionTypeFact {
            section: note,
            section_type: ElfSectionType::Note.raw(),
        }],
        ..ElfFacts::default()
    }));

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(native.program_headers.len(), 1);
    let header = native.program_headers.first().unwrap();
    assert_eq!(header.segment_type, ElfSegmentType::Load);
    assert_eq!(header.offset, 0);
    assert_eq!(header.virtual_address, 0x40_0000);
    assert_eq!(header.file_size, 0xa9);
    assert_eq!(header.memory_size, 0xa9);

    let projected = read(&bytes).unwrap();
    assert_eq!(projected.segments().len(), 1);
    let bridge = ObjectLowering::new(stratum_asm_x86::backend());
    let raised = bridge.raise_from_oir(&projected).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    let rewritten = write(&lowered).unwrap();
    assert_eq!(rewritten, bytes);
    let reparsed = ElfFile::parse(&rewritten).unwrap();
    assert_eq!(
        reparsed
            .program_headers
            .iter()
            .map(|header| header.segment_type)
            .collect::<Vec<_>>(),
        [ElfSegmentType::Load]
    );
}

#[expect(
    clippy::unwrap_used,
    reason = "the helper constructs a deterministic, known-valid linked fixture"
)]
fn add_linked_fixture_section(
    module: &mut ObjectModule,
    name: &str,
    kind: SectionKind,
    address: u64,
    align: u64,
    flags: SectionFlags,
    data: Vec<u8>,
) -> SectionId {
    let name = module.intern(name).unwrap();
    let size = u64::try_from(data.len()).unwrap();
    module
        .add_section(Section {
            name,
            kind,
            address,
            align,
            flags,
            size,
            data,
        })
        .unwrap()
}

#[expect(
    clippy::unwrap_used,
    reason = "the helper constructs a deterministic, known-valid linked fixture"
)]
fn linked_load_fixture() -> ObjectModule {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Executable);
    module.set_entry(0x40_1000);
    let text = add_linked_fixture_section(
        &mut module,
        ".text",
        SectionKind::Text,
        0x40_1000,
        4,
        SectionFlags::code(),
        vec![0xc3],
    );
    let rodata = add_linked_fixture_section(
        &mut module,
        ".rodata",
        SectionKind::ReadOnlyData,
        0x40_2000,
        1,
        SectionFlags::read_only(),
        1_u64.to_le_bytes().to_vec(),
    );
    let data = add_linked_fixture_section(
        &mut module,
        ".data",
        SectionKind::Data,
        0x40_3008,
        1,
        SectionFlags::data(),
        2_u64.to_le_bytes().to_vec(),
    );
    let bss_name = module.intern(".bss").unwrap();
    let bss = module
        .add_section(Section {
            name: bss_name,
            kind: SectionKind::Bss,
            address: 0x40_3010,
            align: 1,
            flags: SectionFlags::data(),
            size: 8,
            data: Vec::new(),
        })
        .unwrap();

    let load = module.intern("PT_LOAD").unwrap();
    for (address, vm_size, flags, sections) in [
        (0x40_0000, 0x120, SectionFlags::read_only(), vec![]),
        (0x40_1000, 1, SectionFlags::code(), vec![text]),
        (0x40_2000, 8, SectionFlags::read_only(), vec![rodata]),
        (0x40_3008, 16, SectionFlags::data(), vec![data, bss]),
    ] {
        module.add_segment(Segment {
            name: load,
            address,
            vm_size,
            flags,
            sections,
        });
    }
    module
}

#[test]
fn header_only_and_grouped_loads_survive_elf_oir_asm_round_trip() {
    let bytes = write(&linked_load_fixture()).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(
        native
            .program_headers
            .iter()
            .map(|header| header.segment_type)
            .collect::<Vec<_>>(),
        vec![ElfSegmentType::Load; 4]
    );
    let header_only = native.program_headers.first().unwrap();
    assert_eq!(header_only.offset, 0);
    assert_eq!(header_only.file_size, 0x120);
    assert_eq!(header_only.memory_size, 0x120);
    let grouped = native.program_headers.last().unwrap();
    assert_eq!(grouped.file_size, 8);
    assert_eq!(grouped.memory_size, 16);

    let projected = read(&bytes).unwrap();
    assert_eq!(
        projected
            .segments()
            .iter()
            .map(|segment| segment.sections.len())
            .collect::<Vec<_>>(),
        [0, 1, 1, 2]
    );
    let bridge = ObjectLowering::new(stratum_asm_x86::backend());
    let raised = bridge.raise_from_oir(&projected).unwrap();
    assert_eq!(raised.segments().len(), 4);
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    assert_eq!(write(&lowered).unwrap(), bytes);

    let mut malformed_prefix = bytes;
    patch_program_header_file_size(&mut malformed_prefix, ElfSegmentType::Load, 0x118);
    assert!(read(&malformed_prefix).is_err());
}

fn dynamic_attributes(
    section: SectionId,
    entry_size: u64,
    link: Option<SectionId>,
    info: u32,
) -> ElfSectionAttributesFact {
    ElfSectionAttributesFact {
        section,
        merge: false,
        strings: false,
        entry_size,
        link_order: None,
        info_link: None,
        link,
        info,
        exclude: false,
        retain: false,
        large: false,
        processor_flags: 0,
    }
}

fn elf64_dynamic_fixture_data() -> Vec<u8> {
    let mut bytes = Vec::new();
    for (tag, value) in [
        (4_u64, 0x200_u64),
        (0x6fff_fef5, 0x218),
        (5, 0x270),
        (6, 0x240),
        (10, 8),
        (11, 24),
        (0, 0),
    ] {
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.resize(0xc0, 0);
    bytes
}

#[expect(
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "the fixture intentionally records one complete GNU shared-image section and segment graph"
)]
fn linked_dynamic_fixture() -> ObjectModule {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Shared);
    module.set_entry(0x1000);
    let hash = add_linked_fixture_section(
        &mut module,
        ".hash",
        SectionKind::ReadOnlyData,
        0x200,
        8,
        SectionFlags::read_only(),
        vec![1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    let gnu_hash = add_linked_fixture_section(
        &mut module,
        ".gnu.hash",
        SectionKind::ReadOnlyData,
        0x218,
        8,
        SectionFlags::read_only(),
        vec![
            2, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 6, 0, 0, 0, 0, 1, 0, 0, 0, 0, 4, 0, 1, 0, 0, 0, 0,
            0, 0, 0, 0x33, 0x62, 0xdb, 0xed,
        ],
    );
    let dynsym = add_linked_fixture_section(
        &mut module,
        ".dynsym",
        SectionKind::ReadOnlyData,
        0x240,
        8,
        SectionFlags::read_only(),
        vec![
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
            0x10, 0, 5, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    );
    let dynstr = add_linked_fixture_section(
        &mut module,
        ".dynstr",
        SectionKind::ReadOnlyData,
        0x270,
        1,
        SectionFlags::read_only(),
        b"\0_start\0".to_vec(),
    );
    let text = add_linked_fixture_section(
        &mut module,
        ".text",
        SectionKind::Text,
        0x1000,
        1,
        SectionFlags::code(),
        vec![
            0x48, 0xc7, 0xc0, 0x3c, 0, 0, 0, 0x48, 0x31, 0xff, 0x0f, 0x05,
        ],
    );
    let note = add_linked_fixture_section(
        &mut module,
        ".note.gnu.property",
        SectionKind::ReadOnlyData,
        0x2000,
        8,
        SectionFlags::read_only(),
        vec![
            4, 0, 0, 0, 32, 0, 0, 0, 5, 0, 0, 0, b'G', b'N', b'U', 0, 1, 0, 1, 0xc0, 4, 0, 0, 0, 1,
            0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0xc0, 4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        ],
    );
    let eh_frame = add_linked_fixture_section(
        &mut module,
        ".eh_frame",
        SectionKind::ReadOnlyData,
        0x2030,
        8,
        SectionFlags::read_only(),
        Vec::new(),
    );
    let dynamic = add_linked_fixture_section(
        &mut module,
        ".dynamic",
        SectionKind::Data,
        0x3f40,
        8,
        SectionFlags::data(),
        elf64_dynamic_fixture_data(),
    );
    let load = module.intern("PT_LOAD").unwrap();
    let dynamic_segment = module.intern("PT_DYNAMIC").unwrap();
    let note_segment = module.intern("PT_NOTE").unwrap();
    let property_segment = module.intern("PT_GNU_PROPERTY").unwrap();
    let relro_segment = module.intern("PT_GNU_RELRO").unwrap();
    for (name, address, vm_size, flags, sections) in [
        (
            load,
            0,
            0x278,
            SectionFlags::read_only(),
            vec![hash, gnu_hash, dynsym, dynstr],
        ),
        (load, 0x1000, 12, SectionFlags::code(), vec![text]),
        (
            load,
            0x2000,
            0x30,
            SectionFlags::read_only(),
            vec![note, eh_frame],
        ),
        (load, 0x3f40, 0xc0, SectionFlags::data(), vec![dynamic]),
        (
            dynamic_segment,
            0x3f40,
            0xc0,
            SectionFlags::data(),
            vec![dynamic],
        ),
        (
            note_segment,
            0x2000,
            0x30,
            SectionFlags::read_only(),
            vec![note],
        ),
        (
            property_segment,
            0x2000,
            0x30,
            SectionFlags::read_only(),
            vec![note],
        ),
        (
            relro_segment,
            0x3f40,
            0xc0,
            SectionFlags::read_only(),
            vec![dynamic],
        ),
    ] {
        module.add_segment(Segment {
            name,
            address,
            vm_size,
            flags,
            sections,
        });
    }
    module.set_format_facts(FormatFacts::Elf(ElfFacts {
        header_flags: 0,
        section_types: vec![
            ElfSectionTypeFact {
                section: hash,
                section_type: ElfSectionType::Hash.raw(),
            },
            ElfSectionTypeFact {
                section: gnu_hash,
                section_type: ElfSectionType::GnuHash.raw(),
            },
            ElfSectionTypeFact {
                section: dynsym,
                section_type: ElfSectionType::Dynsym.raw(),
            },
            ElfSectionTypeFact {
                section: dynstr,
                section_type: ElfSectionType::Strtab.raw(),
            },
            ElfSectionTypeFact {
                section: note,
                section_type: ElfSectionType::Note.raw(),
            },
            ElfSectionTypeFact {
                section: dynamic,
                section_type: ElfSectionType::Dynamic.raw(),
            },
        ],
        section_attributes: vec![
            dynamic_attributes(hash, 4, Some(dynsym), 0),
            dynamic_attributes(gnu_hash, 0, Some(dynsym), 0),
            dynamic_attributes(dynsym, 24, Some(dynstr), 1),
            dynamic_attributes(dynamic, 16, Some(dynstr), 0),
        ],
        section_groups: Vec::new(),
    }));
    module
}

#[test]
fn dynamic_tables_and_linked_overlays_survive_elf_oir_asm_round_trip() {
    let bytes = write(&linked_dynamic_fixture()).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(
        native
            .program_headers
            .iter()
            .map(|header| header.segment_type)
            .collect::<Vec<_>>(),
        [
            ElfSegmentType::Load,
            ElfSegmentType::Load,
            ElfSegmentType::Load,
            ElfSegmentType::Load,
            ElfSegmentType::Dynamic,
            ElfSegmentType::Note,
            ElfSegmentType::GnuProperty,
            ElfSegmentType::GnuRelro,
        ]
    );
    for (name, section_type, entry_size, link, info) in [
        (
            b".hash".as_slice(),
            ElfSectionType::Hash,
            4,
            b".dynsym".as_slice(),
            0,
        ),
        (
            b".gnu.hash".as_slice(),
            ElfSectionType::GnuHash,
            0,
            b".dynsym".as_slice(),
            0,
        ),
        (
            b".dynsym".as_slice(),
            ElfSectionType::Dynsym,
            24,
            b".dynstr".as_slice(),
            1,
        ),
        (
            b".dynamic".as_slice(),
            ElfSectionType::Dynamic,
            16,
            b".dynstr".as_slice(),
            0,
        ),
    ] {
        let header = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(name))
            .unwrap();
        let linked = native
            .section_headers
            .iter()
            .find(|candidate| candidate.index == header.link)
            .unwrap();
        assert_eq!(header.section_type, section_type);
        assert_eq!(header.entry_size, entry_size);
        assert_eq!(header.info, info);
        assert_eq!(linked.name.as_deref(), Some(link));
    }

    let projected = read(&bytes).unwrap();
    assert_eq!(projected.segments().len(), 8);
    let bridge = ObjectLowering::new(stratum_asm_x86::backend());
    let raised = bridge.raise_from_oir(&projected).unwrap();
    assert_eq!(raised.segments().len(), 8);
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    assert_eq!(write(&lowered).unwrap(), bytes);

    let hash = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".hash"))
        .unwrap();
    let gnu_hash = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".gnu.hash"))
        .unwrap();
    let gap = hash.offset.checked_add(hash.size).unwrap();
    assert!(gap < gnu_hash.offset);
    let mut nonzero_load_gap = bytes.clone();
    *nonzero_load_gap
        .get_mut(usize::try_from(gap).unwrap())
        .unwrap() = 0x7f;
    assert!(read(&nonzero_load_gap).is_err());

    let mut malformed_dynamic = bytes;
    patch_program_header_file_size(&mut malformed_dynamic, ElfSegmentType::Dynamic, 0xb0);
    assert!(read(&malformed_dynamic).is_err());
}

#[test]
fn stripped_dynamic_gnu_symbols_independently_preserve_the_gnu_osabi() {
    for info in [0x1a, 0xa1] {
        let mut module = linked_dynamic_fixture();
        let dynsym = module
            .sections()
            .find(|(_, section)| module.resolve(section.name).unwrap() == ".dynsym")
            .unwrap()
            .0;
        *module.section_mut(dynsym).data.get_mut(28).unwrap() = info;
        assert_eq!(module.symbol_count(), 0);

        let bytes = write(&module).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(native.ident.os_abi, ElfOsAbi::Gnu);
        let dynamic_symbol = native
            .symbols
            .iter()
            .find(|symbol| symbol.index == 1)
            .unwrap();
        assert!(
            dynamic_symbol.symbol_type == ElfSymbolType::GnuIfunc
                || dynamic_symbol.bind == ElfSymbolBind::GnuUnique
        );

        let projected = read(&bytes).unwrap();
        assert_eq!(projected.symbol_count(), 0);
        let rewritten = write(&projected).unwrap();
        let reparsed = ElfFile::parse(&rewritten).unwrap();
        assert_eq!(reparsed.ident.os_abi, ElfOsAbi::Gnu);
        assert!(read(&rewritten).is_ok());
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "one regression covers native normalization, writer validation, and the ASM bridge"
)]
fn reordered_skipped_headers_do_not_rebind_dynamic_symbols() {
    fn patch_projected_index(module: &mut ObjectModule, index: u16) {
        let dynsym = module
            .sections()
            .find(|(_, section)| module.resolve(section.name).unwrap() == ".dynsym")
            .unwrap()
            .0;
        module.section_mut(dynsym).data[30..32].copy_from_slice(&index.to_le_bytes());
    }

    fn assert_dynamic_symbol_targets_text(bytes: &[u8]) {
        let native = ElfFile::parse(bytes).unwrap();
        let text = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text"))
            .unwrap();
        let symbol = native
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"_start"))
            .unwrap();
        assert_eq!(symbol.section_index, text.index);
    }

    let mut reordered = write(&linked_dynamic_fixture()).unwrap();
    let (section_header_offset, section_header_size, text_index, shstrtab_index, dynsym_offset) = {
        let native = ElfFile::parse(&reordered).unwrap();
        let text = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text"))
            .unwrap();
        let shstrtab_index = native.header.section_name_table_index.unwrap();
        let dynsym = native
            .section_headers
            .iter()
            .find(|header| header.section_type == ElfSectionType::Dynsym)
            .unwrap();
        (
            usize::try_from(native.header.section_header_offset).unwrap(),
            usize::from(native.header.section_header_entry_size),
            text.index,
            shstrtab_index,
            usize::try_from(dynsym.offset).unwrap(),
        )
    };
    let text_offset =
        section_header_offset + usize::try_from(text_index).unwrap() * section_header_size;
    let shstrtab_offset =
        section_header_offset + usize::try_from(shstrtab_index).unwrap() * section_header_size;
    let text_header = reordered[text_offset..text_offset + section_header_size].to_vec();
    let shstrtab_header =
        reordered[shstrtab_offset..shstrtab_offset + section_header_size].to_vec();
    reordered[text_offset..text_offset + section_header_size].copy_from_slice(&shstrtab_header);
    reordered[shstrtab_offset..shstrtab_offset + section_header_size].copy_from_slice(&text_header);
    reordered[62..64].copy_from_slice(&u16::try_from(text_index).unwrap().to_le_bytes());
    reordered[dynsym_offset + 30..dynsym_offset + 32]
        .copy_from_slice(&u16::try_from(shstrtab_index).unwrap().to_le_bytes());
    assert_dynamic_symbol_targets_text(&reordered);

    let projected = read(&reordered).unwrap();
    let canonical_text_index = projected
        .sections()
        .position(|(_, section)| projected.resolve(section.name).unwrap() == ".text")
        .unwrap()
        + 1;
    let (_, projected_dynsym) = projected
        .sections()
        .find(|(_, section)| projected.resolve(section.name).unwrap() == ".dynsym")
        .unwrap();
    assert_eq!(
        u16::from_le_bytes(projected_dynsym.data[30..32].try_into().unwrap()),
        u16::try_from(canonical_text_index).unwrap()
    );

    let direct = write(&projected).unwrap();
    assert_dynamic_symbol_targets_text(&direct);
    let bridge = ObjectLowering::new(stratum_asm_x86::backend());
    let raised = bridge.raise_from_oir(&projected).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    let bridged = write(&lowered).unwrap();
    assert_dynamic_symbol_targets_text(&bridged);

    for special in [ElfSectionIndex::Abs.raw(), ElfSectionIndex::Common.raw()] {
        let mut module = read(&reordered).unwrap();
        patch_projected_index(&mut module, u16::try_from(special).unwrap());
        let bytes = write(&module).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(
            native
                .symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(b"_start"))
                .unwrap()
                .section_index,
            special
        );
    }

    let mut invalid_module = read(&reordered).unwrap();
    patch_projected_index(&mut invalid_module, u16::MAX);
    assert!(write(&invalid_module).is_err());
    for invalid in [10_u16, u16::MAX] {
        let mut malformed = reordered.clone();
        malformed[dynsym_offset + 30..dynsym_offset + 32].copy_from_slice(&invalid.to_le_bytes());
        assert!(read(&malformed).is_err());
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "the regression mutates fixed ELF32/ELF64 header and group-payload fields"
)]
fn reordered_skipped_headers_do_not_rebind_group_members() {
    fn append_word(bytes: &mut Vec<u8>, value: u32, endian: ByteOrder) {
        match endian {
            ByteOrder::Little => bytes.extend_from_slice(&value.to_le_bytes()),
            ByteOrder::Big => bytes.extend_from_slice(&value.to_be_bytes()),
        }
    }

    fn decode_word(bytes: &[u8], endian: ByteOrder) -> u32 {
        let bytes: [u8; 4] = bytes.try_into().unwrap();
        match endian {
            ByteOrder::Little => u32::from_le_bytes(bytes),
            ByteOrder::Big => u32::from_be_bytes(bytes),
        }
    }

    fn overwrite_word(bytes: &mut [u8], offset: usize, value: u32, endian: ByteOrder) {
        let encoded = match endian {
            ByteOrder::Little => value.to_le_bytes(),
            ByteOrder::Big => value.to_be_bytes(),
        };
        bytes[offset..offset + 4].copy_from_slice(&encoded);
    }

    fn grouped_module(target: TargetSpec) -> ObjectModule {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let group_name = module.intern(".group").unwrap();
        let member_name = module.intern(".text.member").unwrap();
        let signature_name = module.intern("signature").unwrap();
        let mut payload = Vec::new();
        append_word(&mut payload, 1, target.endian);
        append_word(&mut payload, 2, target.endian);
        let group = module
            .add_section(Section {
                name: group_name,
                kind: SectionKind::Other,
                address: 0,
                align: 4,
                flags: SectionFlags::none(),
                data: payload,
                size: 8,
            })
            .unwrap();
        let member = module
            .add_section(Section {
                name: member_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let signature = module
            .add_symbol(SymbolEntry {
                name: signature_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        module.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: group,
                section_type: ElfSectionType::Group.raw(),
            }],
            section_groups: vec![ElfSectionGroupFact {
                section: group,
                signature,
                members: vec![member],
                comdat: true,
            }],
            ..ElfFacts::default()
        }));
        module
    }

    for target in [TargetSpec::x86_64(), TargetSpec::mips()] {
        let mut bytes = write(&grouped_module(target)).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        let group = native
            .section_headers
            .iter()
            .find(|header| header.section_type == ElfSectionType::Group)
            .unwrap();
        let member = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text.member"))
            .unwrap();
        let shstrtab_index = native.header.section_name_table_index.unwrap();
        let table_offset = usize::try_from(native.header.section_header_offset).unwrap();
        let entry_size = usize::from(native.header.section_header_entry_size);
        let member_header_offset =
            table_offset + usize::try_from(member.index).unwrap() * entry_size;
        let shstrtab_header_offset =
            table_offset + usize::try_from(shstrtab_index).unwrap() * entry_size;
        let group_data_offset = usize::try_from(group.offset).unwrap();
        assert_eq!(
            decode_word(
                &bytes[group_data_offset + 4..group_data_offset + 8],
                target.endian,
            ),
            member.index
        );

        let member_header = bytes[member_header_offset..member_header_offset + entry_size].to_vec();
        let shstrtab_header =
            bytes[shstrtab_header_offset..shstrtab_header_offset + entry_size].to_vec();
        bytes[member_header_offset..member_header_offset + entry_size]
            .copy_from_slice(&shstrtab_header);
        bytes[shstrtab_header_offset..shstrtab_header_offset + entry_size]
            .copy_from_slice(&member_header);
        let shstrndx_offset = match target.ptr_width {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => 50,
            PtrWidth::W64 => 62,
        };
        let encoded_shstrndx = match target.endian {
            ByteOrder::Little => u16::try_from(member.index).unwrap().to_le_bytes(),
            ByteOrder::Big => u16::try_from(member.index).unwrap().to_be_bytes(),
        };
        bytes[shstrndx_offset..shstrndx_offset + 2].copy_from_slice(&encoded_shstrndx);
        overwrite_word(
            &mut bytes,
            group_data_offset + 4,
            shstrtab_index,
            target.endian,
        );

        let reordered = ElfFile::parse(&bytes).unwrap();
        let reordered_member = reordered
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text.member"))
            .unwrap();
        assert_eq!(reordered_member.index, shstrtab_index);
        let projected = read(&bytes).unwrap();
        let (projected_group_id, projected_group) = projected
            .sections()
            .find(|(_, section)| projected.resolve(section.name).unwrap() == ".group")
            .unwrap();
        let projected_member_id = projected
            .sections()
            .find(|(_, section)| projected.resolve(section.name).unwrap() == ".text.member")
            .unwrap()
            .0;
        assert_eq!(
            decode_word(&projected_group.data[4..8], target.endian),
            u32::try_from(projected_member_id.index() + 1).unwrap()
        );
        let group_fact = projected
            .elf()
            .unwrap()
            .section_groups
            .iter()
            .find(|fact| fact.section == projected_group_id)
            .unwrap();
        assert_eq!(group_fact.members, [projected_member_id]);

        let rewritten = write(&projected).unwrap();
        let canonical = ElfFile::parse(&rewritten).unwrap();
        let canonical_group = canonical
            .section_headers
            .iter()
            .find(|header| header.section_type == ElfSectionType::Group)
            .unwrap();
        let canonical_member = canonical
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text.member"))
            .unwrap();
        let canonical_group_offset = usize::try_from(canonical_group.offset).unwrap();
        assert_eq!(
            decode_word(
                &rewritten[canonical_group_offset + 4..canonical_group_offset + 8],
                target.endian,
            ),
            canonical_member.index
        );

        if target == TargetSpec::x86_64() {
            let bridge = ObjectLowering::new(stratum_asm_x86::backend());
            let raised = bridge.raise_from_oir(&projected).unwrap();
            let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
            assert!(write(&lowered).is_ok());
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "the regression mutates fixed ELF32/ELF64 header and MIPS option fields"
)]
fn mips_option_section_indices_are_validated_and_normalized() {
    fn append_half(bytes: &mut Vec<u8>, value: u16, endian: ByteOrder) {
        match endian {
            ByteOrder::Little => bytes.extend_from_slice(&value.to_le_bytes()),
            ByteOrder::Big => bytes.extend_from_slice(&value.to_be_bytes()),
        }
    }

    fn append_word(bytes: &mut Vec<u8>, value: u32, endian: ByteOrder) {
        match endian {
            ByteOrder::Little => bytes.extend_from_slice(&value.to_le_bytes()),
            ByteOrder::Big => bytes.extend_from_slice(&value.to_be_bytes()),
        }
    }

    fn decode_half(bytes: &[u8], endian: ByteOrder) -> u16 {
        let bytes: [u8; 2] = bytes.try_into().unwrap();
        match endian {
            ByteOrder::Little => u16::from_le_bytes(bytes),
            ByteOrder::Big => u16::from_be_bytes(bytes),
        }
    }

    fn overwrite_half(bytes: &mut [u8], offset: usize, value: u16, endian: ByteOrder) {
        let encoded = match endian {
            ByteOrder::Little => value.to_le_bytes(),
            ByteOrder::Big => value.to_be_bytes(),
        };
        bytes[offset..offset + 2].copy_from_slice(&encoded);
    }

    fn options_module(target: TargetSpec) -> ObjectModule {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let options_name = module.intern(".MIPS.options").unwrap();
        let member_name = module.intern(".text.member").unwrap();
        let mut data = vec![u8::try_from(ElfMipsOptionKind::Pad.raw()).unwrap(), 8];
        append_half(&mut data, 2, target.endian);
        append_word(&mut data, 0x1122_3344, target.endian);
        data.extend_from_slice(&[0; 8]);
        let options = module
            .add_section(Section {
                name: options_name,
                kind: SectionKind::ReadOnlyData,
                address: 0,
                align: 8,
                flags: SectionFlags::read_only(),
                data,
                size: 16,
            })
            .unwrap();
        module
            .add_section(Section {
                name: member_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        module.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: options,
                section_type: ElfSectionType::MipsOptions.raw(),
            }],
            section_attributes: vec![ElfSectionAttributesFact {
                section: options,
                merge: false,
                strings: false,
                entry_size: 1,
                link_order: None,
                info_link: None,
                link: None,
                info: 0,
                exclude: false,
                retain: false,
                large: false,
                processor_flags: 0,
            }],
            ..ElfFacts::default()
        }));
        module
    }

    fn assert_option_targets_member(bytes: &[u8], endian: ByteOrder) {
        let native = ElfFile::parse(bytes).unwrap();
        let options = native
            .section_headers
            .iter()
            .find(|header| header.section_type == ElfSectionType::MipsOptions)
            .unwrap();
        let member = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text.member"))
            .unwrap();
        let offset = usize::try_from(options.offset).unwrap();
        assert_eq!(
            u32::from(decode_half(&bytes[offset + 2..offset + 4], endian)),
            member.index
        );
        assert_eq!(&bytes[offset + 8..offset + 16], &[0; 8]);
    }

    for target in [
        TargetSpec::mips(),
        TargetSpec::mipsel(),
        TargetSpec::mips64(),
        TargetSpec::mips64el(),
    ] {
        let mut bytes = write(&options_module(target)).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        let options = native
            .section_headers
            .iter()
            .find(|header| header.section_type == ElfSectionType::MipsOptions)
            .unwrap();
        let member = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text.member"))
            .unwrap();
        let shstrtab_index = native.header.section_name_table_index.unwrap();
        let table_offset = usize::try_from(native.header.section_header_offset).unwrap();
        let entry_size = usize::from(native.header.section_header_entry_size);
        let member_header_offset =
            table_offset + usize::try_from(member.index).unwrap() * entry_size;
        let shstrtab_header_offset =
            table_offset + usize::try_from(shstrtab_index).unwrap() * entry_size;
        let options_data_offset = usize::try_from(options.offset).unwrap();
        let member_header = bytes[member_header_offset..member_header_offset + entry_size].to_vec();
        let shstrtab_header =
            bytes[shstrtab_header_offset..shstrtab_header_offset + entry_size].to_vec();
        bytes[member_header_offset..member_header_offset + entry_size]
            .copy_from_slice(&shstrtab_header);
        bytes[shstrtab_header_offset..shstrtab_header_offset + entry_size]
            .copy_from_slice(&member_header);
        let shstrndx_offset = match target.ptr_width {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => 50,
            PtrWidth::W64 => 62,
        };
        overwrite_half(
            &mut bytes,
            shstrndx_offset,
            u16::try_from(member.index).unwrap(),
            target.endian,
        );
        overwrite_half(
            &mut bytes,
            options_data_offset + 2,
            u16::try_from(shstrtab_index).unwrap(),
            target.endian,
        );
        assert_option_targets_member(&bytes, target.endian);

        let projected = read(&bytes).unwrap();
        let (projected_options_id, projected_options) = projected
            .sections()
            .find(|(_, section)| projected.resolve(section.name).unwrap() == ".MIPS.options")
            .unwrap();
        let projected_member_id = projected
            .sections()
            .find(|(_, section)| projected.resolve(section.name).unwrap() == ".text.member")
            .unwrap()
            .0;
        assert_eq!(
            decode_half(&projected_options.data[2..4], target.endian),
            u16::try_from(projected_member_id.index() + 1).unwrap()
        );
        let rewritten = write(&projected).unwrap();
        assert_option_targets_member(&rewritten, target.endian);

        let bridge = ObjectLowering::new(stratum_asm_mips::backend());
        let raised = bridge.raise_from_oir(&projected).unwrap();
        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        let bridged = write(&lowered).unwrap();
        assert_option_targets_member(&bridged, target.endian);

        for malformed_size in [0_u8, 7, 17] {
            let mut malformed = bytes.clone();
            malformed[options_data_offset + 1] = malformed_size;
            assert!(
                read(&malformed).is_err(),
                "descriptor size {malformed_size}"
            );
        }
        for invalid_index in [4_u16, u16::MAX] {
            let mut malformed = bytes.clone();
            overwrite_half(
                &mut malformed,
                options_data_offset + 2,
                invalid_index,
                target.endian,
            );
            assert!(
                read(&malformed).is_err(),
                "section index {invalid_index:#x}"
            );
        }
        for invalid_index in [3_u16, u16::MAX] {
            let mut malformed = read(&bytes).unwrap();
            let data = &mut malformed.section_mut(projected_options_id).data;
            overwrite_half(data, 2, invalid_index, target.endian);
            assert!(
                write(&malformed).is_err(),
                "section index {invalid_index:#x}"
            );
        }
    }

    assert!(write(&options_module(TargetSpec::x86_64())).is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "the regression patches fixed fields in complete LE and BE attributes envelopes"
)]
fn elf_attributes_reject_native_index_scopes() {
    fn append_word(bytes: &mut Vec<u8>, value: u32, endian: ByteOrder) {
        match endian {
            ByteOrder::Little => bytes.extend_from_slice(&value.to_le_bytes()),
            ByteOrder::Big => bytes.extend_from_slice(&value.to_be_bytes()),
        }
    }

    fn overwrite_word(bytes: &mut [u8], offset: usize, value: u32, endian: ByteOrder) {
        let encoded = match endian {
            ByteOrder::Little => value.to_le_bytes(),
            ByteOrder::Big => value.to_be_bytes(),
        };
        bytes[offset..offset + 4].copy_from_slice(&encoded);
    }

    fn attributes_module(
        target: TargetSpec,
        section_type: ElfSectionType,
        vendor: &[u8],
    ) -> (ObjectModule, SectionId, usize) {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let attributes_name = module.intern(".attributes").unwrap();
        let text_name = module.intern(".text").unwrap();
        let symbol_name = module.intern("attribute_symbol").unwrap();
        let subsection_length = 4_usize + vendor.len() + 1 + 7;
        let mut data = vec![b'A'];
        append_word(
            &mut data,
            u32::try_from(subsection_length).unwrap(),
            target.endian,
        );
        data.extend_from_slice(vendor);
        data.push(0);
        let scope_offset = data.len();
        data.push(1);
        append_word(&mut data, 7, target.endian);
        data.extend_from_slice(&[4, 5]);
        let attributes = module
            .add_section(Section {
                name: attributes_name,
                kind: SectionKind::Other,
                address: 0,
                align: 1,
                flags: SectionFlags::none(),
                size: u64::try_from(data.len()).unwrap(),
                data,
            })
            .unwrap();
        module
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        module.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: attributes,
                section_type: section_type.raw(),
            }],
            ..ElfFacts::default()
        }));
        (module, attributes, scope_offset)
    }

    for (target, section_type, vendor) in [
        (
            TargetSpec::arm(),
            ElfSectionType::ArmAttributes,
            b"aeabi".as_slice(),
        ),
        (
            TargetSpec::mips(),
            ElfSectionType::GnuAttributes,
            b"gnu".as_slice(),
        ),
    ] {
        let (module, attributes_id, scope_offset) = attributes_module(target, section_type, vendor);
        let bytes = write(&module).unwrap();
        let projected = read(&bytes).unwrap();
        assert!(write(&projected).is_ok());
        let native = ElfFile::parse(&bytes).unwrap();
        let attributes = native
            .section_headers
            .iter()
            .find(|header| header.section_type.raw() == section_type.raw())
            .unwrap();
        let data_offset = usize::try_from(attributes.offset).unwrap();

        for (scope, index) in [(2_u8, 2_u8), (3, 1)] {
            let mut scoped = bytes.clone();
            scoped[data_offset + scope_offset] = scope;
            overwrite_word(
                &mut scoped,
                data_offset + scope_offset + 1,
                5,
                target.endian,
            );
            scoped[data_offset + scope_offset + 5] = index;
            scoped[data_offset + scope_offset + 6] = 0;
            assert!(read(&scoped).is_err(), "attribute scope {scope}");

            let (mut scoped_module, scoped_id, module_scope_offset) =
                attributes_module(target, section_type, vendor);
            let data = &mut scoped_module.section_mut(scoped_id).data;
            data[module_scope_offset] = scope;
            overwrite_word(data, module_scope_offset + 1, 5, target.endian);
            data[module_scope_offset + 5] = index;
            data[module_scope_offset + 6] = 0;
            assert!(write(&scoped_module).is_err(), "attribute scope {scope}");
        }

        for invalid_tag in [4_u8, 0x80] {
            let mut invalid = bytes.clone();
            invalid[data_offset + scope_offset] = invalid_tag;
            assert!(read(&invalid).is_err(), "attribute tag {invalid_tag:#x}");

            let (mut invalid_module, invalid_id, module_scope_offset) =
                attributes_module(target, section_type, vendor);
            invalid_module.section_mut(invalid_id).data[module_scope_offset] = invalid_tag;
            assert!(
                write(&invalid_module).is_err(),
                "attribute tag {invalid_tag:#x}"
            );
        }

        let mut malformed = bytes.clone();
        overwrite_word(&mut malformed, data_offset + 1, u32::MAX, target.endian);
        assert!(read(&malformed).is_err());

        let mut malformed_module = module;
        overwrite_word(
            &mut malformed_module.section_mut(attributes_id).data,
            1,
            u32::MAX,
            target.endian,
        );
        assert!(write(&malformed_module).is_err());
    }

    let (wrong_target, _, _) = attributes_module(
        TargetSpec::x86_64(),
        ElfSectionType::ArmAttributes,
        b"aeabi",
    );
    assert!(write(&wrong_target).is_err());
}

#[test]
fn reader_preserves_elf_header_flags() {
    let canonical = write(&samples::hello_world_x86_64_linux().unwrap()).unwrap();
    let mut flags = canonical;
    flags
        .get_mut(48..52)
        .unwrap()
        .copy_from_slice(&1_u32.to_le_bytes());
    let projected = read(&flags).unwrap();
    assert_eq!(projected.elf().unwrap().header_flags, 1);
    let rewritten = write(&projected).unwrap();
    assert_eq!(ElfFile::parse(&rewritten).unwrap().header.flags, 1);
}

#[test]
fn reader_rejects_unrepresentable_program_and_section_metadata() {
    let canonical = write(&samples::hello_world_x86_64_linux().unwrap()).unwrap();
    let native = ElfFile::parse(&canonical).unwrap();
    let mut program = canonical.clone();
    let program_offset = usize::try_from(native.header.program_header_offset).unwrap();
    program
        .get_mut(program_offset..program_offset + 4)
        .unwrap()
        .copy_from_slice(&3_u32.to_le_bytes());
    assert!(read(&program).is_err());

    let text = native
        .section_headers
        .iter()
        .find(|section| section.name.as_deref() == Some(b".text"))
        .unwrap();
    let mut section = canonical.clone();
    let section_offset = usize::try_from(native.header.section_header_offset).unwrap()
        + usize::try_from(text.index).unwrap()
            * usize::from(native.header.section_header_entry_size)
        + 4;
    section
        .get_mut(section_offset..section_offset + 4)
        .unwrap()
        .copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(read(&section).is_err());
}

#[test]
fn raw_relocation_field_width_survives_elf_round_trip() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
    let section_name = module.intern(".data").unwrap();
    let section = module
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Data,
            address: 0,
            align: 2,
            flags: SectionFlags::data(),
            data: vec![0; 2],
            size: 2,
        })
        .unwrap();
    let symbol_name = module.intern("external").unwrap();
    let symbol = module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
    let relocation = module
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
    assert_eq!(module.relocation_width(relocation), Some(2));
    assert_eq!(module.relocation_explicit_addend(relocation), None);

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(native.relocations.first().unwrap().addend, Some(0));
    assert!(native.section_headers.iter().any(|header| {
        header.name.as_deref() == Some(b".rela.data") && header.section_type == ElfSectionType::Rela
    }));
    let reparsed = read(&bytes).unwrap();
    let (relocation, record) = reparsed.relocations().next().unwrap();
    assert_eq!(record.kind, RelocKind::Other(12));
    assert_eq!(reparsed.relocation_width(relocation), Some(2));
    assert_eq!(reparsed.relocation_explicit_addend(relocation), Some(true));
    assert_eq!(reparsed.kind(), ObjectKind::Relocatable);
}

#[test]
fn relocatable_tls_sections_do_not_require_a_pt_tls_header() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
    for (name, kind, data, size) in [
        (".tdata", SectionKind::Data, vec![1, 2, 3, 4], 4),
        (".tbss", SectionKind::Bss, Vec::new(), 8),
    ] {
        let name = module.intern(name).unwrap();
        module
            .add_section(Section {
                name,
                kind,
                address: 0,
                align: 8,
                flags: SectionFlags {
                    read: true,
                    write: true,
                    execute: false,
                    tls: true,
                },
                data,
                size,
            })
            .unwrap();
    }

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(
        native.program_headers,
        [] as [stratum_elf::ElfProgramHeader; 0]
    );
    assert_eq!(
        native
            .section_headers
            .iter()
            .filter(|header| header.flags.contains(NativeSectionFlags::SHF_TLS))
            .count(),
        2
    );
    let projected = read(&bytes).unwrap();
    assert_eq!(projected.kind(), ObjectKind::Relocatable);
    assert_eq!(projected.tls_template(), None);
    assert!(projected.sections().all(|(_, section)| section.flags.tls));
    assert_eq!(write(&projected).unwrap(), bytes);
}

#[test]
fn generated_i386_and_arm_relocation_tables_are_aligned_and_info_linked() {
    for (target, kind, data, relocation_offset) in [
        (
            TargetSpec::x86(),
            RelocKind::Relative32,
            vec![0xe8, 0xfc, 0xff, 0xff, 0xff],
            1,
        ),
        (
            TargetSpec::arm(),
            RelocKind::Other(28),
            vec![0xfe, 0xff, 0xff, 0xeb],
            0,
        ),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let section_name = module.intern(".text").unwrap();
        let size = u64::try_from(data.len()).unwrap();
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data,
                size,
            })
            .unwrap();
        let symbol_name = module.intern("ext").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let relocation = module
            .add_relocation_with_width(
                Relocation {
                    section,
                    offset: relocation_offset,
                    symbol,
                    kind,
                    addend: 0,
                },
                4,
            )
            .unwrap();
        module
            .set_relocation_explicit_addend(relocation, false)
            .unwrap();

        let first = write(&module).unwrap();
        let rewritten = write(&read(&first).unwrap()).unwrap();
        let native = ElfFile::parse(&rewritten).unwrap();
        let symbol_table = native
            .section_headers
            .iter()
            .find(|header| header.section_type == ElfSectionType::Symtab)
            .unwrap();
        assert_eq!(symbol_table.offset % symbol_table.address_align, 0);
        let relocation_table = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".rel.text"))
            .unwrap();
        assert_eq!(relocation_table.section_type, ElfSectionType::Rel);
        assert_eq!(relocation_table.offset % relocation_table.address_align, 0);
        assert!(
            relocation_table
                .flags
                .contains(NativeSectionFlags::SHF_INFO_LINK)
        );
    }
}

#[test]
fn x86_64_signed_32_relocation_survives_public_read_and_asm_raise() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
    let text_name = module.intern(".text").unwrap();
    let text = module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0,
            align: 1,
            flags: SectionFlags::code(),
            data: vec![0x48, 0xc7, 0xc0, 0, 0, 0, 0],
            size: 7,
        })
        .unwrap();
    let symbol_name = module.intern("external").unwrap();
    let symbol = module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
    let relocation = module
        .add_relocation_with_width(
            Relocation {
                section: text,
                offset: 3,
                symbol,
                kind: RelocKind::Other(11),
                addend: 0,
            },
            4,
        )
        .unwrap();
    module
        .set_relocation_explicit_addend(relocation, true)
        .unwrap();

    let bytes = write(&module).unwrap();
    let projected = read(&bytes).unwrap();
    let (relocation, record) = projected.relocations().next().unwrap();
    assert_eq!(record.kind, RelocKind::Other(11));
    assert_eq!(projected.relocation_width(relocation), Some(4));

    let raised = ObjectLowering::new(stratum_asm_x86::backend())
        .raise_from_oir(&projected)
        .unwrap();
    let (fixup, record) = raised.fixups().next().unwrap();
    assert_eq!(record.kind, RelocKind::Other(11));
    assert_eq!(record.offset, 3);
    assert_eq!(record.width, 4);
    assert_eq!(raised.fixup_explicit_addend(fixup), Some(true));
}

#[test]
fn unknown_native_relocation_without_width_is_byte_writable() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
    let data_name = module.intern(".data").unwrap();
    let data = module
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
    let symbol_name = module.intern("external").unwrap();
    let symbol = module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
    let relocation = module
        .add_relocation(Relocation {
            section: data,
            offset: 0,
            symbol,
            kind: RelocKind::Other(0x123),
            addend: 0,
        })
        .unwrap();
    assert_eq!(module.relocation_width(relocation), None);

    let bytes = write(&module).unwrap();
    let reparsed = read(&bytes).unwrap();
    let (relocation, record) = reparsed.relocations().next().unwrap();
    assert_eq!(record.kind, RelocKind::Other(0x123));
    assert_eq!(reparsed.relocation_width(relocation), None);
    assert_eq!(write(&reparsed).unwrap(), bytes);

    let bad_relocation = module
        .add_relocation_with_width(
            Relocation {
                section: data,
                offset: 4,
                symbol,
                kind: RelocKind::Other(0x124),
                addend: 0,
            },
            4,
        )
        .unwrap();
    assert_eq!(module.relocation_width(bad_relocation), Some(4));
    assert!(write(&module).is_err());
}

#[test]
fn implicit_style_rejects_a_nonzero_oir_addend_at_metadata_insertion() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
    let data_name = module.intern(".data").unwrap();
    let data = module
        .add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: 0,
            align: 4,
            flags: SectionFlags::data(),
            data: vec![0; 4],
            size: 4,
        })
        .unwrap();
    let symbol_name = module.intern("external").unwrap();
    let symbol = module
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
    let relocation = module
        .add_relocation(Relocation {
            section: data,
            offset: 0,
            symbol,
            kind: RelocKind::Relative32,
            addend: 4,
        })
        .unwrap();
    assert!(
        module
            .set_relocation_explicit_addend(relocation, false)
            .is_err()
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table-driven test compares every special ELF symbol index together"
)]
fn absolute_undefined_and_common_symbols_round_trip_without_section_aliasing() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
    for (name, value, size, kind, binding, flags) in [
        (
            "local_absolute",
            7,
            0,
            SymbolKind::None,
            SymbolBinding::Local,
            SymbolFlags::none(),
        ),
        (
            "global_absolute",
            9,
            4,
            SymbolKind::Object,
            SymbolBinding::Global,
            SymbolFlags::none(),
        ),
        (
            "tls_absolute",
            11,
            4,
            SymbolKind::Tls,
            SymbolBinding::Global,
            SymbolFlags::none(),
        ),
        (
            "common_object",
            16,
            64,
            SymbolKind::Object,
            SymbolBinding::Global,
            SymbolFlags::common(),
        ),
        (
            "undefined_object",
            0,
            0,
            SymbolKind::Object,
            SymbolBinding::Global,
            SymbolFlags {
                undefined: true,
                imported: false,
                exported: false,
                common: false,
                signed_absolute: false,
                elf_type: None,
                elf_other: 0,
                visibility: SymbolVisibility::Default,
            },
        ),
        (
            "imported_object",
            0,
            0,
            SymbolKind::Object,
            SymbolBinding::Global,
            SymbolFlags::undefined(),
        ),
    ] {
        let name = module.intern(name).unwrap();
        module
            .add_symbol(SymbolEntry {
                name,
                value,
                size,
                section: None,
                kind,
                binding,
                flags,
            })
            .unwrap();
    }

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    for (name, expected) in [
        ("local_absolute", ElfSectionIndex::Abs.raw()),
        ("global_absolute", ElfSectionIndex::Abs.raw()),
        ("tls_absolute", ElfSectionIndex::Abs.raw()),
        ("common_object", ElfSectionIndex::Common.raw()),
        ("undefined_object", ElfSectionIndex::Undef.raw()),
        ("imported_object", ElfSectionIndex::Undef.raw()),
    ] {
        let symbol = native
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(name.as_bytes()))
            .unwrap();
        assert_eq!(symbol.section_index, expected, "{name}");
    }

    let reparsed = read(&bytes).unwrap();
    for (name, expected_value, expected_kind, undefined, common) in [
        ("local_absolute", 7, SymbolKind::None, false, false),
        ("global_absolute", 9, SymbolKind::Object, false, false),
        ("tls_absolute", 11, SymbolKind::Tls, false, false),
        ("common_object", 16, SymbolKind::Object, false, true),
        ("undefined_object", 0, SymbolKind::Object, true, false),
        ("imported_object", 0, SymbolKind::Object, true, false),
    ] {
        let (_, symbol) = reparsed
            .symbols()
            .find(|(_, symbol)| reparsed.resolve(symbol.name).ok() == Some(name))
            .unwrap();
        assert!(symbol.section.is_none());
        assert_eq!(symbol.value, expected_value, "{name}");
        assert_eq!(symbol.kind, expected_kind, "{name}");
        assert_eq!(symbol.flags.undefined, undefined, "{name}");
        assert_eq!(symbol.flags.common, common, "{name}");
    }
    assert_eq!(write(&reparsed).unwrap(), bytes);
}

#[test]
fn elf_symbol_visibility_survives_native_and_neutral_round_trips() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_kind(ObjectKind::Relocatable);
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

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    for (name, expected) in [
        ("default", ElfSymbolVisibility::Default),
        ("internal", ElfSymbolVisibility::Internal),
        ("hidden", ElfSymbolVisibility::Hidden),
        ("protected", ElfSymbolVisibility::Protected),
    ] {
        let symbol = native
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(name.as_bytes()))
            .unwrap();
        assert_eq!(symbol.visibility, expected, "{name}");
    }

    let reparsed = read(&bytes).unwrap();
    for (name, expected) in [
        ("default", SymbolVisibility::Default),
        ("internal", SymbolVisibility::Internal),
        ("hidden", SymbolVisibility::Hidden),
        ("protected", SymbolVisibility::Protected),
    ] {
        let (_, symbol) = reparsed
            .symbols()
            .find(|(_, symbol)| reparsed.resolve(symbol.name).ok() == Some(name))
            .unwrap();
        assert_eq!(symbol.flags.visibility, expected, "{name}");
    }
    assert_eq!(write(&reparsed).unwrap(), bytes);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the architecture matrix checks field width and REL/RELA fidelity together"
)]
fn adapter_relocation_widths_survive_public_elf_round_trips() {
    for (target, raw, width, offset, addend, explicit_addend, expected_kind) in [
        (TargetSpec::arm(), 29, 4, 0, 4, false, RelocKind::Other(29)),
        (TargetSpec::arm(), 28, 4, 0, -4, false, RelocKind::Other(28)),
        (TargetSpec::arm(), 96, 4, 0, 0, false, RelocKind::Other(96)),
        (
            TargetSpec::arm(),
            107,
            4,
            0,
            0,
            false,
            RelocKind::Other(107),
        ),
        (
            TargetSpec::aarch64(),
            274,
            4,
            0,
            -4,
            true,
            RelocKind::Other(274),
        ),
        (
            TargetSpec::aarch64(),
            275,
            4,
            0,
            0,
            true,
            RelocKind::Other(275),
        ),
        (
            TargetSpec::aarch64(),
            277,
            4,
            4,
            0,
            true,
            RelocKind::Other(277),
        ),
        (
            TargetSpec::aarch64(),
            549,
            4,
            0,
            0,
            true,
            RelocKind::Other(549),
        ),
        (
            TargetSpec::aarch64(),
            551,
            4,
            4,
            0,
            true,
            RelocKind::Other(551),
        ),
        (
            TargetSpec::aarch64(),
            282,
            4,
            0,
            8,
            true,
            RelocKind::Other(282),
        ),
        (
            TargetSpec::aarch64(),
            283,
            4,
            0,
            -8,
            true,
            RelocKind::Other(283),
        ),
        (
            TargetSpec::x86_64(),
            22,
            4,
            0,
            0,
            true,
            RelocKind::Other(22),
        ),
        (
            TargetSpec::aarch64(),
            311,
            4,
            0,
            0,
            true,
            RelocKind::Other(311),
        ),
        (
            TargetSpec::aarch64(),
            312,
            4,
            0,
            0,
            true,
            RelocKind::Other(312),
        ),
        (TargetSpec::mipsel(), 4, 4, 0, 4, false, RelocKind::Other(4)),
        (
            TargetSpec::riscv64(),
            16,
            4,
            0,
            -8,
            true,
            RelocKind::Other(16),
        ),
        (
            TargetSpec::riscv64(),
            17,
            4,
            0,
            4,
            true,
            RelocKind::Other(17),
        ),
        (
            TargetSpec::riscv64(),
            18,
            8,
            0,
            0,
            true,
            RelocKind::Other(18),
        ),
        (
            TargetSpec::riscv64(),
            19,
            8,
            0,
            0,
            true,
            RelocKind::Other(19),
        ),
        (
            TargetSpec::riscv64(),
            20,
            4,
            0,
            0,
            true,
            RelocKind::Other(20),
        ),
        (
            TargetSpec::riscv64(),
            24,
            4,
            0,
            0,
            true,
            RelocKind::Other(24),
        ),
        (
            TargetSpec::riscv64(),
            26,
            4,
            0,
            0,
            true,
            RelocKind::Other(26),
        ),
        (
            TargetSpec::riscv64(),
            27,
            4,
            4,
            0,
            true,
            RelocKind::Other(27),
        ),
        (
            TargetSpec::riscv64(),
            29,
            4,
            0,
            0,
            true,
            RelocKind::Other(29),
        ),
        (
            TargetSpec::riscv64(),
            30,
            4,
            4,
            0,
            true,
            RelocKind::Other(30),
        ),
        (
            TargetSpec::riscv64(),
            32,
            4,
            4,
            0,
            true,
            RelocKind::Other(32),
        ),
        (
            TargetSpec::powerpc64(),
            50,
            4,
            0,
            0,
            true,
            RelocKind::Other(50),
        ),
        (
            TargetSpec::powerpc64(),
            64,
            4,
            0,
            0,
            true,
            RelocKind::Other(64),
        ),
        (
            TargetSpec::powerpc64(),
            250,
            4,
            0,
            0,
            true,
            RelocKind::Other(250),
        ),
        (
            TargetSpec::powerpc64(),
            252,
            4,
            0,
            0,
            true,
            RelocKind::Other(252),
        ),
        (TargetSpec::s390x(), 26, 4, 0, 0, true, RelocKind::Other(26)),
        (
            TargetSpec::sparc64(),
            13,
            4,
            0,
            0,
            true,
            RelocKind::Other(13),
        ),
        (
            TargetSpec::sparc64(),
            15,
            4,
            0,
            0,
            true,
            RelocKind::Other(15),
        ),
        (
            TargetSpec::sparc64(),
            16,
            4,
            0,
            0,
            true,
            RelocKind::Other(16),
        ),
        (
            TargetSpec::sparc64(),
            17,
            4,
            0,
            0,
            true,
            RelocKind::Other(17),
        ),
        (
            TargetSpec::riscv32(),
            2,
            8,
            0,
            0,
            true,
            RelocKind::Absolute64,
        ),
        (
            TargetSpec::powerpc(),
            38,
            8,
            0,
            0,
            true,
            RelocKind::Absolute64,
        ),
        (
            TargetSpec::sparc(),
            32,
            8,
            0,
            0,
            true,
            RelocKind::Absolute64,
        ),
        (TargetSpec::x86(), 4, 4, 0, 0, false, RelocKind::Other(4)),
        (TargetSpec::x86(), 10, 4, 0, 0, false, RelocKind::Other(10)),
        (TargetSpec::x86(), 16, 4, 0, 0, false, RelocKind::Other(16)),
        (TargetSpec::x86(), 43, 4, 0, 0, false, RelocKind::Other(43)),
        (
            TargetSpec::aarch64(),
            541,
            4,
            0,
            0,
            true,
            RelocKind::Other(541),
        ),
        (
            TargetSpec::aarch64(),
            542,
            4,
            0,
            0,
            true,
            RelocKind::Other(542),
        ),
        (
            TargetSpec::riscv64(),
            21,
            4,
            0,
            0,
            true,
            RelocKind::Other(21),
        ),
        (
            TargetSpec::powerpc(),
            18,
            4,
            0,
            0,
            true,
            RelocKind::Other(18),
        ),
        (TargetSpec::powerpc(), 6, 2, 2, 0, true, RelocKind::Other(6)),
        (TargetSpec::powerpc(), 4, 2, 6, 0, true, RelocKind::Other(4)),
        (
            TargetSpec::powerpc(),
            67,
            4,
            0,
            0,
            true,
            RelocKind::Other(67),
        ),
        (
            TargetSpec::powerpc(),
            87,
            4,
            0,
            0,
            true,
            RelocKind::Other(87),
        ),
        (
            TargetSpec::powerpc64(),
            10,
            4,
            0,
            0,
            true,
            RelocKind::Other(10),
        ),
        (
            TargetSpec::powerpc64(),
            67,
            4,
            0,
            0,
            true,
            RelocKind::Other(67),
        ),
        (
            TargetSpec::powerpc64(),
            88,
            4,
            0,
            0,
            true,
            RelocKind::Other(88),
        ),
        (
            TargetSpec::powerpc64(),
            90,
            4,
            0,
            0,
            true,
            RelocKind::Other(90),
        ),
        (TargetSpec::s390x(), 19, 4, 2, 2, true, RelocKind::Other(19)),
        (TargetSpec::s390x(), 20, 4, 0, 0, true, RelocKind::Other(20)),
        (TargetSpec::s390x(), 49, 4, 0, 0, true, RelocKind::Other(49)),
        (
            TargetSpec::sparc64(),
            18,
            4,
            0,
            0,
            true,
            RelocKind::Other(18),
        ),
        (TargetSpec::sparc(), 9, 4, 0, 0, true, RelocKind::Other(9)),
        (TargetSpec::sparc(), 12, 4, 4, 0, true, RelocKind::Other(12)),
        (
            TargetSpec::sparc64(),
            50,
            4,
            0,
            0,
            true,
            RelocKind::Other(50),
        ),
        (
            TargetSpec::sparc64(),
            51,
            4,
            4,
            0,
            true,
            RelocKind::Other(51),
        ),
        (
            TargetSpec::sparc64(),
            52,
            4,
            0,
            0,
            true,
            RelocKind::Other(52),
        ),
        (
            TargetSpec::sparc64(),
            67,
            4,
            0,
            0,
            true,
            RelocKind::Other(67),
        ),
        (
            TargetSpec::sparc64(),
            68,
            4,
            0,
            0,
            true,
            RelocKind::Other(68),
        ),
        (
            TargetSpec::sparc64(),
            70,
            4,
            0,
            0,
            true,
            RelocKind::Other(70),
        ),
        (
            TargetSpec::sparc64(),
            71,
            4,
            0,
            0,
            true,
            RelocKind::Other(71),
        ),
        (TargetSpec::sparc(), 18, 4, 0, 0, true, RelocKind::Other(18)),
        (TargetSpec::sparc(), 67, 4, 0, 0, true, RelocKind::Other(67)),
        (TargetSpec::sparc(), 68, 4, 0, 0, true, RelocKind::Other(68)),
        (TargetSpec::sparc(), 69, 4, 0, 0, true, RelocKind::Other(69)),
        (TargetSpec::sparc(), 71, 4, 0, 0, true, RelocKind::Other(71)),
        (TargetSpec::mips(), 5, 4, 0, 0, false, RelocKind::Other(5)),
        (TargetSpec::mips(), 6, 4, 0, 0, false, RelocKind::Other(6)),
        (TargetSpec::mips(), 9, 4, 0, 0, false, RelocKind::Other(9)),
        (TargetSpec::mips(), 11, 4, 0, 0, false, RelocKind::Other(11)),
        (TargetSpec::mips(), 37, 4, 0, 0, false, RelocKind::Other(37)),
        (TargetSpec::mips(), 39, 4, 0, 0, false, RelocKind::Other(39)),
        (TargetSpec::mips(), 46, 4, 0, 0, false, RelocKind::Other(46)),
        (
            TargetSpec::mips64(),
            19,
            4,
            0,
            0,
            true,
            RelocKind::Other(19),
        ),
        (
            TargetSpec::mips64(),
            41,
            8,
            0,
            0,
            true,
            RelocKind::Other(41),
        ),
        (
            TargetSpec::arm(),
            104,
            4,
            0,
            0,
            false,
            RelocKind::Other(104),
        ),
        (
            TargetSpec::arm(),
            106,
            4,
            0,
            0,
            false,
            RelocKind::Other(106),
        ),
        (TargetSpec::x86(), 18, 4, 0, 0, false, RelocKind::Other(18)),
        (TargetSpec::x86(), 32, 4, 0, 0, false, RelocKind::Other(32)),
        (
            TargetSpec::x86_64(),
            17,
            8,
            0,
            0,
            true,
            RelocKind::Other(17),
        ),
        (
            TargetSpec::x86_64(),
            19,
            4,
            0,
            -4,
            true,
            RelocKind::Other(19),
        ),
        (TargetSpec::mips(), 42, 4, 0, 0, false, RelocKind::Other(42)),
        (
            TargetSpec::powerpc(),
            78,
            4,
            0,
            0,
            true,
            RelocKind::Other(78),
        ),
        (
            TargetSpec::powerpc(),
            79,
            2,
            0,
            0,
            true,
            RelocKind::Other(79),
        ),
        (
            TargetSpec::powerpc(),
            95,
            4,
            0,
            0,
            true,
            RelocKind::Other(95),
        ),
        (
            TargetSpec::powerpc64(),
            78,
            8,
            0,
            0,
            true,
            RelocKind::Other(78),
        ),
        (
            TargetSpec::powerpc64(),
            80,
            2,
            0,
            0,
            true,
            RelocKind::Other(80),
        ),
        (
            TargetSpec::powerpc64(),
            82,
            2,
            0,
            0,
            true,
            RelocKind::Other(82),
        ),
        (
            TargetSpec::powerpc64(),
            107,
            4,
            0,
            0,
            true,
            RelocKind::Other(107),
        ),
        (TargetSpec::s390x(), 4, 4, 0, 0, true, RelocKind::Absolute32),
        (TargetSpec::s390x(), 38, 4, 0, 0, true, RelocKind::Other(38)),
        (TargetSpec::s390x(), 41, 8, 0, 0, true, RelocKind::Other(41)),
        (TargetSpec::s390x(), 53, 8, 0, 0, true, RelocKind::Other(53)),
        (TargetSpec::sparc(), 23, 4, 0, 0, true, RelocKind::Other(23)),
        (
            TargetSpec::sparc64(),
            54,
            8,
            0,
            0,
            true,
            RelocKind::Other(54),
        ),
        (TargetSpec::sparc(), 56, 4, 0, 0, true, RelocKind::Other(56)),
        (TargetSpec::sparc(), 57, 4, 0, 0, true, RelocKind::Other(57)),
        (TargetSpec::sparc(), 58, 4, 0, 0, true, RelocKind::Other(58)),
        (TargetSpec::sparc(), 59, 4, 0, 0, true, RelocKind::Other(59)),
        (
            TargetSpec::riscv64(),
            34,
            2,
            0,
            0,
            true,
            RelocKind::Other(34),
        ),
        (
            TargetSpec::riscv64(),
            38,
            2,
            0,
            0,
            true,
            RelocKind::Other(38),
        ),
        (
            TargetSpec::riscv64(),
            52,
            1,
            0,
            0,
            true,
            RelocKind::Other(52),
        ),
        (
            TargetSpec::riscv64(),
            53,
            1,
            0,
            0,
            true,
            RelocKind::Other(53),
        ),
        (TargetSpec::arm(), 0, 4, 0, 0, false, RelocKind::Other(0)),
        (TargetSpec::arm(), 43, 4, 0, 0, false, RelocKind::Other(43)),
        (TargetSpec::arm(), 44, 4, 0, 0, false, RelocKind::Other(44)),
        (
            TargetSpec::arm(),
            108,
            4,
            0,
            0,
            false,
            RelocKind::Other(108),
        ),
        (TargetSpec::x86(), 17, 4, 0, 0, false, RelocKind::Other(17)),
        (TargetSpec::mips(), 49, 4, 0, 0, false, RelocKind::Other(49)),
        (TargetSpec::mips(), 50, 4, 0, 0, false, RelocKind::Other(50)),
        (
            TargetSpec::mips64(),
            248,
            4,
            0,
            0,
            true,
            RelocKind::Relative32,
        ),
        (
            TargetSpec::powerpc(),
            10,
            4,
            0,
            0,
            true,
            RelocKind::Other(10),
        ),
        (
            TargetSpec::powerpc(),
            70,
            2,
            0,
            0,
            true,
            RelocKind::Other(70),
        ),
        (
            TargetSpec::powerpc(),
            72,
            2,
            0,
            0,
            true,
            RelocKind::Other(72),
        ),
        (
            TargetSpec::powerpc64(),
            72,
            2,
            0,
            0,
            true,
            RelocKind::Other(72),
        ),
        (
            TargetSpec::powerpc64(),
            96,
            2,
            0,
            0,
            true,
            RelocKind::Other(96),
        ),
        (TargetSpec::s390x(), 51, 8, 0, 0, true, RelocKind::Other(51)),
        (TargetSpec::sparc(), 7, 4, 0, 0, true, RelocKind::Other(7)),
        (TargetSpec::sparc(), 72, 4, 0, 0, true, RelocKind::Other(72)),
        (TargetSpec::sparc(), 73, 4, 0, 0, true, RelocKind::Other(73)),
        (TargetSpec::avr(), 1, 4, 0, 0, true, RelocKind::Absolute32),
        (TargetSpec::avr(), 3, 2, 0, 0, true, RelocKind::Other(3)),
        (TargetSpec::avr(), 4, 2, 0, 0, true, RelocKind::Other(4)),
        (TargetSpec::bpf(), 1, 8, 0, 0, false, RelocKind::Other(1)),
        (TargetSpec::bpf(), 2, 8, 0, 0, false, RelocKind::Absolute64),
        (TargetSpec::bpf(), 3, 4, 0, 0, false, RelocKind::Absolute32),
        (TargetSpec::bpf(), 4, 4, 0, 0, false, RelocKind::Other(4)),
        (TargetSpec::bpf(), 10, 4, 0, 0, false, RelocKind::Other(10)),
        (TargetSpec::hexagon(), 1, 4, 0, 0, true, RelocKind::Other(1)),
        (
            TargetSpec::hexagon(),
            11,
            4,
            0,
            0,
            true,
            RelocKind::Other(11),
        ),
        (
            TargetSpec::hexagon(),
            16,
            4,
            0,
            0,
            true,
            RelocKind::Other(16),
        ),
        (
            TargetSpec::hexagon(),
            21,
            4,
            0,
            0,
            true,
            RelocKind::Other(21),
        ),
        (
            TargetSpec::hexagon(),
            49,
            4,
            0,
            0,
            true,
            RelocKind::Other(49),
        ),
        (
            TargetSpec::hexagon(),
            65,
            4,
            0,
            0,
            true,
            RelocKind::Other(65),
        ),
        (
            TargetSpec::hexagon(),
            69,
            4,
            0,
            0,
            true,
            RelocKind::Other(69),
        ),
        (
            TargetSpec::hexagon(),
            71,
            4,
            0,
            0,
            true,
            RelocKind::Other(71),
        ),
        (
            TargetSpec::hexagon(),
            75,
            4,
            0,
            0,
            true,
            RelocKind::Other(75),
        ),
        (
            TargetSpec::hexagon(),
            76,
            4,
            0,
            0,
            true,
            RelocKind::Other(76),
        ),
        (
            TargetSpec::hexagon(),
            83,
            4,
            0,
            0,
            true,
            RelocKind::Other(83),
        ),
        (
            TargetSpec::hexagon(),
            85,
            4,
            0,
            0,
            true,
            RelocKind::Other(85),
        ),
        (
            TargetSpec::loongarch64(),
            1,
            4,
            0,
            0,
            true,
            RelocKind::Absolute32,
        ),
        (
            TargetSpec::loongarch64(),
            66,
            4,
            0,
            0,
            true,
            RelocKind::Other(66),
        ),
        (
            TargetSpec::loongarch64(),
            71,
            4,
            0,
            0,
            true,
            RelocKind::Other(71),
        ),
        (
            TargetSpec::loongarch64(),
            72,
            4,
            0,
            0,
            true,
            RelocKind::Other(72),
        ),
        (
            TargetSpec::loongarch64(),
            75,
            4,
            0,
            0,
            true,
            RelocKind::Other(75),
        ),
        (
            TargetSpec::loongarch64(),
            76,
            4,
            0,
            0,
            true,
            RelocKind::Other(76),
        ),
        (
            TargetSpec::loongarch64(),
            97,
            4,
            0,
            0,
            true,
            RelocKind::Other(97),
        ),
        (
            TargetSpec::loongarch64(),
            121,
            4,
            0,
            0,
            true,
            RelocKind::Other(121),
        ),
        (
            TargetSpec::loongarch64(),
            122,
            4,
            0,
            0,
            true,
            RelocKind::Other(122),
        ),
        (
            TargetSpec::loongarch64(),
            123,
            4,
            0,
            0,
            true,
            RelocKind::Other(123),
        ),
        (
            TargetSpec::msp430(),
            1,
            4,
            0,
            0,
            true,
            RelocKind::Absolute32,
        ),
        (TargetSpec::msp430(), 2, 2, 0, 0, true, RelocKind::Other(2)),
        (TargetSpec::m68k(), 5, 2, 2, 4, false, RelocKind::Other(5)),
        (
            TargetSpec::m68k(),
            1,
            4,
            2,
            -2,
            false,
            RelocKind::Absolute32,
        ),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
                size: 8,
            })
            .unwrap();
        let symbol_name = module.intern("ext").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let relocation_id = module
            .add_relocation_with_width(
                Relocation {
                    section,
                    offset,
                    symbol,
                    kind: RelocKind::Other(raw),
                    addend: if explicit_addend { addend } else { 0 },
                },
                width,
            )
            .unwrap();
        module
            .set_relocation_explicit_addend(relocation_id, explicit_addend)
            .unwrap();

        let bytes = write(&module).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        let native_relocation = native.relocations.first().unwrap();
        assert_eq!(native_relocation.addend, explicit_addend.then_some(addend));
        let prefix = if explicit_addend { ".rela" } else { ".rel" };
        let relocation_name = format!("{prefix}.text");
        let relocation_header = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(relocation_name.as_bytes()))
            .unwrap();
        assert_eq!(
            relocation_header.section_type,
            if explicit_addend {
                ElfSectionType::Rela
            } else {
                ElfSectionType::Rel
            }
        );
        let pointer_bytes: u64 = if target.ptr_width == PtrWidth::W64 {
            8
        } else {
            4
        };
        assert_eq!(
            relocation_header.entry_size,
            if explicit_addend {
                pointer_bytes.saturating_mul(3)
            } else {
                pointer_bytes.saturating_mul(2)
            }
        );
        let reparsed = read(&bytes).unwrap();
        let (id, relocation) = reparsed.relocations().next().unwrap();
        assert_eq!(relocation.kind, expected_kind, "raw relocation {raw}");
        assert_eq!(reparsed.relocation_width(id), Some(width));
        assert_eq!(
            reparsed.relocation_explicit_addend(id),
            Some(explicit_addend)
        );
        assert_eq!(relocation.addend, if explicit_addend { addend } else { 0 });
        assert_eq!(
            reparsed.sections().next().unwrap().1.data,
            vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
        );
        assert_eq!(
            reparsed
                .resolve(reparsed.symbol(relocation.symbol).name)
                .unwrap(),
            "ext"
        );
        assert_eq!(write(&reparsed).unwrap(), bytes);
    }
}

#[test]
fn riscv_paired_uleb128_relocations_infer_the_encoded_field_width() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
    module.set_kind(ObjectKind::Relocatable);
    let section_name = module.intern(".debug_info").unwrap();
    let section = module
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Debug,
            address: 0,
            align: 1,
            flags: SectionFlags {
                read: false,
                write: false,
                execute: false,
                tls: false,
            },
            data: vec![0x81, 0x01],
            size: 2,
        })
        .unwrap();
    let symbol_name = module.intern(".Lend").unwrap();
    let symbol = module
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
    for raw in [60, 61] {
        let relocation = module
            .add_relocation_with_width(
                Relocation {
                    section,
                    offset: 0,
                    symbol,
                    kind: RelocKind::Other(raw),
                    addend: 0,
                },
                2,
            )
            .unwrap();
        module
            .set_relocation_explicit_addend(relocation, true)
            .unwrap();
    }

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(
        native
            .relocations
            .iter()
            .map(|relocation| relocation.relocation_type.raw())
            .collect::<Vec<_>>(),
        [60, 61]
    );
    let reparsed = read(&bytes).unwrap();
    assert_eq!(
        reparsed
            .relocations()
            .map(|(id, _)| reparsed.relocation_width(id))
            .collect::<Vec<_>>(),
        [Some(2), Some(2)]
    );
    assert_eq!(write(&reparsed).unwrap(), bytes);
}

#[test]
fn powerpc64_null_symbol_toc_relocation_survives_public_round_trip() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::powerpc64());
    module.set_kind(ObjectKind::Relocatable);
    let text_name = module.intern(".text").unwrap();
    let text = module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0,
            align: 4,
            flags: SectionFlags::code(),
            data: vec![0; 4],
            size: 4,
        })
        .unwrap();
    let opd_name = module.intern(".opd").unwrap();
    let opd = module
        .add_section(Section {
            name: opd_name,
            kind: SectionKind::Data,
            address: 0,
            align: 8,
            flags: SectionFlags::data(),
            data: vec![0; 16],
            size: 16,
        })
        .unwrap();
    let text_symbol = module
        .add_symbol(SymbolEntry {
            name: text_name,
            value: 0,
            size: 0,
            section: Some(text),
            kind: SymbolKind::Section,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    for (offset, kind) in [(0, RelocKind::Absolute64), (8, RelocKind::Other(51))] {
        let relocation = module
            .add_relocation_with_width(
                Relocation {
                    section: opd,
                    offset,
                    symbol: text_symbol,
                    kind,
                    addend: 0,
                },
                8,
            )
            .unwrap();
        module
            .set_relocation_explicit_addend(relocation, true)
            .unwrap();
    }

    let bytes = write(&module).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(native.relocations.len(), 2);
    assert_ne!(native.relocations.first().unwrap().symbol, 0);
    assert_eq!(native.relocations.get(1).unwrap().symbol, 0);

    let projected = read(&bytes).unwrap();
    let relocations = projected.relocations().collect::<Vec<_>>();
    assert_eq!(relocations.len(), 2);
    assert_eq!(
        relocations.first().unwrap().1.symbol,
        relocations.get(1).unwrap().1.symbol
    );
    let (toc_id, toc) = relocations.get(1).unwrap();
    assert_eq!(toc.kind, RelocKind::Other(51));
    assert_eq!(projected.relocation_width(*toc_id), Some(8));
    assert_eq!(projected.relocation_explicit_addend(*toc_id), Some(true));
    assert_eq!(write(&projected).unwrap(), bytes);
}

#[test]
fn compound_mips64_relocations_survive_public_round_trip() {
    for target in [TargetSpec::mips64(), TargetSpec::mips64el()] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 12],
                size: 12,
            })
            .unwrap();
        let symbol_name = module.intern("foo").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 12,
                section: Some(section),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        for (offset, raw) in [(0, 0x05_18_07), (8, 0x06_18_07)] {
            let relocation = module
                .add_relocation_with_width(
                    Relocation {
                        section,
                        offset,
                        symbol,
                        kind: RelocKind::Other(raw),
                        addend: 0,
                    },
                    4,
                )
                .unwrap();
            module
                .set_relocation_explicit_addend(relocation, true)
                .unwrap();
        }

        let bytes = write(&module).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(native.relocations.len(), 2);
        for (relocation, (type3, type2, primary)) in
            native.relocations.iter().zip([(5, 24, 7), (6, 24, 7)])
        {
            assert_eq!(relocation.mips_type3, type3);
            assert_eq!(relocation.mips_type2, type2);
            assert_eq!(relocation.relocation_type.raw(), primary);
        }

        let projected = read(&bytes).unwrap();
        let relocations = projected.relocations().collect::<Vec<_>>();
        assert_eq!(relocations.len(), 2);
        for ((id, relocation), raw) in relocations.into_iter().zip([0x05_18_07, 0x06_18_07]) {
            assert_eq!(relocation.kind, RelocKind::Other(raw));
            assert_eq!(projected.relocation_width(id), Some(4));
            assert_eq!(projected.relocation_explicit_addend(id), Some(true));
        }
        assert_eq!(write(&projected).unwrap(), bytes);
    }
}

#[test]
fn mips64_relocation_info_matches_the_big_and_little_endian_abi() {
    for (target, expected_info) in [
        (TargetSpec::mips64(), [0, 0, 0, 1, 0, 0, 0, 18]),
        (TargetSpec::mips64el(), [1, 0, 0, 0, 0, 0, 0, 18]),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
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
        let symbol_name = module.intern("ext").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let relocation = module
            .add_relocation_with_width(
                Relocation {
                    section,
                    offset: 0,
                    symbol,
                    kind: RelocKind::Absolute64,
                    addend: 0,
                },
                8,
            )
            .unwrap();
        module
            .set_relocation_explicit_addend(relocation, true)
            .unwrap();

        let bytes = write(&module).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        let table = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".rela.data"))
            .unwrap();
        let info_start = usize::try_from(table.offset + 8).unwrap();
        assert_eq!(
            bytes.get(info_start..info_start + 8).unwrap(),
            expected_info
        );
        let native_relocation = native.relocations.first().unwrap();
        assert_eq!(native_relocation.symbol, 1);
        assert_eq!(native_relocation.relocation_type.raw(), 18);
        assert_eq!(native_relocation.mips_secondary_symbol, 0);
        assert_eq!(native_relocation.mips_type3, 0);
        assert_eq!(native_relocation.mips_type2, 0);

        let mut compound = ElfFile::parse_owned(bytes.clone()).unwrap();
        compound.relocations.first_mut().unwrap().mips_type2 = 1;
        let compound = compound.to_oir().unwrap();
        let (compound_id, compound_relocation) = compound.relocations().next().unwrap();
        assert_eq!(compound_relocation.kind, RelocKind::Other(0x0112));
        assert_eq!(compound.relocation_width(compound_id), Some(8));

        let reparsed = read(&bytes).unwrap();
        assert_eq!(
            reparsed.relocations().next().unwrap().1.kind,
            RelocKind::Absolute64
        );
        assert_eq!(write(&reparsed).unwrap(), bytes);
    }
}

#[test]
fn noncanonical_rel64_and_rela32_record_sizes_are_lossless() {
    for (target, kind, explicit_addend, expected_name, expected_type, expected_size) in [
        (
            TargetSpec::x86_64(),
            RelocKind::Relative32,
            false,
            ".rel.data",
            ElfSectionType::Rel,
            16,
        ),
        (
            TargetSpec::arm(),
            RelocKind::Other(29),
            true,
            ".rela.data",
            ElfSectionType::Rela,
            12,
        ),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let section_name = module.intern(".data").unwrap();
        let mut data = vec![0; 8];
        if !explicit_addend {
            data.get_mut(..4)
                .unwrap()
                .copy_from_slice(&(-4_i32).to_le_bytes());
        }
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Data,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: data.clone(),
                size: 8,
            })
            .unwrap();
        let symbol_name = module.intern("ext").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let relocation = module
            .add_relocation_with_width(
                Relocation {
                    section,
                    offset: 0,
                    symbol,
                    kind,
                    addend: if explicit_addend { -4 } else { 0 },
                },
                4,
            )
            .unwrap();
        module
            .set_relocation_explicit_addend(relocation, explicit_addend)
            .unwrap();

        let bytes = write(&module).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        let header = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(expected_name.as_bytes()))
            .unwrap();
        assert_eq!(header.section_type, expected_type);
        assert_eq!(header.entry_size, expected_size);
        assert_eq!(
            native.relocations.first().unwrap().addend,
            explicit_addend.then_some(-4)
        );
        let reparsed = read(&bytes).unwrap();
        assert_eq!(reparsed.sections().next().unwrap().1.data, data);
        assert_eq!(write(&reparsed).unwrap(), bytes);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one negative matrix keeps related writer validation cases together"
)]
fn writer_rejects_invalid_section_symbol_and_relocation_metadata() {
    for (kind, flags, section) in [
        (
            SymbolKind::Object,
            SymbolFlags::none(),
            Some(SectionId::from_raw(99)),
        ),
        (
            SymbolKind::Tls,
            SymbolFlags::none(),
            Some(SectionId::from_raw(99)),
        ),
        (SymbolKind::File, SymbolFlags::none(), None),
        (SymbolKind::Object, SymbolFlags::common(), None),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = module.intern("bad").unwrap();
        let mut flags = flags;
        if flags.common {
            flags.undefined = true;
        }
        module
            .add_symbol(SymbolEntry {
                name,
                value: 1,
                size: 1,
                section,
                kind,
                binding: SymbolBinding::Global,
                flags,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    for (kind, flags) in [
        (SectionKind::Data, SectionFlags::data()),
        (
            SectionKind::Debug,
            SectionFlags {
                read: false,
                write: false,
                execute: false,
                tls: false,
            },
        ),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = module.intern(".badalign").unwrap();
        module
            .add_section(Section {
                name,
                kind,
                address: 0,
                align: 3,
                flags,
                data: vec![0],
                size: 1,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    let mut oversized = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    let name = oversized.intern(".data").unwrap();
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
    assert!(write(&oversized).is_err());

    let mut undersized = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    undersized.set_kind(ObjectKind::Relocatable);
    let name = undersized.intern(".data").unwrap();
    undersized
        .add_section(Section {
            name,
            kind: SectionKind::Data,
            address: 0,
            align: 1,
            flags: SectionFlags::data(),
            data: vec![0xAA],
            size: 8,
        })
        .unwrap();
    assert!(write(&undersized).is_err());

    let mut alignment_overflow = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    for name in [".debug.one", ".debug.two"] {
        let name = alignment_overflow.intern(name).unwrap();
        alignment_overflow
            .add_section(Section {
                name,
                kind: SectionKind::Debug,
                address: 0,
                align: 1_u64 << 63,
                flags: SectionFlags {
                    read: false,
                    write: false,
                    execute: false,
                    tls: false,
                },
                data: vec![0],
                size: 1,
            })
            .unwrap();
    }
    assert!(write(&alignment_overflow).is_err());

    let mut unmaterializable_alignment = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    let name = unmaterializable_alignment
        .intern(".debug.large-align")
        .unwrap();
    unmaterializable_alignment
        .add_section(Section {
            name,
            kind: SectionKind::Debug,
            address: 0,
            align: 1_u64 << 40,
            flags: SectionFlags {
                read: false,
                write: false,
                execute: false,
                tls: false,
            },
            data: vec![0],
            size: 1,
        })
        .unwrap();
    assert!(write(&unmaterializable_alignment).is_err());

    for (target, raw, width) in [
        (TargetSpec::x86_64(), 0x123, 4),
        (TargetSpec::x86(), 0x123, 4),
        (TargetSpec::arm(), 29, 2),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let symbol_name = module.intern("ext").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        module
            .add_relocation_with_width(
                Relocation {
                    section,
                    offset: 0,
                    symbol,
                    kind: RelocKind::Other(raw),
                    addend: 0,
                },
                width,
            )
            .unwrap();
        assert!(write(&module).is_err());
    }

    let mut missing_width = ObjectModule::new(BinaryFormat::Elf, TargetSpec::arm());
    missing_width.set_kind(ObjectKind::Relocatable);
    let section_name = missing_width.intern(".text").unwrap();
    let section = missing_width
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Text,
            address: 0,
            align: 4,
            flags: SectionFlags::code(),
            data: vec![0; 4],
            size: 4,
        })
        .unwrap();
    let symbol_name = missing_width.intern("ext").unwrap();
    let symbol = missing_width
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
    missing_width
        .add_relocation(Relocation {
            section,
            offset: 0,
            symbol,
            kind: RelocKind::Other(29),
            addend: 0,
        })
        .unwrap();
    assert!(write(&missing_width).is_err());

    let mut shrunk = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    shrunk.set_kind(ObjectKind::Relocatable);
    let section_name = shrunk.intern(".data").unwrap();
    let section = shrunk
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
    let symbol_name = shrunk.intern("ext").unwrap();
    let symbol = shrunk
        .add_symbol(SymbolEntry {
            name: symbol_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
    shrunk
        .add_relocation(Relocation {
            section,
            offset: 0,
            symbol,
            kind: RelocKind::Absolute64,
            addend: 0,
        })
        .unwrap();
    shrunk.section_mut(section).data.clear();
    assert!(write(&shrunk).is_err());
}

#[test]
fn reader_rejects_reserved_dangling_and_tls_inconsistent_symbols() {
    for section_index in [
        u16::try_from(ElfSectionIndex::Xindex.raw()).unwrap(),
        u16::try_from(ElfSectionIndex::Loreserve.raw()).unwrap(),
        99,
    ] {
        let mut bytes = symbol_fixture();
        patch_symbol_section_index(&mut bytes, "value", section_index);
        assert!(read(&bytes).is_err(), "section index {section_index:#x}");
    }

    let mut tls_symbol_in_data = symbol_fixture();
    patch_symbol_type(&mut tls_symbol_in_data, "value", 6);
    assert!(read(&tls_symbol_in_data).is_err());

    let mut unallocated_tls = symbol_fixture();
    let mut flags = NativeSectionFlags::SHF_WRITE | NativeSectionFlags::SHF_TLS;
    flags.remove(NativeSectionFlags::SHF_ALLOC);
    patch_section_flags(&mut unallocated_tls, ".data", flags);
    assert!(read(&unallocated_tls).is_err());

    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    module.set_tls_template(TlsTemplate {
        address: 0x40_1000,
        file_size: 1,
        memory_size: 1,
        align: 1,
    });
    let section_name = module.intern(".tdata").unwrap();
    module
        .add_section(Section {
            name: section_name,
            kind: SectionKind::Data,
            address: 0x40_1000,
            align: 1,
            flags: SectionFlags::data().with_tls(),
            data: vec![1],
            size: 1,
        })
        .unwrap();
    let mut initialized_without_tls_section = write(&module).unwrap();
    patch_section_flags(
        &mut initialized_without_tls_section,
        ".tdata",
        NativeSectionFlags::SHF_ALLOC | NativeSectionFlags::SHF_WRITE,
    );
    assert!(read(&initialized_without_tls_section).is_err());
}

#[test]
fn structural_samples_cover_all_elf_families() {
    let samples = samples::structural_samples().unwrap();
    assert_eq!(samples.len(), 20);
    for (name, module) in &samples {
        let bytes = write(module).unwrap();
        let parsed = Elf.read(&bytes).unwrap();
        if name == "avr" {
            assert_eq!(write(&parsed).unwrap(), bytes);
        } else {
            assert_round_trip(module).unwrap();
        }
        assert_eq!(
            module.target(),
            parsed.target(),
            "target mismatch for {name}"
        );
        if name == "avr" {
            assert!(parsed.section_count() >= 1, "sections for {name}");
            assert!(parsed.symbol_count() >= 1, "symbols for {name}");
            assert_eq!(parsed.relocation_count(), 0, "relocations for {name}");
            assert_eq!(parsed.segments().len(), 1, "segments for {name}");
        } else {
            assert!(parsed.section_count() >= 6, "sections for {name}");
            assert!(parsed.symbol_count() >= 3, "symbols for {name}");
            assert_eq!(parsed.relocation_count(), 0, "relocations for {name}");
            assert_eq!(parsed.segments().len(), 4, "segments for {name}");
        }
    }
}

#[test]
fn avr_w16_target_round_trips_and_is_byte_idempotent() {
    let module = samples::structural_avr().unwrap();
    let first = write(&module).unwrap();
    let reparsed = read(&first).unwrap();
    assert_eq!(reparsed.target(), module.target());
    assert_eq!(reparsed.target().arch, Architecture::Avr);
    assert_eq!(reparsed.target().ptr_width, PtrWidth::W16);
    let second = write(&reparsed).unwrap();
    assert_eq!(first, second);
}

#[test]
fn mcs48_w8_target_round_trips_and_is_byte_idempotent() {
    let module = samples::structural_mcs48().unwrap();
    let first = write(&module).unwrap();
    let reparsed = read(&first).unwrap();
    assert_eq!(reparsed.target(), module.target());
    assert_eq!(reparsed.target().arch, Architecture::Mcs48);
    assert_eq!(reparsed.target().ptr_width, PtrWidth::W8);
    let second = write(&reparsed).unwrap();
    assert_eq!(first, second);
}

#[test]
fn entry_zero_must_be_represented_as_absent() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    let text_name = module.intern(".text").unwrap();
    let text = module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0x40_1000,
            align: 0x1000,
            flags: SectionFlags::code(),
            data: vec![0xc3],
            size: 1,
        })
        .unwrap();
    let segment_name = module.intern("PT_LOAD").unwrap();
    module.add_segment(Segment {
        name: segment_name,
        address: 0x40_1000,
        vm_size: 1,
        flags: SectionFlags::code(),
        sections: vec![text],
    });
    module.set_entry(0);

    assert!(write(&module).is_err());
}

#[test]
fn executable_entry_must_lie_in_an_executable_section_and_load_segment() {
    let mut fixture = samples::structural_samples()
        .unwrap()
        .into_iter()
        .find_map(|(name, module)| (name == "x86_64").then_some(module))
        .unwrap();
    let text = fixture
        .sections()
        .find_map(|(_, section)| (section.kind == SectionKind::Text).then_some(section))
        .unwrap();
    let text_end = text.address + text.vm_size();
    let data_address = fixture
        .sections()
        .find_map(|(_, section)| (section.kind == SectionKind::Data).then_some(section.address))
        .unwrap();
    let valid_bytes = write(&fixture).unwrap();

    for bad_entry in [data_address, text_end, 0xdead_beef] {
        fixture.set_entry(bad_entry);
        assert!(write(&fixture).is_err());

        let mut malformed = valid_bytes.clone();
        malformed
            .get_mut(24..32)
            .unwrap()
            .copy_from_slice(&bad_entry.to_le_bytes());
        assert!(read(&malformed).is_err());
    }
}

#[test]
fn reader_rejects_detached_load_and_tls_section_file_mappings() {
    let mut detached_load = write(&samples::hello_world_x86_64_linux().unwrap()).unwrap();
    patch_program_header_offset(&mut detached_load, ElfSegmentType::Load, 0);
    assert!(read(&detached_load).is_err());

    let mut tls = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    tls.set_tls_template(TlsTemplate {
        address: 0x40_1000,
        file_size: 8,
        memory_size: 8,
        align: 8,
    });
    let name = tls.intern(".tdata").unwrap();
    tls.add_section(Section {
        name,
        kind: SectionKind::Data,
        address: 0x40_1000,
        align: 8,
        flags: SectionFlags::data().with_tls(),
        data: vec![1, 2, 3, 4, 5, 6, 7, 8],
        size: 8,
    })
    .unwrap();
    let mut detached_tls = write(&tls).unwrap();
    patch_program_header_offset(&mut detached_tls, ElfSegmentType::Tls, 0);
    assert!(read(&detached_tls).is_err());
}

#[test]
fn writer_rejects_targets_that_cannot_be_reconstructed_from_elf_class() {
    for target in [
        TargetSpec::new(
            Architecture::Riscv32,
            stratum_oir::Endianness::Little,
            PtrWidth::W64,
        ),
        TargetSpec::new(
            Architecture::Riscv64,
            stratum_oir::Endianness::Little,
            PtrWidth::W32,
        ),
        TargetSpec::new(
            Architecture::Mips,
            stratum_oir::Endianness::Big,
            PtrWidth::W64,
        ),
        TargetSpec::new(
            Architecture::Mips64,
            stratum_oir::Endianness::Big,
            PtrWidth::W32,
        ),
        TargetSpec::new(
            Architecture::PaRisc,
            stratum_oir::Endianness::Big,
            PtrWidth::W64,
        ),
        TargetSpec::new(
            Architecture::PaRisc64,
            stratum_oir::Endianness::Big,
            PtrWidth::W32,
        ),
        TargetSpec::new(
            Architecture::LoongArch32,
            stratum_oir::Endianness::Little,
            PtrWidth::W64,
        ),
        TargetSpec::new(
            Architecture::LoongArch64,
            stratum_oir::Endianness::Little,
            PtrWidth::W32,
        ),
        TargetSpec::new(
            Architecture::Avr,
            stratum_oir::Endianness::Little,
            PtrWidth::W32,
        ),
        TargetSpec::new(
            Architecture::Other(0xff00),
            stratum_oir::Endianness::Little,
            PtrWidth::W8,
        ),
        TargetSpec::new(
            Architecture::Other(0xff00),
            stratum_oir::Endianness::Little,
            PtrWidth::W16,
        ),
    ] {
        let module = ObjectModule::new(BinaryFormat::Elf, target);
        assert!(write(&module).is_err(), "accepted lossy target {target:?}");
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "rich ELF fixture proves unresolved executable relocations are rejected"
)]
fn rich_executable_with_unresolved_relocations_is_rejected() {
    let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    let text_name = module.intern(".text").unwrap();
    let text = module
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0x40_1000,
            align: 0x1000,
            flags: SectionFlags::code(),
            data: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            size: 16,
        })
        .unwrap();
    let data_name = module.intern(".data").unwrap();
    let data = module
        .add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: 0x40_2000,
            align: 0x1000,
            flags: SectionFlags::data(),
            data: vec![1, 2, 3, 4, 5, 6, 7, 8],
            size: 8,
        })
        .unwrap();
    let start_name = module.intern("_start").unwrap();
    let start = module
        .add_symbol(SymbolEntry {
            name: start_name,
            value: 0x40_1000,
            size: 16,
            section: Some(text),
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    let object_name = module.intern("global_object").unwrap();
    let object = module
        .add_symbol(SymbolEntry {
            name: object_name,
            value: 0x40_2000,
            size: 8,
            section: Some(data),
            kind: SymbolKind::Object,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    let import_name = module.intern("extern_func").unwrap();
    let import = module
        .add_symbol(SymbolEntry {
            name: import_name,
            value: 0,
            size: 0,
            section: None,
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
    module
        .add_relocation(Relocation {
            section: text,
            offset: 0,
            symbol: object,
            kind: RelocKind::Absolute64,
            addend: 0,
        })
        .unwrap();
    module
        .add_relocation(Relocation {
            section: text,
            offset: 8,
            symbol: import,
            kind: RelocKind::Relative32,
            addend: -4,
        })
        .unwrap();
    let segment_name = module.intern("PT_LOAD").unwrap();
    module.add_segment(Segment {
        name: segment_name,
        address: 0x40_1000,
        vm_size: 16,
        flags: SectionFlags::code(),
        sections: vec![text],
    });
    module.add_segment(Segment {
        name: segment_name,
        address: 0x40_2000,
        vm_size: 8,
        flags: SectionFlags::data(),
        sections: vec![data],
    });
    module.set_entry(0x40_1000);
    let _ = start;

    assert!(write(&module).is_err());
}

#[test]
fn rejects_truncated_header() {
    let module = samples::hello_world_x86_64_linux().unwrap();
    let bytes = write(&module).unwrap();
    let head = bytes.get(..8).unwrap();
    assert!(read(head).is_err());
}

#[test]
fn rejects_bad_magic() {
    let mut bytes = write(&samples::hello_world_x86_64_linux().unwrap()).unwrap();
    *bytes.first_mut().unwrap() = 0x00;
    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_unknown_class() {
    let mut bytes = write(&samples::hello_world_x86_64_linux().unwrap()).unwrap();
    *bytes.get_mut(4).unwrap() = 9;
    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_unknown_data_encoding() {
    let mut bytes = write(&samples::hello_world_x86_64_linux().unwrap()).unwrap();
    *bytes.get_mut(5).unwrap() = 9;
    assert!(read(&bytes).is_err());
}

#[test]
fn rejects_empty_input() {
    assert!(read(&[]).is_err());
}

#[test]
fn rejects_truncated_body() {
    let bytes = write(&samples::hello_world_x86_64_linux().unwrap()).unwrap();
    let half = bytes.len() / 2;
    let partial = bytes.get(..half).unwrap();
    assert!(read(partial).is_err());
}

#[test]
fn round_trips_new_gas_elf_architectures_and_rejects_coff_only() {
    for target in [
        TargetSpec::nds32(),
        TargetSpec::nios2(),
        TargetSpec::ns32k(),
        TargetSpec::or1k(),
        TargetSpec::pru(),
        TargetSpec::rl78(),
        TargetSpec::rx(),
        TargetSpec::s12z(),
        TargetSpec::score(),
        TargetSpec::spu(),
        TargetSpec::tic6x(),
        TargetSpec::tilegx(),
        TargetSpec::tilepro(),
        TargetSpec::v850(),
        TargetSpec::vax(),
        TargetSpec::visium(),
        TargetSpec::xgate(),
        TargetSpec::xstormy16(),
    ] {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let name = module.intern(".text").unwrap();
        module
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                size: 4,
                data: vec![0, 0, 0, 0],
            })
            .unwrap();
        let bytes = write(&module).unwrap();
        let reparsed = read(&bytes).unwrap();
        assert_eq!(reparsed.target(), target, "{target:?}");
        assert_eq!(reparsed.dump(), module.dump(), "{target:?}");
    }

    for target in [
        TargetSpec::tic30(),
        TargetSpec::tic4x(),
        TargetSpec::tic54x(),
        TargetSpec::z8k(),
    ] {
        let module = ObjectModule::new(BinaryFormat::Elf, target);
        assert!(
            write(&module).is_err(),
            "unexpected ELF write for {target:?}"
        );
    }
}

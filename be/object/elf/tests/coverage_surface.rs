//! Public API and codec-surface integration tests for `stratum_elf`.

use stratum_elf::{
    ElfFile, ElfRelocationType, ElfSectionType, ElfWriteError, read, samples, write, write_to,
};
use stratum_oir::{
    BinaryFormat, ElfFacts, ElfSectionAttributesFact, ElfSectionTypeFact, Error, FormatFacts,
    ObjectKind, ObjectModule, RelocKind, Relocation, Section, SectionFlags, SectionId, SectionKind,
    Segment, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind, TargetSpec, TlsTemplate,
};

fn empty_attr(section: SectionId) -> ElfSectionAttributesFact {
    ElfSectionAttributesFact {
        section,
        merge: false,
        strings: false,
        entry_size: 0,
        link_order: None,
        info_link: None,
        link: None,
        info: 0,
        exclude: false,
        retain: false,
        large: false,
        processor_flags: 0,
    }
}

fn note_payload(name: &[u8], desc: &[u8], note_type: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let name_len = u32::try_from(name.len()).unwrap_or(0);
    let desc_len = u32::try_from(desc.len()).unwrap_or(0);
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&desc_len.to_le_bytes());
    out.extend_from_slice(&note_type.to_le_bytes());
    out.extend_from_slice(name);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(desc);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

#[test]
fn streaming_write_to_and_native_byte_accessors() {
    let module = samples::hello_world_x86_64_linux().unwrap();
    let expected = write(&module).unwrap();

    let mut streamed = Vec::new();
    write_to(&module, &mut streamed).unwrap();
    assert_eq!(streamed, expected);

    let unsupported = ObjectModule::new(BinaryFormat::Elf, TargetSpec::wasm32());
    let mut ignored = Vec::new();
    assert!(write_to(&unsupported, &mut ignored).is_err());

    assert!(matches!(
        ElfWriteError::<core::convert::Infallible>::from(Error::Malformed("test")),
        ElfWriteError::Object(_)
    ));

    let parsed = ElfFile::parse(&expected).unwrap();
    assert_eq!(parsed.as_bytes(), expected.as_slice());
    assert_eq!(parsed.into_bytes().as_ref(), expected.as_slice());

    // Extended program header count (`e_phnum == PN_XNUM`, real count in `shdr[0].sh_info`).
    let mut xnum = expected;
    let phnum = u32::from(u16::from_le_bytes([
        *xnum.get(56).unwrap(),
        *xnum.get(57).unwrap(),
    ]));
    let shoff = usize::try_from(u64::from_le_bytes(
        xnum.get(40..48).unwrap().try_into().unwrap(),
    ))
    .unwrap();
    xnum.get_mut(56..58)
        .unwrap()
        .copy_from_slice(&0xffff_u16.to_le_bytes());
    xnum.get_mut(shoff + 44..shoff + 48)
        .unwrap()
        .copy_from_slice(&phnum.to_le_bytes());
    let parsed_xnum = ElfFile::parse(&xnum).unwrap();
    assert_eq!(parsed_xnum.header.program_header_count, phnum);
}

#[test]
fn note_gap_and_multi_section_relro_roundtrip() {
    let mut m = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    m.set_kind(ObjectKind::Executable);

    let note_bytes = note_payload(b"TST\0", &[1, 2, 3, 4], 1);
    let note_len = u64::try_from(note_bytes.len()).unwrap();
    let n1_name = m.intern(".note.one").unwrap();
    let n1 = m
        .add_section(Section {
            name: n1_name,
            kind: SectionKind::ReadOnlyData,
            address: 0x40_1000,
            align: 4,
            flags: SectionFlags::read_only(),
            data: note_bytes.clone(),
            size: note_len,
        })
        .unwrap();
    let n2_name = m.intern(".note.two").unwrap();
    let n2 = m
        .add_section(Section {
            name: n2_name,
            kind: SectionKind::ReadOnlyData,
            address: 0x40_1000 + note_len + 12,
            align: 4,
            flags: SectionFlags::read_only(),
            data: note_bytes,
            size: note_len,
        })
        .unwrap();
    let d1_name = m.intern(".data.rel.ro").unwrap();
    let d1 = m
        .add_section(Section {
            name: d1_name,
            kind: SectionKind::Data,
            address: 0x40_2000,
            align: 4,
            flags: SectionFlags::data(),
            data: vec![1, 2, 3, 4],
            size: 4,
        })
        .unwrap();
    let d2_name = m.intern(".got").unwrap();
    let d2 = m
        .add_section(Section {
            name: d2_name,
            kind: SectionKind::Data,
            address: 0x40_2004,
            align: 4,
            flags: SectionFlags::data(),
            data: vec![5, 6, 7, 8],
            size: 4,
        })
        .unwrap();

    let pt_load = m.intern("PT_LOAD").unwrap();
    let pt_note = m.intern("PT_NOTE").unwrap();
    let pt_relro = m.intern("PT_GNU_RELRO").unwrap();
    let note_span = note_len * 2 + 12;
    m.add_segment(Segment {
        name: pt_load,
        address: 0x40_1000,
        vm_size: note_span,
        flags: SectionFlags::read_only(),
        sections: vec![n1, n2],
    });
    m.add_segment(Segment {
        name: pt_note,
        address: 0x40_1000,
        vm_size: note_span,
        flags: SectionFlags::read_only(),
        sections: vec![n1, n2],
    });
    m.add_segment(Segment {
        name: pt_load,
        address: 0x40_2000,
        vm_size: 8,
        flags: SectionFlags::data(),
        sections: vec![d1, d2],
    });
    m.add_segment(Segment {
        name: pt_relro,
        address: 0x40_2000,
        vm_size: 8,
        flags: SectionFlags::read_only(),
        sections: vec![d1, d2],
    });
    m.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_types: vec![
            ElfSectionTypeFact {
                section: n1,
                section_type: ElfSectionType::Note.raw(),
            },
            ElfSectionTypeFact {
                section: n2,
                section_type: ElfSectionType::Note.raw(),
            },
        ],
        ..ElfFacts::default()
    }));

    let bytes = write(&m).unwrap();
    let reparsed = read(&bytes).unwrap();
    assert_eq!(write(&reparsed).unwrap(), bytes);
}

#[test]
fn x86_64_and_arm_unwind_with_retain_roundtrip() {
    let mut x86 = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    x86.set_kind(ObjectKind::Relocatable);
    let eh_name = x86.intern(".eh_frame").unwrap();
    let eh = x86
        .add_section(Section {
            name: eh_name,
            kind: SectionKind::ReadOnlyData,
            address: 0,
            align: 8,
            flags: SectionFlags::read_only(),
            data: vec![0; 8],
            size: 8,
        })
        .unwrap();
    let ret_name = x86.intern(".retained").unwrap();
    let ret = x86
        .add_section(Section {
            name: ret_name,
            kind: SectionKind::ReadOnlyData,
            address: 0,
            align: 4,
            flags: SectionFlags::read_only(),
            data: note_payload(b"TST\0", &[1, 2, 3, 4], 1),
            size: 20,
        })
        .unwrap();
    x86.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_types: vec![
            ElfSectionTypeFact {
                section: eh,
                section_type: 0x7000_0001,
            },
            ElfSectionTypeFact {
                section: ret,
                section_type: ElfSectionType::Note.raw(),
            },
        ],
        section_attributes: vec![
            empty_attr(eh),
            ElfSectionAttributesFact {
                retain: true,
                ..empty_attr(ret)
            },
        ],
        ..ElfFacts::default()
    }));
    let bytes = write(&x86).unwrap();
    assert_eq!(write(&read(&bytes).unwrap()).unwrap(), bytes);

    let mut arm = ObjectModule::new(BinaryFormat::Elf, TargetSpec::arm());
    arm.set_kind(ObjectKind::Relocatable);
    let text_name = arm.intern(".text").unwrap();
    let text = arm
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
    let exidx_name = arm.intern(".ARM.exidx").unwrap();
    let exidx = arm
        .add_section(Section {
            name: exidx_name,
            kind: SectionKind::ReadOnlyData,
            address: 0,
            align: 4,
            flags: SectionFlags::read_only(),
            data: vec![0; 8],
            size: 8,
        })
        .unwrap();
    arm.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_types: vec![ElfSectionTypeFact {
            section: exidx,
            section_type: 0x7000_0001,
        }],
        section_attributes: vec![ElfSectionAttributesFact {
            link_order: Some(text),
            ..empty_attr(exidx)
        }],
        ..ElfFacts::default()
    }));
    let arm_bytes = write(&arm).unwrap();
    assert_eq!(write(&read(&arm_bytes).unwrap()).unwrap(), arm_bytes);
}

#[test]
fn parisc_unwind_and_millicode_roundtrip() {
    let mut pa = ObjectModule::new(BinaryFormat::Elf, TargetSpec::parisc());
    pa.set_kind(ObjectKind::Relocatable);
    let pa_text_name = pa.intern(".text").unwrap();
    let pa_text = pa
        .add_section(Section {
            name: pa_text_name,
            kind: SectionKind::Text,
            address: 0,
            align: 4,
            flags: SectionFlags::code(),
            data: vec![0; 4],
            size: 4,
        })
        .unwrap();
    let pa_unwind_name = pa.intern(".PARISC.unwind").unwrap();
    let pa_unwind = pa
        .add_section(Section {
            name: pa_unwind_name,
            kind: SectionKind::ReadOnlyData,
            address: 0,
            align: 4,
            flags: SectionFlags::read_only(),
            data: vec![0; 16],
            size: 16,
        })
        .unwrap();
    let milli_name = pa.intern("$$milli").unwrap();
    pa.add_symbol(SymbolEntry {
        name: milli_name,
        value: 0,
        size: 4,
        section: Some(pa_text),
        kind: SymbolKind::Function,
        binding: SymbolBinding::Global,
        flags: SymbolFlags {
            elf_type: Some(13),
            ..SymbolFlags::none()
        },
    })
    .unwrap();
    pa.set_format_facts(FormatFacts::Elf(ElfFacts {
        section_types: vec![ElfSectionTypeFact {
            section: pa_unwind,
            section_type: 0x7000_0001,
        }],
        section_attributes: vec![ElfSectionAttributesFact {
            entry_size: 4,
            info_link: Some(pa_text),
            ..empty_attr(pa_unwind)
        }],
        ..ElfFacts::default()
    }));
    let pa_bytes = write(&pa).unwrap();
    assert_eq!(write(&read(&pa_bytes).unwrap()).unwrap(), pa_bytes);
}

#[test]
fn riscv_relax_and_section_symbols_roundtrip() {
    let mut rv = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
    rv.set_kind(ObjectKind::Relocatable);
    let code_name = rv.intern(".text").unwrap();
    let code_sec = rv
        .add_section(Section {
            name: code_name,
            kind: SectionKind::Text,
            address: 0,
            align: 4,
            flags: SectionFlags::code(),
            data: vec![0; 8],
            size: 8,
        })
        .unwrap();
    let data_name = rv.intern(".data").unwrap();
    let data_sec = rv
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
    let s1 = rv
        .add_symbol(SymbolEntry {
            name: code_name,
            value: 0,
            size: 0,
            section: Some(code_sec),
            kind: SymbolKind::Section,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        })
        .unwrap();
    rv.add_symbol(SymbolEntry {
        name: data_name,
        value: 0,
        size: 0,
        section: Some(data_sec),
        kind: SymbolKind::Section,
        binding: SymbolBinding::Local,
        flags: SymbolFlags::none(),
    })
    .unwrap();
    rv.add_relocation(Relocation {
        section: code_sec,
        offset: 0,
        symbol: s1,
        kind: RelocKind::Absolute32,
        addend: 0,
    })
    .unwrap();
    rv.add_relocation_with_width(
        Relocation {
            section: code_sec,
            offset: 0,
            symbol: s1,
            kind: RelocKind::Other(ElfRelocationType::RRiscvRelax.raw()),
            addend: 0,
        },
        4,
    )
    .unwrap();
    let rv_bytes = write(&rv).unwrap();
    assert_eq!(write(&read(&rv_bytes).unwrap()).unwrap(), rv_bytes);
}

#[test]
fn multi_tls_sections_and_non_tls_overlap_check_roundtrip() {
    let mut tls = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    tls.set_kind(ObjectKind::Executable);
    let tls_flags = SectionFlags {
        read: true,
        write: true,
        execute: false,
        tls: true,
    };
    let first_tls_name = tls.intern(".tdata").unwrap();
    let first_tls = tls
        .add_section(Section {
            name: first_tls_name,
            kind: SectionKind::Data,
            address: 0x40_1000,
            align: 4,
            flags: tls_flags,
            data: vec![1, 2, 3, 4],
            size: 4,
        })
        .unwrap();
    let extra_tls_name = tls.intern(".tdata.extra").unwrap();
    let extra_tls = tls
        .add_section(Section {
            name: extra_tls_name,
            kind: SectionKind::Data,
            address: 0x40_1004,
            align: 4,
            flags: tls_flags,
            data: vec![5, 6, 7, 8],
            size: 4,
        })
        .unwrap();
    let ro_name = tls.intern(".rodata").unwrap();
    let ro = tls
        .add_section(Section {
            name: ro_name,
            kind: SectionKind::ReadOnlyData,
            address: 0x40_2000,
            align: 4,
            flags: SectionFlags::read_only(),
            data: vec![9, 10, 11, 12],
            size: 4,
        })
        .unwrap();
    let sym_name = tls.intern("tls_var").unwrap();
    tls.add_symbol(SymbolEntry {
        name: sym_name,
        value: 0,
        size: 4,
        section: Some(first_tls),
        kind: SymbolKind::Tls,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::none(),
    })
    .unwrap();
    let pt_load = tls.intern("PT_LOAD").unwrap();
    tls.add_segment(Segment {
        name: pt_load,
        address: 0x40_1000,
        vm_size: 8,
        flags: SectionFlags::data(),
        sections: vec![first_tls, extra_tls],
    });
    tls.add_segment(Segment {
        name: pt_load,
        address: 0x40_2000,
        vm_size: 4,
        flags: SectionFlags::read_only(),
        sections: vec![ro],
    });
    tls.set_tls_template(TlsTemplate {
        address: 0x40_1000,
        file_size: 8,
        memory_size: 8,
        align: 4,
    });
    let tls_bytes = write(&tls).unwrap();
    assert_eq!(write(&read(&tls_bytes).unwrap()).unwrap(), tls_bytes);
}

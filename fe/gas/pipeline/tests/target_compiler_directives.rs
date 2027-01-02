//! Integration tests (`target_compiler_directives`) for `stratum_gas`.

use stratum_asm::{AsmBridge, AsmItem, AsmTarget, ObjectLowering};
use stratum_asm_targets::backend_for_family;
use stratum_elf::{
    ElfFile, ElfRelocationType, ElfSectionFlags, ElfSectionType, ElfSymbolBind, ElfSymbolType,
};
use stratum_gas::{Options, assemble};
use stratum_oir::{BinaryFormat, RelocKind, TargetSpec};

const RISCV_ATTRIBUTES: &[u8] = &[
    b'A', 0x60, 0, 0, 0, b'r', b'i', b's', b'c', b'v', 0, 1, 0x56, 0, 0, 0, 4, 16, 5, b'r', b'v',
    b'6', b'4', b'i', b'2', b'p', b'1', b'_', b'm', b'2', b'p', b'0', b'_', b'a', b'2', b'p', b'1',
    b'_', b'f', b'2', b'p', b'2', b'_', b'd', b'2', b'p', b'2', b'_', b'z', b'i', b'c', b's', b'r',
    b'2', b'p', b'0', b'_', b'z', b'i', b'f', b'e', b'n', b'c', b'e', b'i', b'2', b'p', b'0', b'_',
    b'z', b'm', b'm', b'u', b'l', b'1', b'p', b'0', b'_', b'z', b'a', b'a', b'm', b'o', b'1', b'p',
    b'0', b'_', b'z', b'a', b'l', b'r', b's', b'c', b'1', b'p', b'0', 0,
];

fn instruction_bytes(module: &stratum_asm::AsmModule) -> Vec<u8> {
    module
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => instruction.encoding.as_ref(),
            _ => None,
        })
        .flat_map(|encoding| encoding.bytes.iter().copied())
        .collect()
}

#[test]
fn target_abi_flags_reach_native_elf_headers() {
    for (target, expected_flags) in [
        (TargetSpec::loongarch32(), 0x41),
        (TargetSpec::loongarch64(), 0x43),
        (TargetSpec::superh(), 0x9),
        (TargetSpec::superheb(), 0x9),
        (TargetSpec::hexagon(), 0x68),
        (TargetSpec::csky(), 0x2100_001f),
        (TargetSpec::csky_be(), 0x2100_001f),
        (TargetSpec::msp430(), 45),
        (TargetSpec::h8300(), 0x0080_0000),
        (TargetSpec::m68hc11(), 0x2),
        (TargetSpec::m32c(), 0x78),
        (TargetSpec::bpf(), 0x4),
        (TargetSpec::bpfeb(), 0x4),
        (TargetSpec::iq2000(), 0x1),
        (TargetSpec::mt(), 0x1),
        (TargetSpec::avr(), 0x2),
        (TargetSpec::cris(), 0x2),
        (TargetSpec::lm32(), 0x1),
        (TargetSpec::mn10300(), 0x0081_0000),
        (TargetSpec::pj(), 0x2f),
        (TargetSpec::pjl(), 0x2f),
        (TargetSpec::m68k(), 0x0100_0000),
        (TargetSpec::cr16(), 0xb1),
    ] {
        let result = assemble(
            ".data\n.byte 0\n",
            AsmTarget::from_spec(target),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{target:?}: {:?}", result.diagnostics);
        assert_eq!(
            result.module.elf_header_flags(),
            expected_flags,
            "{target:?}"
        );

        let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
        let object = bridge
            .lower_to_oir(&result.module, BinaryFormat::Elf)
            .unwrap();
        assert_eq!(
            object.elf().unwrap().header_flags,
            expected_flags,
            "{target:?}"
        );
        let bytes = stratum_elf::write(&object).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(native.header.flags, expected_flags, "{target:?}");
    }
}

#[test]
fn msp430_target_selection_always_emits_processor_attributes() {
    let expected = [
        0x41, 0x16, 0x00, 0x00, 0x00, b'm', b's', b'p', b'a', b'b', b'i', 0x00, 0x01, 0x0b, 0x00,
        0x00, 0x00, 0x04, 0x02, 0x06, 0x01, 0x08, 0x01,
    ];
    for source in ["", ".data\n.long 1\n", ".text\nnop\n"] {
        let result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::msp430()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{source:?}: {:?}", result.diagnostics);
        let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
        let object = bridge
            .lower_to_oir(&result.module, BinaryFormat::Elf)
            .unwrap();
        let (attributes_id, attributes) = object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".MSP430.attributes"))
            .unwrap();
        assert_eq!(attributes.data, expected, "{source:?}");
        assert!(
            object
                .elf()
                .unwrap()
                .section_types
                .iter()
                .any(|fact| { fact.section == attributes_id && fact.section_type == 0x7000_0003 })
        );
        let bytes = stratum_elf::write(&object).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        let attributes = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".MSP430.attributes"))
            .unwrap();
        assert_eq!(attributes.section_type.raw(), 0x7000_0003);
        assert_eq!(attributes.address_align, 1);
    }
}

#[test]
fn loongarch_and_superh_nops_keep_target_bytes_and_abi_flags() {
    for (target, expected_bytes, expected_flags) in [
        (
            TargetSpec::loongarch64(),
            &[0x00, 0x00, 0x40, 0x03][..],
            0x43,
        ),
        (TargetSpec::superh(), &[0x09, 0x00][..], 0x9),
        (TargetSpec::superheb(), &[0x00, 0x09][..], 0x9),
    ] {
        let result = assemble(
            ".text\nnop\n",
            AsmTarget::from_spec(target),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{target:?}: {:?}", result.diagnostics);
        assert_eq!(
            instruction_bytes(&result.module),
            expected_bytes,
            "{target:?}"
        );
        assert_eq!(
            result.module.elf_header_flags(),
            expected_flags,
            "{target:?}"
        );
    }
}

#[test]
fn avr_arch_directives_gate_instructions_and_native_elf_profiles() {
    for (source, expected_bytes, expected_flags) in [
        (
            ".arch avr3\n.text\njmp 0\n",
            &[0x0c, 0x94, 0x00, 0x00][..],
            3,
        ),
        (".arch avr5\n.text\nmul r24,r25\n", &[0x89, 0x9f][..], 5),
    ] {
        let result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::avr()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(instruction_bytes(&result.module), expected_bytes);
        assert_eq!(result.module.elf_header_flags(), expected_flags);
        let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
        let object = bridge
            .lower_to_oir(&result.module, BinaryFormat::Elf)
            .unwrap();
        let bytes = stratum_elf::write(&object).unwrap();
        assert_eq!(ElfFile::parse(&bytes).unwrap().header.flags, expected_flags);
    }

    let default = assemble(
        ".text\njmp 0\n",
        AsmTarget::from_spec(TargetSpec::avr()),
        &Options::new(),
    );
    assert!(default.has_errors());
}

#[test]
fn target_instruction_heads_preserve_labels_assignments_and_prepass_sizes() {
    for (spec, source, bytes) in [
        (
            TargetSpec::bfin(),
            concat!(
                "count = 2\nfp.value = 2\n",
                "start: r0 = r1\n",
                ".if .-start != count\n.error \"wrong assignment size\"\n.endif\n",
                ".if fp.value != 2\n.error \"wrong symbol\"\n.endif\n",
            ),
            &[0x01, 0x30][..],
        ),
        (
            TargetSpec::fr30(),
            concat!(
                "start:ldi:8 #0x2a, r1\n",
                "ldi: ldi:20 #0x12345, r2\n",
                ".if .-start != 6\n.error \"wrong ldi size\"\n.endif\n",
            ),
            &[0xc2, 0xa1, 0x9b, 0x12, 0x23, 0x45],
        ),
        (
            TargetSpec::mmix(),
            concat!(
                "start: 2: 2addu $1,$2,$3\n",
                ".if .-start-4\n.error \"wrong addu size\"\n.endif\n",
            ),
            &[0x28, 1, 2, 3],
        ),
    ] {
        let result = assemble(source, AsmTarget::from_spec(spec), &Options::new());
        assert!(!result.has_errors(), "{spec:?}: {:?}", result.diagnostics);
        assert_eq!(instruction_bytes(&result.module), bytes);
    }
    for (spec, source) in [
        (TargetSpec::mmix(), "2 addu $1,$2,$3\n"),
        (TargetSpec::mmix(), "2subu $1,$2,$3\n"),
        (TargetSpec::mmix(), ":\n"),
        (TargetSpec::csky_be(), ".cpu ck800\nfmovd vr2,vr4\n"),
        (TargetSpec::bfin(), ".struct 0\nr0 = r1\n"),
    ] {
        let result = assemble(source, AsmTarget::from_spec(spec), &Options::new());
        assert!(result.has_errors(), "{source}");
    }
}

#[test]
fn csky_profiles_gate_floating_point_and_preserve_fetch_order() {
    for (spec, expected) in [
        (TargetSpec::csky(), [0x04, 0xf4, 0x82, 0x08]),
        (TargetSpec::csky_be(), [0xf4, 0x04, 0x08, 0x82]),
    ] {
        let result = assemble(
            concat!(
                ".cpu ck860f\n.arch ck860f\n.text\nstart: fmovd vr2,vr4\n",
                ".if .-start != 4\n.error \"wrong FPU size\"\n.endif\n",
            ),
            AsmTarget::from_spec(spec),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(instruction_bytes(&result.module), expected);
        let bytes = stratum_gas_emit::write_elf(&result.module, &result.layout).unwrap();
        assert_eq!(ElfFile::parse(&bytes).unwrap().header.flags, 0x2100_200b);
    }
    for source in [
        ".cpu ck800\nfmovd vr2,vr4\n",
        ".cpu ck800\n.arch ck860f\n",
        ".cpu ck860f\n.cpu ck800\n",
        ".cpu unknown\n",
        ".cpu\n",
    ] {
        assert!(
            assemble(
                source,
                AsmTarget::from_spec(TargetSpec::csky()),
                &Options::new()
            )
            .has_errors(),
            "{source}"
        );
    }
}

#[test]
fn csky_mapping_symbols_follow_code_and_inline_data_into_native_elf() {
    let result = assemble(
        ".text\nnop\n.word 0x11223344\nnop\n",
        AsmTarget::from_spec(TargetSpec::csky()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(instruction_bytes(&result.module), [0x03, 0x6c, 0x03, 0x6c]);
    let mappings = result
        .module
        .symbols()
        .filter_map(|(_, symbol)| {
            result
                .module
                .resolve(symbol.name)
                .ok()
                .filter(|name| name.starts_with('$'))
                .map(|name| (String::from(name), symbol.offset, symbol.binding))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        mappings,
        [
            (String::from("$t"), 0, stratum_oir::SymbolBinding::Local),
            (String::from("$d"), 2, stratum_oir::SymbolBinding::Local),
            (String::from("$t.1"), 6, stratum_oir::SymbolBinding::Local),
        ]
    );

    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    assert_eq!(object.elf().unwrap().header_flags, 0x2100_001f);
    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    let native_mappings = native
        .symbols
        .iter()
        .filter_map(|symbol| {
            symbol
                .name
                .as_deref()
                .filter(|name| name.starts_with(b"$"))
                .map(|name| (name.to_vec(), symbol.value, symbol.bind))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        native_mappings,
        [
            (b"$t".to_vec(), 0, ElfSymbolBind::Local),
            (b"$d".to_vec(), 2, ElfSymbolBind::Local),
            (b"$t.1".to_vec(), 6, ElfSymbolBind::Local),
        ]
    );

    let unsupported = assemble(
        ".text\nfmovd vr2,vr4\n",
        AsmTarget::from_spec(TargetSpec::csky()),
        &Options::new(),
    );
    assert!(unsupported.has_errors());
    assert!(unsupported.diagnostics.iter().any(|diagnostic| {
        diagnostic
            .message()
            .contains("unsupported instruction form")
    }));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the test audits the complete PA-RISC compiler-directive and ELF unwind round trip"
)]
fn parisc_compiler_directives_emit_exact_unwind_metadata_and_relocations() {
    let result = assemble(
        concat!(
            ".SPACE $TEXT$\n",
            ".SUBSPA $CODE$,QUAD=0,ALIGN=8,ACCESS=44,CODE_ONLY\n",
            ".EXPORT foo,MILLICODE,PRIV_LEV=3,ARGW0=GR,RTNVAL=GR\n",
            "foo:\n",
            ".PROC\n",
            ".CALLINFO FRAME=64,ENTRY_GR=3,ENTRY_FR=12,SAVE_RP,SAVE_SP,CALLS,HPUX_INT,MILLICODE\n",
            ".ENTRY\n",
            "nop\n",
            ".EXIT\n",
            ".PROCEND\n",
            ".IMPORT external,ENTRY,ARGW0=GR\n",
        ),
        AsmTarget::from_spec(TargetSpec::parisc()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(result.module.elf_header_flags(), 0x020b);
    assert_eq!(instruction_bytes(&result.module), [0x08, 0x00, 0x02, 0x40]);
    let unwind = result
        .module
        .sections()
        .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".PARISC.unwind"))
        .unwrap();
    assert_eq!(
        unwind.1.elf.section_type,
        Some(stratum_asm::ElfSectionType::PaRiscUnwind)
    );
    assert_eq!(unwind.1.elf.entsize, 4);
    assert_eq!(
        unwind
            .1
            .elf
            .info_link
            .and_then(|name| result.module.resolve(name).ok()),
        Some(".text")
    );
    let data = unwind
        .1
        .items
        .iter()
        .filter_map(|item| match result.module.item(*item) {
            AsmItem::Data(data) => data.values.first(),
            _ => None,
        })
        .find_map(|value| match value {
            stratum_asm::DataValue::Bytes(bytes) => Some(bytes.as_slice()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        data,
        [0, 0, 0, 0, 0, 0, 0, 0, 0x48, 0x21, 0, 0x18, 0x40, 0, 0, 8]
    );
    let fixups = result
        .module
        .fixups()
        .filter(|(_, fixup)| fixup.section == unwind.0)
        .map(|(id, fixup)| {
            (
                fixup.offset,
                fixup.width,
                fixup.kind,
                result.module.fixup_explicit_addend(id),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        fixups,
        [
            (0, 4, RelocKind::Other(49), Some(true)),
            (4, 4, RelocKind::Other(49), Some(true)),
        ]
    );

    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    let (unwind_id, unwind_section) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".PARISC.unwind"))
        .unwrap();
    assert_eq!(unwind_section.data, data);
    let facts = object.elf().unwrap();
    assert_eq!(facts.header_flags, 0x020b);
    assert!(
        facts
            .section_types
            .iter()
            .any(|fact| { fact.section == unwind_id && fact.section_type == 0x7000_0001 })
    );
    let attributes = facts
        .section_attributes
        .iter()
        .find(|attributes| attributes.section == unwind_id)
        .unwrap();
    assert_eq!(attributes.entry_size, 4);
    assert!(attributes.link_order.is_none());
    assert!(attributes.info_link.is_some());
    assert_eq!(object.relocations().count(), 2);

    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    let unwind_header = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".PARISC.unwind"))
        .unwrap();
    assert_eq!(unwind_header.section_type.raw(), 0x7000_0001);
    assert_eq!(
        unwind_header.flags,
        ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_INFO_LINK
    );
    assert_eq!(
        (unwind_header.address_align, unwind_header.entry_size),
        (4, 4)
    );
    assert_eq!(
        native
            .section_headers
            .iter()
            .filter(|header| {
                header.section_type == ElfSectionType::Rela && header.info == unwind_header.index
            })
            .count(),
        1
    );
    assert_eq!(native.relocations.len(), 2);
    assert!(
        native
            .relocations
            .iter()
            .all(|relocation| relocation.relocation_type.raw() == 49)
    );
    let milli = native
        .symbols
        .iter()
        .find(|symbol| symbol.name.as_deref() == Some(b"foo"))
        .unwrap();
    assert_eq!(milli.symbol_type.raw(), 13);
    assert_eq!(milli.size, 4);
    let external = native
        .symbols
        .iter()
        .find(|symbol| symbol.name.as_deref() == Some(b"external"))
        .unwrap();
    assert_eq!(external.symbol_type, ElfSymbolType::Function);

    let reparsed = stratum_elf::read(&bytes).unwrap();
    let raised = bridge.raise_from_oir(&reparsed).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    assert_eq!(stratum_elf::write(&lowered).unwrap(), bytes);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the test audits one complete directive-to-native-ELF round trip"
)]
fn riscv_attributes_options_and_relaxations_survive_elf_round_trip() {
    let result = assemble(
        concat!(
            ".attribute 5,\"rv64i2p1_m2p0_a2p1_f2p2_d2p2_zicsr2p0_zifencei2p0\"\n",
            ".attribute unaligned_access,0\n",
            ".attribute 4,16\n",
            ".option push\n",
            ".option norelax\n",
            ".option norvc\n",
            ".text\n",
            "call ext\n",
            ".option pop\n",
            "call ext\n",
        ),
        AsmTarget::from_spec(TargetSpec::riscv64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(result.module.elf_header_flags(), 4);
    assert_eq!(
        instruction_bytes(&result.module),
        [
            0x97, 0, 0, 0, 0xe7, 0x80, 0, 0, 0x97, 0, 0, 0, 0xe7, 0x80, 0, 0,
        ]
    );
    let fixups = result
        .module
        .fixups()
        .map(|(_, fixup)| (fixup.offset, fixup.width, fixup.kind))
        .collect::<Vec<_>>();
    assert_eq!(
        fixups,
        [
            (0, 8, RelocKind::Other(19)),
            (0, 8, RelocKind::Other(19)),
            (0, 4, RelocKind::Other(51)),
        ]
    );

    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    assert_eq!(object.elf().unwrap().header_flags, 4);
    let (attributes_id, attributes) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".riscv.attributes"))
        .unwrap();
    assert_eq!(attributes.data, RISCV_ATTRIBUTES);
    assert!(object.elf().unwrap().section_types.iter().any(|fact| {
        fact.section == attributes_id && fact.section_type == ElfSectionType::RiscvAttributes.raw()
    }));
    let relocations = object
        .relocations()
        .map(|(id, relocation)| {
            (
                relocation.kind,
                object.relocation_width(id),
                object.relocation_explicit_addend(id),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        relocations,
        [
            (RelocKind::Other(19), Some(8), Some(true)),
            (RelocKind::Other(19), Some(8), Some(true)),
            (RelocKind::Other(51), Some(4), Some(true)),
        ]
    );

    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(native.header.flags, 4);
    let attribute_header = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".riscv.attributes"))
        .unwrap();
    assert_eq!(
        attribute_header.section_type,
        ElfSectionType::RiscvAttributes
    );
    assert_eq!(
        native
            .relocations
            .iter()
            .map(|relocation| relocation.relocation_type.raw())
            .collect::<Vec<_>>(),
        [19, 19, 51]
    );
    let first = native.relocations.first().unwrap();
    let second = native.relocations.get(1).unwrap();
    let relaxation = native.relocations.get(2).unwrap();
    assert_ne!(first.symbol, 0);
    assert_eq!(first.symbol, second.symbol);
    assert_eq!(relaxation.symbol, 0);

    let reparsed = stratum_elf::read(&bytes).unwrap();
    let reparsed_relocations = reparsed.relocations().collect::<Vec<_>>();
    assert_eq!(reparsed_relocations.len(), 3);
    let primary = reparsed_relocations.get(1).unwrap().1;
    let relaxation = reparsed_relocations.get(2).unwrap().1;
    assert_eq!(primary.symbol, relaxation.symbol);
    let raised = bridge.raise_from_oir(&reparsed).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    assert_eq!(stratum_elf::write(&lowered).unwrap(), bytes);
}

#[test]
fn riscv_common_compiler_options_are_scoped_and_emittable() {
    let result = assemble(
        concat!(
            ".option pic\n",
            ".option csr-check\n",
            ".text\n",
            "nop\n",
            ".option push\n",
            ".option nopic\n",
            ".option no-csr-check\n",
            "nop\n",
            ".option pop\n",
            "nop\n",
            ".option arch,+c\n",
            ".option norvc\n",
            "nop\n",
        ),
        AsmTarget::from_spec(TargetSpec::riscv64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(instruction_bytes(&result.module), [0x13, 0, 0, 0].repeat(4));
    // Selecting compressed code is sticky in e_flags even when a later option restores the
    // non-compressed instruction architecture.
    assert_eq!(result.module.elf_header_flags(), 5);

    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(native.header.flags, 5);
}

#[test]
fn mips_target_selection_emits_default_abi_sections_and_canonical_data_alignment() {
    for (source, expected_data_size, expected_bss_size) in [
        ("", 0, 0),
        (".data\n.long 1\n", 16, 0),
        (".bss\n.zero 1\n", 0, 16),
    ] {
        let result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::mips()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{source:?}: {:?}", result.diagnostics);
        assert_eq!(result.module.elf_header_flags(), 0x1000, "{source:?}");
        let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
        let object = bridge
            .lower_to_oir(&result.module, BinaryFormat::Elf)
            .unwrap();
        for (name, expected) in [
            (".reginfo", vec![0; 24]),
            (
                ".MIPS.abiflags",
                vec![
                    0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
            ),
            (".pdr", Vec::new()),
        ] {
            let section = object
                .sections()
                .find(|(_, section)| object.resolve(section.name).ok() == Some(name))
                .unwrap()
                .1;
            assert_eq!(section.data, expected, "{source:?}: {name}");
        }
        let bytes = stratum_elf::write(&object).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(native.header.flags, 0x1000, "{source:?}");
        for (name, section_type, size) in [
            (b".reginfo".as_slice(), ElfSectionType::MipsReginfo, 24),
            (
                b".MIPS.abiflags".as_slice(),
                ElfSectionType::MipsAbiflags,
                24,
            ),
            (b".pdr".as_slice(), ElfSectionType::Progbits, 0),
        ] {
            let section = native
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(name))
                .unwrap();
            assert_eq!(section.section_type, section_type, "{source:?}");
            assert_eq!(section.size, size, "{source:?}: {name:?}");
        }
        for (name, expected_size) in [
            (b".data".as_slice(), expected_data_size),
            (b".bss".as_slice(), expected_bss_size),
        ] {
            let section = native
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(name))
                .unwrap();
            assert_eq!(section.address_align, 16, "{source:?}: {name:?}");
            assert_eq!(section.size, expected_size, "{source:?}: {name:?}");
        }
    }
}

#[test]
fn mips_clang_module_metadata_survives_elf_round_trip() {
    let result = assemble(
        ".module fp=xx\n.module nooddspreg\n.abicalls\n.text\nnop\n",
        AsmTarget::from_spec(TargetSpec::mips()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(result.module.elf_header_flags(), 0x1006);

    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    assert_eq!(object.elf().unwrap().header_flags, 0x1006);
    for (name, expected) in [
        (
            ".MIPS.abiflags",
            vec![
                0, 0, 1, 0, 1, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
        (
            ".gnu.attributes",
            vec![b'A', 0, 0, 0, 15, b'g', b'n', b'u', 0, 1, 0, 0, 0, 7, 4, 5],
        ),
    ] {
        let section = object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(name))
            .unwrap()
            .1;
        assert_eq!(section.data, expected, "{name}");
    }

    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(native.header.flags, 0x1006);
    let abi_flags = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".MIPS.abiflags"))
        .unwrap();
    assert_eq!(abi_flags.section_type, ElfSectionType::MipsAbiflags);
    assert_eq!((abi_flags.address_align, abi_flags.entry_size), (8, 24));

    let reparsed = stratum_elf::read(&bytes).unwrap();
    let raised = bridge.raise_from_oir(&reparsed).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    assert_eq!(stratum_elf::write(&lowered).unwrap(), bytes);
}

#[test]
fn mips_module_architecture_controls_encoding_and_native_abi_metadata() {
    let result = assemble(
        ".module arch=mips32r2\n.set noreorder\n.text\nrotr $2,$3,1\n",
        AsmTarget::from_spec(TargetSpec::mips()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(instruction_bytes(&result.module), [0x00, 0x23, 0x10, 0x42]);
    assert_eq!(result.module.elf_header_flags(), 0x7000_1001);

    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    assert_eq!(object.elf().unwrap().header_flags, 0x7000_1001);
    for (name, expected) in [
        (
            ".reginfo",
            vec![
                0, 0, 0, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
        (
            ".MIPS.abiflags",
            vec![
                0, 0, 32, 2, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
            ],
        ),
        (
            ".gnu.attributes",
            vec![b'A', 0, 0, 0, 15, b'g', b'n', b'u', 0, 1, 0, 0, 0, 7, 4, 1],
        ),
    ] {
        let section = object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(name))
            .unwrap()
            .1;
        assert_eq!(section.data, expected, "{name}");
    }

    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(native.header.flags, 0x7000_1001);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the test audits one complete directive-to-native-ELF round trip"
)]
fn mips_abi_and_procedure_metadata_survive_elf_round_trip() {
    let result = assemble(
        concat!(
            ".module fp=xx\n",
            ".module nooddspreg\n",
            ".nan legacy\n",
            ".abicalls\n",
            ".text\n",
            ".set nomips16\n",
            ".set nomicromips\n",
            ".set noreorder\n",
            ".globl foo\n",
            ".ent foo\n",
            ".type foo,@function\n",
            "foo:\n",
            ".frame $sp,0,$ra\n",
            ".mask 0x80000000,-4\n",
            ".fmask 0,0\n",
            "jr $ra\n",
            "nop\n",
            ".end foo\n",
        ),
        AsmTarget::from_spec(TargetSpec::mips()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(result.module.elf_header_flags(), 0x1007);

    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    assert_eq!(object.elf().unwrap().header_flags, 0x1007);
    for (name, section_type, expected) in [
        (
            ".reginfo",
            ElfSectionType::MipsReginfo,
            vec![
                0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
        (
            ".MIPS.abiflags",
            ElfSectionType::MipsAbiflags,
            vec![
                0, 0, 1, 0, 1, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ),
        (
            ".gnu.attributes",
            ElfSectionType::GnuAttributes,
            vec![b'A', 0, 0, 0, 15, b'g', b'n', b'u', 0, 1, 0, 0, 0, 7, 4, 5],
        ),
    ] {
        let (section_id, section) = object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(name))
            .unwrap();
        assert_eq!(section.data, expected, "{name}");
        assert!(
            object.elf().unwrap().section_types.iter().any(|fact| {
                fact.section == section_id && fact.section_type == section_type.raw()
            })
        );
    }
    let (pdr_id, pdr) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".pdr"))
        .unwrap();
    let expected_pdr = [0, 0x8000_0000, 0xffff_fffc, 0, 0, 0, 29, 31]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    assert_eq!(pdr.data, expected_pdr);
    let (relocation_id, relocation) = object.relocations().next().unwrap();
    assert_eq!(relocation.section, pdr_id);
    assert_eq!(relocation.kind, RelocKind::Absolute32);
    assert_eq!(
        object.relocation_explicit_addend(relocation_id),
        Some(false)
    );

    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(native.header.flags, 0x1007);
    for (name, section_type, align, entry_size) in [
        (b".reginfo".as_slice(), ElfSectionType::MipsReginfo, 4, 24),
        (
            b".MIPS.abiflags".as_slice(),
            ElfSectionType::MipsAbiflags,
            8,
            24,
        ),
        (
            b".gnu.attributes".as_slice(),
            ElfSectionType::GnuAttributes,
            1,
            0,
        ),
    ] {
        let header = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(name))
            .unwrap();
        assert_eq!(header.section_type, section_type, "{name:?}");
        assert_eq!(header.address_align, align, "{name:?}");
        assert_eq!(header.entry_size, entry_size, "{name:?}");
    }
    let relocation_header = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".rel.pdr"))
        .unwrap();
    assert_eq!(relocation_header.section_type, ElfSectionType::Rel);
    assert_eq!(relocation_header.entry_size, 8);
    assert_eq!(native.relocations.len(), 1);
    let relocation = native.relocations.first().unwrap();
    assert_eq!(relocation.relocation_type, ElfRelocationType::RMips32);
    assert_eq!(relocation.addend, None);

    let reparsed = stratum_elf::read(&bytes).unwrap();
    let raised = bridge.raise_from_oir(&reparsed).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    assert_eq!(stratum_elf::write(&lowered).unwrap(), bytes);
}

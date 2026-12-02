//! Integration tests (`arm_target_directives`) for `stratum_gas`.

use stratum_asm::{
    AsmBridge, AsmItem, AsmTarget, ElfSectionType as AsmElfSectionType, ObjectLowering,
};
use stratum_asm_targets::backend_for_family;
use stratum_elf::{ElfFile, ElfSectionType, ElfSymbolType};
use stratum_gas::{Options, assemble};
use stratum_oir::{
    BinaryFormat, ObjectKind, ObjectModule, RelocKind, Relocation, Section, SectionFlags,
    SectionKind, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind, TargetSpec,
};

const ARM_ATTRIBUTES: &[u8] = &[
    0x41, 0x20, 0x00, 0x00, 0x00, b'a', b'e', b'a', b'b', b'i', 0x00, 0x01, 0x16, 0x00, 0x00, 0x00,
    0x05, b'7', b'-', b'A', 0x00, 0x06, 0x0a, 0x07, 0x41, 0x08, 0x01, 0x09, 0x02, 0x0a, 0x04, 0x1c,
    0x01,
];

const DEFAULT_ARM_ATTRIBUTES: &[u8] = &[
    0x41, 0x13, 0x00, 0x00, 0x00, b'a', b'e', b'a', b'b', b'i', 0x00, 0x01, 0x09, 0x00, 0x00, 0x00,
    0x08, 0x01, 0x09, 0x01,
];

const CLANG_ARMV7_ATTRIBUTES: &[u8] = &[
    0x41, 0x42, 0x00, 0x00, 0x00, b'a', b'e', b'a', b'b', b'i', 0x00, 0x01, 0x38, 0x00, 0x00, 0x00,
    0x43, b'2', b'.', b'0', b'9', 0x00, 0x05, b'C', b'o', b'r', b't', b'e', b'x', b'-', b'A', b'8',
    0x00, 0x06, 0x0a, 0x07, 0x41, 0x08, 0x01, 0x09, 0x02, 0x0a, 0x03, 0x0c, 0x01, 0x11, 0x01, 0x12,
    0x04, 0x14, 0x01, 0x17, 0x03, 0x18, 0x01, 0x19, 0x01, 0x1a, 0x02, 0x1e, 0x01, 0x22, 0x01, 0x26,
    0x01, 0x44, 0x01,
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
fn arm_target_selection_emits_abi_metadata_for_empty_and_data_only_sources() {
    for source in ["", ".data\n.long 1\n"] {
        let result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::arm()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{source:?}: {:?}", result.diagnostics);
        assert_eq!(result.module.elf_header_flags(), 0x0500_0000, "{source:?}");
        let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
        let object = bridge
            .lower_to_oir(&result.module, BinaryFormat::Elf)
            .unwrap();
        let attributes = object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".ARM.attributes"))
            .unwrap()
            .1;
        assert_eq!(attributes.data, DEFAULT_ARM_ATTRIBUTES, "{source:?}");
        let bytes = stratum_elf::write(&object).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(native.header.flags, 0x0500_0000, "{source:?}");
        let attributes = native
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".ARM.attributes"))
            .unwrap();
        assert_eq!(attributes.section_type, ElfSectionType::ArmAttributes);
        for name in [b".text".as_slice(), b".data", b".bss"] {
            assert!(
                native
                    .section_headers
                    .iter()
                    .any(|header| { header.name.as_deref() == Some(name) })
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the integration test keeps all ARM ELF round-trip invariants together"
)]
fn arm_compiler_directives_preserve_thumb_eabi_facts_through_elf() {
    let source = concat!(
        ".syntax unified\n",
        ".arch armv7-a\n",
        ".fpu vfpv3-d16\n",
        ".eabi_attribute 28,1\n",
        ".thumb\n",
        ".thumb_func\n",
        "foo: bx lr\n",
    );
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::arm()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(instruction_bytes(&result.module), [0x70, 0x47]);
    assert_eq!(result.module.elf_header_flags(), 0x0500_0000);
    assert_eq!(
        result
            .module
            .sections()
            .map(|(_, section)| result.module.resolve(section.name).unwrap())
            .collect::<Vec<_>>(),
        [".text", ".data", ".bss", ".ARM.attributes"]
    );
    let (_, text) = result
        .module
        .sections()
        .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".text"))
        .unwrap();
    assert_eq!(text.align, 2);

    let (_, attributes) = result
        .module
        .sections()
        .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".ARM.attributes"))
        .unwrap();
    assert_eq!(
        attributes.elf.section_type,
        Some(AsmElfSectionType::ProcessorAttributes)
    );
    let symbols = result
        .module
        .symbols()
        .map(|(_, symbol)| (result.module.resolve(symbol.name).unwrap(), symbol))
        .collect::<Vec<_>>();
    let foo = symbols.iter().find(|(name, _)| *name == "foo").unwrap().1;
    assert_eq!(foo.kind, SymbolKind::Function);
    assert_eq!(foo.offset, 1);
    let mapping = symbols.iter().find(|(name, _)| *name == "$t").unwrap().1;
    assert_eq!(mapping.offset, 0);

    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    assert_eq!(object.elf().unwrap().header_flags, 0x0500_0000);
    let (attribute_id, attribute_section) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".ARM.attributes"))
        .unwrap();
    assert_eq!(attribute_section.data, ARM_ATTRIBUTES);
    assert!(object.elf().unwrap().section_types.iter().any(|fact| {
        fact.section == attribute_id && fact.section_type == ElfSectionType::ArmAttributes.raw()
    }));
    let object_foo = object
        .symbols()
        .find(|(_, symbol)| object.resolve(symbol.name).ok() == Some("foo"))
        .unwrap()
        .1;
    assert_eq!(object_foo.value, 1);
    assert_eq!(object_foo.kind, SymbolKind::Function);

    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(native.header.flags, 0x0500_0000);
    let attribute_header = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".ARM.attributes"))
        .unwrap();
    assert_eq!(attribute_header.section_type, ElfSectionType::ArmAttributes);
    let text_header = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".text"))
        .unwrap();
    assert_eq!(text_header.address_align, 2);
    let native_foo = native
        .symbols
        .iter()
        .find(|symbol| symbol.name.as_deref() == Some(b"foo"))
        .unwrap();
    assert_eq!(native_foo.value, 1);
    assert_eq!(native_foo.symbol_type, ElfSymbolType::Function);
    let native_mapping = native
        .symbols
        .iter()
        .find(|symbol| symbol.name.as_deref() == Some(b"$t"))
        .unwrap();
    assert_eq!(native_mapping.value, 0);

    let reparsed = stratum_elf::read(&bytes).unwrap();
    let raised = bridge.raise_from_oir(&reparsed).unwrap();
    let raised_foo = raised
        .symbols()
        .find(|(_, symbol)| raised.resolve(symbol.name).ok() == Some("foo"))
        .unwrap()
        .1;
    assert_eq!(raised_foo.offset, 1);
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    assert_eq!(stratum_elf::write(&lowered).unwrap(), bytes);
}

#[test]
fn arm_modes_are_source_ordered_and_unsupported_thumb_forms_are_diagnostics() {
    let source = ".syntax unified\n.arm\nnop\n.thumb\nbx lr\n.arm\nbx lr\n";
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::arm()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(
        instruction_bytes(&result.module),
        [0x00, 0x00, 0xa0, 0xe1, 0x70, 0x47, 0x1e, 0xff, 0x2f, 0xe1]
    );

    let unsupported = assemble(
        ".syntax unified\n.thumb\nnot_a_thumb_mnemonic r0,r1\n",
        AsmTarget::from_spec(TargetSpec::arm()),
        &Options::new(),
    );
    assert!(unsupported.has_errors());
    assert!(unsupported.diagnostics.iter().any(|diagnostic| {
        diagnostic
            .message()
            .contains("unknown or unsupported mnemonic")
    }));
}

#[test]
fn armv7_alignment_materializes_source_order_nops_and_precise_mapping_boundaries() {
    let result = assemble(
        ".syntax unified\n.arch armv7-a\n.arm\n.text\nnop\n.byte 1\n.balign 8\nnop\n",
        AsmTarget::from_spec(TargetSpec::arm()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    let text = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".text"))
        .unwrap()
        .1;
    assert_eq!(
        text.data,
        [
            0x00, 0xf0, 0x20, 0xe3, 0x01, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x20, 0xe3,
        ]
    );
    let mappings = object
        .symbols()
        .filter_map(|(_, symbol)| {
            object
                .resolve(symbol.name)
                .ok()
                .filter(|name| name.starts_with('$'))
                .map(|name| (String::from(name), symbol.value))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        mappings,
        [
            (String::from("$a"), 0),
            (String::from("$d"), 4),
            (String::from("$d.1"), 5),
            (String::from("$a.1"), 8),
        ]
    );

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
                .map(|name| (name.to_vec(), symbol.value))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        native_mappings,
        [
            (b"$a".to_vec(), 0),
            (b"$d".to_vec(), 4),
            (b"$d.1".to_vec(), 5),
            (b"$a.1".to_vec(), 8),
        ]
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the current-Clang fixture verifies its coupled attributes, EHABI table, and REL metadata"
)]
fn current_clang_armv7_directives_emit_exact_attributes_and_cantunwind_index() {
    let source = concat!(
        ".syntax unified\n",
        ".eabi_attribute 67,\"2.09\"\n",
        ".cpu cortex-a8\n",
        ".eabi_attribute 6,10\n",
        ".eabi_attribute 7,65\n",
        ".eabi_attribute 8,1\n",
        ".eabi_attribute 9,2\n",
        ".fpu neon\n",
        ".eabi_attribute 34,1\n",
        ".eabi_attribute 68,1\n",
        ".eabi_attribute 17,1\n",
        ".eabi_attribute 20,1\n",
        ".eabi_attribute 21,0\n",
        ".eabi_attribute 23,3\n",
        ".eabi_attribute 24,1\n",
        ".eabi_attribute 25,1\n",
        ".eabi_attribute 38,1\n",
        ".eabi_attribute 18,4\n",
        ".eabi_attribute 26,2\n",
        ".eabi_attribute 14,0\n",
        ".text\n",
        ".globl foo\n",
        ".type foo,%function\n",
        ".code 32\n",
        "foo:\n",
        ".fnstart\n",
        ".save {r11, lr}\n",
        ".setfp r11, sp\n",
        "nop\n",
        ".size foo, .-foo\n",
        ".cantunwind\n",
        ".fnend\n",
        ".eabi_attribute 30,1\n",
    );
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::arm()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(instruction_bytes(&result.module), [0x00, 0xf0, 0x20, 0xe3]);
    assert_eq!(
        result
            .module
            .sections()
            .map(|(_, section)| result.module.resolve(section.name).unwrap())
            .collect::<Vec<_>>(),
        [
            ".text",
            ".data",
            ".bss",
            ".ARM.extab",
            ".ARM.exidx",
            ".ARM.attributes",
        ]
    );
    let (exidx_id, exidx) = result
        .module
        .sections()
        .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".ARM.exidx"))
        .unwrap();
    assert_eq!(exidx.elf.section_type, Some(AsmElfSectionType::ArmExidx));
    assert_eq!(exidx.align, 4);
    assert_eq!(
        exidx
            .elf
            .link_order
            .and_then(|name| result.module.resolve(name).ok()),
        Some(".text")
    );
    let (_, fixup) = result
        .module
        .fixups()
        .find(|(_, fixup)| fixup.section == exidx_id)
        .unwrap();
    assert_eq!(fixup.kind, RelocKind::Other(42));

    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    let (text_id, _) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".text"))
        .unwrap();
    let (exidx_id, exidx) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".ARM.exidx"))
        .unwrap();
    assert_eq!(exidx.data, [0, 0, 0, 0, 1, 0, 0, 0]);
    let (_, attributes) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".ARM.attributes"))
        .unwrap();
    assert_eq!(attributes.data, CLANG_ARMV7_ATTRIBUTES);
    let facts = object.elf().unwrap();
    assert!(facts.section_types.iter().any(|fact| {
        fact.section == exidx_id && fact.section_type == ElfSectionType::ArmExidx.raw()
    }));
    assert!(facts.section_attributes.iter().any(|fact| {
        fact.section == exidx_id && fact.link_order == Some(text_id) && fact.info_link.is_none()
    }));
    let (relocation_id, relocation) = object
        .relocations()
        .find(|(_, relocation)| relocation.section == exidx_id)
        .unwrap();
    assert_eq!(relocation.kind, RelocKind::Other(42));
    assert_eq!(object.relocation_width(relocation_id), Some(4));
    assert_eq!(
        object.relocation_explicit_addend(relocation_id),
        Some(false)
    );

    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    let native_exidx = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".ARM.exidx"))
        .unwrap();
    let native_text = native
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".text"))
        .unwrap();
    assert_eq!(native_exidx.section_type, ElfSectionType::ArmExidx);
    assert_eq!(native_exidx.link, native_text.index);
    assert_eq!(native_exidx.info, 0);
    assert_eq!(native.relocations.len(), 1);
    let native_relocation = native.relocations.first().unwrap();
    assert_eq!(native_relocation.relocation_type.raw(), 42);
    assert!(native_relocation.addend.is_none());

    let reparsed = stratum_elf::read(&bytes).unwrap();
    let raised = bridge.raise_from_oir(&reparsed).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    assert_eq!(stratum_elf::write(&lowered).unwrap(), bytes);
}

#[test]
fn arm_compact_core_save_and_frame_pointer_unwind_is_not_discarded() {
    let result = assemble(
        concat!(
            ".syntax unified\n",
            ".arch armv7-a\n",
            ".text\n",
            ".code 32\n",
            "foo:\n",
            ".fnstart\n",
            ".save {r11, lr}\n",
            ".setfp r11, sp\n",
            "nop\n",
            ".fnend\n",
        ),
        AsmTarget::from_spec(TargetSpec::arm()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    let (_, exidx) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".ARM.exidx"))
        .unwrap();
    assert_eq!(exidx.data, [0, 0, 0, 0, 0x80, 0x84, 0x9b, 0x80]);
}

#[test]
fn arm_exidx_prel31_rel_addends_survive_multiple_functions() {
    let result = assemble(
        concat!(
            ".syntax unified\n",
            ".arch armv7-a\n",
            ".text\n",
            ".code 32\n",
            "first:\n",
            ".fnstart\n",
            "nop\n",
            ".cantunwind\n",
            ".fnend\n",
            "second:\n",
            ".fnstart\n",
            "nop\n",
            ".cantunwind\n",
            ".fnend\n",
        ),
        AsmTarget::from_spec(TargetSpec::arm()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    let (exidx_id, exidx) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".ARM.exidx"))
        .unwrap();
    assert_eq!(exidx.data, [0, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0]);
    let relocations = object
        .relocations()
        .filter(|(_, relocation)| relocation.section == exidx_id)
        .map(|(id, relocation)| {
            (
                relocation.offset,
                object.relocation_explicit_addend(id),
                object.relocation_width(id),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        relocations,
        [(0, Some(false), Some(4)), (8, Some(false), Some(4))]
    );
    let bytes = stratum_elf::write(&object).unwrap();
    let reparsed = stratum_elf::read(&bytes).unwrap();
    let raised = bridge.raise_from_oir(&reparsed).unwrap();
    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    assert_eq!(stratum_elf::write(&lowered).unwrap(), bytes);
}

#[test]
fn arm_vsave_emits_exact_personality_one_extab_and_exidx_reference() {
    let result = assemble(
        concat!(
            ".syntax unified\n",
            ".arch armv7-a\n",
            ".fpu neon\n",
            ".text\n",
            ".code 32\n",
            "nop\n",
            "foo:\n",
            ".fnstart\n",
            ".save {r11,lr}\n",
            ".vsave {d8,d9}\n",
            "nop\n",
            ".fnend\n",
        ),
        AsmTarget::from_spec(TargetSpec::arm()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    let (_, extab) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".ARM.extab"))
        .unwrap();
    assert_eq!(
        extab.data,
        [0x81, 0xc9, 0x01, 0x81, 0xb0, 0xb0, 0x80, 0x84, 0, 0, 0, 0]
    );
    let (exidx_id, exidx) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".ARM.exidx"))
        .unwrap();
    assert_eq!(exidx.data, [4, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        object
            .relocations()
            .filter(|(_, relocation)| relocation.section == exidx_id)
            .map(|(id, relocation)| {
                (
                    relocation.offset,
                    relocation.kind,
                    object.relocation_explicit_addend(id),
                )
            })
            .collect::<Vec<_>>(),
        [
            (0, RelocKind::Other(42), Some(false)),
            (0, RelocKind::Other(0), Some(false)),
            (4, RelocKind::Other(42), Some(false)),
        ]
    );
    let personality = object
        .symbols()
        .find(|(_, symbol)| object.resolve(symbol.name).ok() == Some("__aeabi_unwind_cpp_pr1"))
        .map(|(_, symbol)| symbol)
        .unwrap();
    assert_eq!(personality.binding, SymbolBinding::Global);
    assert_eq!(personality.kind, SymbolKind::None);
    assert!(personality.flags.undefined);

    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    let mut relocations = native
        .relocations
        .iter()
        .map(|relocation| {
            (
                relocation.offset,
                relocation.relocation_type.raw(),
                relocation.addend,
            )
        })
        .collect::<Vec<_>>();
    relocations.sort_unstable();
    assert_eq!(relocations, [(0, 0, None), (0, 42, None), (4, 42, None)]);

    let reparsed = stratum_elf::read(&bytes).unwrap();
    let raised = bridge.raise_from_oir(&reparsed).unwrap();
    let (marker, marker_fixup) = raised
        .fixups()
        .find(|(_, fixup)| fixup.kind == RelocKind::Other(0))
        .unwrap();
    assert_eq!(marker_fixup.addend, 0);
    assert_eq!(raised.fixup_explicit_addend(marker), Some(false));
    let relowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    let (_, relowered_exidx) = relowered
        .sections()
        .find(|(_, section)| relowered.resolve(section.name).ok() == Some(".ARM.exidx"))
        .unwrap();
    assert_eq!(relowered_exidx.data, exidx.data);
}

#[test]
fn malformed_or_out_of_order_arm_ehabi_directives_are_diagnosed() {
    for source in [
        ".save {r11,lr}\n",
        ".fnstart\n.fnstart\n",
        ".fnstart\n.setfp r11,r0\n.fnend\n",
        ".fnstart\n.save {lr,r11}\n.fnend\n",
        ".fnstart\n.cantunwind\n.save {r11,lr}\n.fnend\n",
        ".fnstart\n.vsave {d9,d8}\n.fnend\n",
        ".fnstart\n.vsave {d16}\n.fnend\n",
        ".fnstart\n",
        ".eabi_attribute 67,2\n",
        ".eabi_attribute 33,\"mandatory\"\n",
        ".fpu crypto\n",
    ] {
        let result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::arm()),
            &Options::new(),
        );
        assert!(result.has_errors(), "accepted malformed source: {source}");
    }
}

#[test]
fn aarch64_architecture_extension_state_is_validated_at_each_instruction() {
    let accepted = assemble(
        ".arch armv8-a\n.arch_extension crc\n.text\nnop\n",
        AsmTarget::from_spec(TargetSpec::aarch64()),
        &Options::new(),
    );
    assert!(!accepted.has_errors(), "{:?}", accepted.diagnostics);
    assert_eq!(
        instruction_bytes(&accepted.module),
        [0x1f, 0x20, 0x03, 0xd5]
    );

    for source in [
        ".arch armv9-a\nnop\n",
        ".arch_extension sve\nnop\n",
        ".arch armv8-a\n.arch_extension crc\ncrc32b w0,w1,w2\n",
    ] {
        let rejected = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::aarch64()),
            &Options::new(),
        );
        assert!(
            rejected.has_errors(),
            "{source}: {:?}",
            rejected.diagnostics
        );
    }
}

#[test]
fn arm_multiple_cfi_fdes_materialize_implicit_rel_addends() {
    let result = assemble(
        concat!(
            ".text\n",
            ".type first,%function\n",
            "first:\n",
            ".cfi_startproc\n",
            "nop\n",
            ".cfi_endproc\n",
            ".type second,%function\n",
            "second:\n",
            ".cfi_startproc\n",
            "nop\n",
            ".cfi_endproc\n",
        ),
        AsmTarget::from_spec(TargetSpec::arm()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .unwrap();
    let (eh_frame, section) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".eh_frame"))
        .unwrap();
    let relocations = object
        .relocations()
        .filter(|(_, relocation)| relocation.section == eh_frame)
        .map(|(id, relocation)| {
            let start = usize::try_from(relocation.offset).unwrap();
            let end = start.checked_add(4).unwrap();
            let field: [u8; 4] = section.data.get(start..end).unwrap().try_into().unwrap();
            (
                u32::from_le_bytes(field),
                object.relocation_explicit_addend(id),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(relocations, [(0, Some(false)), (4, Some(false))]);

    let bytes = stratum_elf::write(&object).unwrap();
    let native = ElfFile::parse(&bytes).unwrap();
    assert_eq!(
        native
            .section_headers
            .iter()
            .filter(|header| header.section_type == ElfSectionType::Rel)
            .count(),
        1
    );
    assert!(
        native
            .relocations
            .iter()
            .all(|relocation| relocation.addend.is_none())
    );
}

#[test]
fn arm_native_rel_branch_survives_elf_raise_and_lower() {
    let mut original = ObjectModule::new(BinaryFormat::Elf, TargetSpec::arm());
    original.set_kind(ObjectKind::Relocatable);
    let text_name = original.intern(".text").unwrap();
    let text = original
        .add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0,
            align: 4,
            flags: SectionFlags::code(),
            data: vec![0xfe, 0xff, 0xff, 0xeb],
            size: 4,
        })
        .unwrap();
    let ext_name = original.intern("ext").unwrap();
    let ext = original
        .add_symbol(SymbolEntry {
            name: ext_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::undefined(),
        })
        .unwrap();
    let relocation = original
        .add_format_relocation(
            Relocation {
                section: text,
                offset: 0,
                symbol: ext,
                kind: RelocKind::Other(28),
                addend: 0,
            },
            4,
            true,
        )
        .unwrap();
    original
        .set_relocation_explicit_addend(relocation, false)
        .unwrap();

    let bytes = stratum_elf::write(&original).unwrap();
    let reparsed = stratum_elf::read(&bytes).unwrap();
    let bridge = ObjectLowering::new(backend_for_family(stratum_asm::IsaFamily::Arm));
    let raised = bridge.raise_from_oir(&reparsed).unwrap();
    let (fixup, record) = raised.fixups().next().unwrap();
    assert_eq!(record.addend, 0);
    assert_eq!(raised.fixup_explicit_addend(fixup), Some(false));

    let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
    assert_eq!(lowered.section(text).data, [0xfe, 0xff, 0xff, 0xeb]);
    let (relocation, record) = lowered.relocations().next().unwrap();
    assert_eq!(record.kind, RelocKind::Other(28));
    assert_eq!(record.addend, 0);
    assert_eq!(lowered.relocation_explicit_addend(relocation), Some(false));
    let rewritten = stratum_elf::write(&lowered).unwrap();
    let native = ElfFile::parse(&rewritten).unwrap();
    assert!(
        native
            .section_headers
            .iter()
            .any(|header| header.section_type == ElfSectionType::Rel)
    );
    assert!(
        native
            .relocations
            .iter()
            .all(|relocation| relocation.addend.is_none())
    );
}

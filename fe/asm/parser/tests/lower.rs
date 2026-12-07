//! Integration tests (`lower`) for `stratum_asm_parser`.

use stratum_asm::{AsmBridge, ObjectLowering};
use stratum_asm_parser::{parse, print};
use stratum_asm_targets::backend_for_family;
use stratum_oir::{BinaryFormat, TargetSpec};

#[test]
fn parsed_x86_source_lowers_to_oir_bytes() {
    let module = parse(
        ".text\n_start:\nnop\nret\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(text.data, [0x90, 0xc3]);
}

#[test]
fn dot_prefixed_instruction_after_metadata_is_not_parsed_as_a_directive() {
    let module = parse(
        ".text\n.insn opcode=7 encoding=canonical:3412\n.hword imm(0x1234)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::arm()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(text.data, [0x34, 0x12]);

    let printed = print(&module).unwrap();
    assert!(printed.contains("\n__stratum_name_2e68776f7264 imm(__stratum_integer(4660))\n"));
    let reparsed = parse(&printed, module.target().clone()).unwrap();
    assert_eq!(print(&reparsed).unwrap(), printed);
}

#[test]
fn parsed_arm_source_lowers_to_oir_bytes() {
    let module = parse(
        ".text\nadd %r0, %r1, imm(42)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::arm()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(text.data, [0x2a, 0x00, 0x81, 0xe2]);
}

#[test]
fn parsed_aarch64_source_lowers_to_oir_bytes() {
    let module = parse(
        ".text\nnop\nmovz %x0, imm(1)\nsvc imm(0)\nret\ninsn imm(0xd503201f)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::aarch64()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x1f, 0x20, 0x03, 0xd5, 0x20, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03,
            0x5f, 0xd6, 0x1f, 0x20, 0x03, 0xd5,
        ]
    );
}

#[test]
fn parsed_aarch64_big_endian_raw_instruction_lowers_to_oir_bytes() {
    let module = parse(
        ".text\ninsn imm(0xd503201f)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::aarch64_be()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(text.data, [0xd5, 0x03, 0x20, 0x1f]);
}

#[test]
fn parsed_alpha_source_lowers_to_oir_bytes() {
    let module = parse(
        ".text\nnop\naddl %r1, imm(7), %r3\nret\ninsn imm(0x47ff041f)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::alpha()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x1f, 0x04, 0xff, 0x47, 0x03, 0xf0, 0x20, 0x40, 0x01, 0x80, 0xfa, 0x6b, 0x1f, 0x04,
            0xff, 0x47,
        ]
    );
}

#[test]
fn parsed_mips_source_lowers_to_oir_bytes() {
    let module = parse(
        ".text\naddu %t0, %t1, %t2\naddiu %t0, %t1, imm(-4)\ninsn imm(0x012a4021)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::mipsel()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x21, 0x40, 0x2a, 0x01, 0xfc, 0xff, 0x28, 0x25, 0x21, 0x40, 0x2a, 0x01,
        ]
    );
}

#[test]
fn parsed_mips64_big_endian_source_lowers_and_raises() {
    let module = parse(
        ".text\naddu %t0, %t1, %t2\naddiu %t0, %t1, imm(-4)\ninsn imm(0x012a4021)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::mips64()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x01, 0x2a, 0x40, 0x21, 0x25, 0x28, 0xff, 0xfc, 0x01, 0x2a, 0x40, 0x21,
        ]
    );

    let raised = bridge.raise_from_oir(&object).unwrap();
    let instructions = raised
        .items()
        .filter(|(_, item)| matches!(item, stratum_asm::AsmItem::Instruction(_)))
        .count();
    assert_eq!(instructions, 3);
}

#[test]
fn parsed_loongarch64_source_lowers_and_raises() {
    let module = parse(
        ".text\nnop\nadd.d %a0, %a1, %a2\nld.d %a0, mem(base=%sp,disp=16)\nst.d %ra, mem(base=%sp,disp=8)\nret\ninsn imm(0xffffffff)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::loongarch64()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x00, 0x00, 0x40, 0x03, 0xa4, 0x98, 0x10, 0x00, 0x64, 0x40, 0xc0, 0x28, 0x61, 0x20,
            0xc0, 0x29, 0x20, 0x00, 0x00, 0x4c, 0xff, 0xff, 0xff, 0xff,
        ]
    );

    let raised = bridge.raise_from_oir(&object).unwrap();
    let instructions = raised
        .items()
        .filter(|(_, item)| matches!(item, stratum_asm::AsmItem::Instruction(_)))
        .count();
    assert_eq!(instructions, 6);
}

#[test]
fn parsed_sparc64_source_lowers_and_raises() {
    let module = parse(
        ".text\nnop\nadd %g1, %g2, %g3\nldx mem(base=%sp,disp=2047), %i0\nstx %i0, mem(base=%sp,disp=2047)\nretl\ninsn imm(0xffffffff)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::sparc64()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x01, 0x00, 0x00, 0x00, 0x86, 0x00, 0x40, 0x02, 0xf0, 0x5b, 0xa7, 0xff, 0xf0, 0x73,
            0xa7, 0xff, 0x81, 0xc3, 0xe0, 0x08, 0xff, 0xff, 0xff, 0xff,
        ]
    );

    let raised = bridge.raise_from_oir(&object).unwrap();
    let instructions = raised
        .items()
        .filter(|(_, item)| matches!(item, stratum_asm::AsmItem::Instruction(_)))
        .count();
    assert_eq!(instructions, 6);
}

#[test]
fn parsed_wasm32_source_lowers_and_raises() {
    let module = parse(
        ".text\nnop\ni32.const imm(42)\nlocal.get imm(0)\ni32.add\ni32.load imm(2), imm(16)\nmemory.copy imm(0), imm(0)\nend\ninsn imm(0xff)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::wasm32()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Wasm).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x01, 0x41, 0x2a, 0x20, 0x00, 0x6a, 0x28, 0x02, 0x10, 0xfc, 0x0a, 0x00, 0x00, 0x0b,
            0xff,
        ]
    );

    let raised = bridge.raise_from_oir(&object).unwrap();
    let instructions = raised
        .items()
        .filter(|(_, item)| matches!(item, stratum_asm::AsmItem::Instruction(_)))
        .count();
    assert_eq!(instructions, 8);
}

#[test]
fn parsed_avr_source_lowers_and_raises() {
    let mut module = parse(
        ".text\nnop\nclr %r16\nldi %r16, imm(42)\nadd %r18, %r19\nlds %r24, imm(0x1234)\nsts imm(0x1234), %r24\nmul %r16, %r17\nspm\nrjmp imm(2)\nret\ninsn imm(0xffff)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::avr()),
    )
    .unwrap();
    let avr5 = module.intern("avr5").unwrap();
    module.target_mut().mode = Some(avr5);
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x00, 0x00, 0x00, 0x27, 0x0a, 0xe2, 0x23, 0x0f, 0x80, 0x91, 0x34, 0x12, 0x80, 0x93,
            0x34, 0x12, 0x01, 0x9f, 0xe8, 0x95, 0x02, 0xc0, 0x08, 0x95, 0xff, 0xff,
        ]
    );

    let raised = bridge.raise_from_oir(&object).unwrap();
    let instructions = raised
        .items()
        .filter(|(_, item)| matches!(item, stratum_asm::AsmItem::Instruction(_)))
        .count();
    assert_eq!(instructions, 11);
}

#[test]
fn parsed_xtensa_source_lowers_and_raises() {
    let module = parse(
        ".text\nnop\nret.n\ninsn24 imm(0x123456)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::xtensa()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(text.data, [0xf0, 0x20, 0x00, 0x0d, 0xf0, 0x56, 0x34, 0x12]);

    let raised = bridge.raise_from_oir(&object).unwrap();
    let instructions = raised
        .items()
        .filter(|(_, item)| matches!(item, stratum_asm::AsmItem::Instruction(_)))
        .count();
    assert_eq!(instructions, 3);
}

#[test]
fn parsed_riscv32_source_lowers_to_oir_bytes() {
    let module = parse(
        ".text\naddi %x1, %x0, imm(5)\nsw %x3, mem(base=%x2,disp=8)\nbeq %x1, %x2, imm(16)\nmul %x5, %x6, %x7\namoadd.w %x8, %x9, mem(base=%x10)\ncsrrw %x11, imm(0x300), %x12\nfence\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::riscv32()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x93, 0x00, 0x50, 0x00, 0x23, 0x24, 0x31, 0x00, 0x63, 0x88, 0x20, 0x00, 0xb3, 0x02,
            0x73, 0x02, 0x2f, 0x24, 0x95, 0x00, 0xf3, 0x15, 0x06, 0x30, 0x0f, 0x00, 0xf0, 0x0f,
        ]
    );
}

#[test]
fn parsed_riscv64_source_lowers_and_raises_extension_bytes() {
    let module = parse(
        ".text\naddiw %x1, %x2, imm(-1)\nld %x3, mem(base=%x4,disp=16)\nsd %x5, mem(base=%x6,disp=24)\namoadd.d %x1, %x2, mem(base=%x3)\nfadd.d %f1, %f2, %f3, target(rm,opaque(rne))\nfcvt.l.d %x5, %f6, target(rm,opaque(rtz))\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::riscv64()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x9b, 0x00, 0xf1, 0xff, 0x83, 0x31, 0x02, 0x01, 0x23, 0x3c, 0x53, 0x00, 0xaf, 0xb0,
            0x21, 0x00, 0xd3, 0x00, 0x31, 0x02, 0xd3, 0x12, 0x23, 0xc2,
        ]
    );

    let raised = bridge.raise_from_oir(&object).unwrap();
    let instructions = raised
        .items()
        .filter(|(_, item)| matches!(item, stratum_asm::AsmItem::Instruction(_)))
        .count();
    assert_eq!(instructions, 6);
}

#[test]
fn parsed_riscv_privileged_and_raw_opcodes_lower_and_raise() {
    let module = parse(
        ".text\nsret\nmret\nwfi\ndret\nsfence.vma %x1, %x2\nhfence.vvma\nhfence.gvma %x1, %x2\nsinval.vma %x1, %x2\nsfence.w.inval\nsfence.inval.ir\nhinval.vvma %x1, %x2\nhinval.gvma %x1, %x2\ninsn imm(0x0000000b)\nc.insn imm(0x0001)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::riscv64()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x73, 0x00, 0x20, 0x10, 0x73, 0x00, 0x20, 0x30, 0x73, 0x00, 0x50, 0x10, 0x73, 0x00,
            0x20, 0x7b, 0x73, 0x80, 0x20, 0x12, 0x73, 0x00, 0x00, 0x22, 0x73, 0x80, 0x20, 0x62,
            0x73, 0x80, 0x20, 0x16, 0x73, 0x00, 0x00, 0x18, 0x73, 0x00, 0x10, 0x18, 0x73, 0x80,
            0x20, 0x26, 0x73, 0x80, 0x20, 0x66, 0x0b, 0x00, 0x00, 0x00, 0x01, 0x00,
        ]
    );

    let raised = bridge.raise_from_oir(&object).unwrap();
    let instructions = raised
        .items()
        .filter(|(_, item)| matches!(item, stratum_asm::AsmItem::Instruction(_)))
        .count();
    assert_eq!(instructions, 14);
}

#[test]
fn parsed_systemz_source_lowers_and_raises_instruction_bytes() {
    let module = parse(
        ".text\nnop\nlgr %r2, %r3\nlghi %r2, imm(42)\nlay %r15, mem(base=%r15,disp=-160)\nstg %r14, mem(base=%r15,disp=152)\nlg %r14, mem(base=%r15,disp=152)\nbr %r14\ninsn imm(0xc0f400000008)\n",
        stratum_asm::AsmTarget::from_spec(TargetSpec::s390x()),
    )
    .unwrap();
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
    let (_, text) = object.sections().next().unwrap();
    assert_eq!(
        text.data,
        [
            0x47, 0x00, 0x00, 0x00, 0xb9, 0x04, 0x00, 0x23, 0xa7, 0x29, 0x00, 0x2a, 0xe3, 0xf0,
            0xff, 0x60, 0xff, 0x71, 0xe3, 0xe0, 0xf0, 0x98, 0x00, 0x24, 0xe3, 0xe0, 0xf0, 0x98,
            0x00, 0x04, 0x07, 0xfe, 0xc0, 0xf4, 0x00, 0x00, 0x00, 0x08,
        ]
    );

    let raised = bridge.raise_from_oir(&object).unwrap();
    let instructions = raised
        .items()
        .filter(|(_, item)| matches!(item, stratum_asm::AsmItem::Instruction(_)))
        .count();
    assert_eq!(instructions, 8);
}

#[test]
fn raised_object_symbols_and_fixups_survive_canonical_text() {
    let mut object = stratum_oir::ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
    let text_name = object.intern(".text").unwrap();
    let text = object
        .add_section(stratum_oir::Section {
            name: text_name,
            kind: stratum_oir::SectionKind::Text,
            address: 0,
            align: 1,
            flags: stratum_oir::SectionFlags::code(),
            data: vec![0xe8, 0, 0, 0, 0],
            size: 5,
        })
        .unwrap();
    let start_name = object.intern("_start").unwrap();
    object
        .add_symbol(stratum_oir::SymbolEntry {
            name: start_name,
            value: 0,
            size: 5,
            section: Some(text),
            kind: stratum_oir::SymbolKind::Function,
            binding: stratum_oir::SymbolBinding::Global,
            flags: stratum_oir::SymbolFlags::exported(),
        })
        .unwrap();
    let ext_name = object.intern("ext").unwrap();
    let ext = object
        .add_symbol(stratum_oir::SymbolEntry {
            name: ext_name,
            value: 0,
            size: 0,
            section: None,
            kind: stratum_oir::SymbolKind::Function,
            binding: stratum_oir::SymbolBinding::Global,
            flags: stratum_oir::SymbolFlags::imported(),
        })
        .unwrap();
    object
        .add_relocation(stratum_oir::Relocation {
            section: text,
            offset: 1,
            symbol: ext,
            kind: stratum_oir::RelocKind::PltRelative,
            addend: -4,
        })
        .unwrap();

    let bridge = ObjectLowering::new(backend_for_family(stratum_asm::IsaFamily::X86));
    let raised = bridge.raise_from_oir(&object).unwrap();
    let source = print(&raised).unwrap();
    assert!(source.contains("name=5f7374617274 section=0"));
    assert!(source.contains("name=657874 section=none"));
    assert!(source.contains(".label symbol=0\n"));
    assert!(source.contains("symbol=1 kind=plt addend=-4\n"));

    let reparsed = parse(
        &source,
        stratum_asm::AsmTarget::from_spec(TargetSpec::x86_64()),
    )
    .unwrap();
    let (_, symbol) = reparsed
        .symbols()
        .find(|(_, symbol)| reparsed.resolve(symbol.name).ok() == Some("_start"))
        .unwrap();
    assert_eq!(symbol.binding, stratum_oir::SymbolBinding::Global);
    assert_eq!(symbol.kind, stratum_oir::SymbolKind::Function);
    assert_eq!(symbol.size, 5);
    assert_eq!(symbol.flags, stratum_oir::SymbolFlags::exported());
    let (_, ext_symbol) = reparsed
        .symbols()
        .find(|(_, symbol)| reparsed.resolve(symbol.name).ok() == Some("ext"))
        .unwrap();
    assert!(ext_symbol.section.is_none());
    assert_eq!(ext_symbol.flags, stratum_oir::SymbolFlags::imported());
    assert_eq!(reparsed.fixup_count(), 1);

    let lowered = bridge.lower_to_oir(&reparsed, BinaryFormat::Elf).unwrap();
    let (_, relocation) = lowered.relocations().next().unwrap();
    assert_eq!(relocation.offset, 1);
    assert_eq!(relocation.kind, stratum_oir::RelocKind::PltRelative);
    assert_eq!(relocation.addend, -4);
    assert_eq!(
        lowered
            .resolve(lowered.symbol(relocation.symbol).name)
            .unwrap(),
        "ext"
    );
}

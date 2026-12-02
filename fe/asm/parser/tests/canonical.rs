//! Integration tests (`canonical`) for `stratum_asm_parser`.

use core::error::Error as _;
use stratum_asm::{
    AsmItem, AsmModule, AsmSection, AsmSegment, AsmTarget, BinaryOp, Data, DataValue, Directive,
    Expr, FileLine, Fixup, Instruction, MemoryOperand, Operand, Register,
};
use stratum_asm_parser::{Error, parse, print};
use stratum_diagnostics::{FileId, Span};
use stratum_oir::{RelocKind, SectionFlags, SectionKind, TargetSpec, TlsTemplate};

fn span() -> Span {
    Span::point(FileId::from_raw(0), 0)
}

#[test]
fn error_display_source_and_conversion_work_through_public_api() {
    let asm_err = Error::from(stratum_asm::Error::UnknownSection);
    assert_eq!(asm_err.to_string(), "unknown assembly section");
    assert!(asm_err.source().is_some());

    let syntax_err = parse(".unknown\n", AsmTarget::from_spec(TargetSpec::x86_64())).unwrap_err();
    assert_eq!(
        syntax_err.to_string(),
        "assembly syntax error: unsupported directive"
    );
    assert!(syntax_err.source().is_none());
}

#[test]
fn module_metadata_segments_and_elf_links_round_trip() {
    let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
    let feature = module.intern("avx2").unwrap();
    module.target_mut().features.push(feature);
    module.set_entry(0x0040_1000);
    module.set_elf_header_flags(0x5);
    module.set_tls_template(TlsTemplate {
        address: 0x7000,
        file_size: 4,
        memory_size: 12,
        align: 8,
    });

    let text_name = module.intern(".text").unwrap();
    let text = module
        .add_section(AsmSection::new(
            text_name,
            SectionKind::Text,
            1,
            SectionFlags::code(),
        ))
        .unwrap();
    let linked_name = module.intern(".linked").unwrap();
    let mut linked_section =
        AsmSection::new(linked_name, SectionKind::Data, 1, SectionFlags::data());
    linked_section.elf.link_order = Some(text_name);
    let linked = module.add_section(linked_section).unwrap();
    module
        .set_elf_link_order_section(linked, Some(text))
        .unwrap();

    let seg_name = module.intern("load").unwrap();
    module.add_segment(AsmSegment {
        name: seg_name,
        address: 0x1000,
        vm_size: 0x2000,
        flags: SectionFlags::code(),
        sections: vec![text],
    });

    let printed = print(&module).unwrap();
    let reparsed = parse(&printed, AsmTarget::from_spec(TargetSpec::x86_64())).unwrap();
    assert_eq!(reparsed.dump(), module.dump());
}

#[test]
fn canonical_comments_sections_and_symbol_metadata_parse() {
    let parsed = parse(
        "# leading comment\n.section .custom\n.symbol entry binding=global kind=function size=4 flags=exported\nentry:\nentry:\nop reg(name=rax,class=gpr64,index=0), mem(base=%rax,index=%rcx,scale=4,disp=8)\n",
        AsmTarget::from_spec(TargetSpec::x86_64()),
    )
    .unwrap();
    assert_eq!(parsed.section_count(), 1);
    assert_eq!(parsed.symbol_count(), 1);
    assert_eq!(parsed.item_count(), 3);
}

#[test]
fn canonical_items_operands_and_fixups_round_trip() {
    let target = AsmTarget::from_spec(TargetSpec::x86_64());
    let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
    let text_name = module.intern(".text").unwrap();
    let text = module
        .add_section(AsmSection::new(
            text_name,
            SectionKind::Text,
            1,
            SectionFlags::code(),
        ))
        .unwrap();
    let op_name = module.intern("op").unwrap();
    let rax = module.intern("rax").unwrap();
    let rcx = module.intern("rcx").unwrap();
    let gpr64 = module.intern("gpr64").unwrap();
    let mut insn = Instruction::new(0, op_name);
    let mut mem = MemoryOperand::new();
    mem.base = Some(Register {
        name: rax,
        class: Some(gpr64),
        index: Some(0),
    });
    mem.index = Some(Register {
        name: rcx,
        class: None,
        index: None,
    });
    mem.scale = 4;
    mem.displacement = Some(Expr::Integer(8));
    insn.operands = vec![
        Operand::Register(Register {
            name: rax,
            class: Some(gpr64),
            index: Some(0),
        }),
        Operand::Memory(mem),
    ];
    module
        .add_item(text, AsmItem::Instruction(insn), span())
        .unwrap();
    module
        .add_item(
            text,
            AsmItem::Data(Data {
                values: vec![
                    DataValue::Bytes(vec![0xaa]),
                    DataValue::Integer {
                        value: Expr::binary(BinaryOp::Add, Expr::Integer(1), Expr::Integer(2)),
                        width: 4,
                    },
                    DataValue::ZeroFill(2),
                ],
            }),
            span(),
        )
        .unwrap();
    let dir_name = module.intern("globl").unwrap();
    module
        .add_item(
            text,
            AsmItem::Directive(Directive {
                name: dir_name,
                args: vec![Expr::Integer(1)],
            }),
            span(),
        )
        .unwrap();
    module
        .add_item(
            text,
            AsmItem::FileLine(FileLine {
                file: 1,
                line: 2,
                column: 3,
            }),
            span(),
        )
        .unwrap();
    let opaque_item = module
        .add_item(text, AsmItem::OpaqueBytes(vec![0x90]), span())
        .unwrap();
    let fixup = module
        .add_fixup(Fixup {
            section: text,
            item: opaque_item,
            offset: 0,
            width: 1,
            target: Expr::Integer(0),
            kind: RelocKind::Other(7),
            addend: 0,
        })
        .unwrap();
    module.set_fixup_pc_relative(fixup, true).unwrap();

    let printed = print(&module).unwrap();
    let reparsed = parse(&printed, target).unwrap();
    assert_eq!(reparsed.dump(), module.dump());
}

#[test]
fn public_parser_rejects_out_of_range_scalars_and_invalid_hex() {
    let target = AsmTarget::from_spec(TargetSpec::x86_64());
    for source in [
        ".text\nop reg(r0,index=70000)\n",
        ".text\nop reg(r0,gpr,70000)\n",
        ".text\n.byte 0xzz\n",
        ".text\n.byte bad\n",
        ".entry -1\n",
        ".text\n.item id=0\n.opaque bytes=00\n.fixup section=0 item=0 offset=0 width=1 target=30 symbol=none kind=abs32 addend=0x10000000000000000\n",
        ".elf_flags 0x100000000\n",
        ".text\nop lane(300)\n",
        ".symtab id=0 name=ff section=none offset=0 size=0 binding=local kind=none flags=none\n",
        ".text\n.opaque bytes=€a\n",
        ".text\n.opaque bytes=zz\n",
        ".section name=ff kind=data align=1 flags=rw- address=relocatable\n",
        ".text\nop imm(section_offset(0x100000000,0))\n",
        ".text\nop imm(section_offset(0,__stratum_integer(-1)))\n",
    ] {
        assert!(parse(source, target.clone()).is_err(), "{source}");
    }
}

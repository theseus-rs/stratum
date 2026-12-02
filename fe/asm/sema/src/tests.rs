//! Unit tests for assembly semantic validation.

use crate::alloc_prelude::vec;
use crate::analyze;
use stratum_asm::{
    Align, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSectionId, AsmSymbol, AsmSymbolId,
    AsmTarget, BinaryOp, Data, DataValue, Expr, IsaFamily, parse_dump,
};
use stratum_asm_parser::parse;
use stratum_diagnostics::{FileId, Span};
use stratum_oir::{SectionFlags, SectionKind, SymbolBinding, SymbolFlags, SymbolKind};

fn or_abort<T, E>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => std::process::abort(),
    }
}

fn some_or_abort<T>(option: Option<T>) -> T {
    match option {
        Some(value) => value,
        None => std::process::abort(),
    }
}

fn build(source: &str) -> AsmModule {
    or_abort(parse(source, AsmTarget::new(IsaFamily::X86)))
}

fn span() -> Span {
    Span::new(FileId::from_raw(0), 0, 1)
}

fn only_section(module: &AsmModule) -> AsmSectionId {
    some_or_abort(module.sections().next().map(|(id, _)| id))
}

fn symbol_id(module: &AsmModule, name: &str) -> AsmSymbolId {
    some_or_abort(
        module
            .symbols()
            .find_map(|(id, symbol)| match module.resolve(symbol.name) {
                Ok(resolved) if resolved == name => Some(id),
                Ok(_) | Err(_) => None,
            }),
    )
}

fn second_section(module: &AsmModule) -> AsmSectionId {
    some_or_abort(module.sections().map(|(id, _)| id).nth(1))
}

fn count_messages(result: &crate::SemaResult, needle: &str) -> usize {
    result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.message().contains(needle))
        .count()
}

#[test]
fn valid_module_is_clean() {
    let module = build(
        ".text\n\
         start:\n\
         op imm(start), mem(base=%rax,disp=start + 4)\n\
         .align 4\n\
         .data\n\
         .byte 1\n",
    );

    let result = analyze(&module);

    assert!(!result.has_errors());
    assert!(result.diagnostics.is_empty());
}

#[test]
fn matching_global_label_section_is_clean() {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::X86));
    let section_name = or_abort(module.intern(".text"));
    let section = or_abort(module.add_section(AsmSection::new(
        section_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));
    let symbol_name = or_abort(module.intern("global_label"));
    let symbol = or_abort(module.add_symbol(AsmSymbol {
        name: symbol_name,
        section: Some(section),
        offset: 0,
        size: 0,
        kind: SymbolKind::None,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::none(),
    }));
    or_abort(module.add_item(section, AsmItem::Label(symbol), span()));

    let sectionless_name = or_abort(module.intern("sectionless_global_label"));
    let sectionless = or_abort(module.add_symbol(AsmSymbol {
        name: sectionless_name,
        section: None,
        offset: 0,
        size: 0,
        kind: SymbolKind::None,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::none(),
    }));
    or_abort(module.add_item(section, AsmItem::Label(sectionless), span()));

    assert!(!analyze(&module).has_errors());
}

#[test]
fn duplicate_symbol_definition_is_reported() {
    let module = build(".text\nsame:\nsame:\n");

    let result = analyze(&module);

    assert_eq!(count_messages(&result, "duplicate symbol definition"), 1);
    assert!(result.has_errors());
}

#[test]
fn duplicate_local_mapping_symbols_in_distinct_sections_are_valid() {
    let module = or_abort(parse_dump(
        "asm family=arm object_arch=aarch64 endian=little ptr=64 mode=none features=[]\n\
         section[0] .text kind=text align=1 flags=r-x address=relocatable items=1\n\
         section[1] .data kind=data align=1 flags=rw- address=relocatable items=1\n\
         symbol[0] $d section=0 offset=0x0 size=0 kind=none binding=local flags=----\n\
         symbol[1] $d section=1 offset=0x0 size=0 kind=none binding=local flags=----\n\
         item[0] section=0 label symbol=0\n\
         item[1] section=1 label symbol=1\n",
    ));
    assert!(!analyze(&module).has_errors());

    let globals = or_abort(parse_dump(
        "asm family=arm object_arch=aarch64 endian=little ptr=64 mode=none features=[]\n\
         section[0] .text kind=text align=1 flags=r-x address=relocatable items=2\n\
         symbol[0] $d section=0 offset=0x0 size=0 kind=none binding=global flags=----\n\
         symbol[1] $d section=0 offset=0x0 size=0 kind=none binding=global flags=----\n\
         item[0] section=0 label symbol=0\n\
         item[1] section=0 label symbol=1\n",
    ));
    assert_eq!(
        count_messages(&analyze(&globals), "duplicate symbol definition"),
        1
    );

    let anonymous_sections = or_abort(parse_dump(
        "asm family=powerpc object_arch=powerpc64 endian=big ptr=64 mode=none features=[]\n\
         section[0] .text kind=text align=1 flags=r-x address=relocatable items=0\n\
         section[1] .data kind=data align=1 flags=rw- address=relocatable items=0\n\
         symbol[0]  section=0 offset=0x0 size=0 kind=section binding=local flags=----\n\
         symbol[1]  section=1 offset=0x0 size=0 kind=section binding=local flags=----\n",
    ));
    assert!(!analyze(&anonymous_sections).has_errors());

    let duplicate_object_locals = or_abort(parse_dump(
        "asm family=mips object_arch=mips endian=big ptr=32 mode=none features=[]\n\
         section[0] .debug_str kind=debug align=1 flags=--- address=relocatable items=2\n\
         symbol[0] .L0 section=0 offset=0x0 size=0 kind=none binding=local flags=----\n\
         symbol[1] .L0 section=0 offset=0x1 size=0 kind=none binding=local flags=----\n\
         item[0] section=0 label symbol=0\n\
         item[1] section=0 label symbol=1\n",
    ));
    assert!(!analyze(&duplicate_object_locals).has_errors());
}

#[test]
fn undefined_symbol_references_are_reported() {
    let module = build(".text\nop imm(missing), expr(got(other))\n");

    let result = analyze(&module);

    assert_eq!(count_messages(&result, "undefined symbol reference"), 2);
}

#[test]
fn constant_expression_errors_are_reported() {
    let mut module = build(".data\n.byte 1\n");
    let section = only_section(&module);
    let overflow = Expr::binary(BinaryOp::Add, Expr::Integer(i128::MAX), Expr::Integer(1));
    let divide_by_zero = Expr::binary(BinaryOp::Div, Expr::Integer(5), Expr::Integer(0));
    or_abort(module.add_item(
        section,
        AsmItem::Data(Data {
            values: vec![
                DataValue::Integer {
                    value: overflow,
                    width: 8,
                },
                DataValue::Integer {
                    value: divide_by_zero,
                    width: 8,
                },
            ],
        }),
        span(),
    ));

    let result = analyze(&module);

    assert_eq!(count_messages(&result, "integer overflow"), 1);
    assert_eq!(count_messages(&result, "division or remainder by zero"), 1);
}

#[test]
fn invalid_align_directive_is_reported() {
    let module = build(".text\n.align 3\n");

    let result = analyze(&module);

    assert_eq!(count_messages(&result, "alignment must"), 1);
}

#[test]
fn zero_alignment_is_reported() {
    let mut module = build(".text\n.byte 0\n");
    let section = only_section(&module);
    or_abort(module.add_item(
        section,
        AsmItem::Align(Align {
            bytes: 0,
            fill: None,
        }),
        span(),
    ));

    let result = analyze(&module);

    assert_eq!(count_messages(&result, "alignment must"), 1);
}

#[test]
fn symbol_unknown_section_is_reported() {
    let mut module = build(".text\ngood:\n");
    let good = symbol_id(&module, "good");
    let mut bad_symbol = module.symbol(good).clone();
    bad_symbol.name = or_abort(module.intern("bad"));
    bad_symbol.section = Some(AsmSectionId::from_raw(99));
    or_abort(module.add_symbol(bad_symbol));

    let result = analyze(&module);

    assert_eq!(count_messages(&result, "unknown section"), 1);
}

#[test]
fn label_section_mismatch_is_reported() {
    let mut module = build(".text\ngood:\n.data\n.byte 0\n");
    let good = symbol_id(&module, "good");
    let data = second_section(&module);
    or_abort(module.add_item(data, AsmItem::Label(good), span()));

    let result = analyze(&module);

    assert_eq!(count_messages(&result, "does not match"), 1);
}

#[test]
fn malformed_dump_states_are_reported() {
    let mut module = or_abort(parse_dump(
        "asm family=x86 object_arch=none mode=none features=[]\n\
         section[0] .text kind=text align=3 flags=r-x address=relocatable items=3\n\
         section[1] .data kind=data align=1 flags=rw- address=relocatable items=0\n\
         symbol[0] bad_section section=0 offset=0x0 size=0 kind=none binding=local flags=----\n\
         symbol[1] duplicate section=none offset=0x0 size=0 kind=none binding=global flags=----\n\
         symbol[2] duplicate section=none offset=0x1 size=0 kind=none binding=global flags=----\n\
         symbol[3] imported section=none offset=0x0 size=0 kind=none binding=global flags=-i--\n\
         item[0] section=0 opaque 00\n\
         item[1] section=0 label symbol=0\n\
         item[2] section=0 opaque 00\n\
         fixup[0] section=0 item=2 offset=0x0 width=4 target=missing kind=rel32 addend=0\n",
    ));
    let bad_section = symbol_id(&module, "bad_section");
    module.symbol_mut(bad_section).section = Some(AsmSectionId::from_raw(99));
    let unknown_label_item = some_or_abort(module.items().next().map(|(id, _)| id));
    *some_or_abort(module.get_item_mut(unknown_label_item)) =
        AsmItem::Label(AsmSymbolId::from_raw(99));
    let data = second_section(&module);
    let fixup = some_or_abort(module.fixups().next().map(|(id, _)| id));
    some_or_abort(module.get_fixup_mut(fixup)).section = data;

    let result = analyze(&module);

    assert_eq!(count_messages(&result, "section alignment"), 1);
    assert_eq!(
        count_messages(&result, "label refers to an unknown symbol"),
        1
    );
    assert_eq!(count_messages(&result, "symbol definition refers"), 1);
    assert_eq!(count_messages(&result, "duplicate symbol definition"), 1);
    assert_eq!(
        count_messages(&result, "fixup item is not in its section"),
        1
    );
    assert_eq!(count_messages(&result, "undefined symbol reference"), 1);
}

#[test]
fn public_mutable_section_and_symbol_edges_are_reported() {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::X86));
    let mut section = AsmSection::new(
        stratum_arena::Symbol::default(),
        SectionKind::Text,
        1,
        SectionFlags::code(),
    );
    section.items.push(AsmItemId::from_raw(99));
    or_abort(module.add_section(section));
    or_abort(module.add_symbol(AsmSymbol {
        name: stratum_arena::Symbol::default(),
        section: Some(AsmSectionId::from_raw(99)),
        offset: 0,
        size: 0,
        kind: SymbolKind::None,
        binding: SymbolBinding::Local,
        flags: SymbolFlags::none(),
    }));

    let result = analyze(&module);

    assert_eq!(
        count_messages(&result, "section contains an unknown item"),
        1
    );
    assert_eq!(count_messages(&result, "symbol `<invalid>` refers"), 1);
}

#[test]
fn analyzer_walks_structured_operands_directives_and_constant_edges() {
    let module = or_abort(parse_dump(
        "asm family=x86 object_arch=none mode=none features=[]\n\
         section[0] .text kind=text align=1 flags=r-x address=relocatable items=5\n\
         symbol[0] known section=0 offset=0x0 size=0 kind=none binding=local flags=----\n\
         item[0] section=0 label symbol=0\n\
         item[1] section=0 insn opcode=0 mnemonic=op features=feat encoding=noncanonical:90 operands=[imm(known), mem(base=none,index=none,scale=1,disp=known), target(bundle:[imm(nested)]), lane(1), pred(p0), mask(m0), cc(eq), opaque(raw)]\n\
         item[2] section=0 data [bytes(00), int8(page(known)), int8(section(0:0x4)), zero(2)]\n\
         item[3] section=0 directive set [known, (!0), (1 + 2)]\n\
         item[4] section=0 opaque ff\n",
    ));

    let result = analyze(&module);

    assert_eq!(count_messages(&result, "undefined symbol reference"), 1);
    assert!(result.has_errors());
}

#[test]
fn empty_module_uses_point_fallback_span() {
    let module = AsmModule::new(AsmTarget::new(IsaFamily::X86));

    let result = analyze(&module);

    assert!(!result.has_errors());
}

#[test]
fn undefined_non_label_symbols_are_not_duplicate_definitions() {
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::X86));
    let name = or_abort(module.intern("extern_sym"));
    for _ in 0..2 {
        or_abort(module.add_symbol(AsmSymbol {
            name,
            section: None,
            offset: 0,
            size: 0,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags {
                undefined: true,
                ..SymbolFlags::none()
            },
        }));
    }

    let result = analyze(&module);

    assert!(!result.has_errors());
}

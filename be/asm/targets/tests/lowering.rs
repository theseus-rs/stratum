//! Integration tests (`lowering`) for `stratum_asm_targets`.

use stratum_asm::{
    AsmBridge, AsmItem, AsmModule, AsmSection, AsmSymbol, Expr, Instruction, MemoryOperand,
    ObjectLowering, Operand, Register,
};
use stratum_asm_parser::{parse, print};
use stratum_asm_targets::backend_for_family;
use stratum_diagnostics::{SourceMap, Span};
use stratum_elf::{read, write};
use stratum_oir::{
    BinaryFormat, Endianness, ObjectKind, ObjectModule, RelocKind, Relocation, Section,
    SectionFlags, SectionKind, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind, TargetSpec,
};

#[expect(
    clippy::print_stderr,
    reason = "integration test failure diagnostic before abort"
)]
fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        eprintln!("unexpected error: {error:?}");
        std::process::abort();
    })
}

fn some<T>(option: Option<T>) -> T {
    option.unwrap_or_else(|| std::process::abort())
}

fn span() -> Span {
    let mut map = SourceMap::new();
    let file = must(map.add_root("t.s", "nop"));
    Span::new(file, 0, 3)
}

fn text_bytes(module: &ObjectModule) -> Vec<u8> {
    let (_, section) = some(
        module
            .sections()
            .find(|(_, section)| section.kind == SectionKind::Text),
    );
    section.data.clone()
}

fn encoded_instruction_bytes(module: &AsmModule) -> Vec<Vec<u8>> {
    module
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => {
                let encoding = some(instruction.encoding.as_ref());
                Some(encoding.bytes.clone())
            }
            _ => None,
        })
        .collect()
}

fn encoded_words(target: TargetSpec, words: &[u32]) -> Vec<u8> {
    words
        .iter()
        .flat_map(|word| match target.endian {
            Endianness::Little => word.to_le_bytes(),
            Endianness::Big => word.to_be_bytes(),
        })
        .collect()
}

fn implicit_instruction_rel_object(
    target: TargetSpec,
    words: &[u32],
    kinds: &[u32],
) -> ObjectModule {
    let mut object = ObjectModule::new(BinaryFormat::Elf, target);
    object.set_kind(ObjectKind::Relocatable);
    let name = must(object.intern(".text"));
    let data = encoded_words(target, words);
    let size = must(u64::try_from(data.len()));
    let text = must(object.add_section(Section {
        name,
        kind: SectionKind::Text,
        address: 0,
        align: 4,
        flags: SectionFlags::code(),
        data,
        size,
    }));
    let ext_name = must(object.intern("ext"));
    let ext = must(object.add_symbol(SymbolEntry {
        name: ext_name,
        value: 0,
        size: 0,
        section: None,
        kind: SymbolKind::Function,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::undefined(),
    }));
    for (index, kind) in kinds.iter().enumerate() {
        let offset = must(u64::try_from(index))
            .checked_mul(4)
            .unwrap_or_else(|| {
                std::process::abort();
            });
        let relocation = must(object.add_relocation_with_width(
            Relocation {
                section: text,
                offset,
                symbol: ext,
                kind: RelocKind::Other(*kind),
                addend: 0,
            },
            4,
        ));
        must(object.set_relocation_explicit_addend(relocation, false));
    }
    object
}

fn assert_elf_codec_round_trip(module: &AsmModule, expected_text: &[u8]) {
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(module, BinaryFormat::Elf));
    assert_eq!(text_bytes(&object), expected_text);

    let bytes = must(write(&object));
    let object2 = must(read(&bytes));
    assert_eq!(text_bytes(&object2), text_bytes(&object));
    assert_eq!(text_bytes(&object2), expected_text);
    assert_eq!(object2.target(), some(module.target().spec));

    let raised = must(bridge.raise_from_oir(&object2));
    let raised_bytes = encoded_instruction_bytes(&raised);
    let flattened = raised_bytes
        .into_iter()
        .flat_map(IntoIterator::into_iter)
        .collect::<Vec<_>>();
    assert_eq!(flattened, expected_text);
}

#[test]
fn x86_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));
    let start_name = must(module.intern("_start"));
    let start = must(module.add_symbol(AsmSymbol {
        name: start_name,
        section: Some(text),
        offset: 0,
        size: 1,
        kind: SymbolKind::Function,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::none(),
    }));
    must(module.add_item(text, AsmItem::Label(start), span()));
    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(1, nop)), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x90]);
    assert_eq!(object.symbol_count(), 1);

    let raised = must(bridge.raise_from_oir(&object));
    let instructions = raised
        .items()
        .filter(|(_, item)| matches!(item, AsmItem::Instruction(_)))
        .count();
    assert_eq!(instructions, 1);
}

#[test]
fn x86_backend_round_trips_through_elf_codec_with_byte_equality() {
    let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));
    let start_name = must(module.intern("_start"));
    let start = must(module.add_symbol(AsmSymbol {
        name: start_name,
        section: Some(text),
        offset: 0,
        size: 1,
        kind: SymbolKind::Function,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::none(),
    }));
    must(module.add_item(text, AsmItem::Label(start), span()));
    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(1, nop)), span()));

    assert_elf_codec_round_trip(&module, &[0x90]);
}

#[test]
fn arm_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::arm());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));
    let add = must(module.intern("add"));
    let gpr = must(module.intern("gpr"));
    let r0 = must(module.intern("r0"));
    let r1 = must(module.intern("r1"));
    let mut instruction = Instruction::new(0, add);
    instruction.operands.push(Operand::Register(Register {
        name: r0,
        class: Some(gpr),
        index: Some(0),
    }));
    instruction.operands.push(Operand::Register(Register {
        name: r1,
        class: Some(gpr),
        index: Some(1),
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(42)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x2a, 0x00, 0x81, 0xe2]);

    let raised = must(bridge.raise_from_oir(&object));
    let (_, item) = some(
        raised
            .items()
            .find(|(_, item)| matches!(item, AsmItem::Instruction(_))),
    );
    let AsmItem::Instruction(instruction) = item else {
        std::process::abort();
    };
    assert_eq!(must(raised.resolve(instruction.mnemonic)), "add");
    assert_eq!(instruction.operands.len(), 3);
}

#[test]
fn aarch64_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::aarch64());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    let movz = must(module.intern("movz"));
    let x0 = must(module.intern("x0"));
    let mut instruction = Instruction::new(0, movz);
    instruction.operands.push(Operand::Register(Register {
        name: x0,
        class: None,
        index: None,
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(1)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let ret = must(module.intern("ret"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, ret)), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [
            0x1f, 0x20, 0x03, 0xd5, 0x20, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6,
        ]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["nop", "movz", "ret"]);
}

#[test]
fn aarch64_backend_round_trips_through_elf_codec_with_byte_equality() {
    let mut module = AsmModule::from_target_spec(TargetSpec::aarch64());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    let movz = must(module.intern("movz"));
    let x0 = must(module.intern("x0"));
    let mut instruction = Instruction::new(0, movz);
    instruction.operands.push(Operand::Register(Register {
        name: x0,
        class: None,
        index: None,
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(1)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let ret = must(module.intern("ret"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, ret)), span()));

    assert_elf_codec_round_trip(
        &module,
        &[
            0x1f, 0x20, 0x03, 0xd5, 0x20, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6,
        ],
    );
}

#[test]
fn alpha_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::alpha());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    let addl = must(module.intern("addl"));
    let gpr = must(module.intern("gpr"));
    let mut instruction = Instruction::new(0, addl);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r1")),
        class: Some(gpr),
        index: Some(1),
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(7)));
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r3")),
        class: Some(gpr),
        index: Some(3),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let ret = must(module.intern("ret"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, ret)), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [
            0x1f, 0x04, 0xff, 0x47, 0x03, 0xf0, 0x20, 0x40, 0x01, 0x80, 0xfa, 0x6b,
        ]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["nop", "addl", "ret"]);
}

#[test]
fn ia64_backend_lowers_and_raises_raw_bundles_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::ia64());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        16,
        SectionFlags::code(),
    )));

    let bundle = must(module.intern("bundle"));
    let mut instruction = Instruction::new(0, bundle);
    instruction.operands = [
        0x1f, 0x00, 0x80, 0xff, 0x01, 0x02, 0x03, 0x04, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96,
        0x87,
    ]
    .into_iter()
    .map(|byte| Operand::Immediate(Expr::Integer(i128::from(byte))))
    .collect();
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [
            0x1f, 0x00, 0x80, 0xff, 0x01, 0x02, 0x03, 0x04, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5,
            0x96, 0x87,
        ]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let (_, item) = some(
        raised
            .items()
            .find(|(_, item)| matches!(item, AsmItem::Instruction(_))),
    );
    let AsmItem::Instruction(instruction) = item else {
        std::process::abort();
    };
    assert_eq!(must(raised.resolve(instruction.mnemonic)), "bundle");
    assert_eq!(instruction.operands.len(), 16);
}

#[test]
fn parisc_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::parisc());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    let gpr = must(module.intern("gpr"));
    let mut instruction = Instruction::new(0, must(module.intern("or")));
    for (name, index) in [("r1", 1), ("r2", 2), ("r3", 3)] {
        instruction.operands.push(Operand::Register(Register {
            name: must(module.intern(name)),
            class: Some(gpr),
            index: Some(index),
        }));
    }
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [0x08, 0x00, 0x02, 0x40, 0x08, 0x41, 0x02, 0x43]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["nop", "or"]);
}

#[test]
fn m6800_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::m6800());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    let mut adda = Instruction::new(0, must(module.intern("adda")));
    adda.operands.push(Operand::Immediate(Expr::Integer(0x44)));
    must(module.add_item(text, AsmItem::Instruction(adda), span()));

    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(5));
    memory.index = Some(Register {
        name: must(module.intern("x")),
        class: Some(must(module.intern("index"))),
        index: Some(0),
    });
    let mut jsr = Instruction::new(0, must(module.intern("jsr")));
    jsr.operands.push(Operand::Memory(memory));
    must(module.add_item(text, AsmItem::Instruction(jsr), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x01, 0x8b, 0x44, 0xad, 0x05]);

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["nop", "adda", "jsr"]);
}

#[test]
fn m6805_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::m6805());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    let mut lda = Instruction::new(0, must(module.intern("lda")));
    lda.operands.push(Operand::Immediate(Expr::Integer(0x44)));
    must(module.add_item(text, AsmItem::Instruction(lda), span()));

    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(5));
    memory.index = Some(Register {
        name: must(module.intern("x")),
        class: Some(must(module.intern("index"))),
        index: Some(0),
    });
    let mut jsr = Instruction::new(0, must(module.intern("jsr")));
    jsr.operands.push(Operand::Memory(memory));
    must(module.add_item(text, AsmItem::Instruction(jsr), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x9d, 0xa6, 0x44, 0xed, 0x05]);

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["nop", "lda", "jsr"]);
}

#[test]
fn m6809_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::m6809());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    let mut lda = Instruction::new(0, must(module.intern("lda")));
    lda.operands.push(Operand::Immediate(Expr::Integer(0x44)));
    must(module.add_item(text, AsmItem::Instruction(lda), span()));

    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(5));
    memory.index = Some(Register {
        name: must(module.intern("x")),
        class: Some(must(module.intern("index"))),
        index: Some(0),
    });
    let mut jsr = Instruction::new(0, must(module.intern("jsr")));
    jsr.operands.push(Operand::Memory(memory));
    must(module.add_item(text, AsmItem::Instruction(jsr), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x12, 0x86, 0x44, 0xad, 0x05]);

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["nop", "lda", "jsr"]);
}

#[test]
fn mips_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::mipsel());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let addu = must(module.intern("addu"));
    let gpr = must(module.intern("gpr"));
    let t0 = must(module.intern("t0"));
    let t1 = must(module.intern("t1"));
    let t2 = must(module.intern("t2"));
    let mut instruction = Instruction::new(0, addu);
    instruction.operands.push(Operand::Register(Register {
        name: t0,
        class: Some(gpr),
        index: Some(8),
    }));
    instruction.operands.push(Operand::Register(Register {
        name: t1,
        class: Some(gpr),
        index: Some(9),
    }));
    instruction.operands.push(Operand::Register(Register {
        name: t2,
        class: Some(gpr),
        index: Some(10),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let sync = must(module.intern("sync"));
    must(module.add_item(
        text,
        AsmItem::Instruction(Instruction::new(0, sync)),
        span(),
    ));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x012a_4021)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [
            0x21, 0x40, 0x2a, 0x01, 0x0f, 0x00, 0x00, 0x00, 0x21, 0x40, 0x2a, 0x01,
        ]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["addu", "sync", "addu"]);
}

#[test]
fn arm_and_mips_rel_instruction_addends_survive_canonical_assembly() {
    for (target, words, kinds, addends) in [
        (
            TargetSpec::arm(),
            vec![0xeaff_fffe, 0xebff_ffff, 0xfbff_fffe],
            vec![29, 28, 28],
            // Canonical ASM uses source-level branch targets; ELF's PC+8 bias is materialized
            // only in the implicit REL instruction field.
            vec![0, 4, 2],
        ),
        (
            TargetSpec::mips(),
            vec![0x0800_0001, 0x0fff_ffff],
            vec![4, 4],
            vec![4, -4],
        ),
    ] {
        let source = implicit_instruction_rel_object(target, &words, &kinds);
        let source_bytes = must(write(&source));
        let projected = must(read(&source_bytes));
        assert!(
            projected
                .relocations()
                .all(|(id, _)| projected.relocation_explicit_addend(id) == Some(false))
        );

        let asm_target = stratum_asm::AsmTarget::from_spec(target);
        let bridge = ObjectLowering::new(backend_for_family(asm_target.family));
        let raised = must(bridge.raise_from_oir(&projected));
        assert_eq!(
            raised
                .fixups()
                .map(|(_, relocation)| relocation.addend)
                .collect::<Vec<_>>(),
            addends,
        );

        let canonical = must(print(&raised));
        let reparsed = must(parse(&canonical, asm_target));
        let lowered = must(bridge.lower_to_oir(&reparsed, BinaryFormat::Elf));
        assert_eq!(text_bytes(&lowered), encoded_words(target, &words));
        for ((relocation_id, relocation), kind) in lowered.relocations().zip(&kinds) {
            assert_eq!(relocation.kind, RelocKind::Other(*kind));
            assert_eq!(relocation.addend, 0);
            assert_eq!(
                lowered.relocation_explicit_addend(relocation_id),
                Some(false)
            );
        }

        let final_bytes = must(write(&lowered));
        let final_object = must(read(&final_bytes));
        assert_eq!(text_bytes(&final_object), encoded_words(target, &words));
        for ((relocation_id, relocation), kind) in final_object.relocations().zip(&kinds) {
            assert_eq!(relocation.kind, RelocKind::Other(*kind));
            assert_eq!(relocation.addend, 0);
            assert_eq!(
                final_object.relocation_explicit_addend(relocation_id),
                Some(false)
            );
            assert_eq!(
                must(final_object.resolve(final_object.symbol(relocation.symbol).name)),
                "ext"
            );
        }
        let final_raised = must(bridge.raise_from_oir(&final_object));
        assert_eq!(
            final_raised
                .fixups()
                .map(|(_, relocation)| relocation.addend)
                .collect::<Vec<_>>(),
            addends,
        );
    }
}

#[test]
fn loongarch64_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let add = must(module.intern("add.d"));
    let mut instruction = Instruction::new(0, add);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("a0")),
        class: None,
        index: Some(4),
    }));
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("a1")),
        class: None,
        index: Some(5),
    }));
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("a2")),
        class: None,
        index: Some(6),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xffff_ffff)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [0xa4, 0x98, 0x10, 0x00, 0xff, 0xff, 0xff, 0xff]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["add.d", "insn"]);
}

#[test]
fn sparc64_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::sparc64());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let add = must(module.intern("add"));
    let mut instruction = Instruction::new(0, add);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("g1")),
        class: None,
        index: Some(1),
    }));
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("g2")),
        class: None,
        index: Some(2),
    }));
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("g3")),
        class: None,
        index: Some(3),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xffff_ffff)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [0x86, 0x00, 0x40, 0x02, 0xff, 0xff, 0xff, 0xff]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["add", "insn"]);
}

#[test]
fn m68k_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::m68k());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        2,
        SectionFlags::code(),
    )));

    let moveq = must(module.intern("moveq"));
    let data_class = must(module.intern("data"));
    let d0 = must(module.intern("d0"));
    let mut instruction = Instruction::new(0, moveq);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(42)));
    instruction.operands.push(Operand::Register(Register {
        name: d0,
        class: Some(data_class),
        index: Some(0),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let move_l = must(module.intern("move.l"));
    let mut instruction = Instruction::new(0, move_l);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x1234_5678)));
    instruction.operands.push(Operand::Register(Register {
        name: d0,
        class: Some(data_class),
        index: Some(0),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xffff)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [0x70, 0x2a, 0x20, 0x3c, 0x12, 0x34, 0x56, 0x78, 0xff, 0xff]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["moveq", "move.l", "insn"]);
}

#[test]
fn moxie_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::moxie());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        2,
        SectionFlags::code(),
    )));

    let gpr = must(module.intern("gpr"));
    let r0 = Register {
        name: must(module.intern("$r0")),
        class: Some(gpr),
        index: Some(2),
    };
    let r1 = Register {
        name: must(module.intern("$r1")),
        class: Some(gpr),
        index: Some(3),
    };

    let mov = must(module.intern("mov"));
    let mut instruction = Instruction::new(0, mov);
    instruction.operands.push(Operand::Register(r0));
    instruction.operands.push(Operand::Register(r1));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let ldi = must(module.intern("ldi.l"));
    let mut instruction = Instruction::new(0, ldi);
    instruction.operands.push(Operand::Register(r0));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x1122_3344)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xffff)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [0x02, 0x23, 0x01, 0x20, 0x11, 0x22, 0x33, 0x44, 0xff, 0xff]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["mov", "ldi.l", "insn"]);
}

#[test]
fn lm32_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::lm32());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    let gpr = must(module.intern("gpr"));
    let r1 = Register {
        name: must(module.intern("r1")),
        class: Some(gpr),
        index: Some(1),
    };
    let r2 = Register {
        name: must(module.intern("r2")),
        class: Some(gpr),
        index: Some(2),
    };
    let r3 = Register {
        name: must(module.intern("r3")),
        class: Some(gpr),
        index: Some(3),
    };

    let add = must(module.intern("add"));
    let mut instruction = Instruction::new(0, add);
    instruction.operands.push(Operand::Register(r1));
    instruction.operands.push(Operand::Register(r2));
    instruction.operands.push(Operand::Register(r3));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xffff_ffff)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [
            0x34, 0x00, 0x00, 0x00, 0xb4, 0x43, 0x08, 0x00, 0xff, 0xff, 0xff, 0xff
        ]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["addi", "add", "insn"]);
}

#[test]
fn m32c_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::m32c());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    assert_elf_codec_round_trip(&module, &[0xde]);
}

#[test]
fn m32r_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::m32r());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    assert_elf_codec_round_trip(&module, &[0x70, 0x00]);
}

#[test]
fn m68hc11_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::m68hc11());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    assert_elf_codec_round_trip(&module, &[0x01]);
}

#[test]
fn microblaze_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::microblaze());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let r0_name = must(module.intern("r0"));
    let general = must(module.intern("general"));
    let r0 = Register {
        name: r0_name,
        class: Some(general),
        index: Some(0),
    };
    let add = must(module.intern("add"));
    let mut instruction = Instruction::new(1, add);
    instruction.operands.push(Operand::Register(r0));
    instruction.operands.push(Operand::Register(r0));
    instruction.operands.push(Operand::Register(r0));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    assert_elf_codec_round_trip(&module, &[0x00, 0x00, 0x00, 0x00]);
}

#[test]
fn mmix_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::mmix());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        4,
        SectionFlags::code(),
    )));

    let swym = must(module.intern("swym"));
    let mut instruction = Instruction::new(0, swym);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(1)));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(2)));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(3)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let gpr = must(module.intern("gpr"));
    let add = must(module.intern("add"));
    let mut instruction = Instruction::new(0, add);
    for index in 1..=3 {
        instruction.operands.push(Operand::Register(Register {
            name: must(module.intern(&format!("${index}"))),
            class: Some(gpr),
            index: Some(index),
        }));
    }
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let setl = must(module.intern("setl"));
    let mut instruction = Instruction::new(0, setl);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("$4")),
        class: Some(gpr),
        index: Some(4),
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x1234)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [
            0xfd, 0x01, 0x02, 0x03, 0x20, 0x01, 0x02, 0x03, 0xe3, 0x04, 0x12, 0x34
        ]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["swym", "add", "setl"]);
}

#[test]
fn pj_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::pj());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let nop = must(module.intern("nop"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, nop)), span()));

    let bipush = must(module.intern("bipush"));
    let mut instruction = Instruction::new(0, bipush);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(-25)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let load_ubyte = must(module.intern("load_ubyte"));
    must(module.add_item(
        text,
        AsmItem::Instruction(Instruction::new(0, load_ubyte)),
        span(),
    ));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xff80)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    assert_elf_codec_round_trip(&module, &[0x00, 0x10, 0xe7, 0xff, 0x00, 0xff, 0x80]);
}

#[test]
fn mos6502_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::mos6502());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let lda = must(module.intern("lda"));
    let mut instruction = Instruction::new(0, lda);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x2a)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let sta = must(module.intern("sta"));
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(0x0200));
    let mut instruction = Instruction::new(0, sta);
    instruction.operands.push(Operand::Memory(memory));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x02)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0xa9, 0x2a, 0x8d, 0x00, 0x02, 0x02]);

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["lda", "sta", "insn"]);
}

#[test]
fn wdc65816_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::wdc65816());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let lda = must(module.intern("lda"));
    let mut instruction = Instruction::new(0, lda);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x2a)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let jml = must(module.intern("jml"));
    let mut instruction = Instruction::new(0, jml);
    instruction
        .operands
        .push(Operand::Expression(Expr::Integer(0x12_3456)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let mvn = must(module.intern("mvn"));
    let mut instruction = Instruction::new(0, mvn);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x12)));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x34)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [0xa9, 0x2a, 0x5c, 0x56, 0x34, 0x12, 0x54, 0x34, 0x12]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["lda", "jml", "mvn"]);
}

#[test]
fn mcs51_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::mcs51());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let mov = must(module.intern("mov"));
    let mut instruction = Instruction::new(0, mov);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("a")),
        class: Some(must(module.intern("accumulator"))),
        index: Some(0),
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x2a)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let lcall = must(module.intern("lcall"));
    let mut instruction = Instruction::new(0, lcall);
    instruction
        .operands
        .push(Operand::Expression(Expr::Integer(0x1234)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xa5)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x74, 0x2a, 0x12, 0x12, 0x34, 0xa5]);

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["mov", "lcall", "insn"]);
}

#[test]
fn i8085_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::i8085());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let mvi = must(module.intern("mvi"));
    let mut instruction = Instruction::new(0, mvi);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("a")),
        class: Some(must(module.intern("r8"))),
        index: Some(7),
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x2a)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let sta = must(module.intern("sta"));
    let mut instruction = Instruction::new(0, sta);
    instruction
        .operands
        .push(Operand::Expression(Expr::Integer(0x1234)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x08)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x3e, 0x2a, 0x32, 0x34, 0x12, 0x08]);

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["mvi", "sta", "insn"]);
}

#[test]
fn mcs48_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::mcs48());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let mov = must(module.intern("mov"));
    let mut instruction = Instruction::new(0, mov);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("a")),
        class: Some(must(module.intern("accumulator"))),
        index: Some(0),
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x2a)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let jmp = must(module.intern("jmp"));
    let mut instruction = Instruction::new(0, jmp);
    instruction
        .operands
        .push(Operand::Expression(Expr::Integer(0x0123)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x01)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x23, 0x2a, 0x24, 0x23, 0x01]);

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["mov", "jmp", "insn"]);
}

#[test]
fn pdp11_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::pdp11());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        2,
        SectionFlags::code(),
    )));

    let mov = must(module.intern("mov"));
    let mut instruction = Instruction::new(0, mov);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x1234)));
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r0")),
        class: Some(must(module.intern("gpr"))),
        index: Some(0),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let inc = must(module.intern("inc"));
    let mut memory = MemoryOperand::new();
    memory.base = Some(Register {
        name: must(module.intern("r5")),
        class: Some(must(module.intern("gpr"))),
        index: Some(5),
    });
    memory.displacement = Some(Expr::Integer(0x20));
    let mut instruction = Instruction::new(0, inc);
    instruction.operands.push(Operand::Memory(memory));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x0eff)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [0xc0, 0x15, 0x34, 0x12, 0xb5, 0x0a, 0x20, 0x00, 0xff, 0x0e]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["mov", "inc", "insn"]);
}

#[test]
fn z80_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::z80());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let ld = must(module.intern("ld"));
    let mut instruction = Instruction::new(0, ld);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("a")),
        class: Some(must(module.intern("r8"))),
        index: Some(7),
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x2a)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let add = must(module.intern("add"));
    let mut memory = MemoryOperand::new();
    memory.base = Some(Register {
        name: must(module.intern("ix")),
        class: Some(must(module.intern("r16"))),
        index: Some(5),
    });
    memory.displacement = Some(Expr::Integer(-2));
    let mut instruction = Instruction::new(0, add);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("a")),
        class: Some(must(module.intern("r8"))),
        index: Some(7),
    }));
    instruction.operands.push(Operand::Memory(memory));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xcb)));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x30)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x3e, 0x2a, 0xdd, 0x86, 0xfe, 0xcb, 0x30]);

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["ld", "add", "insn"]);
}

#[test]
fn xtensa_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::xtensa());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    for mnemonic in ["nop", "ret.n"] {
        let symbol = must(module.intern(mnemonic));
        must(module.add_item(
            text,
            AsmItem::Instruction(Instruction::new(0, symbol)),
            span(),
        ));
    }

    let raw = must(module.intern("insn24"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x12_3454)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [0xf0, 0x20, 0x00, 0x0d, 0xf0, 0x54, 0x34, 0x12]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["nop", "ret.n", "insn24"]);
}

#[test]
fn wasm64_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::wasm64());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        1,
        SectionFlags::code(),
    )));

    let const_i32 = must(module.intern("i32.const"));
    let mut instruction = Instruction::new(0, const_i32);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(42)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let add = must(module.intern("i32.add"));
    must(module.add_item(text, AsmItem::Instruction(Instruction::new(0, add)), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xff)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Wasm));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x41, 0x2a, 0x6a, 0xff]);

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["i32.const", "i32.add", "insn"]);
}

#[test]
fn avr_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::avr());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        2,
        SectionFlags::code(),
    )));

    let ldi = must(module.intern("ldi"));
    let mut instruction = Instruction::new(0, ldi);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r16")),
        class: None,
        index: Some(16),
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(42)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let add = must(module.intern("add"));
    let mut instruction = Instruction::new(0, add);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r18")),
        class: None,
        index: Some(18),
    }));
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r19")),
        class: None,
        index: Some(19),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xffff)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(section.data, [0x0a, 0xe2, 0x23, 0x0f, 0xff, 0xff]);

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["ldi", "add", "insn"]);
}

#[test]
fn bpf_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        8,
        SectionFlags::code(),
    )));

    let add64 = must(module.intern("add64"));
    let mut instruction = Instruction::new(0, add64);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r1")),
        class: None,
        index: Some(1),
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(42)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let lddw = must(module.intern("lddw"));
    let mut instruction = Instruction::new(0, lddw);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r2")),
        class: None,
        index: Some(2),
    }));
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x1122_3344_5566_7788)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let stxw = must(module.intern("stxw"));
    let mut instruction = Instruction::new(0, stxw);
    instruction.operands.push(Operand::Memory(MemoryOperand {
        base: Some(Register {
            name: must(module.intern("r10")),
            class: None,
            index: Some(10),
        }),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(-4)),
    }));
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r1")),
        class: None,
        index: Some(1),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0xffff_ffff_ffff_ffff)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [
            0x07, 0x01, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x18, 0x02, 0x00, 0x00, 0x88, 0x77,
            0x66, 0x55, 0x00, 0x00, 0x00, 0x00, 0x44, 0x33, 0x22, 0x11, 0x63, 0x1a, 0xfc, 0xff,
            0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["add64", "lddw", "stxw", "insn"]);
}

#[test]
fn msp430_backend_lowers_and_raises_through_oir() {
    let mut module = AsmModule::from_target_spec(TargetSpec::msp430());
    let text_name = must(module.intern(".text"));
    let text = must(module.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        2,
        SectionFlags::code(),
    )));

    let mov = must(module.intern("mov"));
    let mut instruction = Instruction::new(0, mov);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r5")),
        class: None,
        index: Some(5),
    }));
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r8")),
        class: None,
        index: Some(8),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let inc = must(module.intern("inc"));
    let mut instruction = Instruction::new(0, inc);
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r5")),
        class: None,
        index: Some(5),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let call = must(module.intern("call"));
    let mut instruction = Instruction::new(0, call);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x1234)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let mova = must(module.intern("mova"));
    let mut instruction = Instruction::new(0, mova);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x12345)));
    instruction.operands.push(Operand::Register(Register {
        name: must(module.intern("r8")),
        class: None,
        index: Some(8),
    }));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let raw = must(module.intern("insn"));
    let mut instruction = Instruction::new(0, raw);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(0x1fff)));
    must(module.add_item(text, AsmItem::Instruction(instruction), span()));

    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = must(bridge.lower_to_oir(&module, BinaryFormat::Elf));
    let (_, section) = some(object.sections().next());
    assert_eq!(
        section.data,
        [
            0x08, 0x45, 0x15, 0x53, 0xb0, 0x12, 0x34, 0x12, 0x88, 0x01, 0x45, 0x23, 0xff, 0x1f,
        ]
    );

    let raised = must(bridge.raise_from_oir(&object));
    let mnemonics = raised
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => Some(must(raised.resolve(instruction.mnemonic))),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(mnemonics, ["mov", "inc", "call", "mova", "insn"]);
}

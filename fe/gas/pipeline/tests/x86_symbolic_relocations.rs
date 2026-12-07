//! Integration tests (`x86_symbolic_relocations`) for `stratum_gas`.

use stratum_asm::{AsmBridge, AsmTarget, ObjectLowering};
use stratum_asm_targets::backend_for_family;
use stratum_elf::{ElfFile, ElfRelocationType};
use stratum_gas::{Options, assemble};
use stratum_oir::{RelocKind, TargetSpec};

fn assemble_elf(source: &str) -> Result<Vec<u8>, String> {
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    if result.has_errors() {
        return Err(format!("assembly failed: {:?}", result.diagnostics));
    }
    stratum_gas_emit::write_elf(&result.module, &result.layout)
        .map_err(|error| format!("ELF emission failed: {error}"))
}

fn parse_elf(bytes: &[u8]) -> Result<ElfFile<'_>, String> {
    ElfFile::parse(bytes).map_err(|error| format!("ELF parse failed: {error}"))
}

fn text_bytes(elf: &ElfFile<'_>) -> Result<Vec<u8>, String> {
    let header = elf
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".text"))
        .ok_or_else(|| String::from("missing .text header"))?;
    let section = elf
        .sections
        .iter()
        .find(|section| section.header_index == header.index)
        .ok_or_else(|| String::from("missing .text data"))?;
    Ok(section.data.clone())
}

fn relocation_facts(elf: &ElfFile<'_>) -> Vec<(u64, ElfRelocationType, Option<i64>)> {
    elf.relocations
        .iter()
        .map(|relocation| {
            (
                relocation.offset,
                relocation.relocation_type,
                relocation.addend,
            )
        })
        .collect()
}

#[test]
fn symbolic_mov_and_push_immediates_reach_exact_elf_relocations() {
    let source = concat!(
        ".text\n",
        "movb $sym+1,%al\n",
        "movw $sym+2,%ax\n",
        "movl $sym+3,%eax\n",
        "movq $sym+4,%rax\n",
        "movabsq $sym+5,%rax\n",
        "pushw $sym+6\n",
        "pushq $sym+7\n",
    );
    let assembled = assemble_elf(source);
    assert!(assembled.is_ok(), "{:?}", assembled.as_ref().err());
    let Ok(bytes) = assembled else { return };
    let parsed = parse_elf(&bytes);
    assert!(parsed.is_ok(), "{:?}", parsed.as_ref().err());
    let Ok(elf) = parsed else { return };
    let text = text_bytes(&elf);
    assert!(text.is_ok(), "{:?}", text.as_ref().err());
    let Ok(text) = text else { return };
    assert_eq!(
        text,
        [
            0xb0, 0, 0x66, 0xb8, 0, 0, 0xb8, 0, 0, 0, 0, 0x48, 0xc7, 0xc0, 0, 0, 0, 0, 0x48, 0xb8,
            0, 0, 0, 0, 0, 0, 0, 0, 0x66, 0x68, 0, 0, 0x68, 0, 0, 0, 0,
        ]
    );
    assert_eq!(
        relocation_facts(&elf),
        [
            (1, ElfRelocationType::RX86648, Some(1)),
            (4, ElfRelocationType::RX866416, Some(2)),
            (7, ElfRelocationType::RX866432, Some(3)),
            (14, ElfRelocationType::RX866432S, Some(4)),
            (20, ElfRelocationType::RX866464, Some(5)),
            (30, ElfRelocationType::RX866416, Some(6)),
            (33, ElfRelocationType::RX866432S, Some(7)),
        ]
    );
}

#[test]
fn symbolic_alu_and_test_immediates_reach_exact_elf_relocations() {
    let source = concat!(
        ".text\n",
        "addb $sym+1,%al\n",
        "subw $sym+2,%bx\n",
        "andl $sym+3,%ebx\n",
        "orq $sym+4,%rbx\n",
        "xorb $sym+5,%bl\n",
        "cmpw $sym+6,%bx\n",
        "testb $sym+7,%al\n",
        "testl $sym+8,%eax\n",
        "testq $sym+9,%rbx\n",
    );
    let assembled = assemble_elf(source);
    assert!(assembled.is_ok(), "{:?}", assembled.as_ref().err());
    let Ok(bytes) = assembled else { return };
    let parsed = parse_elf(&bytes);
    assert!(parsed.is_ok(), "{:?}", parsed.as_ref().err());
    let Ok(elf) = parsed else { return };
    let text = text_bytes(&elf);
    assert!(text.is_ok(), "{:?}", text.as_ref().err());
    let Ok(text) = text else { return };
    assert_eq!(
        text,
        [
            0x04, 0, 0x66, 0x81, 0xeb, 0, 0, 0x81, 0xe3, 0, 0, 0, 0, 0x48, 0x81, 0xcb, 0, 0, 0, 0,
            0x80, 0xf3, 0, 0x66, 0x81, 0xfb, 0, 0, 0xa8, 0, 0xa9, 0, 0, 0, 0, 0x48, 0xf7, 0xc3, 0,
            0, 0, 0,
        ]
    );
    let kinds = elf
        .relocations
        .iter()
        .map(|relocation| relocation.relocation_type)
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        [
            ElfRelocationType::RX86648,
            ElfRelocationType::RX866416,
            ElfRelocationType::RX866432,
            ElfRelocationType::RX866432S,
            ElfRelocationType::RX86648,
            ElfRelocationType::RX866416,
            ElfRelocationType::RX86648,
            ElfRelocationType::RX866432,
            ElfRelocationType::RX866432S,
        ]
    );
}

#[test]
fn displacement_only_memory_and_dual_fields_reach_exact_elf_relocations() {
    let source = concat!(
        ".text\n",
        "movq src+1,%rax\n",
        "movq %rax,dst+2\n",
        "leaq address+3,%rax\n",
        "movq $imm+4,slot+5\n",
    );
    let assembled = assemble_elf(source);
    assert!(assembled.is_ok(), "{:?}", assembled.as_ref().err());
    let Ok(bytes) = assembled else { return };
    let parsed = parse_elf(&bytes);
    assert!(parsed.is_ok(), "{:?}", parsed.as_ref().err());
    let Ok(elf) = parsed else { return };
    let text = text_bytes(&elf);
    assert!(text.is_ok(), "{:?}", text.as_ref().err());
    let Ok(text) = text else { return };
    assert_eq!(
        text,
        [
            0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0x48, 0x89, 0x04, 0x25, 0, 0, 0, 0, 0x48, 0x8d,
            0x04, 0x25, 0, 0, 0, 0, 0x48, 0xc7, 0x04, 0x25, 0, 0, 0, 0, 0, 0, 0, 0,
        ]
    );
    assert_eq!(
        relocation_facts(&elf),
        [
            (4, ElfRelocationType::RX866432S, Some(1)),
            (12, ElfRelocationType::RX866432S, Some(2)),
            (20, ElfRelocationType::RX866432S, Some(3)),
            (28, ElfRelocationType::RX866432S, Some(5)),
            (32, ElfRelocationType::RX866432S, Some(4)),
        ]
    );
}

#[test]
fn relaxed_gotpcrel_relocations_raise_from_self_emitted_elf() {
    let source = concat!(
        ".text\n",
        "movl ext@GOTPCREL(%rip),%eax\n",
        "movq ext@GOTPCREL(%rip),%rax\n",
    );
    let bytes = assemble_elf(source).unwrap();
    let native = parse_elf(&bytes).unwrap();
    assert_eq!(
        native
            .relocations
            .iter()
            .map(|relocation| relocation.relocation_type)
            .collect::<Vec<_>>(),
        [
            ElfRelocationType::RX8664Gotpcrelx,
            ElfRelocationType::RX8664RexGotpcrelx,
        ]
    );

    let object = stratum_elf::read(&bytes).unwrap();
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
            (RelocKind::Other(41), Some(4), Some(true)),
            (RelocKind::Other(42), Some(4), Some(true)),
        ]
    );

    let target = AsmTarget::from_spec(TargetSpec::x86_64());
    let bridge = ObjectLowering::new(backend_for_family(target.family));
    let raised = bridge.raise_from_oir(&object).unwrap();
    assert_eq!(
        raised
            .fixups()
            .map(|(_, fixup)| (fixup.kind, fixup.width))
            .collect::<Vec<_>>(),
        [(RelocKind::Other(41), 4), (RelocKind::Other(42), 4)]
    );
}

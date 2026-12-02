//! Integration tests (`review_regressions`) for `stratum_gas`.

use stratum_asm::AsmTarget;
use stratum_elf::{ElfFile, ElfRelocationType};
use stratum_gas::{Options, assemble};
use stratum_oir::TargetSpec;

#[expect(
    clippy::print_stderr,
    reason = "integration test failure diagnostic before abort"
)]
fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error:?}");
            std::process::abort();
        }
    }
}

fn must_some<T>(value: Option<T>) -> T {
    if let Some(value) = value {
        value
    } else {
        std::process::abort();
    }
}

fn elf(source: &str) -> ElfFile<'static> {
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{source}: {:?}", result.diagnostics);
    let bytes = must(stratum_gas_emit::write_elf(&result.module, &result.layout));
    must(ElfFile::parse(Box::leak(bytes.into_boxed_slice())))
}

fn section<'a>(elf: &'a ElfFile<'_>, name: &str) -> &'a [u8] {
    let header = must_some(
        elf.section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(name.as_bytes())),
    );
    &must_some(
        elf.sections
            .iter()
            .find(|section| section.header_index == header.index),
    )
    .data
}

#[test]
fn instructions_use_current_absolute_bindings() {
    let object = elf(".set n,1; movl $n,%eax; .set n,2; movl $n,%ebx\n");
    assert_eq!(
        section(&object, ".text"),
        [0xb8, 1, 0, 0, 0, 0xbb, 2, 0, 0, 0]
    );
    assert_eq!(object.relocations, [] as [stratum_elf::ElfRelocation; 0]);
    let object =
        elf(".set n,1; movq $-(n+1),%rax; movl n(%rax),%ebx; movl $external+n,%ecx; .set n,2\n");
    assert_eq!(
        section(&object, ".text"),
        [
            0x48, 0xc7, 0xc0, 0xfe, 0xff, 0xff, 0xff, 0x8b, 0x58, 1, 0xb9, 0, 0, 0, 0
        ]
    );
    assert_eq!(object.relocations.len(), 1);
    assert_eq!(must_some(object.relocations.first()).addend, Some(1));
}

#[test]
fn numeric_branches_relocate_against_absolute_zero() {
    let object = elf("call 0; jmp 16; je 32; .set n,48; jne n\n");
    assert_eq!(
        section(&object, ".text"),
        [
            0xe8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0, 0x0f, 0x84, 0, 0, 0, 0, 0x0f, 0x85, 0, 0, 0, 0
        ]
    );
    assert_eq!(object.relocations.len(), 4);
    for (reloc, (offset, addend)) in
        object
            .relocations
            .iter()
            .zip([(1, -4), (6, 12), (12, 28), (18, 44)])
    {
        assert_eq!(reloc.offset, offset);
        assert_eq!(reloc.symbol, 0);
        assert_eq!(reloc.relocation_type, ElfRelocationType::RX8664Pc32);
        assert_eq!(reloc.addend, Some(addend));
    }
}

#[test]
fn local_branch_addends_relax_in_both_directions() {
    for source in ["foo: nop; jmp foo+1", ".globl foo; foo: nop; jmp foo+1"] {
        let object = elf(source);
        assert_eq!(section(&object, ".text"), [0x90, 0xeb, 0xfe]);
        assert_eq!(object.relocations, [] as [stratum_elf::ElfRelocation; 0]);
    }
    let object = elf("jmp foo+1; je foo-1; foo: nop");
    assert_eq!(section(&object, ".text"), [0xeb, 3, 0x74, 0xff, 0x90]);
    assert_eq!(object.relocations, [] as [stratum_elf::ElfRelocation; 0]);
    let explicit = elf("foo: nop; jmp foo@plt+1");
    assert_eq!(section(&explicit, ".text").len(), 6);
    assert_eq!(explicit.relocations.len(), 1);
}

#[test]
fn unsigned_negative_mov_uses_sign_extended_encoding() {
    let object = elf(
        "movq $0xffffffffffffffff,%rax; movq $0xffffffff80000000,%r8; movabsq $0xffffffffffffffff,%rax",
    );
    assert_eq!(
        section(&object, ".text"),
        [
            0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x49, 0xc7, 0xc0, 0, 0, 0, 0x80, 0x48, 0xb8,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
        ]
    );
}

#[test]
fn repeat_and_altmacro_expressions_observe_redefinitions() {
    let object = elf(
        ".set n,2\n.rept n\n.byte n\n.set n,n+1\n.endr\n.altmacro\n.macro emit value\n.byte \\value\n.endm\nemit %n\n",
    );
    assert_eq!(section(&object, ".text"), [2, 3, 4]);
    let object = elf(".set n,1\n.rept 2\n.rept n\n.byte n\n.endr\n.set n,n+1\n.endr\n");
    assert_eq!(section(&object, ".text"), [1, 2, 2]);
    for source in [
        ".rept -1\nnop\n.endr",
        ".set n,-1\n.rept n\nnop\n.endr",
        ".rept missing\nnop\n.endr",
    ] {
        let result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(result.has_errors(), "{source}");
    }
}

#[test]
fn cfi_operands_capture_current_constants() {
    let symbolic = elf(
        ".cfi_startproc\n.set frame,16\n.cfi_def_cfa_offset frame\nnop\n.set frame,24\n.cfi_def_cfa_offset frame\n.set reg,6\n.cfi_offset reg,-frame\n.cfi_endproc\n",
    );
    let numeric = elf(
        ".cfi_startproc\n.cfi_def_cfa_offset 16\nnop\n.cfi_def_cfa_offset 24\n.cfi_offset 6,-24\n.cfi_endproc\n",
    );
    assert_eq!(
        section(&symbolic, ".eh_frame"),
        section(&numeric, ".eh_frame")
    );
    let invalid = assemble(
        ".cfi_startproc; .cfi_def_cfa_offset frame; .set frame,16; .cfi_endproc",
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(invalid.has_errors());
}

#[test]
fn comdat_includes_synthesized_relocation_members() {
    let object = elf(
        ".section .text.foo,\"axG\",@progbits,foo,comdat\ncall external\n.section .data.foo,\"awG\",@progbits,foo,comdat\n.quad external\n",
    );
    let group = section(&object, ".group");
    let words: Vec<_> = group
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&bytes| u32::from_le_bytes(bytes))
        .collect();
    let mut expected = vec![1];
    for name in [".text.foo", ".rela.text.foo", ".data.foo", ".rela.data.foo"] {
        let header = must_some(
            object
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(name.as_bytes())),
        );
        assert_ne!(header.flags.bits() & 0x200, 0, "{name}");
        expected.push(header.index);
    }
    assert_eq!(words, expected);
}

#[test]
fn address_scales_resolve_constant_expressions() {
    let symbolic = elf(
        ".set scale,2; movq (%rax,%rcx,scale*2),%rdx; .set scale,8; movq (%rax,%rcx,scale),%rdx",
    );
    let numeric = elf("movq (%rax,%rcx,4),%rdx; movq (%rax,%rcx,8),%rdx");
    assert_eq!(section(&symbolic, ".text"), section(&numeric, ".text"));
}

#[test]
fn numeric_branch_relocations_survive_object_lowering() {
    use stratum_asm::{AsmBridge, ObjectLowering};
    use stratum_asm_targets::backend_for_family;
    use stratum_oir::BinaryFormat;
    let result = assemble(
        "call 0; jne 16",
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(!result.has_errors());
    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = must(bridge.lower_to_oir(&result.module, BinaryFormat::Elf));
    let bytes = must(stratum_elf::write(&object));
    let parsed = must(ElfFile::parse(&bytes));
    assert_eq!(parsed.relocations.len(), 2);
    for (relocation, addend) in parsed.relocations.iter().zip([-4, 12]) {
        assert_eq!(relocation.addend, Some(addend));
        let symbol = must_some(
            parsed
                .symbols
                .iter()
                .find(|symbol| u64::from(symbol.index) == relocation.symbol),
        );
        assert_eq!(symbol.value, 0);
        assert_eq!(symbol.section_index, 0xfff1);
    }
}

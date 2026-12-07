//! Integration tests (`local_control_flow`) for `stratum_gas`.

use core::fmt::Write as _;
use stratum_asm::{AsmBridge, AsmItem, AsmTarget, IsaFamily, ObjectLowering};
use stratum_asm_targets::backend_for_family;
use stratum_elf::{ElfFile, ElfRelocationType};
use stratum_gas::{Options, PipelineResult, assemble};
use stratum_oir::{BinaryFormat, ObjectModule, RelocKind, SymbolKind, TargetSpec};

#[expect(
    clippy::print_stderr,
    reason = "integration test failure diagnostic before abort"
)]
fn must<T, E: core::fmt::Debug>(result: Result<T, E>, context: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{context}: {error:?}");
            std::process::abort();
        }
    }
}

#[expect(
    clippy::print_stderr,
    reason = "integration test failure diagnostic before abort"
)]
fn must_some<T>(value: Option<T>, context: &str) -> T {
    if let Some(value) = value {
        value
    } else {
        eprintln!("{context}");
        std::process::abort();
    }
}

fn assemble_for(source: &str, target: TargetSpec) -> PipelineResult {
    let result = assemble(source, AsmTarget::from_spec(target), &Options::new());
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    result
}

fn instruction_bytes(result: &PipelineResult) -> Vec<u8> {
    result
        .module
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => instruction.encoding.as_ref(),
            _ => None,
        })
        .flat_map(|encoding| encoding.bytes.iter().copied())
        .collect()
}

fn lower(result: &PipelineResult) -> ObjectModule {
    must(
        ObjectLowering::new(backend_for_family(result.module.target().family))
            .lower_to_oir(&result.module, BinaryFormat::Elf),
        "lowering assembly to OIR failed",
    )
}

fn text_bytes(object: &ObjectModule) -> &[u8] {
    must_some(
        object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".text"))
            .map(|(_, section)| section.data.as_slice()),
        "lowered object has no .text section",
    )
}

#[test]
fn x86_local_calls_resolve_and_jumps_relax_without_relocations() {
    let call = assemble_for(
        ".text\ncall local\nnop\nlocal:\nret\n",
        TargetSpec::x86_64(),
    );
    assert_eq!(instruction_bytes(&call), [0xe8, 1, 0, 0, 0, 0x90, 0xc3]);
    assert_eq!(call.module.fixup_count(), 0);

    let jump = assemble_for(".text\njmp local\nnop\nlocal:\nret\n", TargetSpec::x86_64());
    assert_eq!(instruction_bytes(&jump), [0xeb, 1, 0x90, 0xc3]);
    assert_eq!(jump.module.fixup_count(), 0);

    for result in [&call, &jump] {
        let elf = must(
            stratum_gas_emit::write_elf(&result.module, &result.layout),
            "writing GAS ELF failed",
        );
        let parsed = must(ElfFile::parse(&elf), "parsing GAS ELF failed");
        assert_eq!(parsed.relocations, [] as [stratum_elf::ElfRelocation; 0]);
    }
}

#[test]
fn x86_relaxation_recomputes_deferred_symbol_math_and_org_padding() {
    let symbols = assemble_for(
        concat!(
            ".text\n",
            ".globl foo\n",
            ".type foo,@function\n",
            "foo:\n",
            "jmp 1f\n",
            "1:\n",
            "ret\n",
            ".size foo,.-foo\n",
            ".data\n",
            ".long 1b-foo\n",
        ),
        TargetSpec::x86_64(),
    );
    assert_eq!(instruction_bytes(&symbols), [0xeb, 0, 0xc3]);
    assert_eq!(symbols.module.fixup_count(), 0);
    let object = lower(&symbols);
    let foo = must_some(
        object
            .symbols()
            .find(|(_, symbol)| object.resolve(symbol.name).ok() == Some("foo"))
            .map(|(_, symbol)| symbol),
        "relaxed object lost foo",
    );
    assert_eq!(foo.size, 3);
    let data = must_some(
        object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".data"))
            .map(|(_, section)| section.data.as_slice()),
        "relaxed object lost .data",
    );
    assert_eq!(data, [2, 0, 0, 0]);

    let origin = assemble_for(
        ".text\njmp 1f\n1:\n.org 16\n.byte 0xaa\n",
        TargetSpec::x86_64(),
    );
    assert_eq!(instruction_bytes(&origin), [0xeb, 0]);
    let object = lower(&origin);
    assert_eq!(text_bytes(&object).len(), 17);
    assert_eq!(text_bytes(&object).get(16), Some(&0xaa));

    let initially_backwards = assemble_for(
        ".text\njmp 1f\n1:\n.org 3\n.byte 0xbb\n",
        TargetSpec::x86_64(),
    );
    assert_eq!(instruction_bytes(&initially_backwards), [0xeb, 0]);
    let object = lower(&initially_backwards);
    assert_eq!(text_bytes(&object), [0xeb, 0, 0, 0xbb]);

    let oscillating = assemble_for(".text\njmp 1f\n.org 130\n1:\nret\n", TargetSpec::x86_64());
    assert_eq!(instruction_bytes(&oscillating), [0xe9, 0x7d, 0, 0, 0, 0xc3]);
    let object = lower(&oscillating);
    assert_eq!(text_bytes(&object).len(), 131);
    assert_eq!(text_bytes(&object).get(130), Some(&0xc3));
}

#[test]
fn x86_relaxation_budget_scales_with_a_finite_branch_cascade() {
    let branch_count = 71;
    let mut source = String::from(".text\njmp L0\n");
    for index in 1..branch_count {
        writeln!(source, "jmp L{index}").unwrap();
        if (index - 1) % 2 == 0 {
            source.push_str(".space 124\n");
        }
        writeln!(source, "L{}:", index - 1).unwrap();
    }
    writeln!(source, "L{}:\nret", branch_count - 1).unwrap();

    let result = assemble_for(&source, TargetSpec::x86_64());
    let bytes = instruction_bytes(&result);
    assert_eq!(bytes.len(), branch_count * 2 + 1);
    assert!(bytes.strip_suffix(&[0xc3]).is_some_and(|branches| {
        branches
            .as_chunks::<2>()
            .0
            .iter()
            .all(|branch| branch.first() == Some(&0xeb))
    }));
    assert_eq!(result.module.fixup_count(), 0);
}

#[test]
fn aarch64_adr_and_m68k_pc16_local_targets_resolve_without_relocations() {
    let aarch64 = assemble_for(
        ".text\nadr x0,local\nnop\nlocal:\nret\n",
        TargetSpec::aarch64(),
    );
    assert_eq!(
        instruction_bytes(&aarch64),
        [
            0x40, 0x00, 0x00, 0x10, 0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6,
        ]
    );
    assert_eq!(aarch64.module.fixup_count(), 0);
    let object = lower(&aarch64);
    assert_eq!(text_bytes(&object), instruction_bytes(&aarch64));
    assert_eq!(object.relocations().count(), 0);

    let m68k = assemble_for(".text\nbra local\nnop\nlocal:\nrts\n", TargetSpec::m68k());
    assert_eq!(
        instruction_bytes(&m68k),
        [0x60, 0x00, 0x00, 0x04, 0x4e, 0x71, 0x4e, 0x75]
    );
    assert_eq!(m68k.module.fixup_count(), 0);
    let object = lower(&m68k);
    assert_eq!(text_bytes(&object), instruction_bytes(&m68k));
    assert_eq!(object.relocations().count(), 0);
}

#[test]
fn x86_global_relaxation_is_limited_to_nonpreemptive_jump_forms() {
    for mnemonic in ["jmp", "je"] {
        let result = assemble_for(
            &format!(".text\n.globl target\n{mnemonic} target\nnop\ntarget:\nret\n"),
            TargetSpec::x86_64(),
        );
        assert_eq!(result.module.fixup_count(), 0, "{mnemonic}");
        assert_eq!(instruction_bytes(&result).len(), 4, "{mnemonic}");
    }

    for source in [
        ".text\n.globl target\ncall target\ntarget:\nret\n",
        ".text\n.weak target\njmp target\ntarget:\nret\n",
        ".text\n.globl target\njmp target@PLT\ntarget:\nret\n",
    ] {
        let result = assemble_for(source, TargetSpec::x86_64());
        assert_eq!(result.module.fixup_count(), 1, "{source}");
        assert_eq!(lower(&result).relocations().count(), 1, "{source}");
    }
}

#[test]
fn x86_same_section_pc_relative_operands_are_materialized_without_relocations() {
    let rip = assemble_for(
        ".text\nmov foo(%rip),%eax\nfoo:\n.long 1\n",
        TargetSpec::x86_64(),
    );
    assert_eq!(instruction_bytes(&rip), [0x8b, 0x05, 0, 0, 0, 0]);
    assert_eq!(rip.module.fixup_count(), 0);
    let object = lower(&rip);
    assert_eq!(text_bytes(&object), [0x8b, 0x05, 0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(object.relocations().count(), 0);

    let adjusted = assemble_for(
        ".text\ncall local-4\nnop\nlocal:\nret\n",
        TargetSpec::x86_64(),
    );
    assert_eq!(
        instruction_bytes(&adjusted),
        [0xe8, 0xfd, 0xff, 0xff, 0xff, 0x90, 0xc3]
    );
    assert_eq!(adjusted.module.fixup_count(), 0);

    for result in [&rip, &adjusted] {
        let elf = must(
            stratum_gas_emit::write_elf(&result.module, &result.layout),
            "writing GAS ELF failed",
        );
        assert_eq!(
            must(ElfFile::parse(&elf), "parsing GAS ELF failed").relocations,
            [] as [stratum_elf::ElfRelocation; 0]
        );
    }
}

#[test]
fn x86_location_counter_branches_target_the_current_instruction() {
    let result = assemble_for(".text\ncall .\njmp .\nje .\n", TargetSpec::x86_64());
    assert_eq!(
        instruction_bytes(&result),
        [0xe8, 0xfb, 0xff, 0xff, 0xff, 0xeb, 0xfe, 0x74, 0xfe]
    );
    assert_eq!(result.module.fixup_count(), 0);

    let object = lower(&result);
    assert_eq!(text_bytes(&object), instruction_bytes(&result));
    assert_eq!(object.relocations().count(), 0);
}

#[test]
fn multi_digit_numeric_locals_resolve_in_data_and_real_x86_instructions() {
    let data = assemble_for(
        concat!(
            ".data\n",
            ".long 10f-.\n",
            "10:\n",
            ".long 10b-.\n",
            ".long 2147483647f-.\n",
            "2147483647:\n",
            ".long 2147483647b-.\n",
        ),
        TargetSpec::x86_64(),
    );
    let object = lower(&data);
    let bytes = must_some(
        object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".data"))
            .map(|(_, section)| section.data.as_slice()),
        "lowered object has no .data section",
    );
    assert_eq!(bytes, [4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(object.relocations().count(), 0);

    let instructions = assemble_for(".text\njmp 10f\nnop\n10:\njmp 10b\n", TargetSpec::x86_64());
    assert_eq!(instructions.module.fixup_count(), 0);
    assert_eq!(
        instruction_bytes(&instructions),
        [0xeb, 1, 0x90, 0xeb, 0xfe]
    );
}

#[test]
fn arm_and_aarch64_local_branches_resolve_without_relocations() {
    let aarch64 = assemble_for(".text\nb local\nnop\nlocal:\nret\n", TargetSpec::aarch64());
    assert_eq!(
        instruction_bytes(&aarch64),
        [
            0x02, 0x00, 0x00, 0x14, 0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6,
        ]
    );
    assert_eq!(aarch64.module.fixup_count(), 0);

    let arm = assemble_for(
        ".syntax unified\n.arm\n.text\nb local\nnop\nlocal:\nmov r0,r0\n",
        TargetSpec::arm(),
    );
    assert_eq!(
        instruction_bytes(&arm),
        [
            0x00, 0x00, 0x00, 0xea, 0x00, 0x00, 0xa0, 0xe1, 0x00, 0x00, 0xa0, 0xe1,
        ]
    );
    assert_eq!(arm.module.fixup_count(), 0);

    for result in [&aarch64, &arm] {
        let object = lower(result);
        assert_eq!(text_bytes(&object), instruction_bytes(result));
        assert_eq!(object.relocations().count(), 0);
        let elf = must(stratum_elf::write(&object), "writing generic ELF failed");
        assert_eq!(
            must(ElfFile::parse(&elf), "parsing generic ELF failed").relocations,
            [] as [stratum_elf::ElfRelocation; 0]
        );
    }
}

#[test]
fn fixed_width_location_counter_branches_keep_each_architectures_pc_base() {
    for (target, source, expected) in [
        (
            TargetSpec::aarch64(),
            ".text\nb .\nadr x0,.+4\n",
            &[0, 0, 0, 0x14, 0x20, 0, 0, 0x10][..],
        ),
        (
            TargetSpec::arm(),
            ".syntax unified\n.arm\n.text\nb .\nbl .+4\n",
            &[0xfe, 0xff, 0xff, 0xea, 0xff, 0xff, 0xff, 0xeb][..],
        ),
        (
            TargetSpec::riscv64(),
            ".option norvc\n.text\nbeq a0,a1,.+8\njal zero,.-4\n",
            &[0x63, 0x04, 0xb5, 0x00, 0x6f, 0xf0, 0xdf, 0xff][..],
        ),
        (
            TargetSpec::m68k(),
            ".text\nbra .+4\n",
            &[0x60, 0x00, 0x00, 0x02][..],
        ),
        (
            TargetSpec::mips(),
            ".set noreorder\n.text\nbeq $t0,$t1,.+8\n",
            &[0x11, 0x09, 0x00, 0x01][..],
        ),
        (
            TargetSpec::powerpc(),
            ".machine power8\n.text\nb .\n",
            &[0x48, 0x00, 0x00, 0x00][..],
        ),
    ] {
        let result = assemble_for(source, target);
        assert_eq!(instruction_bytes(&result), expected, "{target:?}");
        assert_eq!(result.module.fixup_count(), 0, "{target:?}");
        let object = lower(&result);
        assert_eq!(text_bytes(&object), expected, "{target:?}");
        assert_eq!(object.relocations().count(), 0, "{target:?}");
    }
}

#[test]
fn mips_and_riscv_encode_local_targets_and_keep_required_relocations() {
    let mips = assemble_for(
        ".set noreorder\n.text\nj local\nnop\nlocal:\nnop\n",
        TargetSpec::mips(),
    );
    assert_eq!(
        instruction_bytes(&mips),
        [0x08, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    let mips_object = lower(&mips);
    assert_relocation(
        &mips_object,
        RelocKind::Other(4),
        0,
        Some(false),
        ElfRelocationType::RMips26,
        SymbolKind::Section,
        ".text",
    );

    let riscv = assemble_for(
        ".option norvc\n.text\njal local\nnop\nlocal:\nret\n",
        TargetSpec::riscv64(),
    );
    assert_eq!(
        instruction_bytes(&riscv),
        [
            0xef, 0x00, 0x80, 0x00, 0x13, 0x00, 0x00, 0x00, 0x67, 0x80, 0x00, 0x00,
        ]
    );
    let riscv_object = lower(&riscv);
    assert_relocation(
        &riscv_object,
        RelocKind::Other(17),
        0,
        Some(true),
        ElfRelocationType::RRiscvJal,
        SymbolKind::None,
        "local",
    );
}

fn assert_relocation(
    object: &ObjectModule,
    expected_kind: RelocKind,
    expected_addend: i64,
    explicit_addend: Option<bool>,
    native_kind: ElfRelocationType,
    expected_symbol_kind: SymbolKind,
    expected_symbol_name: &str,
) {
    assert_eq!(text_bytes(object).len(), 12);
    let (id, relocation) = must_some(
        object.relocations().next(),
        "expected exactly one relocation",
    );
    assert_eq!(object.relocations().count(), 1);
    assert_eq!(relocation.kind, expected_kind);
    assert_eq!(relocation.addend, expected_addend);
    assert_eq!(object.relocation_explicit_addend(id), explicit_addend);
    let symbol = object.symbol(relocation.symbol);
    assert_eq!(symbol.kind, expected_symbol_kind);
    assert_eq!(
        must(
            object.resolve(symbol.name),
            "resolving relocation symbol failed"
        ),
        expected_symbol_name
    );

    let elf = must(stratum_elf::write(object), "writing relocated ELF failed");
    let parsed = must(ElfFile::parse(&elf), "parsing relocated ELF failed");
    assert_eq!(parsed.relocations.len(), 1);
    assert_eq!(
        must_some(parsed.relocations.first(), "serialized ELF lost relocation").relocation_type,
        native_kind
    );
}

#[test]
fn riscv_local_branch_uses_current_pc_and_keeps_branch_relocation() {
    let result = assemble_for(
        ".option norvc\n.text\nbeq a0,a1,local\nnop\nlocal:\nret\n",
        TargetSpec::riscv64(),
    );
    let bytes = instruction_bytes(&result);
    assert_eq!(bytes.get(..4), Some(&[0x63, 0x04, 0xb5, 0x00][..]));
    let object = lower(&result);
    assert_relocation(
        &object,
        RelocKind::Other(16),
        0,
        Some(true),
        ElfRelocationType::RRiscvBranch,
        SymbolKind::None,
        "local",
    );
}

#[test]
fn explicit_x86_plt_reference_is_not_resolved_locally() {
    let result = assemble_for(".text\nlocal:\nret\ncall local@plt\n", TargetSpec::x86_64());
    assert_eq!(result.module.fixup_count(), 1);
    assert_eq!(
        must_some(result.module.fixups().next(), "expected PLT relocation")
            .1
            .kind,
        RelocKind::PltRelative
    );
    let object = lower(&result);
    assert_eq!(object.relocations().count(), 1);
    assert_eq!(object.target().arch, TargetSpec::x86_64().arch);
    assert_eq!(result.module.target().family, IsaFamily::X86);
}

#[test]
fn target_comment_and_statement_separators_survive_the_pipeline() {
    for (target, source, expected) in [
        (
            TargetSpec::cris(),
            ".data\n.byte 1 ; trailing\n.byte 2 @ .byte 3\n",
            &[1, 2, 3][..],
        ),
        (
            TargetSpec::arc(),
            ".data\n.byte 1 ; tail\n.byte 2 ` .byte 3\n",
            &[1, 2, 3][..],
        ),
        (
            TargetSpec::bfin(),
            ".data\n.byte 1 // tail\n.byte 2\n",
            &[1, 2][..],
        ),
    ] {
        let result = assemble_for(source, target);
        let object = lower(&result);
        let data = must_some(
            object
                .sections()
                .find(|(_, section)| object.resolve(section.name).ok() == Some(".data"))
                .map(|(_, section)| section.data.as_slice()),
            "lowered object has no .data section",
        );
        assert_eq!(data, expected, "{target:?}");
    }
}

#[test]
fn thousands_of_local_x86_jumps_use_the_symbol_index() {
    const JUMP_COUNT: usize = 4_096;
    let mut source = String::from(".text\n");
    for index in 0..JUMP_COUNT {
        must(
            writeln!(source, "jmp .Ltarget{index}\n.Ltarget{index}:\nnop"),
            "building local-control-flow source failed",
        );
    }

    let result = assemble_for(&source, TargetSpec::x86_64());
    assert_eq!(result.module.fixup_count(), 0);
    let bytes = instruction_bytes(&result);
    assert_eq!(bytes.len(), JUMP_COUNT * 3);
    assert!(
        bytes
            .as_chunks::<3>()
            .0
            .iter()
            .all(|chunk| *chunk == [0xeb, 0, 0x90])
    );
}

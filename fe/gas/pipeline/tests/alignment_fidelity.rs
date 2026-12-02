//! Integration tests (`alignment_fidelity`) for `stratum_gas`.

#![expect(
    clippy::panic_in_result_fn,
    reason = "these integration tests return fixture-construction errors while assertions retain precise equality diagnostics"
)]

use stratum_asm::{AsmBridge, AsmTarget, Expr, ObjectLowering, append_x86_gnu_nops};
use stratum_asm_targets::backend_for_family;
use stratum_gas::{Options, assemble};
use stratum_oir::{BinaryFormat, ObjectModule, RelocKind, TargetSpec};

type TestResult<T> = Result<T, String>;

fn lower(source: &str, spec: TargetSpec) -> TestResult<ObjectModule> {
    let result = assemble(source, AsmTarget::from_spec(spec), &Options::new());
    if result.has_errors() {
        return Err(format!("assembly diagnostics: {:?}", result.diagnostics));
    }
    ObjectLowering::new(backend_for_family(result.module.target().family))
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .map_err(|error| format!("alignment fixture did not lower: {error:?}"))
}

fn text_bytes(object: &ObjectModule) -> TestResult<&[u8]> {
    object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".text"))
        .map(|(_, section)| section.data.as_slice())
        .ok_or_else(|| String::from("alignment fixture has no .text section"))
}

fn native_text(file: &stratum_elf::ElfFile) -> TestResult<(u64, u64, u64, Vec<u8>)> {
    let header = file
        .section_headers
        .iter()
        .find(|header| header.name.as_deref() == Some(b".text"))
        .ok_or_else(|| String::from("ELF fixture has no .text header"))?;
    let data = file
        .sections
        .iter()
        .find(|section| section.header_index == header.index)
        .ok_or_else(|| String::from("ELF fixture has no .text contents"))?;
    Ok((
        header.offset,
        header.size,
        header.address_align,
        data.data.clone(),
    ))
}

#[test]
fn fixed_width_targets_use_architected_nops_for_omitted_code_fill() -> TestResult<()> {
    for (source, target, instruction, padding) in [
        (
            ".text\nnop\n.align 3\nnop\n",
            TargetSpec::aarch64(),
            &[0x1f, 0x20, 0x03, 0xd5][..],
            &[0x1f, 0x20, 0x03, 0xd5][..],
        ),
        (
            ".text\nnop\n.align 3\nnop\n",
            TargetSpec::arm(),
            &[0x00, 0x00, 0xa0, 0xe1],
            &[0x00, 0x00, 0xa0, 0xe1],
        ),
        (
            ".syntax unified\n.thumb\n.text\nnop\n.align 2\nnop\n",
            TargetSpec::arm(),
            &[0x00, 0xbf],
            // GNU uses the ARMv4T-compatible `mov r8, r8` spelling for omitted Thumb
            // alignment fill until a v7 architecture is selected.
            &[0xc0, 0x46],
        ),
        (
            ".option norelax\n.option norvc\n.text\nnop\n.align 3\nnop\n",
            TargetSpec::riscv64(),
            &[0x13, 0x00, 0x00, 0x00],
            &[0x13, 0x00, 0x00, 0x00],
        ),
        (
            ".set noreorder\n.text\nnop\n.align 3\nnop\n",
            TargetSpec::mips(),
            &[0x00, 0x00, 0x00, 0x00],
            &[0x00, 0x00, 0x00, 0x00],
        ),
    ] {
        let object = lower(source, target)?;
        assert_eq!(
            text_bytes(&object)?,
            [instruction, padding, instruction].concat()
        );
    }
    Ok(())
}

#[test]
fn explicit_non_nop_code_fill_is_verbatim_on_every_target() -> TestResult<()> {
    for (source, target, nop) in [
        (
            ".text\nnop\n.p2align 3,0x5a\nnop\n",
            TargetSpec::aarch64(),
            &[0x1f, 0x20, 0x03, 0xd5][..],
        ),
        (
            ".text\nnop\n.p2align 3,0x5a\nnop\n",
            TargetSpec::arm(),
            &[0x00, 0x00, 0xa0, 0xe1],
        ),
        (
            ".syntax unified\n.thumb\n.text\nnop\n.p2align 2,0x5a\nnop\n",
            TargetSpec::arm(),
            &[0x00, 0xbf],
        ),
        (
            ".option norelax\n.option norvc\n.text\nnop\n.p2align 3,0x5a\nnop\n",
            TargetSpec::riscv64(),
            &[0x13, 0x00, 0x00, 0x00],
        ),
        (
            ".set noreorder\n.text\nnop\n.p2align 3,0x5a\nnop\n",
            TargetSpec::mips(),
            &[0x00, 0x00, 0x00, 0x00],
        ),
    ] {
        let object = lower(source, target)?;
        let mut expected = nop.to_vec();
        expected.resize(nop.len() * 2, 0x5a);
        expected.extend_from_slice(nop);
        assert_eq!(text_bytes(&object)?, expected);
    }
    Ok(())
}

#[test]
fn partial_fixed_width_code_padding_starts_nops_at_an_instruction_boundary() -> TestResult<()> {
    for (source, target, expected) in [
        (
            ".text\n.byte 1\n.p2align 3\n.byte 2\n",
            TargetSpec::aarch64(),
            &[1, 0, 0, 0, 0x1f, 0x20, 0x03, 0xd5, 2][..],
        ),
        (
            ".syntax unified\n.arm\n.text\n.byte 1\n.p2align 3\n.byte 2\n",
            TargetSpec::arm(),
            &[1, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0xe1, 2],
        ),
        (
            ".syntax unified\n.thumb\n.text\n.byte 1\n.p2align 3\n.byte 2\n",
            TargetSpec::arm(),
            &[1, 0x00, 0xc0, 0x46, 0xc0, 0x46, 0xc0, 0x46, 2],
        ),
        (
            ".option norelax\n.option norvc\n.text\n.byte 1\n.p2align 3\n.byte 2\n",
            TargetSpec::riscv64(),
            &[1, 0, 0, 0, 0x13, 0x00, 0x00, 0x00, 2],
        ),
        (
            ".set noreorder\n.text\n.byte 1\n.p2align 3\n.byte 2\n",
            TargetSpec::mips(),
            &[1, 0, 0, 0, 0, 0, 0, 0, 2],
        ),
    ] {
        let object = lower(source, target)?;
        assert_eq!(text_bytes(&object)?, expected);
    }
    Ok(())
}

#[test]
fn x86_direct_lowering_and_gas_emission_share_gnu_padding() -> TestResult<()> {
    let object = lower(".text\nnop\n.p2align 7\nnop\n", TargetSpec::x86_64())?;
    let mut expected = vec![0x90];
    append_x86_gnu_nops(&mut expected, 127).map_err(|error| format!("{error:?}"))?;
    expected.push(0x90);
    assert_eq!(text_bytes(&object)?, expected);

    let source = ".text\nnop\n.p2align 7\nnop\n";
    let assembled = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    if assembled.has_errors() {
        return Err(format!("assembly diagnostics: {:?}", assembled.diagnostics));
    }
    let gas_bytes = stratum_gas_emit::write_elf(&assembled.module, &assembled.layout)
        .map_err(|error| format!("{error:?}"))?;
    let generic_bytes = stratum_elf::write(&object).map_err(|error| format!("{error:?}"))?;
    let gas_file = stratum_elf::ElfFile::parse(&gas_bytes).map_err(|error| format!("{error:?}"))?;
    let generic_file =
        stratum_elf::ElfFile::parse(&generic_bytes).map_err(|error| format!("{error:?}"))?;
    assert_eq!(native_text(&gas_file)?, native_text(&generic_file)?);
    assert_eq!(
        native_text(&generic_file)?,
        (0x40, 129, 128, expected.clone())
    );

    let explicit = lower(
        ".text\n.byte 1\n.balign 16,0x90\n.byte 2\n",
        TargetSpec::x86_64(),
    )?;
    // GNU as 2.47 optimizes an explicit 0x90 code fill just like an omitted fill. LLVM instead
    // repeats 0x90 literally, so keep the GNU byte sequence explicit here.
    let expected = vec![
        1, 0x90, 0x0f, 0x1f, 0x00, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00,
        0x00, 2,
    ];
    assert_eq!(text_bytes(&explicit)?, expected);
    Ok(())
}

#[test]
fn arm_alignment_uses_the_source_ordered_mapping_mode() -> TestResult<()> {
    let thumb_aligned = lower(
        ".syntax unified\n.thumb\n.text\nnop\n.align 2\n.arm\nnop\n",
        TargetSpec::arm(),
    )?;
    assert_eq!(
        text_bytes(&thumb_aligned)?,
        [0x00, 0xbf, 0xc0, 0x46, 0x00, 0x00, 0xa0, 0xe1]
    );

    let arm_aligned = lower(
        ".syntax unified\n.thumb\n.text\nnop\n.arm\n.align 2\nnop\n",
        TargetSpec::arm(),
    )?;
    assert_eq!(
        text_bytes(&arm_aligned)?,
        [0x00, 0xbf, 0x00, 0x00, 0x00, 0x00, 0xa0, 0xe1]
    );
    Ok(())
}

#[test]
fn riscv_relaxed_alignment_projects_a_zero_width_elf_marker() -> TestResult<()> {
    let source = ".option relax\n.option norvc\n.text\nnop\n.p2align 3\nnop\n";
    let assembled = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::riscv64()),
        &Options::new(),
    );
    if assembled.has_errors() {
        return Err(format!("assembly diagnostics: {:?}", assembled.diagnostics));
    }
    let (fixup_id, fixup) = assembled
        .module
        .fixups()
        .find(|(_, fixup)| fixup.kind == RelocKind::Other(43))
        .ok_or_else(|| String::from("missing R_RISCV_ALIGN fixup"))?;
    assert_eq!(
        (fixup.width, &fixup.target, fixup.addend),
        (0, &Expr::Integer(0), 4)
    );
    assert_eq!(assembled.module.fixup_explicit_addend(fixup_id), Some(true));

    let object = ObjectLowering::new(backend_for_family(assembled.module.target().family))
        .lower_to_oir(&assembled.module, BinaryFormat::Elf)
        .map_err(|error| format!("RISC-V alignment did not lower: {error:?}"))?;
    let (relocation_id, relocation) = object
        .relocations()
        .find(|(_, relocation)| relocation.kind == RelocKind::Other(43))
        .ok_or_else(|| String::from("missing lowered R_RISCV_ALIGN relocation"))?;
    assert_eq!(object.relocation_width(relocation_id), None);
    assert_eq!((relocation.offset, relocation.addend), (4, 4));

    let bytes = stratum_elf::write(&object).map_err(|error| format!("{error:?}"))?;
    let native = stratum_elf::ElfFile::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    let raw = native
        .relocations
        .iter()
        .find(|relocation| relocation.relocation_type.raw() == 43)
        .ok_or_else(|| String::from("missing native R_RISCV_ALIGN relocation"))?;
    assert_eq!((raw.symbol, raw.offset, raw.addend), (0, 4, Some(4)));
    let reread = stratum_elf::read(&bytes).map_err(|error| format!("{error:?}"))?;
    let (reread_id, _) = reread
        .relocations()
        .find(|(_, relocation)| relocation.kind == RelocKind::Other(43))
        .ok_or_else(|| String::from("missing reread R_RISCV_ALIGN relocation"))?;
    assert_eq!(reread.relocation_width(reread_id), None);
    Ok(())
}

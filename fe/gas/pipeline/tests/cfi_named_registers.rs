//! Integration tests (`cfi_named_registers`) for `stratum_gas`.

use stratum_asm::{AsmBridge, AsmTarget, ObjectLowering};
use stratum_asm_targets::backend_for_family;
use stratum_elf::ElfFile;
use stratum_gas::{Options, assemble};
use stratum_oir::{BinaryFormat, RelocKind, TargetSpec};

#[expect(
    clippy::print_stderr,
    reason = "integration test failure diagnostic before abort"
)]
fn require_some<T>(value: Option<T>, context: &str) -> T {
    let Some(value) = value else {
        eprintln!("missing {context}");
        std::process::abort();
    };
    value
}

#[expect(
    clippy::print_stderr,
    reason = "integration test failure diagnostic before abort"
)]
fn require_ok<T, E: core::fmt::Debug>(value: Result<T, E>, context: &str) -> T {
    match value {
        Ok(value) => value,
        Err(error) => {
            eprintln!("failed to {context}: {error:?}");
            std::process::abort();
        }
    }
}

#[test]
fn compiler_named_cfi_registers_emit_frames_for_each_target_abi() {
    for (name, spec, cfi, body) in [
        (
            "x86_64",
            TargetSpec::x86_64(),
            ".cfi_def_cfa_register %rbp\n.cfi_offset %rbp, -16\n",
            "nop",
        ),
        (
            "x86",
            TargetSpec::x86(),
            ".cfi_def_cfa_register %ebp\n.cfi_offset %ebp, -8\n",
            ".byte 0x90",
        ),
        (
            "arm",
            TargetSpec::arm(),
            ".cfi_offset d9, -16\n.cfi_offset d8, -24\n",
            "nop",
        ),
        (
            "aarch64",
            TargetSpec::aarch64(),
            ".cfi_def_cfa wsp, 16\n.cfi_offset b8, -16\n.cfi_restore b8\n",
            "nop",
        ),
        (
            "riscv64",
            TargetSpec::riscv64(),
            ".cfi_def_cfa_register s0\n.cfi_offset ra, -8\n.cfi_offset fs0, -16\n",
            "nop",
        ),
        (
            "powerpc64",
            TargetSpec::powerpc64(),
            ".cfi_def_cfa_register r31\n.cfi_offset f31, -16\n.cfi_offset cr2, -8\n.cfi_offset v20, -192\n.cfi_offset vs20, -200\n.cfi_offset vs52, -208\n.cfi_return_column lr\n",
            "nop",
        ),
        (
            "mips32",
            TargetSpec::mips(),
            ".cfi_def_cfa_register $sp\n.cfi_offset $s0, -8\n.cfi_offset $a3, -12\n",
            ".4byte 0",
        ),
        (
            "mips64",
            TargetSpec::mips64(),
            ".cfi_def_cfa_register $sp\n.cfi_offset $s0, -8\n.cfi_offset $a7, -16\n.cfi_offset $t0, -24\n.cfi_offset $t4, -32\n.cfi_offset $f20, -40\n",
            ".4byte 0",
        ),
        (
            "s390x",
            TargetSpec::s390x(),
            ".cfi_def_cfa_register %r11\n.cfi_offset %r11, -8\n.cfi_offset %f8, -16\n.cfi_offset %f9, -24\n.cfi_offset %a0, -32\n",
            "nop",
        ),
        (
            "sparc64",
            TargetSpec::sparc64(),
            ".cfi_def_cfa_register %fp\n.cfi_offset %fp, -8\n.cfi_offset %f31, -16\n.cfi_window_save\n.cfi_register %o7, %i7\n",
            "nop",
        ),
    ] {
        let function_type = if name == "arm" {
            "%function"
        } else {
            "@function"
        };
        let source = format!(
            ".text\n.globl function\n.type function,{function_type}\nfunction:\n.cfi_startproc\n{cfi}{body}\n.cfi_endproc\n"
        );
        let result = assemble(&source, AsmTarget::from_spec(spec), &Options::new());
        assert!(
            !result.has_errors(),
            "{name}: named CFI register rejected: {:?}",
            result.diagnostics
        );
        let frame = result
            .module
            .sections()
            .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".eh_frame"));
        let Some((_, frame)) = frame else {
            eprintln!("{name}: expected emitted .eh_frame");
            std::process::abort();
        };
        assert!(!frame.items.is_empty(), "{name}: empty .eh_frame");
    }
}

#[test]
fn mips64_named_cfi_matches_compiler_frame_bytes_and_survives_elf_round_trip() {
    let source = concat!(
        ".text\n",
        ".globl function\n",
        ".type function,@function\n",
        "function:\n",
        ".cfi_startproc\n",
        ".cfi_def_cfa_register $sp\n",
        ".cfi_offset $s0,-8\n",
        ".4byte 0\n",
        ".cfi_endproc\n",
    );
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::mips64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let (fixup_id, fixup) = require_some(
        result
            .module
            .fixups()
            .find(|(_, fixup)| fixup.kind == RelocKind::Other(248)),
        "MIPS64 CFI fixup",
    );
    assert_eq!((fixup.width, fixup.addend), (4, 0));
    assert_eq!(result.module.fixup_explicit_addend(fixup_id), Some(true));

    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = require_ok(
        bridge.lower_to_oir(&result.module, BinaryFormat::Elf),
        "lower MIPS64 CFI assembly",
    );
    let (_, frame) = require_some(
        object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".eh_frame")),
        "lowered MIPS64 .eh_frame",
    );
    assert_eq!(
        frame.data,
        [
            0, 0, 0, 0x10, 0, 0, 0, 0, 1, 0x7a, 0x52, 0, 1, 0x78, 0x1f, 1, 0x1b, 0x0d, 0x1d, 0, 0,
            0, 0, 0x18, 0, 0, 0, 0x18, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0x0d, 0x1d, 0x90, 1, 0, 0, 0, 0,
            0, 0, 0,
        ]
    );
    let (relocation_id, relocation) =
        require_some(object.relocations().next(), "MIPS64 CFI relocation");
    assert_eq!(
        (relocation.kind, relocation.addend),
        (RelocKind::Other(248), 0)
    );
    assert_eq!(object.relocation_width(relocation_id), Some(4));
    assert_eq!(object.relocation_explicit_addend(relocation_id), Some(true));

    let bytes = require_ok(stratum_elf::write(&object), "write MIPS64 CFI ELF");
    let native = require_ok(ElfFile::parse(&bytes), "parse MIPS64 CFI ELF");
    let native_relocation =
        require_some(native.relocations.first(), "native MIPS64 CFI relocation");
    assert_eq!(native_relocation.relocation_type.raw(), 248);
    assert_eq!(native_relocation.addend, Some(0));
    let reparsed = require_ok(stratum_elf::read(&bytes), "project MIPS64 CFI ELF");
    let raised = require_ok(bridge.raise_from_oir(&reparsed), "raise MIPS64 CFI OIR");
    let lowered = require_ok(
        bridge.lower_to_oir(&raised, BinaryFormat::Elf),
        "relower MIPS64 CFI assembly",
    );
    assert_eq!(
        require_ok(stratum_elf::write(&lowered), "rewrite MIPS64 CFI ELF"),
        bytes
    );
}

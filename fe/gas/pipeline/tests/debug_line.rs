//! Integration tests (`debug_line`) for `stratum_gas`.

use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};
use std::path::{Path, PathBuf};
use std::process::Command;
use stratum_asm::{AsmItem, AsmSectionId, AsmTarget, DataValue, Expr};
use stratum_elf::{ElfFile, ElfRelocationType};
use stratum_gas::{Options, PipelineResult, assemble};
use stratum_oir::{RelocKind, TargetSpec};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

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

fn assemble_x86(source: &str) -> PipelineResult {
    assemble(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    )
}

fn section_bytes(result: &PipelineResult, name: &str) -> Vec<u8> {
    let Some((_, section)) = result
        .module
        .sections()
        .find(|(_, section)| result.module.resolve(section.name).ok() == Some(name))
    else {
        return Vec::new();
    };
    section
        .items
        .iter()
        .flat_map(|item| match result.module.item(*item) {
            AsmItem::Data(data) => data.values.iter().collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .flat_map(|value| match value {
            DataValue::Bytes(bytes) => bytes.clone(),
            _ => Vec::new(),
        })
        .collect()
}

fn section_id(result: &PipelineResult, name: &str) -> AsmSectionId {
    must_some(
        result.module.sections().find_map(|(id, section)| {
            (result.module.resolve(section.name).ok() == Some(name)).then_some(id)
        }),
        &format!("missing {name} section"),
    )
}

#[test]
fn indexed_file_and_loc_emit_exact_dwarf3_rows_and_relocation() {
    let result = assemble_x86(concat!(
        ".file 1 \"hello.c\"\n",
        ".text\n",
        ".globl foo\n",
        ".type foo,@function\n",
        "foo:\n",
        ".loc 1 10 2 is_stmt 1 prologue_end\n",
        "nop\n",
        ".loc 1 11 4 is_stmt 0 basic_block discriminator 3\n",
        "ret\n",
        ".size foo,.-foo\n",
    ));
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(
        section_bytes(&result, ".debug_line"),
        [
            0x47, 0, 0, 0, 3, 0, 0x1e, 0, 0, 0, 1, 1, 0xfb, 0x0e, 0x0d, 0, 1, 1, 1, 1, 0, 0, 0, 1,
            0, 0, 1, 0, b'h', b'e', b'l', b'l', b'o', b'.', b'c', 0, 0, 0, 0, 0, 0, 9, 2, 0, 0, 0,
            0, 0, 0, 0, 0, 3, 9, 5, 2, 10, 1, 2, 1, 3, 1, 5, 4, 6, 7, 0, 2, 4, 3, 1, 2, 1, 0, 1, 1,
        ]
    );
    let (debug_line, _) = must_some(
        result
            .module
            .sections()
            .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".debug_line")),
        "missing generated .debug_line",
    );
    let (_, relocation) = must_some(
        result
            .module
            .fixups()
            .find(|(_, fixup)| fixup.section == debug_line),
        "missing .debug_line relocation",
    );
    assert_eq!(relocation.offset, 43);
    assert_eq!(relocation.width, 8);
    assert_eq!(relocation.kind, RelocKind::Absolute64);
    assert!(matches!(
        relocation.target,
        Expr::SectionOffset { offset: 0, .. }
    ));

    let object = must(
        stratum_gas_emit::write_elf(&result.module, &result.layout),
        "writing line-table ELF failed",
    );
    let elf = must(ElfFile::parse(&object), "parsing line-table ELF failed");
    let native = must_some(
        elf.relocations
            .iter()
            .find(|relocation| relocation.offset == 43),
        "missing native .debug_line relocation",
    );
    assert_eq!(native.relocation_type, ElfRelocationType::RX866464);
}

#[test]
fn dwarf5_file_zero_directory_md5_and_marked_labels_are_preserved() {
    let result = assemble_x86(concat!(
        ".file 0 \"src\" \"hello.c\" md5 0x00112233445566778899aabbccddeeff\n",
        ".text\n",
        ".loc_mark_labels 1\n",
        ".loc 0 7 9\n",
        "foo:\n",
        "nop\n",
        "bar:\n",
        "ret\n",
    ));
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let bytes = section_bytes(&result, ".debug_line");
    assert_eq!(bytes.get(4..6), Some([5, 0].as_slice()));
    assert_eq!(section_bytes(&result, ".debug_line_str"), b"src\0hello.c\0");
    assert!(
        !bytes
            .windows(b"src\0".len())
            .any(|window| window == b"src\0")
    );
    assert!(bytes.windows(2).any(|window| window == [1, 0x1f]));
    assert!(bytes.windows(16).any(|window| {
        window
            == [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]
    }));
    let mut basic_block_opcodes = 0;
    for byte in &bytes {
        if *byte == 7 {
            basic_block_opcodes += 1;
        }
    }
    assert_eq!(basic_block_opcodes, 2);

    let debug_line = section_id(&result, ".debug_line");
    let debug_line_str = section_id(&result, ".debug_line_str");
    let string_fixups = result
        .module
        .fixups()
        .filter_map(|(id, fixup)| {
            (fixup.section == debug_line && fixup.width == 4).then_some((id, fixup))
        })
        .collect::<Vec<_>>();
    assert_eq!(string_fixups.len(), 2);
    for ((id, fixup), expected_offset) in string_fixups.iter().zip([34, 46]) {
        assert_eq!(fixup.kind, RelocKind::Absolute32);
        assert_eq!(result.module.fixup_explicit_addend(*id), Some(true));
        assert!(matches!(
            fixup.target,
            Expr::SectionOffset { section, .. } if section == debug_line_str
        ));
        assert_eq!(fixup.offset, expected_offset);
    }
}

#[test]
fn file_only_dwarf5_reuses_empty_sections_and_matches_gnu_layout() {
    let source = concat!(
        ".file 0 \"src\" \"main.c\"\n",
        ".file 1 \"header.h\"\n",
        ".section .debug_line_str,\"MS\",@progbits,1\n",
        ".string \"prefix\"\n",
        ".section .debug_line,\"\",@progbits\n",
        ".Lline_table_start:\n",
    );
    let result = assemble_x86(source);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(
        result
            .module
            .sections()
            .filter(|(_, section)| {
                result.module.resolve(section.name).ok() == Some(".debug_line")
            })
            .count(),
        1
    );
    assert_eq!(
        section_bytes(&result, ".debug_line"),
        [
            0x32, 0, 0, 0, 5, 0, 8, 0, 0x2a, 0, 0, 0, 1, 1, 1, 0xfb, 0x0e, 0x0d, 0, 1, 1, 1, 1, 0,
            0, 0, 1, 0, 0, 1, 1, 1, 0x1f, 1, 0, 0, 0, 0, 2, 1, 0x1f, 2, 0x0f, 2, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ]
    );
    assert_eq!(
        section_bytes(&result, ".debug_line_str"),
        b"prefix\0src\0main.c\0header.h\0"
    );

    let debug_line = section_id(&result, ".debug_line");
    let debug_line_str = section_id(&result, ".debug_line_str");
    let fixups = result
        .module
        .fixups()
        .map(|(id, fixup)| (id, fixup.clone()))
        .collect::<Vec<_>>();
    assert_eq!(fixups.len(), 3);
    for ((id, fixup), (expected_offset, expected_target)) in
        fixups.iter().zip([(34, 7), (44, 11), (49, 18)])
    {
        assert_eq!(fixup.section, debug_line);
        assert_eq!(fixup.offset, expected_offset);
        assert_eq!(fixup.width, 4);
        assert_eq!(fixup.kind, RelocKind::Absolute32);
        assert_eq!(result.module.fixup_explicit_addend(*id), Some(true));
        assert!(matches!(
            fixup.target,
            Expr::SectionOffset { section, offset }
                if section == debug_line_str && offset == expected_target
        ));
    }

    let object = must(
        stratum_gas_emit::write_elf(&result.module, &result.layout),
        "writing file-only DWARF5 ELF failed",
    );
    let elf = must(
        ElfFile::parse(&object),
        "parsing file-only DWARF5 ELF failed",
    );
    assert_eq!(
        elf.relocations
            .iter()
            .map(|relocation| (
                relocation.offset,
                relocation.relocation_type,
                relocation.addend,
            ))
            .collect::<Vec<_>>(),
        [
            (34, ElfRelocationType::RX866432, Some(7)),
            (44, ElfRelocationType::RX866432, Some(11)),
            (49, ElfRelocationType::RX866432, Some(18)),
        ]
    );
}

#[test]
fn located_rows_reuse_clang_style_trailing_debug_line_section() {
    let result = assemble_x86(concat!(
        ".file 0 \"src\" \"main.c\"\n",
        ".text\n",
        ".file 1 \"main.c\"\n",
        ".loc 1 7 3 prologue_end\n",
        "nop\n",
        ".section .debug_line,\"\",@progbits\n",
        ".Lline_table_start:\n",
    ));
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(
        result
            .module
            .sections()
            .filter(|(_, section)| {
                result.module.resolve(section.name).ok() == Some(".debug_line")
            })
            .count(),
        1
    );
    assert_ne!(section_bytes(&result, ".debug_line"), [] as [u8; 0]);
    let line_start = must_some(
        result.module.symbols().find_map(|(_, symbol)| {
            (result.module.resolve(symbol.name).ok() == Some(".Lline_table_start"))
                .then_some(symbol)
        }),
        "missing Clang line-table start symbol",
    );
    assert_eq!(line_start.section, Some(section_id(&result, ".debug_line")));
    assert_eq!(line_start.offset, 0);
}

#[test]
fn nonempty_source_debug_line_still_conflicts_with_generated_information() {
    let result = assemble_x86(concat!(
        ".file 0 \"src\" \"main.c\"\n",
        ".section .debug_line,\"\",@progbits\n",
        ".byte 1\n",
    ));
    assert!(result.has_errors());
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic
            .message()
            .contains("source-defined `.debug_line` conflicts")
    }));
}

#[test]
fn thousands_of_locations_are_indexed_once_and_keep_exact_offsets() {
    const ROWS: u32 = 4_096;
    let mut source = String::from(".file 1 \"scale.c\"\n.text\n");
    for row in 0..ROWS {
        must(
            writeln!(
                source,
                ".loc 1 {} 1\n.Lscale_{row}:\n.byte 0",
                row.saturating_add(1)
            ),
            "building line scaling fixture failed",
        );
    }
    let result = assemble_x86(&source);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let text = section_id(&result, ".text");
    assert_eq!(
        result.layout.section_sizes.get(&text),
        Some(&u64::from(ROWS))
    );

    let address_fixups = result
        .module
        .fixups()
        .filter(|(_, fixup)| fixup.width == 8 && fixup.kind == RelocKind::Absolute64)
        .collect::<Vec<_>>();
    assert_eq!(address_fixups.len(), 1);
    assert!(matches!(
        address_fixups.first().map(|(_, fixup)| &fixup.target),
        Some(Expr::SectionOffset { section, offset: 0 }) if *section == text
    ));
}

#[test]
fn thousands_of_marked_labels_use_indexed_state_and_row_lookups() {
    const ROWS: u32 = 4_096;
    let mut source = String::from(".file 1 \"labels.c\"\n.text\n.loc_mark_labels 1\n");
    for row in 0..ROWS {
        must(
            writeln!(
                source,
                ".loc 1 {} 1\n.Lmarked_{row}:\n.byte 0",
                row.saturating_add(1)
            ),
            "building marked-label scaling fixture failed",
        );
    }
    let result = assemble_x86(&source);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let text = section_id(&result, ".text");
    assert_eq!(
        result.layout.section_sizes.get(&text),
        Some(&u64::from(ROWS))
    );
    assert_eq!(
        result
            .module
            .fixups()
            .filter(|(_, fixup)| fixup.width == 8 && fixup.kind == RelocKind::Absolute64)
            .count(),
        1
    );
}

#[test]
fn thousands_of_view_labels_use_the_symbol_name_index() {
    const ROWS: u32 = 4_096;
    let mut source = String::from(".file 1 \"views.c\"\n.text\n");
    for row in 0..ROWS {
        must(
            writeln!(
                source,
                ".loc 1 {} 1 view .LV{row}\n.byte 0",
                row.saturating_add(1)
            ),
            "building view-label scaling fixture failed",
        );
    }
    let result = assemble_x86(&source);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(
        result
            .module
            .symbols()
            .filter(|(_, symbol)| {
                result
                    .module
                    .resolve(symbol.name)
                    .is_ok_and(|name| name.starts_with(".LV"))
            })
            .count(),
        usize::try_from(ROWS).unwrap_or_default()
    );
}

#[test]
fn malformed_line_directives_are_hard_diagnostics_with_original_offsets() {
    for (source, message) in [
        (".text\n.loc 1 2\nnop\n", "unassigned DWARF file number"),
        (
            ".file 1 \"a.c\"\n.file 1 \"b.c\"\n.text\n.loc 1 2\nnop\n",
            "already assigned",
        ),
        (
            ".file 1 \"a.c\"\n.file 3 \"c.c\"\n.text\n.loc 3 2\nnop\n",
            "must not contain gaps",
        ),
        (
            ".file 1 \"a.c\" md5 0x12\n.text\n.loc 1 2\nnop\n",
            "exactly 16 bytes",
        ),
        (
            ".file 1 \"a.c\"\n.text\n.loc 1 2 view 1\nnop\n",
            "only assert view zero",
        ),
    ] {
        let result = assemble_x86(source);
        assert!(result.has_errors(), "{source}");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message().contains(message)),
            "{source}: {:?}",
            result.diagnostics
        );
    }

    let source = concat!(
        ".if 0\n",
        ".byte 1\n",
        ".endif\n",
        ".file 1 \"a.c\"\n",
        ".loc 2 9\n",
        "nop\n",
    );
    let result = assemble_x86(source);
    let diagnostic = must_some(
        result
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.message().contains("unassigned DWARF")),
        "missing remapped line diagnostic",
    );
    let label = must_some(diagnostic.labels().first(), "line diagnostic has no label");
    assert_eq!(
        label.span.start(),
        u32::try_from(source.find(".loc 2").unwrap_or_default()).unwrap()
    );
}

#[test]
fn decoded_rows_match_gnu_as_when_differential_tools_are_available() {
    let Some(gnu_as) = available_tool(&["x86_64-linux-gnu-as", "x86_64-elf-as"]) else {
        return;
    };
    let Some(dwarfdump) = available_tool(&[
        "llvm-dwarfdump",
        "/opt/homebrew/opt/llvm/bin/llvm-dwarfdump",
    ]) else {
        return;
    };
    let source = concat!(
        ".file 1 \"hello.c\"\n",
        ".text\n",
        ".loc_mark_labels 1\n",
        ".loc 1 10 2 is_stmt 1 prologue_end\n",
        "foo:\n",
        "nop\n",
        ".loc 1 11 4 is_stmt 0 discriminator 3\n",
        "bar:\n",
        "ret\n",
    );
    let dir = temp_dir("dwarf-differential");
    must(
        std::fs::create_dir_all(&dir),
        "creating differential temp dir failed",
    );
    let input = dir.join("input.s");
    let gnu_object = dir.join("gnu.o");
    let ours_object = dir.join("ours.o");
    must(
        std::fs::write(&input, source),
        "writing differential source failed",
    );
    let gnu = must(
        Command::new(&gnu_as)
            .args(["--64", "-o"])
            .arg(&gnu_object)
            .arg(&input)
            .output(),
        "running GNU as failed",
    );
    assert!(
        gnu.status.success(),
        "{}",
        String::from_utf8_lossy(&gnu.stderr)
    );
    let result = assemble_x86(source);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let ours = must(
        stratum_gas_emit::write_elf(&result.module, &result.layout),
        "writing differential Stratum object failed",
    );
    must(
        std::fs::write(&ours_object, ours),
        "saving differential Stratum object failed",
    );
    assert_eq!(
        decoded_rows(&dwarfdump, &ours_object),
        decoded_rows(&dwarfdump, &gnu_object)
    );
    must(
        std::fs::remove_dir_all(dir),
        "removing differential temp dir failed",
    );
}

fn available_tool(candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().find_map(|candidate| {
        Command::new(candidate)
            .arg("--version")
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|_output| PathBuf::from(candidate))
    })
}

fn decoded_rows(tool: &Path, object: &Path) -> Vec<String> {
    let output = must(
        Command::new(tool).arg("--debug-line").arg(object).output(),
        "running llvm-dwarfdump failed",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.trim_start().starts_with("0x"))
        .map(str::trim)
        .map(String::from)
        .collect()
}

fn temp_dir(name: &str) -> PathBuf {
    let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("stratum-{name}-{}-{sequence}", std::process::id()))
}

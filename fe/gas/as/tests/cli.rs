//! Integration tests (`cli`) for `stratum_gas_as`.

use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use stratum_elf::{ElfFile, ElfMachine, ElfSymbolBind};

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

#[expect(
    clippy::print_stderr,
    reason = "integration test failure diagnostic before abort"
)]
fn must_some<T>(value: Option<T>) -> T {
    value.unwrap_or_else(|| {
        eprintln!("unexpected missing value");
        std::process::abort();
    })
}

fn temp_dir(name: &str) -> PathBuf {
    let nonce = must(SystemTime::now().duration_since(UNIX_EPOCH)).as_nanos();
    let path = std::env::temp_dir().join(format!(
        "stratum-gas-as-{name}-{}-{nonce}",
        std::process::id()
    ));
    must(std::fs::create_dir_all(&path));
    path
}

#[test]
fn verbose_print_and_end_of_options_match_gnu_cli_flow() {
    let dir = temp_dir("verbose-print");
    let input = dir.join("-source.s");
    let output = dir.join("out.o");
    must(std::fs::write(
        &input,
        ".print \"hello from gas\"\n.data\n.byte 1\n",
    ));

    let result = Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
        .current_dir(&dir)
        .args(["-v", "-o"])
        .arg(&output)
        .args(["--", "-source.s"])
        .output();
    let result = must(result);

    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"hello from gas\n");
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("Stratum assembler"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(must(std::fs::read(&output)).starts_with(b"\x7fELF"));
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn fatal_warnings_reject_an_omitted_patterned_alignment_fill() {
    let dir = temp_dir("pattern-warning");
    let input = dir.join("input.s");
    let output = dir.join("out.o");
    must(std::fs::write(&input, ".data\n.byte 1\n.balignw 4\n"));

    let result = Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
        .args(["--fatal-warnings", "-o"])
        .arg(&output)
        .arg(&input)
        .output();
    let result = must(result);

    assert!(!result.status.success());
    assert!(!output.exists());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("fill pattern missing"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn fatal_warnings_reject_a_recovered_rept_expression() {
    let dir = temp_dir("rept-expression-warning");
    let input = dir.join("input.s");
    let output = dir.join("out.o");
    must(std::fs::write(&input, ".data\n.rept 1/0\n.byte 7\n.endr\n"));

    let result = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["--fatal-warnings", "-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(!result.status.success());
    assert!(!output.exists());
    assert_eq!(
        String::from_utf8_lossy(&result.stderr),
        format!(
            "{}: Assembler messages:\n{}:2: Warning: division by zero\n",
            input.display(),
            input.display()
        )
    );
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn instruction_expression_warning_keeps_gnu_bytes_and_cli_diagnostic() {
    let dir = temp_dir("instruction-expression-warning");
    let input = dir.join("input.s");
    let output = dir.join("out.o");
    must(std::fs::write(&input, ".text\nmovl $(7/0), %eax\n"));

    let result = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(result.status.success());
    assert_eq!(
        String::from_utf8_lossy(&result.stderr),
        format!(
            "{}: Assembler messages:\n{}:2: Warning: division by zero\n",
            input.display(),
            input.display()
        )
    );

    let object = must(std::fs::read(&output));
    let elf = must(ElfFile::parse(&object));
    let text_header = must_some(
        elf.section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text")),
    );
    let text = must_some(
        elf.sections
            .iter()
            .find(|section| section.header_index == text_header.index),
    );
    assert_eq!(text.data, [0xb8, 7, 0, 0, 0]);
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn multi_digit_numeric_local_labels_emit_exact_cli_data() {
    let dir = temp_dir("numeric-local-labels");
    let input = dir.join("input.s");
    let output = dir.join("out.o");
    must(std::fs::write(
        &input,
        concat!(
            ".data\n",
            ".long 10f-.\n",
            "10:\n",
            ".long 10b-.\n",
            ".long 2147483647f-.\n",
            "2147483647:\n",
            ".long 2147483647b-.\n",
        ),
    ));

    let result = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let object = must(std::fs::read(&output));
    let elf = must(ElfFile::parse(&object));
    let data_header = must_some(
        elf.section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data")),
    );
    let data = must_some(
        elf.sections
            .iter()
            .find(|section| section.header_index == data_header.index),
    );
    assert_eq!(data.data, [4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]);
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn diagnostic_floods_are_bounded_under_warning_suppression_and_keep_going() {
    let dir = temp_dir("bounded-diagnostics");
    let input = dir.join("input.s");
    let output = dir.join("out.o");

    let conditional_warning = concat!(
        ".if 340282366920938463463374607431768211455 == 0\n",
        ".endif\n",
    );
    must(std::fs::write(&input, conditional_warning.repeat(150)));
    let conditional = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-W", "-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(!conditional.status.success());
    assert!(!output.exists());
    let conditional_stderr = String::from_utf8_lossy(&conditional.stderr);
    assert_eq!(
        conditional_stderr
            .matches(
                "conditional assembly failed: conditional preprocessing exceeds resource limit",
            )
            .count(),
        1,
        "{conditional_stderr}"
    );
    assert!(
        !conditional_stderr.contains("left operand is a bignum"),
        "{conditional_stderr}"
    );

    must(std::fs::write(
        &input,
        ".text\n.rept 10000\nnot_an_instruction\n.endr\n",
    ));
    let encoder = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-Z", "-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(!encoder.status.success());
    let encoder_stderr = String::from_utf8_lossy(&encoder.stderr);
    assert_eq!(
        encoder_stderr
            .matches("too many instruction encoder errors")
            .count(),
        1,
        "{encoder_stderr}"
    );
    let object = must(std::fs::read(&output));
    let elf = must(ElfFile::parse(&object));
    let text = must_some(
        elf.section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text")),
    );
    assert_eq!(text.size, 0);
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn ambiguous_short_s_rejects_without_writing_an_object() {
    let dir = temp_dir("ambiguous-s");
    let input = dir.join("input.s");
    let output = dir.join("out.o");
    must(std::fs::write(&input, ".data\n.byte 1\n"));

    let result = Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
        .args(["-s", "-o"])
        .arg(&output)
        .arg(&input)
        .output();
    let result = must(result);

    assert!(!result.status.success());
    assert!(!output.exists());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("option `-s` is ambiguous"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn compiler_cfi_emits_eh_frame_and_malformed_cfi_fails() {
    let dir = temp_dir("cfi");
    let input = dir.join("input.s");
    let output = dir.join("out.o");
    must(std::fs::write(
        &input,
        concat!(
            ".text\n",
            ".globl foo\n",
            ".type foo,@function\n",
            "foo:\n",
            ".cfi_startproc\n",
            "ret\n",
            ".cfi_endproc\n",
            ".size foo,.-foo\n",
        ),
    ));
    let result = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let object = must(std::fs::read(&output));
    let elf = must(ElfFile::parse(&object));
    assert!(
        elf.section_headers
            .iter()
            .any(|header| header.name.as_deref() == Some(b".eh_frame"))
    );
    assert!(
        elf.section_headers
            .iter()
            .any(|header| header.name.as_deref() == Some(b".rela.eh_frame"))
    );

    must(std::fs::write(&input, ".text\nfoo:\n.cfi_startproc\nret\n"));
    let malformed = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(!malformed.status.success());
    assert!(
        String::from_utf8_lossy(&malformed.stderr).contains("without matching"),
        "{}",
        String::from_utf8_lossy(&malformed.stderr)
    );
    assert!(!output.exists());
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn elf_symbol_aliases_unique_sections_and_local_common_reach_cli_objects() {
    let dir = temp_dir("elf-symbol-directives");
    let input = dir.join("input.s");
    let output = dir.join("out.o");
    must(std::fs::write(
        &input,
        concat!(
            ".section .duplicate,\"a\",@progbits,unique,1\n.byte 1\n",
            ".section .duplicate,\"a\",@progbits,unique,2\n.byte 2\n",
            ".text\n.globl base\n.type base,@function\nbase:\nret\n",
            ".symver base,alias@VER,remove\n",
            ".weakref weak_alias,weak_target\n.data\n.quad weak_alias\n",
        ),
    ));
    let result = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let object = must(std::fs::read(&output));
    let elf = must(ElfFile::parse(&object));
    assert_eq!(
        elf.section_headers
            .iter()
            .filter(|header| header.name.as_deref() == Some(b".duplicate"))
            .count(),
        2
    );
    assert!(
        elf.symbols
            .iter()
            .any(|symbol| symbol.name.as_deref() == Some(b"alias@VER"))
    );
    assert!(elf.symbols.iter().all(|symbol| {
        symbol.name.as_deref() != Some(b"base") && symbol.name.as_deref() != Some(b"weak_alias")
    }));
    let weak = must_some(
        elf.symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"weak_target")),
    );
    assert_eq!(weak.bind, ElfSymbolBind::Weak);

    must(std::fs::write(&input, ".local local\n.comm local,4,3\n"));
    let invalid = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(!invalid.status.success());
    assert!(!output.exists());
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn compiler_line_directives_emit_debug_line_and_malformed_file_references_fail() {
    let dir = temp_dir("debug-line");
    let input = dir.join("input.s");
    let output = dir.join("out.o");
    must(std::fs::write(
        &input,
        concat!(
            ".file 1 \"hello.c\"\n",
            ".text\n",
            ".loc 1 10 2 prologue_end\n",
            "nop\n",
            ".loc 1 11 4 is_stmt 0\n",
            "ret\n",
        ),
    ));
    let assembled = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(
        assembled.status.success(),
        "{}",
        String::from_utf8_lossy(&assembled.stderr)
    );
    let object = must(std::fs::read(&output));
    let elf = must(ElfFile::parse(&object));
    for name in [b".debug_line".as_slice(), b".rela.debug_line".as_slice()] {
        assert!(
            elf.section_headers
                .iter()
                .any(|header| header.name.as_deref() == Some(name)),
            "missing {}",
            String::from_utf8_lossy(name)
        );
    }

    must(std::fs::write(
        &input,
        ".file 1 \"hello.c\"\n.text\n.loc 2 1\nnop\n",
    ));
    let malformed = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-o"])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(!malformed.status.success());
    assert!(
        String::from_utf8_lossy(&malformed.stderr).contains("unassigned DWARF file number"),
        "{}",
        String::from_utf8_lossy(&malformed.stderr)
    );
    assert!(!output.exists());
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn piped_stdin_assembles_explicit_dash_and_default_stdin() {
    use std::io::Write as _;
    use std::process::Stdio;

    let dir = temp_dir("piped-stdin");
    for (stem, extra_args) in [("dash.o", &["-"][..]), ("default.o", &[][..])] {
        let output = dir.join(stem);
        let mut child = must(
            Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
                .args(["-o"])
                .arg(&output)
                .args(extra_args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn(),
        );
        {
            let mut stdin = must_some(child.stdin.take());
            must(stdin.write_all(b".text\nnop\n"));
        }
        let result = must(child.wait_with_output());
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(must(std::fs::read(&output)).starts_with(b"\x7fELF"));
    }
    must(std::fs::remove_dir_all(dir));
}

fn assemble_cli_target(dir: &std::path::Path, stem: &str, target: &str, source: &str) -> Vec<u8> {
    assemble_cli_profile(dir, stem, target, source, &[])
}

fn assemble_cli_profile(
    dir: &std::path::Path,
    stem: &str,
    target: &str,
    source: &str,
    flags: &[&str],
) -> Vec<u8> {
    let input = dir.join(format!("{stem}.s"));
    let output = dir.join(format!("{stem}.o"));
    must(std::fs::write(&input, source));
    let result = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .arg(format!("--target={target}"))
            .args(flags)
            .arg("-o")
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(
        result.status.success(),
        "{target}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    must(std::fs::read(&output))
}

#[test]
fn multi_arch_targets_emit_expected_elf_macho_coff_aout_and_wasm_objects() {
    let dir = temp_dir("multi-arch");

    let aarch64_bytes =
        assemble_cli_target(&dir, "aarch64", "aarch64-linux-gnu", ".text\nnop\nret\n");
    let aarch64_elf = must(ElfFile::parse(&aarch64_bytes));
    assert_eq!(aarch64_elf.header.machine, ElfMachine::Aarch64);

    let riscv_bytes =
        assemble_cli_target(&dir, "riscv64", "riscv64-linux-gnu", ".text\nnop\nret\n");
    let riscv_elf = must(ElfFile::parse(&riscv_bytes));
    assert_eq!(riscv_elf.header.machine, ElfMachine::Riscv);

    let macho_bytes =
        assemble_cli_target(&dir, "macho", "x86_64-apple-darwin", ".text\nnop\nret\n");
    assert_eq!(
        macho_bytes.get(..4),
        Some([0xcf, 0xfa, 0xed, 0xfe].as_slice())
    );

    let coff_bytes = assemble_cli_target(&dir, "coff", "x86_64-w64-mingw32", ".text\nnop\nret\n");
    assert_eq!(coff_bytes.get(..2), Some([0x64, 0x86].as_slice()));

    let pdp_bytes = assemble_cli_target(&dir, "pdp11", "pdp11-aout", ".text\n.word 0\n");
    assert_eq!(pdp_bytes.get(..2), Some([0x07, 0x01].as_slice()));

    let wasm_bytes = assemble_cli_target(
        &dir,
        "wasm32",
        "wasm32-unknown-unknown",
        ".data\n.byte 1, 2, 3\n",
    );
    assert!(wasm_bytes.starts_with(b"\0asm"));
    let wasm_elf = assemble_cli_target(&dir, "wasm32-elf", "wasm32-elf", ".text\nnop\n");
    assert!(wasm_elf.starts_with(b"\x7fELF"));

    must(std::fs::remove_dir_all(dir));
}

#[test]
fn executable_replays_every_gnu_as_object_fixture() {
    let dir = temp_dir("object-goldens");
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../fixtures/gas");
    let mut count = 0;
    for family in stratum_gas_golden::GAS_ISA_FAMILIES {
        let emit = fixtures.join(family.fixture_root).join("emit");
        if !emit.is_dir() {
            continue;
        }
        let triple = must_some(stratum_gas_golden::target_triple(family.name));
        for entry in must(std::fs::read_dir(emit)) {
            let path = must(entry).path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("o") {
                continue;
            }
            let source = must(std::fs::read_to_string(path.with_extension("s")));
            let triple = match (family.name, path.file_stem().and_then(|stem| stem.to_str())) {
                ("mips", Some("split_le")) => "mipsel-linux-gnu",
                ("riscv", Some("compressed32" | "branches32" | "pic32")) => "riscv32-elf",
                _ => triple,
            };
            let flags: &[&str] = match path.file_stem().and_then(|stem| stem.to_str()) {
                Some("rv64gc") => &["-march=rv64gc", "-mabi=lp64d"],
                Some("rv32imac") => &["-march=rv32imac", "-mabi=ilp32"],
                _ => &[],
            };
            let produced = assemble_cli_profile(&dir, "case", triple, &source, flags);
            let reference = must(std::fs::read(&path));
            assert_eq!(produced, reference, "{triple}: {}", path.display());
            count += 1;
        }
    }
    assert!(count >= 53, "expected all checked-in object fixtures");
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn cli_profiles_select_source_modes_without_changing_diagnostic_lines() {
    let dir = temp_dir("cli-profiles");
    let input = dir.join("program.s");
    let output = dir.join("program.o");
    let run = |args: &[&str], source: &str| {
        must(std::fs::write(&input, source));
        must(
            Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
                .args(args)
                .arg("-o")
                .arg(&output)
                .arg(&input)
                .output(),
        )
    };
    let thumb = include_str!("../../../../fixtures/gas/arm/emit/thumb_relax.s")
        .replace("\r\n", "\n")
        .replace("\t.arch armv7-a\n\t.thumb\n", "");
    let result = run(
        &["--target=arm-none-eabi", "-mthumb", "-march=armv7-a"],
        &thumb,
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        must(std::fs::read(&output)),
        include_bytes!("../../../../fixtures/gas/arm/emit/thumb_relax.o")
    );
    let mips = include_str!("../../../../fixtures/gas/mips/emit/smoke.s")
        .replace("\r\n", "\n")
        .replace("\t.module arch=mips32r2\n", "");
    let result = run(&["--target=mips-linux-gnu", "-march=mips32r2"], &mips);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        must(std::fs::read(&output)),
        include_bytes!("../../../../fixtures/gas/mips/emit/smoke.o")
    );
    let result = run(
        &[
            "--target=arm-none-eabi",
            "-mthumb",
            "-mcpu=cortex-a9",
            "--alternate",
        ],
        ".text\n.error \"bad instruction\"\n",
    );
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains(&format!("{}:2:", input.display())),
        "{stderr}"
    );
    for args in [
        ["--target=x86_64-linux-gnu", "-mabi=lp64"],
        ["--target=riscv64-elf", "-mabi=ilp32d"],
        ["--target=riscv64-elf", "-march=rv64invalid"],
        ["--target=mips-linux-gnu", "-mthumb"],
        ["--target=arm-none-eabi", "-march=armv7-a\n.byte 1"],
        ["--target=arm-none-eabi", "-mcpu=unknown"],
    ] {
        assert!(!run(&args, ".text\nnop\n").status.success());
        assert!(!output.exists());
    }
    for args in [
        ["--target=riscv64-elf", "-march=rv32imac", "--64"],
        ["--target=riscv64-elf", "-march=rv32imac", "-mabi=ilp32d"],
        ["--target=riscv64-elf", "-march=rv64i", "-mabi=lp64f"],
    ] {
        assert!(!run(&args, "nop\n").status.success());
        assert!(!output.exists());
    }
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn incbin_loads_binary_assets_from_include_search_directories() {
    let dir = temp_dir("cli-incbin");
    let inc_dir = dir.join("bins");
    must(std::fs::create_dir_all(&inc_dir));
    let payload = [0xde_u8, 0xad, 0xbe, 0xef, 0x00, 0xff];
    must(std::fs::write(inc_dir.join("payload.bin"), payload));
    let input = dir.join("main.s");
    let output = dir.join("main.o");
    must(std::fs::write(&input, ".data\n.incbin \"payload.bin\"\n"));

    let result = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .arg("-I")
            .arg(&inc_dir)
            .arg("-o")
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let object = must(std::fs::read(&output));
    let elf = must(ElfFile::parse(&object));
    let data_hdr = must_some(
        elf.section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data")),
    );
    let data = must_some(
        elf.sections
            .iter()
            .find(|section| section.header_index == data_hdr.index),
    );
    assert_eq!(data.data, payload);
    must(std::fs::remove_dir_all(dir));
}

#[test]
fn alternate_and_listing_flags_work_end_to_end() {
    let dir = temp_dir("cli-alt-and-listing");
    let alt_in = dir.join("alt.s");
    let alt_out = dir.join("alt.o");
    must(std::fs::write(
        &alt_in,
        ".macro emit_sum v\n.byte \\v\n.endm\n.data\nemit_sum %10+5\n",
    ));
    let alt = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["--alternate", "-o"])
            .arg(&alt_out)
            .arg(&alt_in)
            .output(),
    );
    assert!(
        alt.status.success(),
        "{}",
        String::from_utf8_lossy(&alt.stderr)
    );
    let alt_object = must(std::fs::read(&alt_out));
    let alt_elf = must(ElfFile::parse(&alt_object));
    let data_hdr = must_some(
        alt_elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data")),
    );
    let data = must_some(
        alt_elf
            .sections
            .iter()
            .find(|section| section.header_index == data_hdr.index),
    );
    assert_eq!(data.data, [15]);

    let list_in = dir.join("list.s");
    let list_out = dir.join("list.o");
    let list_file = dir.join("list.lst");
    must(std::fs::write(
        &list_in,
        ".text\n.globl entry\nentry:\nnop\nret\n",
    ));
    let stdout_list = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["-a", "-o"])
            .arg(&list_out)
            .arg(&list_in)
            .output(),
    );
    assert!(
        stdout_list.status.success(),
        "{}",
        String::from_utf8_lossy(&stdout_list.stderr)
    );
    let stdout_text = String::from_utf8_lossy(&stdout_list.stdout);
    assert!(stdout_text.contains("GAS LISTING"), "{stdout_text}");
    assert!(stdout_text.contains("90"), "{stdout_text}");
    assert!(stdout_text.contains("C3"), "{stdout_text}");
    assert!(stdout_text.contains("DEFINED SYMBOLS"), "{stdout_text}");

    let file_list = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .arg(format!("-al={}", list_file.display()))
            .arg("-o")
            .arg(&list_out)
            .arg(&list_in)
            .output(),
    );
    assert!(
        file_list.status.success(),
        "{}",
        String::from_utf8_lossy(&file_list.stderr)
    );
    assert_eq!(file_list.stdout, []);
    let listing_text = must(std::fs::read_to_string(&list_file));
    assert!(listing_text.contains("nop"), "{listing_text}");
    assert!(listing_text.contains("ret"), "{listing_text}");

    must(std::fs::remove_dir_all(dir));
}

#[test]
fn gnu_compat_flags_endianness_bitness_and_data_folding_work_via_cli() {
    let dir = temp_dir("cli-gnu-compat-flags");
    let input = dir.join("prog.s");
    let output = dir.join("prog.o");
    must(std::fs::write(&input, ".text\nnop\n.data\n.byte 0x77\n"));

    let compat = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args([
                "-g",
                "--gdwarf-5",
                "-march=x86-64",
                "-R",
                "--size-check=warning",
                "--multibyte-handling=warn",
                "--compress-debug-sections=zlib",
                "-o",
            ])
            .arg(&output)
            .arg(&input)
            .output(),
    );
    assert!(
        compat.status.success(),
        "{}",
        String::from_utf8_lossy(&compat.stderr)
    );
    let compat_object = must(std::fs::read(&output));
    let elf = must(ElfFile::parse(&compat_object));
    let text_hdr = must_some(
        elf.section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text")),
    );
    let text = must_some(
        elf.sections
            .iter()
            .find(|section| section.header_index == text_hdr.index),
    );
    assert_eq!(text.data, [0x90, 0x77]);

    // --32 produces ELF32 EM_386 (machine = 3)
    let x86_32_in = dir.join("x86_32.s");
    let x86_32_out = dir.join("x86_32.o");
    must(std::fs::write(&x86_32_in, ".data\n.long 0x12345678\n"));
    let x86_32 = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["--32", "-o"])
            .arg(&x86_32_out)
            .arg(&x86_32_in)
            .output(),
    );
    assert!(
        x86_32.status.success(),
        "{}",
        String::from_utf8_lossy(&x86_32.stderr)
    );
    let x86_32_bytes = must(std::fs::read(&x86_32_out));
    assert_eq!(x86_32_bytes.get(4), Some(&1)); // ELFCLASS32
    let x86_32_elf = must(ElfFile::parse(&x86_32_bytes));
    assert_eq!(x86_32_elf.header.machine, ElfMachine::X86);

    // -EB / -EL endianness overrides
    let mips_in = dir.join("mips.s");
    let little_out = dir.join("mips_le.o");
    let big_out = dir.join("mips_be.o");
    must(std::fs::write(&mips_in, ".data\n.long 0x11223344\n"));
    let little_run = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["--target=mips-linux-gnu", "-EL", "-o"])
            .arg(&little_out)
            .arg(&mips_in)
            .output(),
    );
    assert!(
        little_run.status.success(),
        "{}",
        String::from_utf8_lossy(&little_run.stderr)
    );
    assert_eq!(must(std::fs::read(&little_out)).get(5), Some(&1)); // ELFDATA2LSB

    let big_run = must(
        Command::new(env!("CARGO_BIN_EXE_stratum-gas-as"))
            .args(["--target=mipsel-linux-gnu", "-EB", "-o"])
            .arg(&big_out)
            .arg(&mips_in)
            .output(),
    );
    assert!(
        big_run.status.success(),
        "{}",
        String::from_utf8_lossy(&big_run.stderr)
    );
    assert_eq!(must(std::fs::read(&big_out)).get(5), Some(&2)); // ELFDATA2MSB

    must(std::fs::remove_dir_all(dir));
}

#[test]
fn binary_prints_version_and_embedded_license_notices() {
    let bin = env!("CARGO_BIN_EXE_stratum-gas-as");

    for flag in ["--version", "-version"] {
        let version = must(Command::new(bin).arg(flag).output());
        assert!(version.status.success(), "{flag}");
        assert!(version.stderr.is_empty(), "{flag}");
        let version_out = String::from_utf8_lossy(&version.stdout);
        assert!(
            version_out.contains("Stratum assembler"),
            "{flag}: {version_out}"
        );
        assert!(
            version_out.contains("Apache-2.0 OR MIT"),
            "{flag}: {version_out}"
        );
    }

    for flag in ["--license", "--third-party-notices"] {
        let license = must(Command::new(bin).arg(flag).output());
        assert!(license.status.success(), "{flag}");
        assert!(license.stderr.is_empty(), "{flag}");
        let license_out = String::from_utf8_lossy(&license.stdout);
        assert!(license_out.contains("MIT License"), "{flag}");
        assert!(license_out.contains("Apache License"), "{flag}");
        assert!(license_out.contains("Third-Party Notices"), "{flag}");
        assert_eq!(license_out, stratum_gas_as::license_notice());
    }
}

#[test]
fn public_library_api_response_files_and_listing_options_work() {
    let dir = temp_dir("lib-api-surface");

    assert!(stratum_gas_as::usage().contains("usage: stratum-gas-as"));
    let ok_obj = must(stratum_gas_as::assemble_source(".text\nnop\n", &[]));
    assert!(ok_obj.starts_with(b"\x7fELF"));
    assert!(stratum_gas_as::assemble_source(".bogus_directive\n", &[]).is_err());

    let rsp = dir.join("args.rsp");
    must(std::fs::write(&rsp, "-w input.s\n"));
    let expanded = must(stratum_gas_as::expand_response_files(&[format!(
        "@{}",
        rsp.display()
    )]));
    assert_eq!(expanded, ["-w", "input.s"]);

    let over_limit = vec![String::from("-w"); 65_537];
    assert!(stratum_gas_as::expand_response_files(&over_limit).is_err());

    let listing_in = dir.join("listing.s");
    let listing_out = dir.join("listing.o");
    let listing_file = dir.join("listing.lst");
    must(std::fs::write(
        &listing_in,
        ".file 1 \"demo.s\"\n.data\n.long 0x11223344\n.quad HEX\n",
    ));
    let listing_args = [
        String::from("--target=i686-linux-gnu"),
        String::from("--64"),
        String::from("--elf-stt-common=yes"),
        String::from("--defsym=HEX=0X1a"),
        format!("-adgl={}", listing_file.display()),
        String::from("--listing-lhs-width=8"),
        String::from("--listing-rhs-width=40"),
        String::from("--listing-cont-lines=2"),
        String::from("-o"),
        listing_out.display().to_string(),
        listing_in.display().to_string(),
    ];
    assert_eq!(stratum_gas_as::run_args(&listing_args), 0);
    let listing_text = must(std::fs::read_to_string(&listing_file));
    assert!(
        listing_text.contains("GENERAL INFORMATION:"),
        "{listing_text}"
    );
    assert!(listing_text.contains("44332211"), "{listing_text}");
    assert!(!listing_text.contains(".file 1"), "{listing_text}");

    assert_eq!(
        stratum_gas_as::run_args(&[String::from("--listing-lhs-width=bad")]),
        1
    );
    assert_eq!(
        stratum_gas_as::run_args(&[String::from("--defsym=A=bad")]),
        1
    );
    assert_eq!(
        stratum_gas_as::run_args(&[
            String::from("--target=unknown-triple"),
            String::from("-o"),
            listing_out.display().to_string(),
            listing_in.display().to_string(),
        ]),
        1
    );

    must(std::fs::remove_dir_all(dir));
}

#[test]
fn data_folding_section_forms_and_include_diagnostics_work_via_run_args() {
    let dir = temp_dir("lib-fold-and-includes");

    let fold_in = dir.join("fold.s");
    let fold_out = dir.join("fold.o");
    must(std::fs::write(
        &fold_in,
        ".text\nnop\n.section .data,\"aw\",@progbits\n.byte 0x11\n.section \".data\"\n.byte 0x22\n",
    ));
    assert_eq!(
        stratum_gas_as::run_args(&[
            String::from("-R"),
            String::from("-o"),
            fold_out.display().to_string(),
            fold_in.display().to_string(),
        ]),
        0
    );
    let fold_obj = must(std::fs::read(&fold_out));
    let fold_elf = must(ElfFile::parse(&fold_obj));
    let text_hdr = must_some(
        fold_elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text")),
    );
    let text = must_some(
        fold_elf
            .sections
            .iter()
            .find(|section| section.header_index == text_hdr.index),
    );
    assert_eq!(text.data, [0x90, 0x11, 0x22]);

    let inc_dir = dir.join("inc");
    let sub_dir = inc_dir.join("subdir");
    must(std::fs::create_dir_all(&sub_dir));
    must(std::fs::write(inc_dir.join("first.s"), ".byte 1\n"));
    must(std::fs::write(
        inc_dir.join("second.s"),
        ".warning \"from second\"\n.byte 2\n",
    ));
    must(std::fs::write(inc_dir.join("bad_utf8.s"), [0xff_u8, 0xfe]));

    let inc_main = dir.join("inc_main.s");
    let inc_out = dir.join("inc_main.o");
    must(std::fs::write(
        &inc_main,
        ".data\n.include \"first.s\"\n.include \"second.s\"\n",
    ));
    assert_eq!(
        stratum_gas_as::run_args(&[
            String::from("-I"),
            inc_dir.display().to_string(),
            String::from("-o"),
            inc_out.display().to_string(),
            inc_main.display().to_string(),
        ]),
        0
    );

    let inc_dir_err = dir.join("inc_dir_err.s");
    must(std::fs::write(&inc_dir_err, ".include \"subdir\"\n"));
    assert_eq!(
        stratum_gas_as::run_args(&[
            String::from("-I"),
            inc_dir.display().to_string(),
            String::from("-o"),
            inc_out.display().to_string(),
            inc_dir_err.display().to_string(),
        ]),
        1
    );

    let inc_utf8_err = dir.join("inc_utf8_err.s");
    must(std::fs::write(&inc_utf8_err, ".include \"bad_utf8.s\"\n"));
    assert_eq!(
        stratum_gas_as::run_args(&[
            String::from("-I"),
            inc_dir.display().to_string(),
            String::from("-o"),
            inc_out.display().to_string(),
            inc_utf8_err.display().to_string(),
        ]),
        1
    );

    must(std::fs::remove_dir_all(dir));
}

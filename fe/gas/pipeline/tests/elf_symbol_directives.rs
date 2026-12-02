//! Integration tests (`elf_symbol_directives`) for `stratum_gas`.

use stratum_asm::AsmTarget;
use stratum_elf::{ElfFile, ElfSectionIndex, ElfSymbolBind, ElfSymbolType, ElfSymbolVisibility};
use stratum_gas::{Options, assemble};
use stratum_oir::TargetSpec;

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

fn assemble_elf(source: &str) -> Vec<u8> {
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    must(
        stratum_gas_emit::write_elf(&result.module, &result.layout),
        "ELF emission failed",
    )
}

fn parse_elf(source: &str) -> ElfFile<'static> {
    let bytes = assemble_elf(source).into_boxed_slice();
    must(ElfFile::parse(Box::leak(bytes)), "ELF parsing failed")
}

#[test]
fn localized_common_alignment_and_unique_section_headers_match_gnu_facts() {
    let invalid = assemble(
        ".local local\n.comm local,4,3\n",
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(invalid.has_errors());

    let common = parse_elf(".comm global,4,3\n");
    let global = must_some(
        common
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"global")),
        "missing global common symbol",
    );
    assert_eq!(global.section_index, ElfSectionIndex::Common.raw());
    assert_eq!(global.value, 3);
    assert_eq!(global.size, 4);

    let unique = parse_elf(concat!(
        ".section .duplicate,\"a\",@progbits,unique,1\n.byte 1\n",
        ".section .duplicate,\"a\",@progbits,unique,2\n.byte 2\n",
        ".section .duplicate,\"a\",@progbits,unique,1\n.byte 3\n",
    ));
    let headers: Vec<_> = unique
        .section_headers
        .iter()
        .filter(|header| header.name.as_deref() == Some(b".duplicate"))
        .collect();
    assert_eq!(headers.len(), 2);
    let bytes: Vec<_> = headers
        .iter()
        .map(|header| {
            must_some(
                unique
                    .sections
                    .iter()
                    .find(|section| section.header_index == header.index),
                "missing unique section payload",
            )
            .data
            .clone()
        })
        .collect();
    assert_eq!(bytes, [vec![1, 3], vec![2]]);
}

#[test]
fn quoted_control_section_names_do_not_alias_unique_sections_during_elf_emission() {
    let elf = parse_elf(concat!(
        ".section \".duplicate\\0011\",\"a\",@progbits\n",
        "ordinary:\n.byte 1\n",
        ".section .duplicate,\"a\",@progbits,unique,7\n",
        "synthetic:\n.byte 2\n",
        ".section \".duplicate\\0011\",\"a\",@progbits\n.byte 3\n",
        ".section .duplicate,\"a\",@progbits,unique,7\n.byte 4\n",
    ));
    let section = |name: &[u8]| {
        must_some(
            elf.section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(name)),
            "missing collision-regression section",
        )
    };
    let ordinary_section = section(b".duplicate\x011");
    let synthetic_section = section(b".duplicate");
    assert_ne!(ordinary_section.index, synthetic_section.index);
    let data = |index| {
        must_some(
            elf.sections
                .iter()
                .find(|section| section.header_index == index),
            "missing collision-regression payload",
        )
        .data
        .as_slice()
    };
    assert_eq!(data(ordinary_section.index), [1, 3]);
    assert_eq!(data(synthetic_section.index), [2, 4]);

    let symbol_section = |name: &[u8]| {
        must_some(
            elf.symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(name)),
            "missing collision-regression symbol",
        )
        .section_index
    };
    assert_eq!(symbol_section(b"ordinary"), ordinary_section.index);
    assert_eq!(symbol_section(b"synthetic"), synthetic_section.index);
}

#[test]
fn symver_markers_remove_and_propagate_exact_gnu_symbol_metadata() {
    let elf = parse_elf(concat!(
        ".text\n",
        ".globl one\n.type one,@function\n.hidden one\n",
        "one:\n.byte 1\n.size one,.-one\n.symver one,alias1@V1\n",
        ".globl two\n.type two,@object\n.protected two\n",
        "two:\n.byte 2\n.size two,.-two\n.symver two,alias2@@V2\n",
        ".weak three\n.type three,@function\n.internal three\n",
        "three:\n.byte 3\n.size three,.-three\n.symver three,alias3@@@V3\n",
    ));
    let symbol = |name: &[u8]| {
        elf.symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(name))
    };
    assert!(symbol(b"one").is_some());
    assert!(symbol(b"two").is_some());
    assert!(symbol(b"three").is_none());
    let alias1 = must_some(symbol(b"alias1@V1"), "missing single-at alias");
    assert_eq!(alias1.symbol_type, ElfSymbolType::Function);
    assert_eq!(alias1.bind, ElfSymbolBind::Global);
    assert_eq!(alias1.visibility, ElfSymbolVisibility::Hidden);
    assert_eq!(alias1.size, 1);
    let alias2 = must_some(symbol(b"alias2@@V2"), "missing double-at alias");
    assert_eq!(alias2.symbol_type, ElfSymbolType::Object);
    assert_eq!(alias2.visibility, ElfSymbolVisibility::Protected);
    let alias3 = must_some(symbol(b"alias3@@V3"), "missing triple-at alias");
    assert_eq!(alias3.symbol_type, ElfSymbolType::Function);
    assert_eq!(alias3.bind, ElfSymbolBind::Weak);
    assert_eq!(alias3.visibility, ElfSymbolVisibility::Internal);

    let removed = parse_elf(concat!(
        ".text\n.globl base\n.type base,@function\nbase:\nret\n",
        ".data\n.quad base\n.symver base,alias@VER,remove\n",
    ));
    assert!(
        removed
            .symbols
            .iter()
            .all(|symbol| symbol.name.as_deref() != Some(b"base"))
    );
    let alias = must_some(
        removed
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"alias@VER")),
        "missing removed symver alias",
    );
    let relocation = must_some(removed.relocations.first(), "missing symver relocation");
    assert_eq!(relocation.symbol, u64::from(alias.index));
}

#[test]
fn weakref_relocations_target_only_the_gnu_weak_or_defined_symbol() {
    for source in [
        ".weakref foo,bar\n.data\n.quad foo\n",
        ".data\n.quad foo\n.weakref foo,bar\n",
        ".weakref foo,bar\n.text\ncall foo\n",
    ] {
        let elf = parse_elf(source);
        assert!(
            elf.symbols
                .iter()
                .all(|symbol| symbol.name.as_deref() != Some(b"foo"))
        );
        let bar = must_some(
            elf.symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(b"bar")),
            "missing weakref target",
        );
        assert_eq!(bar.bind, ElfSymbolBind::Weak);
        assert_eq!(bar.section_index, ElfSectionIndex::Undef.raw());
        assert_eq!(
            must_some(elf.relocations.first(), "missing weakref relocation").symbol,
            u64::from(bar.index)
        );
    }

    let defined = parse_elf(concat!(
        ".weakref foo,bar\n.data\n.quad foo\n",
        ".text\n.type bar,@function\nbar:\nret\n",
    ));
    assert!(
        defined
            .symbols
            .iter()
            .all(|symbol| symbol.name.as_deref() != Some(b"foo"))
    );
    let bar = must_some(
        defined
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"bar")),
        "missing defined weakref target",
    );
    assert_eq!(bar.bind, ElfSymbolBind::Local);
    assert_ne!(bar.section_index, ElfSectionIndex::Undef.raw());
}

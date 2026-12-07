//! Integration tests (`powerpc_systemz_sparc_directives`) for `stratum_gas`.

use stratum_asm::{AsmBridge, AsmTarget, ObjectLowering};
use stratum_asm_targets::backend_for_family;
use stratum_elf::{ElfFile, ElfRelocationType, ElfSymbolBind, ElfSymbolType};
use stratum_gas::{Options, assemble};
use stratum_oir::{BinaryFormat, RelocKind, SymbolKind, TargetSpec};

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

fn lower(
    source: &str,
    spec: TargetSpec,
) -> Option<(
    stratum_oir::ObjectModule,
    ObjectLowering<stratum_asm_targets::AnyTargetBackend>,
)> {
    let result = assemble(source, AsmTarget::from_spec(spec), &Options::new());
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = bridge
        .lower_to_oir(&result.module, BinaryFormat::Elf)
        .ok()?;
    Some((object, bridge))
}

#[test]
fn powerpc64_elfv2_header_and_local_entry_survive_native_and_bridge_round_trips() {
    let (object, bridge) = require_some(
        lower(
            concat!(
                ".abiversion 2\n",
                ".machine \"power8\"\n",
                ".machine push\n",
                ".machine altivec\n",
                ".machine pop\n",
                ".text\n",
                ".globl foo\n",
                ".type foo,@function\n",
                "foo:\n",
                "nop\n",
                ".localentry foo,.-foo\n",
            ),
            TargetSpec::powerpc64le(),
        ),
        "lowered PowerPC64 object",
    );
    assert_eq!(
        require_some(object.elf(), "PowerPC64 ELF facts").header_flags,
        2
    );
    let (_, foo) = require_some(
        object
            .symbols()
            .find(|(_, symbol)| object.resolve(symbol.name).ok() == Some("foo")),
        "PowerPC64 foo symbol",
    );
    assert_eq!(foo.kind, SymbolKind::Function);
    assert_eq!(foo.flags.elf_other, 0x40);
    let (_, text) = require_some(
        object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".text")),
        "PowerPC64 text section",
    );
    assert_eq!(text.data, [0x00, 0x00, 0x00, 0x60]);

    let bytes = require_ok(stratum_elf::write(&object), "write PowerPC64 ELF");
    let native = require_ok(ElfFile::parse(&bytes), "parse PowerPC64 ELF");
    assert_eq!(native.header.flags, 2);
    let foo = require_some(
        native
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"foo")),
        "native PowerPC64 foo symbol",
    );
    assert_eq!(foo.symbol_type, ElfSymbolType::Function);
    assert_eq!(foo.other, 0x40);

    let reparsed = require_ok(stratum_elf::read(&bytes), "project PowerPC64 ELF");
    let (_, reparsed_foo) = require_some(
        reparsed
            .symbols()
            .find(|(_, symbol)| reparsed.resolve(symbol.name).ok() == Some("foo")),
        "reparsed PowerPC64 foo symbol",
    );
    assert_eq!(reparsed_foo.flags.elf_other, 0x40);
    let raised = require_ok(bridge.raise_from_oir(&reparsed), "raise PowerPC64 OIR");
    let lowered = require_ok(
        bridge.lower_to_oir(&raised, BinaryFormat::Elf),
        "relower PowerPC64 assembly",
    );
    assert_eq!(
        require_ok(stratum_elf::write(&lowered), "rewrite PowerPC64 ELF"),
        bytes
    );
}

#[test]
fn systemz_machine_modes_accept_normal_compiler_input_and_emit_s390x_elf() {
    let (object, bridge) = require_some(
        lower(
            concat!(
                ".machine \"z13+nohtm+vx\"\n",
                ".machinemode push\n",
                ".machinemode esa\n",
                ".machinemode pop\n",
                ".text\n",
                ".globl foo\n",
                ".type foo,@function\n",
                "foo:\n",
                "br %r14\n",
            ),
            TargetSpec::s390x(),
        ),
        "lowered SystemZ object",
    );
    assert_eq!(object.elf().map(|facts| facts.header_flags), None);
    let bytes = require_ok(stratum_elf::write(&object), "write SystemZ ELF");
    let native = require_ok(ElfFile::parse(&bytes), "parse SystemZ ELF");
    assert_eq!(native.header.flags, 0);
    let text = require_some(
        native.sections.iter().find(|section| {
            native
                .section_headers
                .iter()
                .find(|header| header.index == section.header_index)
                .and_then(|header| header.name.as_deref())
                == Some(b".text")
        }),
        "native SystemZ text section",
    );
    assert_eq!(text.data, [0x07, 0xfe]);

    let reparsed = require_ok(stratum_elf::read(&bytes), "project SystemZ ELF");
    let raised = require_ok(bridge.raise_from_oir(&reparsed), "raise SystemZ OIR");
    let lowered = require_ok(
        bridge.lower_to_oir(&raised, BinaryFormat::Elf),
        "relower SystemZ assembly",
    );
    assert_eq!(
        require_ok(stratum_elf::write(&lowered), "rewrite SystemZ ELF"),
        bytes
    );
}

#[test]
fn sparc_v9_type_marker_and_global_register_symbols_round_trip_exactly() {
    let (object, bridge) = require_some(
        lower(
            concat!(
                "# whole-line compiler comment\n",
                ".proc 04\n",
                ".text\n",
                ".globl foo\n",
                ".type foo,#function\n",
                "foo:\n",
                ".register %g2,#scratch\n",
                ".register %g3,#ignore\n",
                ".register %g6,appreg\n",
                "nop\n",
            ),
            TargetSpec::sparc64(),
        ),
        "lowered SPARC64 object",
    );
    let register_symbols = object
        .symbols()
        .filter(|(_, symbol)| symbol.flags.elf_type == Some(13))
        .filter_map(|(_, symbol)| {
            object
                .resolve(symbol.name)
                .ok()
                .map(|name| (name, symbol.value))
        })
        .collect::<Vec<_>>();
    assert_eq!(register_symbols, [("", 2), ("appreg", 6)]);
    let (_, text) = require_some(
        object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".text")),
        "SPARC64 text section",
    );
    assert_eq!(text.data, [0x01, 0x00, 0x00, 0x00]);

    let bytes = require_ok(stratum_elf::write(&object), "write SPARC64 ELF");
    let native = require_ok(ElfFile::parse(&bytes), "parse SPARC64 ELF");
    let native_registers = native
        .symbols
        .iter()
        .filter(|symbol| symbol.symbol_type.raw() == 13)
        .map(|symbol| {
            (
                symbol.name.as_deref().unwrap_or_default(),
                symbol.value,
                symbol.bind,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        native_registers,
        [
            (b"".as_slice(), 2, ElfSymbolBind::Global),
            (b"appreg".as_slice(), 6, ElfSymbolBind::Global),
        ]
    );

    let reparsed = require_ok(stratum_elf::read(&bytes), "project SPARC64 ELF");
    assert_eq!(
        reparsed
            .symbols()
            .filter(|(_, symbol)| symbol.flags.elf_type == Some(13))
            .count(),
        2
    );
    let raised = require_ok(bridge.raise_from_oir(&reparsed), "raise SPARC64 OIR");
    let lowered = require_ok(
        bridge.lower_to_oir(&raised, BinaryFormat::Elf),
        "relower SPARC64 assembly",
    );
    assert_eq!(
        require_ok(stratum_elf::write(&lowered), "rewrite SPARC64 ELF"),
        bytes
    );
}

#[test]
fn sparc_v9_xword_emits_one_big_endian_64_bit_value_and_v8_rejects_it() {
    let Some((object, _)) = lower(".data\n.xword 0x1122334455667788\n", TargetSpec::sparc64())
    else {
        eprintln!("SPARC64 .xword failed to lower");
        std::process::abort();
    };
    let Some((_, data)) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".data"))
    else {
        eprintln!("SPARC64 .xword did not create .data");
        std::process::abort();
    };
    assert_eq!(data.data, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);

    let sparc_v8 = assemble(
        ".data\n.xword 0x1122334455667788\n",
        AsmTarget::from_spec(TargetSpec::sparc()),
        &Options::new(),
    );
    assert!(sparc_v8.has_errors(), "SPARC V8 accepted V9-only .xword");
}

#[test]
fn powerpc64_tc_lowers_to_an_addr64_relocation_in_the_toc() {
    let Some((object, _)) = lower(
        ".section .toc,\"aw\",@progbits\n.tc ext[TC],ext\n",
        TargetSpec::powerpc64le(),
    ) else {
        eprintln!("PowerPC64 .tc failed to lower");
        std::process::abort();
    };
    let Some((_, toc)) = object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".toc"))
    else {
        eprintln!("PowerPC64 .tc did not create .toc");
        std::process::abort();
    };
    assert_eq!(toc.data, [0; 8]);

    let Some((_, relocation)) = object.relocations().next() else {
        eprintln!("PowerPC64 .tc did not create a relocation");
        std::process::abort();
    };
    assert_eq!(object.relocations().count(), 1);
    assert_eq!(relocation.kind, RelocKind::Absolute64);
    assert_eq!(relocation.offset, 0);
    assert_eq!(relocation.addend, 0);
    let symbol = object.symbol(relocation.symbol);
    let symbol_name = object.resolve(symbol.name);
    assert_eq!(symbol_name.ok(), Some("ext"));

    let elf = stratum_elf::write(&object);
    let Ok(elf) = elf else {
        eprintln!("PowerPC64 .tc ELF write failed: {:?}", elf.err());
        std::process::abort();
    };
    let native = ElfFile::parse(&elf);
    let Ok(native) = native else {
        eprintln!("PowerPC64 .tc ELF parse failed: {:?}", native.err());
        std::process::abort();
    };
    let Some(native_relocation) = native.relocations.first() else {
        eprintln!("PowerPC64 .tc ELF lost its relocation");
        std::process::abort();
    };
    assert_eq!(native.relocations.len(), 1);
    assert_eq!(
        native_relocation.relocation_type,
        ElfRelocationType::RPpc64Addr64
    );
}

//! Integration tests (`compiler_data_directives`) for `stratum_gas`.

use stratum_asm::{AsmBridge, AsmTarget, IsaFamily, ObjectLowering};
use stratum_asm_targets::backend_for_family;
use stratum_elf::{ElfFile, ElfMachine, ElfSectionFlags, ElfSectionType, ElfSymbolType};
use stratum_gas::{Options, assemble};
use stratum_oir::{
    Architecture, BinaryFormat, Endianness, ObjectKind, ObjectModule, RelocKind, Relocation,
    Section, SectionFlags, SectionKind, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind,
    TargetSpec,
};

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

fn lower(source: &str, spec: TargetSpec) -> ObjectModule {
    let result = assemble(source, AsmTarget::from_spec(spec), &Options::new());
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    require_ok(
        ObjectLowering::new(backend_for_family(result.module.target().family))
            .lower_to_oir(&result.module, BinaryFormat::Elf),
        "lower assembly",
    )
}

#[test]
fn z80_nop_assembles_writes_reads_raises_and_relowers_as_elf32() {
    let result = assemble(
        ".text\nnop\n",
        AsmTarget::from_spec(TargetSpec::z80()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let bridge = ObjectLowering::new(backend_for_family(IsaFamily::Z80));
    let object = require_ok(
        bridge.lower_to_oir(&result.module, BinaryFormat::Elf),
        "lower Z80 nop",
    );
    assert_eq!(object.target(), TargetSpec::z80());
    assert_eq!(section_data(&object, ".text"), Some(&[0][..]));

    let bytes = require_ok(stratum_elf::write(&object), "write Z80 ELF");
    let native = require_ok(ElfFile::parse(&bytes), "parse Z80 ELF");
    assert_eq!(native.header.machine, ElfMachine::Z80);
    assert_eq!(bytes.get(4), Some(&1), "Z80 uses ELFCLASS32");

    let reparsed = require_ok(stratum_elf::read(&bytes), "read Z80 ELF");
    assert_eq!(reparsed.target(), TargetSpec::z80());
    assert_eq!(section_data(&reparsed, ".text"), Some(&[0][..]));
    let raised = require_ok(bridge.raise_from_oir(&reparsed), "raise Z80 ELF");
    let lowered = require_ok(
        bridge.lower_to_oir(&raised, BinaryFormat::Elf),
        "relower Z80 ELF",
    );
    assert_eq!(section_data(&lowered, ".text"), Some(&[0][..]));
    assert_eq!(
        require_ok(stratum_elf::write(&reparsed), "rewrite Z80 ELF"),
        bytes
    );

    let pdp11 = ObjectModule::new(BinaryFormat::Elf, TargetSpec::pdp11());
    assert!(stratum_elf::write(&pdp11).is_err());
}

fn section_data<'a>(object: &'a ObjectModule, name: &str) -> Option<&'a [u8]> {
    object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(name))
        .map(|(_, section)| section.data.as_slice())
}

fn expected_i32_bytes(value: i32, endian: Endianness) -> [u8; 4] {
    match endian {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

fn assert_abs32_elf_round_trip(spec: TargetSpec, raw: u32, explicit_addend: bool) {
    let result = assemble(
        ".data\n.long ext+4\n",
        AsmTarget::from_spec(spec),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{spec:?}: {:?}", result.diagnostics);
    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = require_ok(
        bridge.lower_to_oir(&result.module, BinaryFormat::Elf),
        "lower absolute relocation",
    );
    let expected_data = if explicit_addend {
        [0; 4]
    } else {
        expected_i32_bytes(4, spec.endian)
    };
    let mut expected_section_data = expected_data.to_vec();
    if matches!(spec.arch, Architecture::Mips | Architecture::Mips64) {
        expected_section_data.resize(16, 0);
    }
    assert_eq!(
        section_data(&object, ".data"),
        Some(expected_section_data.as_slice()),
        "{spec:?}"
    );
    let (relocation_id, relocation) =
        require_some(object.relocations().next(), "absolute relocation");
    assert_eq!(relocation.kind, RelocKind::Absolute32, "{spec:?}");
    assert_eq!(object.relocation_width(relocation_id), Some(4), "{spec:?}");
    assert_eq!(
        object.relocation_explicit_addend(relocation_id),
        Some(explicit_addend),
        "{spec:?}"
    );
    assert_eq!(relocation.addend, if explicit_addend { 4 } else { 0 });

    let bytes = require_ok(stratum_elf::write(&object), "write absolute relocation ELF");
    let native = require_ok(ElfFile::parse(&bytes), "parse absolute relocation ELF");
    let native_relocation = require_some(native.relocations.first(), "native relocation");
    assert_eq!(native_relocation.relocation_type.raw(), raw, "{spec:?}");
    assert_eq!(native_relocation.addend, explicit_addend.then_some(4));

    let reparsed = require_ok(stratum_elf::read(&bytes), "read absolute relocation ELF");
    let (reparsed_id, reparsed_relocation) =
        require_some(reparsed.relocations().next(), "reparsed relocation");
    assert_eq!(reparsed_relocation.kind, RelocKind::Absolute32, "{spec:?}");
    assert_eq!(reparsed.relocation_width(reparsed_id), Some(4), "{spec:?}");
    let raised = require_ok(
        bridge.raise_from_oir(&reparsed),
        "raise absolute relocation ELF",
    );
    let lowered = require_ok(
        bridge.lower_to_oir(&raised, BinaryFormat::Elf),
        "relower absolute relocation ELF",
    );
    assert_eq!(
        require_ok(
            stratum_elf::write(&lowered),
            "rewrite absolute relocation ELF"
        ),
        bytes,
        "{spec:?}"
    );
}

#[derive(Clone, Copy)]
struct ScalarRelocationExpectation {
    kind: RelocKind,
    raw: u32,
    width: u8,
    addend: i64,
    explicit_addend: bool,
    pc_relative: Option<bool>,
}

fn assert_scalar_elf_round_trip(
    spec: TargetSpec,
    source: &str,
    expected: ScalarRelocationExpectation,
) {
    let result = assemble(source, AsmTarget::from_spec(spec), &Options::new());
    assert!(!result.has_errors(), "{spec:?}: {:?}", result.diagnostics);
    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    let object = require_ok(
        bridge.lower_to_oir(&result.module, BinaryFormat::Elf),
        "lower scalar relocation",
    );
    assert_eq!(object.relocations().count(), 1, "{spec:?} {source:?}");
    let (relocation_id, relocation) =
        require_some(object.relocations().next(), "scalar relocation");
    assert_eq!(relocation.kind, expected.kind, "{spec:?} {source:?}");
    assert_eq!(
        relocation.addend,
        if expected.explicit_addend {
            expected.addend
        } else {
            0
        },
        "{spec:?} {source:?}"
    );
    assert_eq!(
        object.relocation_width(relocation_id),
        Some(expected.width),
        "{spec:?} {source:?}"
    );
    assert_eq!(
        object.relocation_explicit_addend(relocation_id),
        Some(expected.explicit_addend),
        "{spec:?} {source:?}"
    );
    assert_eq!(
        object.relocation_pc_relative(relocation_id),
        expected.pc_relative,
        "{spec:?} {source:?}"
    );

    let bytes = require_ok(stratum_elf::write(&object), "write scalar relocation ELF");
    let native = require_ok(ElfFile::parse(&bytes), "parse scalar relocation ELF");
    let native_relocation = require_some(native.relocations.first(), "native scalar relocation");
    assert_eq!(
        native_relocation.relocation_type.raw(),
        expected.raw,
        "{spec:?} {source:?}"
    );
    assert_eq!(
        native_relocation.addend,
        expected.explicit_addend.then_some(expected.addend),
        "{spec:?} {source:?}"
    );

    let reparsed = require_ok(stratum_elf::read(&bytes), "read scalar relocation ELF");
    let (reparsed_id, reparsed_relocation) =
        require_some(reparsed.relocations().next(), "reparsed scalar relocation");
    assert_eq!(
        reparsed_relocation.kind, expected.kind,
        "{spec:?} {source:?}"
    );
    assert_eq!(
        reparsed.relocation_width(reparsed_id),
        Some(expected.width),
        "{spec:?} {source:?}"
    );
    let raised = require_ok(
        bridge.raise_from_oir(&reparsed),
        "raise scalar relocation ELF",
    );
    let lowered = require_ok(
        bridge.lower_to_oir(&raised, BinaryFormat::Elf),
        "relower scalar relocation ELF",
    );
    assert_eq!(
        require_ok(
            stratum_elf::write(&lowered),
            "rewrite scalar relocation ELF"
        ),
        bytes,
        "{spec:?} {source:?}"
    );
}

fn little_i32_values(object: &ObjectModule, name: &str) -> Vec<i32> {
    section_data(object, name).map_or_else(Vec::new, |data| {
        data.as_chunks::<4>()
            .0
            .iter()
            .map(|&bytes| i32::from_le_bytes(bytes))
            .collect()
    })
}

#[test]
fn generic_absolute_data_relocations_write_read_raise_and_relower_for_all_elf_targets() {
    for (spec, raw, explicit_addend) in [
        (TargetSpec::x86(), 1, false),
        (TargetSpec::x86_64(), 10, true),
        (TargetSpec::arm(), 2, false),
        (TargetSpec::aarch64(), 258, true),
        (TargetSpec::ia64(), 0x25, true),
        (TargetSpec::riscv32(), 1, true),
        (TargetSpec::riscv64(), 1, true),
        (TargetSpec::powerpc(), 1, true),
        (TargetSpec::powerpc64(), 1, true),
        (TargetSpec::mips(), 2, false),
        (TargetSpec::mips64(), 2, true),
        (TargetSpec::sparc(), 3, true),
        (TargetSpec::sparc64(), 3, true),
        (TargetSpec::s390x(), 4, true),
        (TargetSpec::alpha(), 1, true),
        (TargetSpec::parisc(), 1, true),
        (TargetSpec::parisc64(), 1, true),
        (TargetSpec::loongarch32(), 1, true),
        (TargetSpec::loongarch64(), 1, true),
        (TargetSpec::superh(), 1, true),
        (TargetSpec::avr(), 1, true),
        (TargetSpec::msp430(), 1, true),
        (TargetSpec::m68k(), 1, true),
        (TargetSpec::bpf(), 3, false),
        (TargetSpec::arc(), 4, true),
        (TargetSpec::csky(), 1, true),
        (TargetSpec::h8300(), 1, true),
        (TargetSpec::m32r(), 34, true),
        (TargetSpec::m68hc11(), 6, false),
        (TargetSpec::bfin(), 0x12, true),
        (TargetSpec::cr16(), 3, true),
        (TargetSpec::cris(), 3, true),
        (TargetSpec::crx(), 15, true),
        (TargetSpec::d10v(), 6, false),
        (TargetSpec::d30v(), 12, true),
        (TargetSpec::epiphany(), 3, true),
        (TargetSpec::fr30(), 3, true),
        (TargetSpec::frv(), 1, true),
        (TargetSpec::ft32(), 1, true),
        (TargetSpec::ip2k(), 2, true),
        (TargetSpec::iq2000(), 2, true),
        (TargetSpec::kvx(), 2, true),
        (TargetSpec::lm32(), 3, true),
        (TargetSpec::m32c(), 3, true),
        (TargetSpec::mcore(), 1, true),
        (TargetSpec::mep(), 4, true),
        (TargetSpec::metag(), 2, true),
        (TargetSpec::microblaze(), 1, true),
        (TargetSpec::mn10200(), 1, true),
        (TargetSpec::mn10300(), 1, true),
        (TargetSpec::moxie(), 1, true),
        (TargetSpec::mt(), 2, true),
        (TargetSpec::hexagon(), 6, true),
        (TargetSpec::xtensa(), 1, true),
    ] {
        assert_abs32_elf_round_trip(spec, raw, explicit_addend);
    }
}

#[test]
fn narrow_absolute_data_relocations_use_target_abi_types() {
    for (spec, directive, raw, width) in [
        (TargetSpec::sparc(), ".byte", 1, 1),
        (TargetSpec::sparc(), ".short", 2, 2),
        (TargetSpec::sparc64(), ".byte", 1, 1),
        (TargetSpec::sparc64(), ".short", 2, 2),
        (TargetSpec::s390x(), ".byte", 1, 1),
        (TargetSpec::s390x(), ".short", 3, 2),
        (TargetSpec::avr(), ".byte", 26, 1),
        (TargetSpec::avr(), ".short", 4, 2),
        (TargetSpec::msp430(), ".byte", 3, 1),
        (TargetSpec::msp430(), ".short", 2, 2),
        (TargetSpec::superh(), ".byte", 34, 1),
        (TargetSpec::superh(), ".short", 33, 2),
        (TargetSpec::h8300(), ".byte", 24, 1),
        (TargetSpec::h8300(), ".short", 17, 2),
        (TargetSpec::arc(), ".byte", 1, 1),
        (TargetSpec::arc(), ".short", 2, 2),
    ] {
        assert_scalar_elf_round_trip(
            spec,
            &format!(".data\n{directive} ext+1\n"),
            ScalarRelocationExpectation {
                kind: RelocKind::Other(raw),
                raw,
                width,
                addend: 1,
                explicit_addend: true,
                pc_relative: Some(false),
            },
        );
    }

    for spec in [TargetSpec::csky(), TargetSpec::alpha()] {
        let result = assemble(
            ".data\n.short ext\n",
            AsmTarget::from_spec(spec),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{spec:?}: {:?}", result.diagnostics);
        let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
        assert!(
            bridge
                .lower_to_oir(&result.module, BinaryFormat::Elf)
                .is_err(),
            "{spec:?} must not invent a generic 16-bit absolute relocation"
        );
    }
}

#[test]
fn audited_absolute_64_relocations_round_trip_on_32_and_64_bit_elf_targets() {
    for (spec, raw, explicit_addend) in [
        (TargetSpec::mips(), 18, false),
        (TargetSpec::alpha(), 2, true),
        (TargetSpec::bpf(), 2, false),
        (TargetSpec::loongarch32(), 2, true),
        (TargetSpec::parisc(), 80, true),
        (TargetSpec::parisc64(), 80, true),
    ] {
        assert_scalar_elf_round_trip(
            spec,
            ".data\n.quad ext+4\n",
            ScalarRelocationExpectation {
                kind: RelocKind::Absolute64,
                raw,
                width: 8,
                addend: 4,
                explicit_addend,
                pc_relative: None,
            },
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the audited scalar PC-relative ABI matrix is intentionally visible in one table"
)]
fn direct_pc_relative_scalar_relocations_round_trip_with_target_types() {
    for (spec, directive, kind, raw, width, explicit_addend, pc_relative) in [
        (
            TargetSpec::mips(),
            ".long",
            RelocKind::Relative32,
            248,
            4,
            false,
            None,
        ),
        (
            TargetSpec::mips64(),
            ".long",
            RelocKind::Relative32,
            248,
            4,
            true,
            None,
        ),
        (
            TargetSpec::sparc(),
            ".byte",
            RelocKind::Other(4),
            4,
            1,
            true,
            Some(true),
        ),
        (
            TargetSpec::sparc(),
            ".short",
            RelocKind::Other(5),
            5,
            2,
            true,
            Some(true),
        ),
        (
            TargetSpec::sparc64(),
            ".long",
            RelocKind::Relative32,
            6,
            4,
            true,
            None,
        ),
        (
            TargetSpec::sparc64(),
            ".quad",
            RelocKind::Relative64,
            46,
            8,
            true,
            None,
        ),
        (
            TargetSpec::alpha(),
            ".short",
            RelocKind::Other(9),
            9,
            2,
            true,
            Some(true),
        ),
        (
            TargetSpec::alpha(),
            ".long",
            RelocKind::Relative32,
            10,
            4,
            true,
            None,
        ),
        (
            TargetSpec::alpha(),
            ".quad",
            RelocKind::Relative64,
            11,
            8,
            true,
            None,
        ),
        (
            TargetSpec::ia64(),
            ".long",
            RelocKind::Relative32,
            0x4d,
            4,
            true,
            None,
        ),
        (
            TargetSpec::ia64(),
            ".quad",
            RelocKind::Relative64,
            0x4f,
            8,
            true,
            None,
        ),
        (
            TargetSpec::parisc(),
            ".long",
            RelocKind::Relative32,
            9,
            4,
            true,
            None,
        ),
        (
            TargetSpec::parisc64(),
            ".quad",
            RelocKind::Relative64,
            72,
            8,
            true,
            None,
        ),
        (
            TargetSpec::superh(),
            ".long",
            RelocKind::Relative32,
            2,
            4,
            true,
            None,
        ),
        (
            TargetSpec::arc(),
            ".long",
            RelocKind::Relative32,
            49,
            4,
            true,
            None,
        ),
        (
            TargetSpec::hexagon(),
            ".long",
            RelocKind::Relative32,
            31,
            4,
            true,
            None,
        ),
        (
            TargetSpec::csky(),
            ".long",
            RelocKind::Relative32,
            5,
            4,
            true,
            None,
        ),
        (
            TargetSpec::m32r(),
            ".long",
            RelocKind::Relative32,
            45,
            4,
            true,
            None,
        ),
        (
            TargetSpec::xtensa(),
            ".long",
            RelocKind::Relative32,
            14,
            4,
            true,
            None,
        ),
        (
            TargetSpec::x86_64(),
            ".quad",
            RelocKind::Relative64,
            24,
            8,
            true,
            None,
        ),
        (
            TargetSpec::powerpc(),
            ".short",
            RelocKind::Other(249),
            249,
            2,
            true,
            Some(true),
        ),
        (
            TargetSpec::powerpc64(),
            ".short",
            RelocKind::Other(249),
            249,
            2,
            true,
            Some(true),
        ),
        (
            TargetSpec::powerpc64(),
            ".quad",
            RelocKind::Relative64,
            44,
            8,
            true,
            None,
        ),
        (
            TargetSpec::s390x(),
            ".quad",
            RelocKind::Relative64,
            23,
            8,
            true,
            None,
        ),
        (
            TargetSpec::aarch64(),
            ".quad",
            RelocKind::Relative64,
            260,
            8,
            true,
            None,
        ),
    ] {
        assert_scalar_elf_round_trip(
            spec,
            &format!(".data\n{directive} ext-.+5\n"),
            ScalarRelocationExpectation {
                kind,
                raw,
                width,
                addend: 5,
                explicit_addend,
                pc_relative,
            },
        );
    }
}

#[test]
fn direct_riscv_and_loongarch_pc_relative_records_remain_distinct_from_difference_pairs() {
    for (spec, kind, raw, width) in [
        (TargetSpec::riscv32(), RelocKind::Relative32, 57, 4),
        (TargetSpec::riscv64(), RelocKind::Relative32, 57, 4),
        (TargetSpec::loongarch32(), RelocKind::Relative32, 99, 4),
        (TargetSpec::loongarch64(), RelocKind::Relative32, 99, 4),
        (TargetSpec::loongarch32(), RelocKind::Relative64, 109, 8),
        (TargetSpec::loongarch64(), RelocKind::Relative64, 109, 8),
    ] {
        let mut object = ObjectModule::new(BinaryFormat::Elf, spec);
        object.set_kind(ObjectKind::Relocatable);
        let data_name = require_ok(object.intern(".data"), "intern direct PC-relative section");
        let data = require_ok(
            object.add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: u64::from(width),
                flags: SectionFlags::data(),
                data: vec![0; usize::from(width)],
                size: u64::from(width),
            }),
            "add direct PC-relative section",
        );
        let external_name = require_ok(object.intern("external"), "intern external symbol");
        let external = require_ok(
            object.add_symbol(SymbolEntry {
                name: external_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            }),
            "add external symbol",
        );
        let relocation = require_ok(
            object.add_relocation_with_width(
                Relocation {
                    section: data,
                    offset: 0,
                    symbol: external,
                    kind,
                    addend: 5,
                },
                width,
            ),
            "add direct PC-relative relocation",
        );
        require_ok(
            object.set_relocation_explicit_addend(relocation, true),
            "set direct PC-relative addend style",
        );

        let bytes = require_ok(stratum_elf::write(&object), "write direct PC-relative ELF");
        let native = require_ok(ElfFile::parse(&bytes), "parse direct PC-relative ELF");
        assert_eq!(native.relocations.len(), 1, "{spec:?} width {width}");
        assert_eq!(
            native
                .relocations
                .first()
                .map(|relocation| relocation.relocation_type.raw()),
            Some(raw),
            "{spec:?} width {width}"
        );
        let reparsed = require_ok(stratum_elf::read(&bytes), "read direct PC-relative ELF");
        let (reparsed_id, reparsed_relocation) = require_some(
            reparsed.relocations().next(),
            "reparsed direct PC-relative relocation",
        );
        assert_eq!(reparsed_relocation.kind, RelocKind::Other(raw));
        assert_eq!(reparsed.relocation_width(reparsed_id), Some(width));

        let bridge = ObjectLowering::new(backend_for_family(AsmTarget::from_spec(spec).family));
        let raised = require_ok(
            bridge.raise_from_oir(&reparsed),
            "raise direct PC-relative ELF",
        );
        assert_eq!(raised.fixup_count(), 1);
        let lowered = require_ok(
            bridge.lower_to_oir(&raised, BinaryFormat::Elf),
            "relower direct PC-relative ELF",
        );
        assert_eq!(lowered.relocations().count(), 1);
        assert_eq!(
            require_ok(
                stratum_elf::write(&lowered),
                "rewrite direct PC-relative ELF"
            ),
            bytes,
            "{spec:?} width {width}"
        );
    }
}

#[test]
fn riscv_and_loongarch_symbol_differences_emit_width_specific_add_sub_pairs() {
    for spec in [
        TargetSpec::riscv32(),
        TargetSpec::riscv64(),
        TargetSpec::loongarch32(),
        TargetSpec::loongarch64(),
    ] {
        for (directive, width, riscv_types, loongarch_types) in [
            (".byte", 1, (33, 37), (47, 52)),
            (".short", 2, (34, 38), (48, 53)),
            (".long", 4, (35, 39), (50, 55)),
            (".quad", 8, (36, 40), (51, 56)),
        ] {
            let expected_types =
                if matches!(spec.arch, Architecture::Riscv32 | Architecture::Riscv64) {
                    riscv_types
                } else {
                    loongarch_types
                };
            let source = format!(".data\n.byte 7,8,9\n{directive} external-.+5\n");
            let result = assemble(&source, AsmTarget::from_spec(spec), &Options::new());
            assert!(!result.has_errors(), "{spec:?}: {:?}", result.diagnostics);
            let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
            let object = require_ok(
                bridge.lower_to_oir(&result.module, BinaryFormat::Elf),
                "lower scalar symbol difference",
            );
            let relocations = object
                .relocations()
                .map(|(id, relocation)| {
                    (
                        relocation.kind,
                        relocation.offset,
                        relocation.addend,
                        object.relocation_width(id),
                        object.relocation_explicit_addend(id),
                        object.symbol(relocation.symbol).kind,
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(
                relocations,
                [
                    (
                        RelocKind::Other(expected_types.0),
                        3,
                        5,
                        Some(width),
                        Some(true),
                        SymbolKind::None,
                    ),
                    (
                        RelocKind::Other(expected_types.1),
                        3,
                        3,
                        Some(width),
                        Some(true),
                        SymbolKind::Section,
                    ),
                ],
                "{spec:?} width {width}"
            );

            let bytes = require_ok(stratum_elf::write(&object), "write scalar difference ELF");
            let native = require_ok(ElfFile::parse(&bytes), "parse scalar difference ELF");
            assert_eq!(native.relocations.len(), 2, "{spec:?} width {width}");
            assert_eq!(
                native
                    .relocations
                    .iter()
                    .map(|relocation| (relocation.relocation_type.raw(), relocation.addend))
                    .collect::<Vec<_>>(),
                [(expected_types.0, Some(5)), (expected_types.1, Some(3))],
                "{spec:?} width {width}"
            );

            let reparsed = require_ok(stratum_elf::read(&bytes), "read scalar difference ELF");
            assert_eq!(reparsed.relocations().count(), 2);
            assert!(reparsed.relocations().all(|(id, relocation)| {
                matches!(relocation.kind, RelocKind::Other(raw) if raw == expected_types.0 || raw == expected_types.1)
                    && reparsed.relocation_width(id) == Some(width)
            }));
            let raised = require_ok(
                bridge.raise_from_oir(&reparsed),
                "raise scalar difference ELF",
            );
            assert_eq!(raised.fixup_count(), 2);
            let lowered = require_ok(
                bridge.lower_to_oir(&raised, BinaryFormat::Elf),
                "relower scalar difference ELF",
            );
            assert_eq!(lowered.relocations().count(), 2);
            assert_eq!(
                require_ok(
                    stratum_elf::write(&lowered),
                    "rewrite scalar difference ELF"
                ),
                bytes,
                "{spec:?} width {width}"
            );
        }
    }
}

#[test]
fn powerpc_two_byte_absolute_data_relocations_use_addr16() {
    for (spec, directive) in [
        (TargetSpec::powerpc(), ".short ext"),
        (TargetSpec::powerpc(), ".word ext"),
        (TargetSpec::powerpc64(), ".short ext"),
        (TargetSpec::powerpc64(), ".word ext"),
    ] {
        let source = format!(".data\n{directive}\n");
        let result = assemble(&source, AsmTarget::from_spec(spec), &Options::new());
        assert!(
            !result.has_errors(),
            "{spec:?} {directive}: {:?}",
            result.diagnostics
        );
        let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
        let object = require_ok(
            bridge.lower_to_oir(&result.module, BinaryFormat::Elf),
            "lower PowerPC ADDR16",
        );
        assert_eq!(section_data(&object, ".data"), Some(&[0; 2][..]));
        let (relocation_id, relocation) =
            require_some(object.relocations().next(), "PowerPC ADDR16 relocation");
        assert_eq!(relocation.kind, RelocKind::Other(3));
        assert_eq!(object.relocation_width(relocation_id), Some(2));
        assert_eq!(object.relocation_pc_relative(relocation_id), Some(false));
        assert_eq!(object.relocation_explicit_addend(relocation_id), Some(true));

        let bytes = require_ok(stratum_elf::write(&object), "write PowerPC ADDR16 ELF");
        let native = require_ok(ElfFile::parse(&bytes), "parse PowerPC ADDR16 ELF");
        assert_eq!(
            require_some(native.relocations.first(), "native PowerPC ADDR16")
                .relocation_type
                .raw(),
            3
        );
        let reparsed = require_ok(stratum_elf::read(&bytes), "read PowerPC ADDR16 ELF");
        let (reparsed_id, reparsed_relocation) =
            require_some(reparsed.relocations().next(), "reparsed PowerPC ADDR16");
        assert_eq!(reparsed_relocation.kind, RelocKind::Other(3));
        assert_eq!(reparsed.relocation_width(reparsed_id), Some(2));
        let raised = require_ok(bridge.raise_from_oir(&reparsed), "raise PowerPC ADDR16");
        let lowered = require_ok(
            bridge.lower_to_oir(&raised, BinaryFormat::Elf),
            "relower PowerPC ADDR16",
        );
        assert_eq!(
            require_ok(stratum_elf::write(&lowered), "rewrite PowerPC ADDR16 ELF"),
            bytes
        );
    }
}

#[test]
fn negative_absolute_symbols_encode_as_checked_elf32_twos_complement() {
    for spec in [
        TargetSpec::x86(),
        TargetSpec::arm(),
        TargetSpec::mips(),
        TargetSpec::powerpc(),
        TargetSpec::sparc(),
        TargetSpec::avr(),
    ] {
        let result = assemble(
            ".globl foo\n.set foo,-1\n",
            AsmTarget::from_spec(spec),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{spec:?}: {:?}", result.diagnostics);
        let object = require_ok(
            ObjectLowering::new(backend_for_family(result.module.target().family))
                .lower_to_oir(&result.module, BinaryFormat::Elf),
            "lower negative absolute symbol",
        );
        let bytes = require_ok(
            stratum_elf::write(&object),
            "write negative absolute symbol",
        );
        let native = require_ok(ElfFile::parse(&bytes), "parse negative absolute symbol");
        let foo = require_some(
            native
                .symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(b"foo")),
            "negative absolute symbol",
        );
        assert_eq!(foo.value, u64::from(u32::MAX), "{spec:?}");
    }

    let result = assemble(
        ".globl high\n.set high,0x100000000\n",
        AsmTarget::from_spec(TargetSpec::x86()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let object = require_ok(
        ObjectLowering::new(backend_for_family(result.module.target().family))
            .lower_to_oir(&result.module, BinaryFormat::Elf),
        "lower unsigned high absolute symbol",
    );
    assert!(stratum_elf::write(&object).is_err());
}

#[test]
fn compiler_debug_leb128_label_differences_emit_constants_without_relocations() {
    let object = lower(
        concat!(
            ".section .debug_info,\"\",@progbits\n",
            ".Lbegin:\n",
            ".byte 0xaa,0xbb,0xcc\n",
            ".Lend:\n",
            ".uleb128 .Lend-.Lbegin, .-.Lbegin\n",
            ".sleb128 .Lbegin-.Lend\n",
        ),
        TargetSpec::x86_64(),
    );
    assert_eq!(
        section_data(&object, ".debug_info"),
        Some(&[0xaa, 0xbb, 0xcc, 0x03, 0x03, 0x7d][..])
    );
    assert_eq!(object.relocations().count(), 0);
}

#[test]
fn same_section_label_comparisons_fold_after_layout() {
    let object = lower(
        concat!(
            ".text\n",
            "a:\n",
            ".byte 0\n",
            ".size a,b>a\n",
            "b:\n",
            "alias_a:\n",
            "alias_b:\n",
            ".data\n",
            ".long b==a,b!=a,b<a,b>a,b<=a,b>=a\n",
            ".long external==other,external!=other,a==0,a!=0\n",
            ".long +external!=0,external+0!=0,0!=external-0\n",
            ".long alias_a==alias_b,alias_a!=alias_b,alias_a<=alias_b,alias_a>=alias_b\n",
            ".long external+0==other+0,external+0!=other+0\n",
            ".long external+0==external+0,external+0!=external+0\n",
            ".long (external+0)-(external+0),(external+4)-(external+1)\n",
        ),
        TargetSpec::x86_64(),
    );
    assert_eq!(
        little_i32_values(&object, ".data"),
        [
            0, -1, 0, -1, 0, -1, // known same-section labels at different offsets
            0, -1, 0, -1, // distinct unresolved symbols and relative-vs-absolute
            -1, -1, -1, // unary/add/sub relative wrappers versus absolute zero
            -1, 0, -1, -1, // distinct names at the same known section offset
            0, -1, -1, 0, // normalized unresolved-symbol comparisons
            0, 3, // normalized unresolved-symbol subtraction
        ]
    );
    assert_eq!(object.relocations().count(), 0);
    for name in ["external", "other"] {
        let symbol = require_some(
            object
                .symbols()
                .find(|(_, symbol)| object.resolve(symbol.name).ok() == Some(name))
                .map(|(_, symbol)| symbol),
            "structurally compared undefined symbol",
        );
        assert!(symbol.section.is_none(), "{name}");
        assert!(symbol.flags.undefined, "{name}");
    }
    let a = require_some(
        object
            .symbols()
            .find(|(_, symbol)| object.resolve(symbol.name).ok() == Some("a"))
            .map(|(_, symbol)| symbol),
        "same-section comparison symbol",
    );
    assert_eq!(a.size, u64::MAX);
}

#[test]
fn absolute_equates_compare_by_value() {
    let object = lower(
        ".equ a,1\n.equ b,1\n.data\n.long a==b,a!=b\n",
        TargetSpec::x86_64(),
    );
    assert_eq!(little_i32_values(&object, ".data"), [-1, 0]);
}

#[test]
fn cross_section_comparisons_are_diagnostics_in_data_and_conditionals() {
    for source in [
        ".text\nt:\n.data\nd:\n.long t==d,t!=d,t<d,t>=d\n",
        ".text\nt:\n.data\nd:\n.if t != d\n.byte 1\n.endif\n",
    ] {
        let result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(result.has_errors(), "{source:?}");
        assert!(
            result.diagnostics.iter().any(|diagnostic| {
                diagnostic
                    .message()
                    .contains("operation combines symbols in different segments")
            }),
            "{source:?}: {:?}",
            result.diagnostics,
        );
    }
}

#[test]
fn canonical_byte_only_text_sections_keep_target_specific_alignment() {
    for (spec, expected) in [
        (TargetSpec::aarch64(), 1),
        (TargetSpec::riscv64(), 4),
        (TargetSpec::mips(), 16),
        (TargetSpec::mips64(), 16),
        (TargetSpec::powerpc(), 4),
        (TargetSpec::powerpc64(), 4),
        (TargetSpec::powerpc64le(), 4),
        (TargetSpec::sparc(), 4),
        (TargetSpec::sparc64(), 4),
        (TargetSpec::avr(), 4),
        (TargetSpec::alpha(), 4),
        (TargetSpec::alpha_be(), 4),
        (TargetSpec::loongarch64(), 4),
        (TargetSpec::loongarch32(), 4),
        (TargetSpec::bpf(), 4),
        (TargetSpec::bpfeb(), 4),
        (TargetSpec::hexagon(), 4),
        (TargetSpec::msp430(), 4),
        (TargetSpec::s390x(), 4),
        (TargetSpec::m68k(), 4),
        (TargetSpec::arm(), 1),
        (TargetSpec::x86_64(), 1),
        (TargetSpec::wasm32(), 1),
    ] {
        let object = lower(".text\n.byte 0\n", spec);
        let text = require_some(
            object
                .sections()
                .find(|(_, section)| object.resolve(section.name).ok() == Some(".text"))
                .map(|(_, section)| section),
            "target-aligned text section",
        );
        assert_eq!(text.align, expected, "{spec:?}");
        assert!(text.flags.execute, "{spec:?}");
    }
}

#[test]
fn riscv_raw_call_relocation_does_not_imply_x86_tls_or_got_semantics() {
    let object = lower(".text\ncall local\nlocal: ret\n", TargetSpec::riscv64());
    let text = require_some(
        object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".text"))
            .map(|(_, section)| section),
        "RISC-V text section",
    );
    assert!(text.flags.execute);
    assert!(!text.flags.tls);
    let local = require_some(
        object
            .symbols()
            .find(|(_, symbol)| object.resolve(symbol.name).ok() == Some("local"))
            .map(|(_, symbol)| symbol),
        "RISC-V local call target",
    );
    assert_ne!(local.kind, SymbolKind::Tls);
    assert!(
        object
            .symbols()
            .all(|(_, symbol)| object.resolve(symbol.name).ok() != Some("_GLOBAL_OFFSET_TABLE_"))
    );
}

#[test]
fn label_valued_conditionals_keep_structural_section_provenance() {
    let object = lower(
        concat!(
            ".text\nfoo:\n",
            ".if foo != 0\n.byte 0x7f\n.endif\n",
            ".if +foo != 0\n.byte 0x7e\n.endif\n",
            ".if foo + 0 != 0\n.byte 0x7d\n.endif\n",
            ".if foo - 0 != 0\n.byte 0x7c\n.endif\n",
        ),
        TargetSpec::x86_64(),
    );
    assert_eq!(
        section_data(&object, ".text"),
        Some(&[0x7f, 0x7e, 0x7d, 0x7c][..])
    );
}

#[test]
fn powerpc64_tc_emits_addr64_relocation_and_toc_bytes() {
    let object = lower(
        ".section .toc,\"aw\",@progbits\n.tc ext[TC],ext\n",
        TargetSpec::powerpc64le(),
    );
    assert_eq!(section_data(&object, ".toc"), Some(&[0; 8][..]));
    let (relocation_id, relocation) =
        require_some(object.relocations().next(), "PowerPC64 TOC relocation");
    assert_eq!(relocation.kind, RelocKind::Absolute64);
    assert_eq!(object.relocation_width(relocation_id), Some(8));
    assert_ne!(
        object.relocation_explicit_addend(relocation_id),
        Some(false)
    );

    let bytes = require_ok(stratum_elf::write(&object), "write PowerPC64 ELF");
    let native = require_ok(ElfFile::parse(&bytes), "parse PowerPC64 ELF");
    let native_relocation = require_some(native.relocations.first(), "native TOC relocation");
    assert_eq!(native_relocation.relocation_type.raw(), 38);
    assert_eq!(native_relocation.addend, Some(0));
}

#[test]
fn mips_dtprel_directives_emit_exact_rel_and_rela_forms() {
    for (spec, directive, raw, width, bytes, explicit_addend) in [
        (
            TargetSpec::mips(),
            ".dtprelword tls+4",
            39,
            4,
            &[0, 0, 0, 4][..],
            false,
        ),
        (
            TargetSpec::mips64(),
            ".dtpreldword tls+8",
            41,
            8,
            &[0, 0, 0, 0, 0, 0, 0, 0][..],
            true,
        ),
    ] {
        let object = lower(&format!(".data\n{directive}\n"), spec);
        assert_eq!(
            section_data(&object, ".data").and_then(|data| data.get(..bytes.len())),
            Some(bytes)
        );
        let (relocation_id, relocation) =
            require_some(object.relocations().next(), "MIPS DTPREL relocation");
        assert_eq!(relocation.kind, RelocKind::Other(raw));
        assert_eq!(
            relocation.addend,
            if explicit_addend { i64::from(width) } else { 0 }
        );
        assert_eq!(object.relocation_width(relocation_id), Some(width));
        if explicit_addend {
            assert_ne!(
                object.relocation_explicit_addend(relocation_id),
                Some(false)
            );
        } else {
            assert_eq!(
                object.relocation_explicit_addend(relocation_id),
                Some(false)
            );
        }

        let bytes = require_ok(stratum_elf::write(&object), "write MIPS DTPREL ELF");
        let native = require_ok(ElfFile::parse(&bytes), "parse MIPS DTPREL ELF");
        let native_relocation =
            require_some(native.relocations.first(), "native MIPS DTPREL relocation");
        assert_eq!(native_relocation.relocation_type.raw(), raw);
        assert_eq!(
            native_relocation.addend,
            explicit_addend.then_some(i64::from(width))
        );
        let tls = require_some(
            native
                .symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(b"tls")),
            "native MIPS TLS symbol",
        );
        assert_eq!(tls.symbol_type, ElfSymbolType::Tls);

        let reparsed = require_ok(stratum_elf::read(&bytes), "project MIPS DTPREL ELF");
        let bridge = ObjectLowering::new(backend_for_family(AsmTarget::from_spec(spec).family));
        let raised = require_ok(bridge.raise_from_oir(&reparsed), "raise MIPS DTPREL OIR");
        let (_, raised_fixup) = require_some(raised.fixups().next(), "raised MIPS DTPREL fixup");
        assert_eq!(raised_fixup.addend, i64::from(width));
        let lowered = require_ok(
            bridge.lower_to_oir(&raised, BinaryFormat::Elf),
            "relower MIPS DTPREL assembly",
        );
        assert_eq!(
            require_ok(stratum_elf::write(&lowered), "rewrite MIPS DTPREL ELF"),
            bytes
        );
    }
}

#[test]
fn numeric_mips_dwarf_sections_round_trip_exact_type_and_merge_flags() {
    let object = lower(
        concat!(
            ".section .debug_info,\"\",@0x7000001e\n",
            ".byte 1\n",
            ".section .debug_str,\"MS\",@0x7000001e,1\n",
            ".asciz \"name\"\n",
        ),
        TargetSpec::mips(),
    );
    let bytes = require_ok(stratum_elf::write(&object), "write MIPS DWARF ELF");
    let native = require_ok(ElfFile::parse(&bytes), "parse MIPS DWARF ELF");
    for (name, flags, entry_size) in [
        (b".debug_info".as_slice(), ElfSectionFlags::empty(), 0),
        (
            b".debug_str".as_slice(),
            ElfSectionFlags::SHF_MERGE | ElfSectionFlags::SHF_STRINGS,
            1,
        ),
    ] {
        let section = require_some(
            native
                .section_headers
                .iter()
                .find(|section| section.name.as_deref() == Some(name)),
            "native MIPS DWARF section",
        );
        assert_eq!(section.section_type, ElfSectionType::MipsDwarf);
        assert_eq!(section.flags, flags);
        assert_eq!(section.entry_size, entry_size);
    }
    assert_eq!(
        require_ok(
            stratum_elf::write(&require_ok(
                stratum_elf::read(&bytes),
                "project MIPS DWARF ELF",
            )),
            "rewrite MIPS DWARF ELF",
        ),
        bytes
    );
}

#[test]
fn tls_sections_force_every_defined_symbol_to_the_tls_type() {
    let names = [
        "implicit_tdata",
        "explicit_notype",
        "explicit_object",
        "explicit_tbss_object",
        "implicit_tbss",
        "explicit_function",
    ];
    let result = assemble(
        concat!(
            ".section .tdata\n",
            "implicit_tdata:\n.value 1\n",
            ".type explicit_notype,@notype\nexplicit_notype:\n.value 2\n",
            "explicit_object:\n.type explicit_object,@object\n.value 3\n",
            ".section .tbss\n",
            ".type explicit_tbss_object,@object\nexplicit_tbss_object:\n.zero 2\n",
            "implicit_tbss:\n.zero 2\n",
            ".section .custom_tls,\"awT\",@progbits\n",
            ".type explicit_function,@function\nexplicit_function:\n.byte 0\n",
        ),
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    for name in names {
        let symbol = require_some(
            result
                .module
                .symbols()
                .find(|(_, symbol)| result.module.resolve(symbol.name).ok() == Some(name))
                .map(|(_, symbol)| symbol),
            "assembly TLS symbol",
        );
        assert_eq!(symbol.kind, SymbolKind::Tls, "{name}");
        assert!(
            symbol
                .section
                .and_then(|section| result.module.get_section(section))
                .is_some_and(|section| section.flags.tls),
            "{name}"
        );
    }

    let bytes = require_ok(
        stratum_gas_emit::write_elf(&result.module, &result.layout),
        "write TLS-symbol ELF",
    );
    let native = require_ok(ElfFile::parse(&bytes), "parse TLS-symbol ELF");
    for name in names {
        let symbol = require_some(
            native
                .symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(name.as_bytes())),
            "native TLS symbol",
        );
        assert_eq!(symbol.symbol_type, ElfSymbolType::Tls, "{name}");
    }
    for (name, section_type) in [
        (b".tdata".as_slice(), ElfSectionType::Progbits),
        (b".tbss".as_slice(), ElfSectionType::Nobits),
        (b".custom_tls".as_slice(), ElfSectionType::Progbits),
    ] {
        let section = require_some(
            native
                .section_headers
                .iter()
                .find(|section| section.name.as_deref() == Some(name)),
            "native TLS section",
        );
        assert!(section.flags.contains(ElfSectionFlags::SHF_TLS));
        assert_eq!(section.section_type, section_type);
    }
}

#[test]
fn value_emits_two_target_endian_bytes_per_expression() {
    for (spec, expected) in [
        (
            TargetSpec::x86_64(),
            &[0x34, 0x12, 0xff, 0xff, 0x00, 0x00][..],
        ),
        (
            TargetSpec::sparc64(),
            &[0x12, 0x34, 0xff, 0xff, 0x00, 0x00][..],
        ),
    ] {
        let object = lower(".data\n.value 0x1234,-1,0x10000\n", spec);
        assert_eq!(section_data(&object, ".data"), Some(expected));
    }
}

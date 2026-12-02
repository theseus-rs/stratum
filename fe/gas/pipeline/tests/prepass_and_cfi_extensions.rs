//! Integration tests (`prepass_and_cfi_extensions`) for `stratum_gas`.

extern crate alloc;

use alloc::collections::BTreeMap;
use stratum_asm::{AsmItem, AsmTarget, DataValue, Expr};
use stratum_gas::{
    IncludeFile, IncludeLoader, Options, PipelineResult, assemble, assemble_with_includes,
};
use stratum_oir::{RelocKind, SectionFlags, SectionKind, TargetSpec};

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
    let mut out = Vec::new();
    for item_id in &section.items {
        if let AsmItem::Data(data) = result.module.item(*item_id) {
            for value in &data.values {
                match value {
                    DataValue::Bytes(bytes) => out.extend_from_slice(bytes),
                    DataValue::Integer {
                        width,
                        value: Expr::Integer(v),
                    } => {
                        let bytes = v.to_le_bytes();
                        if let Some(slice) = bytes.get(..usize::from(*width)) {
                            out.extend_from_slice(slice);
                        }
                    }
                    DataValue::ZeroFill(count) => {
                        let count = usize::try_from(*count).unwrap_or(0);
                        out.resize(out.len().saturating_add(count), 0);
                    }
                    DataValue::Integer { .. } => {}
                }
            }
        }
    }
    out
}

#[test]
fn pushsection_popsection_previous_and_subsection_track_active_section_in_conditionals() {
    let source = concat!(
        ".text\n",
        "t0:\n",
        ".byte 0x10, 0x20\n",
        ".pushsection .data\n",
        "d0:\n",
        ".byte 0x30\n",
        ".previous\n",
        "t1:\n",
        ".if t1 - t0 == 2\n",
        ".byte 0xaa\n",
        ".endif\n",
        ".popsection\n",
        "t2:\n",
        ".if t2 - t0 == 3\n",
        ".byte 0xbb\n",
        ".endif\n",
        ".subsection 1\n",
        "sub1_start:\n",
        ".byte 0x01, 0x02, 0x03, 0x04\n",
        ".if . - sub1_start == 4\n",
        ".byte 0xcc\n",
        ".endif\n",
        ".previous\n",
        "t3:\n",
        ".if t3 - t0 == 4\n",
        ".byte 0xdd\n",
        ".endif\n",
    );
    let result = assemble_x86(source);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    // Subsection 0 has: 0x10, 0x20, 0xaa, 0xbb, 0xdd; subsection 1 has: 0x01..0x04, 0xcc
    assert_eq!(
        section_bytes(&result, ".text"),
        [0x10, 0x20, 0xaa, 0xbb, 0xdd, 0x01, 0x02, 0x03, 0x04, 0xcc]
    );
    assert_eq!(section_bytes(&result, ".data"), [0x30]);

    // After .popsection back to .text, subtracting a .data label must still report different sections.
    let cross_section = concat!(
        ".text\n",
        "t_lbl:\n",
        ".pushsection .data\n",
        "d_lbl:\n",
        ".popsection\n",
        ".if t_lbl - d_lbl == 0\n",
        ".byte 1\n",
        ".endif\n",
    );
    let cross = assemble_x86(cross_section);
    assert!(cross.has_errors());
}

#[test]
fn struct_offset_and_numeric_local_labels_drive_conditionals() {
    let source = concat!(
        ".struct 0\n",
        "hdr_magic: .space 4\n",
        "hdr_flags: .space 2\n",
        "hdr_pad:   .balign 8\n",
        "hdr_size:\n",
        ".offset 16\n",
        "tail_field:\n",
        ".data\n",
        ".if hdr_magic == 0 && hdr_flags == 4 && hdr_size == 8 && tail_field == 16\n",
        ".byte 0x55\n",
        ".endif\n",
        "0:\n",
        ".long 0x11223344\n",
        "1:\n",
        ".if 1b - 0b == 4\n",
        ".byte 0x66\n",
        ".endif\n",
        "0:\n",
        ".byte 0x77, 0x88\n",
        ".if . - 0b == 2\n",
        ".byte 0x99\n",
        ".endif\n",
    );
    let result = assemble_x86(source);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(
        section_bytes(&result, ".data"),
        [0x55, 0x44, 0x33, 0x22, 0x11, 0x66, 0x77, 0x88, 0x99]
    );
}

#[test]
fn eqv_deferred_evaluation_folds_on_reference_in_conditionals_and_data() {
    let source = concat!(
        ".data\n",
        ".set x, 1\n",
        ".equiv eager, x + 2\n",
        ".eqv lazy, x + 2\n",
        ".eqv forward_lazy, y * 3\n",
        ".set x, 10\n",
        ".set y, 4\n",
        ".if eager == 3\n",
        ".byte 0x01\n",
        ".endif\n",
        ".if lazy == 12\n",
        ".byte 0x02\n",
        ".endif\n",
        ".if forward_lazy == 12\n",
        ".byte 0x03\n",
        ".endif\n",
        ".byte eager, lazy, forward_lazy\n",
    );
    let result = assemble_x86(source);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(
        section_bytes(&result, ".data"),
        [0x01, 0x02, 0x03, 3, 12, 12]
    );
}

#[test]
fn location_counter_and_label_differences_fold_across_data_alignment_and_instructions() {
    let source = concat!(
        ".text\n",
        "start:\n",
        "nop\n",
        "nop\n",
        "nop\n",
        "nop\n",
        "end:\n",
        ".if . - start == 4\n",
        "nop\n",
        ".endif\n",
        ".set d, end - start\n",
        ".if d == 4\n",
        "ret\n",
        ".endif\n",
        ".data\n",
        "dstart:\n",
        ".asciz \"abc\"\n",
        ".balign 8\n",
        ".quad 0\n",
        ".if . - dstart == 16\n",
        ".byte 0xee\n",
        ".endif\n",
    );
    let result = assemble_x86(source);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    // 5 nops (0x90) + 1 ret (0xc3) = 6 bytes in .text
    let text_len = result
        .module
        .sections()
        .find(|(_, s)| result.module.resolve(s.name).ok() == Some(".text"))
        .and_then(|(id, _)| result.layout.section_sizes.get(&id).copied());
    assert_eq!(text_len, Some(6));
    let data = section_bytes(&result, ".data");
    assert_eq!(data.last(), Some(&0xee));
}

struct BinaryMapLoader {
    text_files: BTreeMap<String, String>,
    binary_files: BTreeMap<String, Vec<u8>>,
    binary_calls: usize,
}

impl IncludeLoader for BinaryMapLoader {
    fn load(&mut self, name: &str, max_bytes: usize) -> Result<IncludeFile, String> {
        let source = self
            .text_files
            .get(name)
            .cloned()
            .ok_or_else(|| format!("missing text file {name}"))?;
        if source.len() > max_bytes {
            return Err(String::from("exceeds max_bytes"));
        }
        Ok(IncludeFile::new(name, name, source))
    }

    fn load_bytes(&mut self, name: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        self.binary_calls += 1;
        let bytes = self
            .binary_files
            .get(name)
            .cloned()
            .ok_or_else(|| format!("missing binary file {name}"))?;
        if bytes.len() > max_bytes {
            return Err(String::from("exceeds max_bytes"));
        }
        Ok(bytes)
    }
}

#[test]
fn incbin_loads_raw_binary_files_updates_prepass_offsets_and_supports_default_loader() {
    let mut loader = BinaryMapLoader {
        text_files: BTreeMap::new(),
        binary_files: BTreeMap::from([(
            String::from("raw.bin"),
            vec![0x00, 0x80, 0xfe, 0xff, 0x11, 0x22],
        )]),
        binary_calls: 0,
    };
    let source = concat!(
        ".data\n",
        ".if 0\n",
        ".incbin \"never_loaded.bin\"\n",
        ".endif\n",
        "start:\n",
        ".incbin \"raw.bin\", 1, 4\n",
        ".if . - start == 4\n",
        ".byte 0x77\n",
        ".endif\n",
    );
    let result = assemble_with_includes(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
        &mut loader,
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(loader.binary_calls, 1);
    assert_eq!(
        section_bytes(&result, ".data"),
        [0x80, 0xfe, 0xff, 0x11, 0x77]
    );

    // Default IncludeLoader::load_bytes delegates cleanly to load() for existing closure loaders.
    let mut closure_loader = |name: &str, _max_bytes: usize| -> Result<IncludeFile, String> {
        if name == "utf8.dat" {
            Ok(IncludeFile::new(name, name, "ABCD"))
        } else {
            Err(format!("missing {name}"))
        }
    };
    let fallback = assemble_with_includes(
        ".data\n.incbin \"utf8.dat\", 1, 2\n",
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
        &mut closure_loader,
    );
    assert!(!fallback.has_errors(), "{:?}", fallback.diagnostics);
    assert_eq!(section_bytes(&fallback, ".data"), b"BC");
}

#[test]
fn cfi_sections_debug_frame_and_dual_emission_work() {
    let debug_only = assemble_x86(concat!(
        ".cfi_sections .debug_frame\n",
        ".text\n",
        "foo:\n",
        ".cfi_startproc\n",
        "nop\n",
        ".cfi_endproc\n",
    ));
    assert!(!debug_only.has_errors(), "{:?}", debug_only.diagnostics);
    let has_eh = debug_only
        .module
        .sections()
        .any(|(_, s)| debug_only.module.resolve(s.name).ok() == Some(".eh_frame"));
    assert!(!has_eh);
    let df_section = debug_only
        .module
        .sections()
        .find(|(_, s)| debug_only.module.resolve(s.name).ok() == Some(".debug_frame"));
    assert!(df_section.is_some());
    if let Some((df_id, section)) = df_section {
        assert_eq!(section.kind, SectionKind::Debug);
        assert_eq!(section.flags, SectionFlags::none());
        let bytes = section_bytes(&debug_only, ".debug_frame");
        // CIE_id in .debug_frame is 0xffff_ffff at bytes 4..8, version = 3 at byte 8.
        assert_eq!(bytes.get(4..8), Some([0xff, 0xff, 0xff, 0xff].as_slice()));
        assert_eq!(bytes.get(8), Some(&3));
        let relocs: Vec<_> = debug_only
            .module
            .fixups()
            .filter(|(_, f)| f.section == df_id)
            .collect();
        // Expect 2 relocations: CIE pointer (4 bytes) + initial_location (8 bytes).
        assert_eq!(relocs.len(), 2);
        assert!(
            relocs
                .iter()
                .any(|(_, f)| f.width == 4 && f.kind == RelocKind::Absolute32)
        );
        assert!(
            relocs
                .iter()
                .any(|(_, f)| f.width == 8 && f.kind == RelocKind::Absolute64)
        );
    }

    let both = assemble_x86(concat!(
        ".cfi_sections .eh_frame, .debug_frame\n",
        ".text\n",
        "bar:\n",
        ".cfi_startproc\n",
        ".cfi_personality 0x1b, __gxx_personality_v0\n",
        "nop\n",
        ".cfi_endproc\n",
    ));
    assert!(!both.has_errors(), "{:?}", both.diagnostics);
    assert!(
        both.module
            .sections()
            .any(|(_, s)| both.module.resolve(s.name).ok() == Some(".eh_frame"))
    );
    assert!(
        both.module
            .sections()
            .any(|(_, s)| both.module.resolve(s.name).ok() == Some(".debug_frame"))
    );
}

#[test]
fn symbolic_cfi_escape_and_extended_pointer_encodings_emit_valid_cfi() {
    let source = concat!(
        ".text\n",
        ".set CONST_OP, 0x0f\n",
        "func:\n",
        ".cfi_startproc\n",
        ".cfi_personality 0x3b, __gxx_personality_v0\n",
        ".cfi_lsda 0x41, lsda_end - func\n",
        "nop\n",
        ".cfi_escape CONST_OP, uleb128(lsda_end - func), sleb128(func - lsda_end), data2(0x1234), data4(0x56789abc), data8(0x0102030405060708), addr(ext_sym + 4)\n",
        "nop\n",
        "lsda_end:\n",
        "ret\n",
        ".cfi_endproc\n",
    );
    let result = assemble_x86(source);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let eh_id = result.module.sections().find_map(|(id, s)| {
        (result.module.resolve(s.name).ok() == Some(".eh_frame")).then_some(id)
    });
    assert!(eh_id.is_some());
    let bytes = section_bytes(&result, ".eh_frame");
    // Verify data2(0x1234), data4(0x56789abc), data8(0x0102030405060708) appear in little endian.
    assert!(bytes.windows(14).any(|w| w
        == [
            0x34, 0x12, 0xbc, 0x9a, 0x78, 0x56, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01
        ]));
    if let Some(eh_id) = eh_id {
        let fixups: Vec<_> = result
            .module
            .fixups()
            .filter(|(_, f)| f.section == eh_id)
            .collect();
        // Personality uses datarel 0x3b -> GotRelative; addr(ext_sym + 4) -> Absolute64 with addend 4.
        assert!(
            fixups
                .iter()
                .any(|(_, f)| f.kind == RelocKind::GotRelative && f.width == 4)
        );
        assert!(
            fixups
                .iter()
                .any(|(_, f)| f.kind == RelocKind::Absolute64 && f.width == 8 && f.addend == 4)
        );
    }

    // Aligned (0x50) and SLEB128 (0x49 funcrel) encodings also emit cleanly.
    let aligned_sleb = assemble_x86(concat!(
        ".text\n",
        "f2:\n",
        ".cfi_startproc\n",
        ".cfi_personality 0x50, handler\n",
        ".cfi_lsda 0x49, -16\n",
        "nop\n",
        ".cfi_endproc\n",
    ));
    assert!(!aligned_sleb.has_errors(), "{:?}", aligned_sleb.diagnostics);
}

#[test]
fn mips64_and_all_elf_architectures_emit_debug_line_eh_frame_and_debug_frame() {
    let specs = [
        TargetSpec::mips64(),
        TargetSpec::mips64el(),
        TargetSpec::loongarch32(),
        TargetSpec::loongarch64(),
        TargetSpec::alpha(),
        TargetSpec::parisc(),
        TargetSpec::parisc64(),
        TargetSpec::ia64(),
        TargetSpec::m68k(),
        TargetSpec::superh(),
        TargetSpec::xtensa(),
        TargetSpec::microblaze(),
        TargetSpec::csky(),
        TargetSpec::bpf(),
        TargetSpec::arc(),
        TargetSpec::bfin(),
        TargetSpec::cr16(),
        TargetSpec::cris(),
        TargetSpec::kvx(),
        TargetSpec::avr(),
        TargetSpec::msp430(),
        TargetSpec::or1k(),
        TargetSpec::nios2(),
        TargetSpec::nds32(),
        TargetSpec::v850(),
        TargetSpec::rx(),
        TargetSpec::rl78(),
        TargetSpec::pru(),
        TargetSpec::lm32(),
        TargetSpec::moxie(),
        TargetSpec::ft32(),
        TargetSpec::tilegx(),
        TargetSpec::tilepro(),
        TargetSpec::h8300(),
        TargetSpec::m32r(),
        TargetSpec::m32c(),
        TargetSpec::m68hc11(),
        TargetSpec::fr30(),
        TargetSpec::frv(),
        TargetSpec::mcore(),
        TargetSpec::mn10300(),
        TargetSpec::mep(),
        TargetSpec::metag(),
        TargetSpec::spu(),
        TargetSpec::tic6x(),
        TargetSpec::visium(),
        TargetSpec::xstormy16(),
        TargetSpec::vax(),
        TargetSpec::crx(),
        TargetSpec::d10v(),
        TargetSpec::d30v(),
        TargetSpec::dlx(),
        TargetSpec::epiphany(),
        TargetSpec::ip2k(),
        TargetSpec::iq2000(),
        TargetSpec::mn10200(),
        TargetSpec::mt(),
        TargetSpec::pj(),
        TargetSpec::s12z(),
        TargetSpec::score(),
        TargetSpec::xgate(),
        TargetSpec::hexagon(),
        TargetSpec::z80(),
        TargetSpec::mmix(),
        TargetSpec::ns32k(),
    ];

    let source = concat!(
        ".cfi_sections .eh_frame, .debug_frame\n",
        ".file 1 \"multi.c\"\n",
        ".text\n",
        "entry:\n",
        ".cfi_startproc\n",
        ".loc 1 10 0\n",
        ".4byte 0\n",
        ".cfi_endproc\n",
    );

    for spec in specs {
        let result = assemble(source, AsmTarget::from_spec(spec), &Options::new());
        assert!(
            !result.has_errors(),
            "{spec:?}: unexpected errors: {:?}",
            result.diagnostics
        );
        for expected_section in [".debug_line", ".eh_frame", ".debug_frame"] {
            let bytes = section_bytes(&result, expected_section);
            assert!(
                !bytes.is_empty(),
                "{spec:?}: expected non-empty {expected_section}"
            );
        }
    }
}

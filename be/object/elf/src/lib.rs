#![doc = include_str!("../README.md")]
#![no_std]

#[cfg(test)]
extern crate std;

mod consts;
mod native;
pub mod samples;
mod write;

use stratum_oir::{ObjectModule, OirBridge, Result};

extern crate alloc;
use alloc::vec::Vec;

pub use native::{
    ElfClass, ElfDataEncoding, ElfDynamicEntry, ElfDynamicFlags, ElfDynamicSource, ElfDynamicTag,
    ElfFile, ElfGroupFlags, ElfHeader, ElfHeaderFlags, ElfIdent, ElfIdentField, ElfMachine,
    ElfMipsOptionKind, ElfNote, ElfNoteSource, ElfNoteType, ElfOsAbi, ElfProgramHeader,
    ElfRelocation, ElfRelocationType, ElfSection, ElfSectionFlags, ElfSectionHeader,
    ElfSectionIndex, ElfSectionType, ElfSegmentFlags, ElfSegmentType, ElfSymbol, ElfSymbolBind,
    ElfSymbolType, ElfSymbolVisibility, ElfType, ElfVersion,
};
pub use write::{ElfSink, ElfWriteError, write_to};

/// Reads an ELF image into the format-neutral object model.
///
/// # Errors
///
/// Returns an error when the byte stream is not a structurally valid ELF file or cannot be
/// projected into OIR.
pub fn read(bytes: &[u8]) -> Result<ObjectModule> {
    ElfFile::parse(bytes)?.to_oir()
}

/// Serializes an OIR module as a canonical ELF image.
///
/// # Errors
///
/// Returns an error if `module` cannot be represented as ELF.
pub fn write(module: &ObjectModule) -> Result<Vec<u8>> {
    ElfFile::from_oir(module)?.to_bytes()
}

/// Zero-sized marker implementing [`OirBridge`] for the ELF format.
#[derive(Debug, Clone, Copy, Default)]
pub struct Elf;

impl OirBridge for Elf {
    fn read(&self, bytes: &[u8]) -> Result<ObjectModule> {
        read(bytes)
    }

    fn write(&self, module: &ObjectModule) -> Result<Vec<u8>> {
        write(module)
    }
}

#[cfg(test)]
mod tests {
    use super::{Elf, ElfFile, ElfType, samples, write};
    use stratum_oir::{BinaryFormat, ObjectKind, OirBridge, SectionKind};

    #[test]
    fn round_trips_hello_world() {
        let module = samples::hello_world_x86_64_linux().unwrap();
        let bytes = Elf.write(&module).unwrap();
        let reparsed = Elf.read(&bytes).unwrap();
        // Semantic round-trip: the dumps must match.
        assert_eq!(module.dump(), reparsed.dump());
        // Byte idempotence: writing the reparsed module reproduces the same bytes.
        let bytes2 = Elf.write(&reparsed).unwrap();
        assert_eq!(bytes, bytes2);
    }

    #[test]
    fn parsed_module_has_expected_shape() {
        let module = samples::hello_world_x86_64_linux().unwrap();
        let bytes = Elf.write(&module).unwrap();
        let reparsed = Elf.read(&bytes).unwrap();
        assert_eq!(reparsed.format(), BinaryFormat::Elf);
        assert_eq!(reparsed.entry(), Some(0x40_1000));
        let (_, text) = reparsed.sections().next().unwrap();
        assert_eq!(text.kind, SectionKind::Text);
        assert_eq!(reparsed.symbol_count(), 1);
    }

    #[test]
    fn rejects_bad_magic() {
        assert!(
            Elf.read(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])
                .is_err()
        );
    }

    #[test]
    fn public_write_reports_unsupported_targets() {
        use stratum_oir::{ObjectModule, TargetSpec};

        let module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::wasm32());
        assert!(write(&module).is_err());
    }

    #[test]
    fn public_write_rejects_an_unmaterializable_section_alignment() {
        extern crate alloc;
        use alloc::vec;
        use stratum_oir::{ObjectModule, Section, SectionFlags, TargetSpec};

        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = module.intern(".debug.huge-align").unwrap();
        module
            .add_section(Section {
                name,
                kind: SectionKind::Debug,
                address: 0,
                align: 1_u64 << 63,
                flags: SectionFlags {
                    read: false,
                    write: false,
                    execute: false,
                    tls: false,
                },
                data: vec![0],
                size: 1,
            })
            .unwrap();

        assert!(write(&module).is_err());
    }

    #[test]
    fn x86_64_absolute32_relocation_stays_four_bytes_wide() {
        extern crate alloc;
        use alloc::vec;
        use stratum_oir::{
            ObjectModule, RelocKind, Relocation, Section, SectionFlags, SymbolBinding, SymbolEntry,
            SymbolFlags, SymbolKind, TargetSpec,
        };

        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        module.set_kind(ObjectKind::Relocatable);
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let symbol_name = module.intern("external").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        module
            .add_relocation(Relocation {
                section: data,
                offset: 0,
                symbol,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();

        let bytes = write(&module).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(native.header.file_type, ElfType::Relocatable);
        assert_eq!(native.header.program_header_offset, 0);
        assert_eq!(native.header.program_header_entry_size, 0);
        assert_eq!(native.header.program_header_count_raw, 0);
        assert_eq!(native.program_headers, []);
        assert_eq!(native.relocations.len(), 1);
        assert_eq!(native.relocations.first().unwrap().offset, 0);
        assert_eq!(
            native.relocations.first().unwrap().relocation_type.raw(),
            10
        );

        let reparsed = Elf.read(&bytes).unwrap();
        let (_, relocation) = reparsed.relocations().next().unwrap();
        assert_eq!(relocation.kind, RelocKind::Absolute32);
        let (_, section) = reparsed
            .sections()
            .find(|(_, section)| reparsed.resolve(section.name).unwrap() == ".data")
            .unwrap();
        assert_eq!(section.data, [0; 4]);
        assert_eq!(section.size, 4);
    }

    #[test]
    fn symbol_table_orders_locals_first_and_remaps_relocations() {
        extern crate alloc;
        use alloc::{vec, vec::Vec};
        use stratum_oir::{
            ObjectModule, RelocKind, Relocation, Section, SectionFlags, SymbolBinding, SymbolEntry,
            SymbolFlags, SymbolKind, TargetSpec,
        };

        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        module.set_kind(ObjectKind::Relocatable);
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();

        let global_name = module.intern("global_first").unwrap();
        let global = module
            .add_symbol(SymbolEntry {
                name: global_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let local_name = module.intern("local_second").unwrap();
        let local = module
            .add_symbol(SymbolEntry {
                name: local_name,
                value: 4,
                size: 4,
                section: Some(data),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        for (offset, symbol) in [(0, global), (4, local)] {
            module
                .add_relocation(Relocation {
                    section: data,
                    offset,
                    symbol,
                    kind: RelocKind::Absolute32,
                    addend: 0,
                })
                .unwrap();
        }

        let bytes = write(&module).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        let symtab = native
            .section_headers
            .iter()
            .find(|header| header.section_type == super::ElfSectionType::Symtab)
            .unwrap();
        assert_eq!(symtab.info, 2, "null and one local precede globals");
        let local_symbol = native.symbols.get(1).unwrap();
        assert_eq!(local_symbol.name.as_deref(), Some(&b"local_second"[..]));
        assert_eq!(local_symbol.bind, super::ElfSymbolBind::Local);
        let global_symbol = native.symbols.get(2).unwrap();
        assert_eq!(global_symbol.name.as_deref(), Some(&b"global_first"[..]));
        assert_eq!(global_symbol.bind, super::ElfSymbolBind::Global);
        let global_relocation = native.relocations.first().unwrap();
        assert_eq!(global_relocation.offset, 0);
        assert_eq!(global_relocation.symbol, 2);
        let local_relocation = native.relocations.get(1).unwrap();
        assert_eq!(local_relocation.offset, 4);
        assert_eq!(local_relocation.symbol, 1);

        let reparsed = Elf.read(&bytes).unwrap();
        let relocation_symbols: Vec<_> = reparsed
            .relocations()
            .map(|(_, relocation)| {
                reparsed
                    .resolve(reparsed.symbol(relocation.symbol).name)
                    .unwrap()
            })
            .collect();
        assert_eq!(relocation_symbols, ["global_first", "local_second"]);
    }

    #[test]
    fn executable_images_reject_unresolved_relocations() {
        extern crate alloc;
        use alloc::vec;
        use stratum_oir::{
            ObjectModule, RelocKind, Relocation, Section, SectionFlags, SymbolBinding, SymbolEntry,
            SymbolFlags, SymbolKind, TargetSpec,
        };

        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0x1000,
                align: 0x1000,
                flags: SectionFlags::data(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let symbol_name = module.intern("external").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        module
            .add_relocation(Relocation {
                section: data,
                offset: 4,
                symbol,
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();

        assert!(write(&module).is_err());

        module.set_kind(ObjectKind::Relocatable);
        let mut bytes = write(&module).unwrap();
        bytes
            .get_mut(16..18)
            .unwrap()
            .copy_from_slice(&ElfType::Executable.raw().to_le_bytes());
        assert!(Elf.read(&bytes).is_err());
    }

    #[test]
    fn all_elf_object_kinds_round_trip() {
        extern crate alloc;
        use alloc::vec;
        use stratum_oir::{ObjectModule, Section, SectionFlags, TargetSpec};

        for (kind, file_type) in [
            (ObjectKind::Relocatable, ElfType::Relocatable),
            (ObjectKind::Executable, ElfType::Executable),
            (ObjectKind::Shared, ElfType::Dynamic),
            (ObjectKind::Core, ElfType::Core),
        ] {
            let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
            module.set_kind(kind);
            let name = module.intern(".comment").unwrap();
            module
                .add_section(Section {
                    name,
                    kind: SectionKind::ReadOnlyData,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::read_only(),
                    data: vec![0],
                    size: 1,
                })
                .unwrap();
            let bytes = write(&module).unwrap();
            assert_eq!(ElfFile::parse(&bytes).unwrap().header.file_type, file_type);
            assert_eq!(Elf.read(&bytes).unwrap().kind(), kind);
        }
    }

    #[test]
    fn initialized_bss_is_rejected() {
        extern crate alloc;
        use alloc::vec;
        use stratum_oir::{ObjectModule, Section, SectionFlags, TargetSpec};

        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = module.intern(".bss").unwrap();
        module
            .add_section(Section {
                name,
                kind: SectionKind::Bss,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    #[test]
    fn relocatable_entry_point_is_rejected() {
        use stratum_oir::{ObjectModule, TargetSpec};

        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        module.set_kind(ObjectKind::Relocatable);
        module.set_entry(1);
        assert!(write(&module).is_err());
    }

    #[test]
    fn unsupported_elf_file_types_are_rejected() {
        for raw in [0_u16, 5] {
            let mut bytes = write(&samples::hello_world_x86_64_linux().unwrap()).unwrap();
            bytes
                .get_mut(16..18)
                .unwrap()
                .copy_from_slice(&raw.to_le_bytes());
            assert!(Elf.read(&bytes).is_err());
        }
    }

    #[test]
    fn writes_program_headers_from_sections_without_segments() {
        use stratum_oir::{
            ObjectModule, Section, SectionFlags, SectionKind, SymbolBinding, SymbolEntry,
            SymbolFlags, SymbolKind, TargetSpec,
        };
        extern crate alloc;
        use alloc::vec;

        // A module with allocated sections but no explicit segments exercises the
        // section-derived program-header path (`section_to_phdr`).
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        module.set_entry(0x40_1000);
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0x40_1000,
                align: 0x1000,
                flags: SectionFlags::code(),
                data: vec![0x90, 0xc3],
                size: 2,
            })
            .unwrap();
        let rodata_name = module.intern(".rodata").unwrap();
        module
            .add_section(Section {
                name: rodata_name,
                kind: SectionKind::ReadOnlyData,
                address: 0x40_2000,
                align: 0x1000,
                flags: SectionFlags::read_only(),
                data: vec![1, 2, 3, 4],
                size: 4,
            })
            .unwrap();
        let start = module.intern("_start").unwrap();
        module
            .add_symbol(SymbolEntry {
                name: start,
                value: 0x40_1000,
                size: 2,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        assert!(module.segments().is_empty());
        // The writer synthesizes PT_LOAD program headers from the allocated sections, so the
        // reparsed module gains segments the source lacked. Assert byte-idempotence rather than
        // dump equality with the original.
        let bytes = Elf.write(&module).unwrap();
        let reparsed = Elf.read(&bytes).unwrap();
        assert!(!reparsed.segments().is_empty());
        let bytes2 = Elf.write(&reparsed).unwrap();
        assert_eq!(bytes, bytes2);
    }
}

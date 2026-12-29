//! Serializes an [`ObjectModule`] into a canonical ELF image.

use crate::consts::{MAGIC, PAGE_SIZE, elf32, elf64};
use crate::native::{
    ElfClass, ElfDataEncoding, ElfMachine, ElfOsAbi, ElfRelocationType,
    ElfSectionFlags as NativeSectionFlags, ElfSectionIndex, ElfSectionType, ElfSegmentFlags,
    ElfSegmentType, ElfSymbolBind, ElfSymbolType, ElfSymbolVisibility, ElfType, ElfVersion,
    machine_arch, next_addrsig_symbol_index, next_mips_option_section_index,
    read_native_symbol_section_index, target_ptr_width, validate_file_scoped_elf_attributes,
};
use stratum_oir::{
    Architecture, ByteReader, ByteWriter, ELF_EF_AVR_ARCH_AVR2, ELF_EF_AVR_ARCH_AVR3,
    ELF_EF_AVR_ARCH_AVR5, ELF_EF_KVX_KV3_V1_64, ELF_EF_KVX_KV3_V2_64, ElfFacts,
    ElfSectionAttributesFact, ElfSectionGroupFact, ElfSectionTypeFact, Endianness, Error,
    FormatFacts, ObjectKind, ObjectModule, PtrWidth, RelocKind, Relocation, Result, Section,
    SectionFlags, SectionId, SectionKind, Segment, SymbolBinding, SymbolEntry, SymbolId,
    SymbolKind, SymbolVisibility,
};

extern crate alloc;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::convert::Infallible;

/// In-memory ELF materialization is intentionally bounded; callers producing larger images can
/// use [`write_to`] with a streaming sink instead of asking this crate to allocate one huge `Vec`.
const MAX_MATERIALIZED_ELF_BYTES: u64 = 64 * 1024 * 1024;

fn align_up(value: u64, align: u64) -> Result<u64> {
    if align <= 1 {
        return Ok(value);
    }
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or(Error::ValueOutOfRange("aligned file offset"))
    }
}

fn align_up_congruent(value: u64, align: u64, residue: u64) -> Result<u64> {
    if align <= 1 {
        return Ok(value);
    }
    let residue = residue % align;
    if value <= residue {
        return Ok(residue);
    }
    align_up(value - residue, align)?
        .checked_add(residue)
        .ok_or(Error::ValueOutOfRange("congruent file offset"))
}

fn machine(arch: Architecture) -> Result<u16> {
    match arch {
        Architecture::X86 => Ok(ElfMachine::X86.raw()),
        Architecture::X86_64 => Ok(ElfMachine::X86_64.raw()),
        Architecture::Arm => Ok(ElfMachine::Arm.raw()),
        Architecture::Aarch64 => Ok(ElfMachine::Aarch64.raw()),
        Architecture::Alpha => Ok(ElfMachine::Alpha.raw()),
        Architecture::Ia64 => Ok(ElfMachine::Ia64.raw()),
        Architecture::Riscv32 | Architecture::Riscv64 => Ok(ElfMachine::Riscv.raw()),
        Architecture::PowerPc => Ok(ElfMachine::PowerPc.raw()),
        Architecture::PowerPc64 => Ok(ElfMachine::PowerPc64.raw()),
        Architecture::PaRisc | Architecture::PaRisc64 => Ok(ElfMachine::Parisc.raw()),
        Architecture::Mips | Architecture::Mips64 => Ok(ElfMachine::Mips.raw()),
        Architecture::S390x => Ok(ElfMachine::S390.raw()),
        Architecture::LoongArch32 | Architecture::LoongArch64 => Ok(ElfMachine::LoongArch.raw()),
        Architecture::Sparc => Ok(ElfMachine::Sparc.raw()),
        Architecture::Sparc64 => Ok(ElfMachine::SparcV9.raw()),
        Architecture::Avr => Ok(ElfMachine::Avr.raw()),
        Architecture::Bpf => Ok(ElfMachine::Bpf.raw()),
        Architecture::Csky => Ok(ElfMachine::Csky.raw()),
        Architecture::Arc => Ok(ElfMachine::ArcCompact2.raw()),
        Architecture::Bfin => Ok(ElfMachine::Blackfin.raw()),
        Architecture::Cr16 => Ok(ElfMachine::Cr16.raw()),
        Architecture::Cris => Ok(ElfMachine::Cris.raw()),
        Architecture::Crx => Ok(ElfMachine::Crx.raw()),
        Architecture::D10v => Ok(ElfMachine::D10V.raw()),
        Architecture::D30v => Ok(ElfMachine::D30V.raw()),
        Architecture::Dlx => Ok(ElfMachine::Dlx.raw()),
        Architecture::Epiphany => Ok(ElfMachine::Epiphany.raw()),
        Architecture::Fr30 => Ok(ElfMachine::Fr30.raw()),
        Architecture::Frv => Ok(ElfMachine::Frv.raw()),
        Architecture::H8300 => Ok(ElfMachine::H8300.raw()),
        Architecture::Ip2k => Ok(ElfMachine::Ip2K.raw()),
        Architecture::Iq2000 => Ok(ElfMachine::Iq2000.raw()),
        Architecture::Kvx => Ok(ElfMachine::Kvx.raw()),
        Architecture::M32c => Ok(ElfMachine::M32C.raw()),
        Architecture::M32r => Ok(ElfMachine::M32R.raw()),
        Architecture::M68hc11 => Ok(ElfMachine::X68Hc11.raw()),
        Architecture::Mcore => Ok(ElfMachine::Mcore.raw()),
        Architecture::Mep => Ok(ElfMachine::Mep.raw()),
        Architecture::Metag => Ok(ElfMachine::Metag.raw()),
        Architecture::Microblaze => Ok(ElfMachine::Microblaze.raw()),
        Architecture::Mn10200 => Ok(ElfMachine::Mn10200.raw()),
        Architecture::Mn10300 => Ok(ElfMachine::Mn10300.raw()),
        Architecture::Mt => Ok(ElfMachine::Mt.raw()),
        Architecture::Hexagon => Ok(ElfMachine::Hexagon.raw()),
        Architecture::Msp430 => Ok(ElfMachine::Msp430.raw()),
        Architecture::M68k => Ok(ElfMachine::X68K.raw()),
        Architecture::Ft32 => Ok(ElfMachine::Ft32.raw()),
        Architecture::Lm32 => Ok(ElfMachine::Latticemico32.raw()),
        Architecture::Mmix => Ok(ElfMachine::Mmix.raw()),
        Architecture::Moxie => Ok(ElfMachine::Moxie.raw()),
        Architecture::Pj => Ok(ElfMachine::Pj.raw()),
        Architecture::Mcs51 => Ok(ElfMachine::X8051.raw()),
        // The Intel 8048 has no standard ELF e_machine; Stratum assigns a stable internal id so
        // its 8-bit-pointer objects round-trip losslessly through the OIR model.
        Architecture::Mcs48 => Ok(ElfMachine::Mcs48.raw()),
        Architecture::Xtensa => Ok(ElfMachine::Xtensa.raw()),
        Architecture::SuperH => Ok(ElfMachine::Sh.raw()),
        Architecture::Z80 => Ok(ElfMachine::Z80.raw()),
        Architecture::Nds32 => Ok(ElfMachine::Nds32.raw()),
        Architecture::Nios2 => Ok(ElfMachine::AlteraNios2.raw()),
        Architecture::Ns32k => Ok(ElfMachine::Ns32K.raw()),
        Architecture::Or1k => Ok(ElfMachine::Openrisc.raw()),
        Architecture::Pru => Ok(ElfMachine::TiPru.raw()),
        Architecture::Rl78 => Ok(ElfMachine::Rl78.raw()),
        Architecture::Rx => Ok(ElfMachine::Rx.raw()),
        Architecture::S12z => Ok(ElfMachine::S12z.raw()),
        Architecture::Score => Ok(ElfMachine::Score7.raw()),
        Architecture::Spu => Ok(ElfMachine::Spu.raw()),
        Architecture::Tic6x => Ok(ElfMachine::TiC6000.raw()),
        Architecture::TileGx => Ok(ElfMachine::Tilegx.raw()),
        Architecture::TilePro => Ok(ElfMachine::Tilepro.raw()),
        Architecture::V850 => Ok(ElfMachine::V850.raw()),
        Architecture::Vax => Ok(ElfMachine::Vax.raw()),
        Architecture::Visium => Ok(ElfMachine::Visium.raw()),
        Architecture::Xgate => Ok(ElfMachine::Xgate.raw()),
        Architecture::Xstormy16 => Ok(ElfMachine::Xstormy16.raw()),
        Architecture::Other(id) => u16::try_from(id)
            .ok()
            .ok_or(Error::ValueOutOfRange("machine")),
        Architecture::M6800
        | Architecture::M6805
        | Architecture::M6809
        | Architecture::I8085
        | Architecture::Mos6502
        | Architecture::Wdc65816
        | Architecture::Pdp11
        | Architecture::Tic30
        | Architecture::Tic4x
        | Architecture::Tic54x
        | Architecture::Z8k
        | Architecture::Wasm32
        | Architecture::Wasm64 => Err(Error::Unsupported("ELF target architecture")),
    }
}

fn validate_target_projection(arch: Architecture, width: PtrWidth, machine: u16) -> Result<()> {
    let class_width = match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => PtrWidth::W32,
        PtrWidth::W64 => PtrWidth::W64,
    };
    let projected_arch = machine_arch(machine, class_width);
    let projected_width = target_ptr_width(class_width, projected_arch);
    if (projected_arch, projected_width) != (arch, width) {
        return Err(Error::Unsupported(
            "ELF target architecture/pointer-width projection",
        ));
    }
    Ok(())
}

const fn class(width: PtrWidth) -> u8 {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => ElfClass::Class32.raw(),
        PtrWidth::W64 => ElfClass::Class64.raw(),
    }
}

fn header_flags(module: &ObjectModule) -> Result<u32> {
    let explicit = module.elf().map(|facts| facts.header_flags);
    let default = module.target().default_elf_header_flags();
    match module.target().arch {
        // The neutral AVR target defaults to the concrete AVR2 GNU profile. Only concrete
        // profiles modeled by the assembler may reach the writer.
        Architecture::Avr => match explicit.or(default).unwrap_or(0) {
            flags @ (ELF_EF_AVR_ARCH_AVR2 | ELF_EF_AVR_ARCH_AVR3 | ELF_EF_AVR_ARCH_AVR5) => {
                Ok(flags)
            }
            _ => Err(Error::Unsupported("AVR ELF header flags")),
        },
        // KV3 V1 and V2 are incompatible. OIR has no mode field, so its ELF facts must carry the
        // exact mode selected during assembly lowering rather than silently choosing one here.
        Architecture::Kvx => match explicit {
            Some(flags @ (ELF_EF_KVX_KV3_V1_64 | ELF_EF_KVX_KV3_V2_64)) => Ok(flags),
            Some(_) => Err(Error::Unsupported("KVX ELF header flags")),
            None => Err(Error::Unsupported("KVX ELF target mode")),
        },
        _ => Ok(explicit.or(default).unwrap_or(0)),
    }
}

const fn ehdr_size(width: PtrWidth) -> u64 {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::EHDR_SIZE,
        PtrWidth::W64 => elf64::EHDR_SIZE,
    }
}

const fn phdr_size(width: PtrWidth) -> u64 {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::PHDR_SIZE,
        PtrWidth::W64 => elf64::PHDR_SIZE,
    }
}

const fn shdr_size(width: PtrWidth) -> u64 {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::SHDR_SIZE,
        PtrWidth::W64 => elf64::SHDR_SIZE,
    }
}

const fn sym_size(width: PtrWidth) -> u64 {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::SYM_SIZE,
        PtrWidth::W64 => elf64::SYM_SIZE,
    }
}

const fn rela_size(width: PtrWidth) -> u64 {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::RELA_SIZE,
        PtrWidth::W64 => elf64::RELA_SIZE,
    }
}

const fn rel_size(width: PtrWidth) -> u64 {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::REL_SIZE,
        PtrWidth::W64 => elf64::REL_SIZE,
    }
}

const fn is_allocated(kind: SectionKind) -> bool {
    matches!(
        kind,
        SectionKind::Text | SectionKind::Data | SectionKind::ReadOnlyData | SectionKind::Bss
    )
}

fn u64_len(slice: &[u8]) -> u64 {
    slice.len() as u64
}

fn u16_len(value: usize, what: &'static str) -> Result<u16> {
    match u16::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(Error::ValueOutOfRange(what)),
    }
}

fn u32_index(value: usize, what: &'static str) -> Result<u32> {
    match u32::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(Error::ValueOutOfRange(what)),
    }
}

fn u32_value(value: u64, what: &'static str) -> Result<u32> {
    match u32::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(Error::ValueOutOfRange(what)),
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "ELF format size constants are all smaller than u16::MAX"
)]
fn format_size16(value: u64) -> u16 {
    value as u16
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "ELF32 format size constants are all smaller than u32::MAX"
)]
fn format_size32(value: u64) -> u32 {
    value as u32
}

fn usize_value(value: u64, what: &'static str) -> Result<usize> {
    usize_value_with_max(value, what, usize::MAX as u64)
}

fn usize_value_with_max(value: u64, what: &'static str, max: u64) -> Result<usize> {
    if value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    usize::try_from(value).or(Err(Error::ValueOutOfRange(what)))
}

#[cfg(test)]
fn writer_position(writer: &ByteWriter) -> Result<u64> {
    u64::try_from(writer.position())
        .ok()
        .ok_or(Error::ValueOutOfRange("writer position"))
}

#[cfg(test)]
fn pad_writer_to(writer: &mut ByteWriter, target: u64) -> Result<()> {
    let current = writer_position(writer)?;
    if target < current {
        return Err(Error::Malformed("ELF layout went backwards"));
    }
    writer.write_zeros(usize_value(target - current, "padding length")?)?;
    Ok(())
}

/// A simple append-only ELF string table.
#[derive(Debug)]
struct StringTable {
    bytes: Vec<u8>,
    next_offset: u32,
}

impl StringTable {
    fn new() -> Self {
        Self {
            bytes: vec![0],
            next_offset: 1,
        }
    }

    fn add(&mut self, text: &str) -> Result<u32> {
        if text.is_empty() {
            return Ok(0);
        }
        reject_nul(text, "ELF string table entry contains NUL")?;
        let text_len = u32_value(u64_len(text.as_bytes()), "string table length")?;
        let entry_len = text_len
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("string table length"))?;
        let next_offset = self
            .next_offset
            .checked_add(entry_len)
            .ok_or(Error::ValueOutOfRange("string table offset"))?;
        self.bytes
            .try_reserve_exact(usize_value(u64::from(entry_len), "string table capacity")?)
            .ok()
            .ok_or(Error::ValueOutOfRange("string table capacity"))?;
        let offset = self.next_offset;
        self.next_offset = next_offset;
        self.bytes.extend_from_slice(text.as_bytes());
        self.bytes.push(0);
        Ok(offset)
    }
}

/// One ELF section header, accumulated before being written out.
#[derive(Debug, Clone, Copy)]
struct Shdr {
    name: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
}

impl Shdr {
    const fn zeroed() -> Self {
        Self {
            name: 0,
            sh_type: 0,
            flags: 0,
            addr: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            addralign: 0,
            entsize: 0,
        }
    }

    fn write(&self, w: &mut ByteWriter, width: PtrWidth) -> Result<()> {
        match width {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => {
                w.write_u32(self.name);
                w.write_u32(self.sh_type);
                w.write_u32(u32_value(self.flags, "section flags")?);
                w.write_u32(u32_value(self.addr, "section address")?);
                w.write_u32(u32_value(self.offset, "section offset")?);
                w.write_u32(u32_value(self.size, "section size")?);
                w.write_u32(self.link);
                w.write_u32(self.info);
                w.write_u32(u32_value(self.addralign, "section alignment")?);
                w.write_u32(u32_value(self.entsize, "section entry size")?);
            }
            PtrWidth::W64 => {
                w.write_u32(self.name);
                w.write_u32(self.sh_type);
                w.write_u64(self.flags);
                w.write_u64(self.addr);
                w.write_u64(self.offset);
                w.write_u64(self.size);
                w.write_u32(self.link);
                w.write_u32(self.info);
                w.write_u64(self.addralign);
                w.write_u64(self.entsize);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct SecLayout {
    file_offset: u64,
    name_off: u32,
}

#[derive(Debug)]
struct RealSection<'a> {
    id: SectionId,
    section: &'a Section,
}

#[derive(Debug, Clone, Copy)]
struct SectionLookup<'a> {
    sections: &'a [RealSection<'a>],
}

impl<'a> SectionLookup<'a> {
    const fn new(sections: &'a [RealSection<'a>]) -> Self {
        Self { sections }
    }

    fn get(self, id: SectionId, what: &'static str) -> Result<&'a RealSection<'a>> {
        self.sections
            .get(id.index())
            .filter(|entry| entry.id == id)
            .ok_or(Error::Malformed(what))
    }

    fn name(self, module: &'a ObjectModule, id: SectionId) -> Result<&'a str> {
        module.resolve(self.get(id, "relocation section id")?.section.name)
    }

    fn shndx(self, id: SectionId) -> Result<u32> {
        u32::try_from(self.get(id, "section id")?.id.index() + 1)
            .ok()
            .ok_or(Error::ValueOutOfRange("section index"))
    }

    fn layout(
        self,
        id: SectionId,
        layouts: &[SecLayout],
        what: &'static str,
    ) -> Result<(&'a RealSection<'a>, SecLayout)> {
        let entry = self.get(id, what)?;
        let layout = layouts
            .get(id.index())
            .copied()
            .ok_or(Error::Malformed(what))?;
        Ok((entry, layout))
    }
}

#[derive(Debug)]
struct ElfFactIndex<'a> {
    section_types: Vec<Option<&'a ElfSectionTypeFact>>,
    section_attributes: Vec<Option<&'a ElfSectionAttributesFact>>,
    section_groups: Vec<Option<&'a ElfSectionGroupFact>>,
    group_members: Vec<bool>,
}

impl<'a> ElfFactIndex<'a> {
    fn new(module: &ObjectModule, facts: Option<&'a ElfFacts>) -> Result<Self> {
        let section_count = module.section_count();
        let mut index = Self {
            section_types: optional_fact_slots(section_count)?,
            section_attributes: optional_fact_slots(section_count)?,
            section_groups: optional_fact_slots(section_count)?,
            group_members: bool_fact_slots(section_count)?,
        };
        let Some(facts) = facts else {
            return Ok(index);
        };
        for fact in &facts.section_types {
            if let Some(slot) = index.section_types.get_mut(fact.section.index()) {
                slot.get_or_insert(fact);
            }
        }
        for fact in &facts.section_attributes {
            if let Some(slot) = index.section_attributes.get_mut(fact.section.index()) {
                slot.get_or_insert(fact);
            }
        }
        for group in &facts.section_groups {
            if let Some(slot) = index.section_groups.get_mut(group.section.index()) {
                slot.get_or_insert(group);
            }
            for member in &group.members {
                if let Some(slot) = index.group_members.get_mut(member.index()) {
                    *slot = true;
                }
            }
        }
        Ok(index)
    }

    fn section_type(&self, section: SectionId) -> Option<&'a ElfSectionTypeFact> {
        self.section_types.get(section.index()).copied().flatten()
    }

    fn section_attributes(&self, section: SectionId) -> Option<&'a ElfSectionAttributesFact> {
        self.section_attributes
            .get(section.index())
            .copied()
            .flatten()
    }

    fn section_group(&self, section: SectionId) -> Option<&'a ElfSectionGroupFact> {
        self.section_groups.get(section.index()).copied().flatten()
    }

    fn is_group_member(&self, section: SectionId) -> bool {
        self.group_members
            .get(section.index())
            .copied()
            .unwrap_or(false)
    }
}

fn optional_fact_slots<'a, T>(count: usize) -> Result<Vec<Option<&'a T>>> {
    let mut slots = Vec::new();
    slots
        .try_reserve_exact(count)
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF fact index size"))?;
    slots.resize(count, None);
    Ok(slots)
}

fn bool_fact_slots(count: usize) -> Result<Vec<bool>> {
    let mut slots = Vec::new();
    slots
        .try_reserve_exact(count)
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF fact index size"))?;
    slots.resize(count, false);
    Ok(slots)
}

/// Destination for streaming ELF output.
pub trait ElfSink {
    /// Sink-specific write error.
    type Error;

    /// Appends all bytes to the sink.
    ///
    /// # Errors
    ///
    /// Returns an error if the sink cannot accept the complete byte slice.
    fn write_all(&mut self, bytes: &[u8]) -> core::result::Result<(), Self::Error>;
}

impl ElfSink for Vec<u8> {
    type Error = Infallible;

    fn write_all(&mut self, bytes: &[u8]) -> core::result::Result<(), Self::Error> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

/// Error returned by the crate-level [`write_to`] function.
#[derive(Debug)]
pub enum ElfWriteError<E> {
    /// The module cannot be represented as ELF.
    Object(Error),
    /// The sink rejected bytes during final emission.
    Sink(E),
}

impl<E> From<Error> for ElfWriteError<E> {
    fn from(err: Error) -> Self {
        Self::Object(err)
    }
}

/// Serializes `module` to ELF bytes.
///
/// # Errors
///
/// Returns an error if a field cannot be represented in the target ELF class or if the module
/// layout cannot be encoded as loadable ELF segments.
pub fn write(module: &ObjectModule) -> Result<Vec<u8>> {
    if module
        .section_count()
        .saturating_add(module.symbol_count())
        .saturating_add(module.segments().len())
        == 0
    {
        let mut bytes = Vec::new();
        match write_to(module, &mut bytes) {
            Ok(()) => return Ok(bytes),
            Err(ElfWriteError::Object(err)) => return Err(err),
            Err(ElfWriteError::Sink(never)) => match never {},
        }
    }
    let mut output = Ok(Vec::new());
    plan_emit(module, &mut |input| {
        output = emit_materialized(input);
    })?;
    output
}

/// Serializes an OIR module as a canonical ELF image into a caller-provided sink.
///
/// # Errors
///
/// Returns an object error if `module` cannot be represented as ELF, or a sink error if `sink`
/// cannot accept all emitted bytes.
pub fn write_to<S>(
    module: &ObjectModule,
    sink: &mut S,
) -> core::result::Result<(), ElfWriteError<S::Error>>
where
    S: ElfSink + ?Sized,
{
    let mut output = Ok(());
    plan_emit(module, &mut |input| {
        output = emit_to(input, sink);
    })?;
    output
}

#[expect(
    clippy::too_many_lines,
    reason = "ELF planning validates and freezes all interdependent header tables before streaming bytes"
)]
fn plan_emit(module: &ObjectModule, finish: &mut dyn FnMut(&Emit<'_>)) -> Result<()> {
    validate_emit_input(module)?;
    let fact_index = ElfFactIndex::new(module, module.elf())?;
    let target = module.target();
    let endian = target.endian;
    let width = target.ptr_width;
    let machine = machine(target.arch)?;
    let header_flags = header_flags(module)?;
    validate_target_projection(target.arch, width, machine)?;

    let sections: Vec<RealSection<'_>> = module
        .sections()
        .map(|(id, section)| RealSection { id, section })
        .collect();
    let file_type = output_file_type(module);
    if file_type == ElfType::Relocatable && module.entry().is_some() {
        return Err(Error::Malformed("relocatable ELF has an entry point"));
    }
    validate_tls_metadata(module, file_type)?;
    let section_lookup = SectionLookup::new(&sections);
    let phnum = phdr_count(module, &sections, &fact_index)?;

    let mut shstrtab = StringTable::new();
    let layouts = plan_sections(module, &sections, &mut shstrtab, phnum, width)?;
    let phdrs = build_phdrs(module, &sections, &layouts, &fact_index)?;
    let shstrtab_name = shstrtab.add(".shstrtab")?;
    let have_addrsig = fact_index
        .section_types
        .iter()
        .flatten()
        .any(|fact| ElfSectionType::from_raw(fact.section_type) == ElfSectionType::LlvmAddrsig);
    let have_symbols = module.symbol_count() > 0 || have_addrsig;
    let have_relocs = module.relocation_count() > 0;
    let mut names = NameOffsets {
        shstrtab: shstrtab_name,
        symtab: 0,
        strtab: 0,
        relocations: Vec::new(),
    };
    if have_symbols {
        names.symtab = shstrtab.add(".symtab")?;
        names.strtab = shstrtab.add(".strtab")?;
    }
    if have_relocs {
        let mut groups = Vec::new();
        groups
            .try_reserve_exact(sections.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("relocation group index"))?;
        groups.resize(sections.len(), [false; 2]);
        for (relocation_id, reloc) in module.relocations() {
            let explicit_addend = module
                .relocation_explicit_addend(relocation_id)
                .unwrap_or(true);
            let group = groups
                .get_mut(reloc.section.index())
                .ok_or(Error::Malformed("relocation section id"))?;
            let seen = group
                .get_mut(usize::from(explicit_addend))
                .ok_or(Error::Malformed("relocation addend mode"))?;
            if core::mem::replace(seen, true) {
                continue;
            }
            let sec_name = section_lookup.name(module, reloc.section)?;
            let prefix = if explicit_addend { ".rela" } else { ".rel" };
            let reloc_name = format!("{prefix}{sec_name}");
            let reloc_name_offset = shstrtab.add(&reloc_name)?;
            names.relocations.push(reloc_name_offset);
        }
    }

    let program_file_end = program_file_end(&phdrs)?;
    let mut cursor = next_cursor(&sections, &layouts)?
        .max(ehdr_size(width) + u64::from(phnum) * phdr_size(width))
        .max(program_file_end);
    let shstrtab_off = cursor;
    cursor = cursor
        .checked_add(u64_len(&shstrtab.bytes))
        .ok_or(Error::ValueOutOfRange("section-name string table end"))?;

    let tables = build_tables(module, endian, width, have_symbols, cursor)?;
    cursor = tables.end;
    let relocs = build_relocations(module, endian, width, &tables, section_lookup, cursor)?;
    cursor = relocs.end;

    cursor = align_up(cursor, 8)?;
    let shoff = cursor;

    let shdr_inputs = ShdrInputs {
        module,
        sections: &sections,
        layouts: &layouts,
        names: &names,
        shstrtab_off,
        shstrtab_bytes: &shstrtab.bytes,
        tables: &tables,
        relocs: &relocs,
        fact_index: &fact_index,
        width,
    };
    let shdrs = build_shdrs(shdr_inputs)?;
    let shnum = u16_len(shdrs.len(), "section count")?;
    let shstrndx = u16_len(sections.len() + 1, "section-name string table index")?;

    finish(&Emit {
        sections: &sections,
        layouts: &layouts,
        phdrs: &phdrs,
        shdrs: &shdrs,
        shstrtab: &shstrtab.bytes,
        shstrtab_off,
        tables: &tables,
        relocs: &relocs,
        shoff,
        ehdr: Ehdr {
            endian,
            width,
            os_abi: if module.target().arch == Architecture::Msp430 {
                ElfOsAbi::Standalone.raw()
            } else if uses_gnu_abi(module, &fact_index)? {
                ElfOsAbi::Gnu.raw()
            } else {
                ElfOsAbi::SystemV.raw()
            },
            file_type,
            machine,
            flags: header_flags,
            entry: module.entry().unwrap_or(0),
            phnum,
            shoff,
            shnum,
            shstrndx,
        },
    });
    Ok(())
}

/// Returns whether the projected ELF uses an extension whose ABI owner is GNU.
///
/// `SHF_GNU_RETAIN` shares its numeric bit with a processor-specific flag on MIPS options
/// sections, so only the ordinary retained-section interpretation selects the GNU OSABI.
fn uses_gnu_abi(module: &ObjectModule, facts: &ElfFactIndex<'_>) -> Result<bool> {
    if module.symbols().any(|(_, symbol)| {
        symbol.binding == SymbolBinding::Unique || symbol.kind == SymbolKind::IndirectFunction
    }) || facts.section_attributes.iter().flatten().any(|attributes| {
        attributes.retain
            && facts
                .section_type(attributes.section)
                .is_none_or(|section_type| {
                    ElfSectionType::from_raw(section_type.section_type)
                        != ElfSectionType::MipsOptions
                })
    }) {
        return Ok(true);
    }

    let (entry_size, info_offset) = match module.target().ptr_width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => (elf32::SYM_SIZE, 12_u64),
        PtrWidth::W64 => (elf64::SYM_SIZE, 4_u64),
    };
    let entry_size = usize::try_from(entry_size)
        .ok()
        .ok_or(Error::ValueOutOfRange("dynamic symbol entry size"))?;
    let info_offset = usize::try_from(info_offset)
        .ok()
        .ok_or(Error::ValueOutOfRange("dynamic symbol info offset"))?;
    let Some(facts) = module.elf() else {
        return Ok(false);
    };
    for type_fact in &facts.section_types {
        if ElfSectionType::from_raw(type_fact.section_type) != ElfSectionType::Dynsym {
            continue;
        }
        let section = module
            .get_section(type_fact.section)
            .ok_or(Error::Malformed("ELF dynamic symbol section fact"))?;
        let mut entries = section.data.chunks_exact(entry_size);
        if entries.any(|entry| {
            entry.get(info_offset).is_some_and(|info| {
                *info >> 4 == ElfSymbolBind::GnuUnique.raw()
                    || *info & 0x0f == ElfSymbolType::GnuIfunc.raw()
            })
        }) {
            return Ok(true);
        }
        if !entries.remainder().is_empty() {
            return Err(Error::Malformed("ELF dynamic symbol table size"));
        }
    }
    Ok(false)
}

fn validate_emit_input(module: &ObjectModule) -> Result<()> {
    if module.entry() == Some(0) {
        return Err(Error::Malformed(
            "ELF entry point zero must be represented as absent",
        ));
    }
    validate_model_projection(module)?;
    validate_sections(module)?;
    validate_executable_entry(module)?;
    validate_relocations(module)
}

fn reject_nul(text: &str, what: &'static str) -> Result<()> {
    if text.as_bytes().contains(&0) {
        Err(Error::Malformed(what))
    } else {
        Ok(())
    }
}

fn validate_model_projection(module: &ObjectModule) -> Result<()> {
    validate_elf_format_facts(module)?;
    for (_, section) in module.sections() {
        reject_nul(
            module.resolve(section.name)?,
            "ELF section name contains NUL",
        )?;
    }
    for (_, symbol) in module.symbols() {
        reject_nul(module.resolve(symbol.name)?, "ELF symbol name contains NUL")?;
        if symbol.flags.imported || symbol.flags.exported {
            return Err(Error::Unsupported("ELF dynamic symbol projection"));
        }
        validate_processor_symbol_metadata(module, symbol)?;
    }
    if !module.imports().is_empty() || !module.exports().is_empty() {
        return Err(Error::Unsupported("ELF dynamic linkage projection"));
    }
    if !module.debug().is_empty() {
        return Err(Error::Unsupported("ELF structured debug metadata"));
    }
    if output_file_type(module) != ElfType::Relocatable && module.relocation_count() != 0 {
        return Err(Error::Unsupported(
            "non-relocatable ELF unresolved relocations",
        ));
    }
    if output_file_type(module) == ElfType::Relocatable && !module.segments().is_empty() {
        return Err(Error::Unsupported("relocatable ELF segment metadata"));
    }
    for segment in module.segments() {
        let name = module.resolve(segment.name)?;
        reject_nul(name, "ELF segment name contains NUL")?;
        if !matches!(
            name,
            "PT_LOAD" | "PT_DYNAMIC" | "PT_NOTE" | "PT_GNU_PROPERTY" | "PT_GNU_RELRO"
        ) {
            return Err(Error::Unsupported("ELF segment name"));
        }
        if segment.flags.tls {
            return Err(Error::Unsupported("ELF PT_LOAD TLS flag"));
        }
    }
    Ok(())
}

fn validate_processor_symbol_metadata(module: &ObjectModule, symbol: &SymbolEntry) -> Result<()> {
    if symbol.flags.elf_other & 0x03 != 0 {
        return Err(Error::Malformed(
            "ELF processor symbol metadata overlaps visibility",
        ));
    }
    let defined_code_symbol = symbol.section.is_some_and(|id| {
        module
            .get_section(id)
            .is_some_and(|section| section.kind == SectionKind::Text && section.flags.execute)
    });
    let plain_processor_flags = !symbol.flags.imported
        && !symbol.flags.exported
        && !symbol.flags.common
        && !symbol.flags.signed_absolute;
    match symbol.flags.elf_type {
        None => {}
        Some(13)
            if module.target().arch == Architecture::Sparc64
                && symbol.kind == SymbolKind::None
                && symbol.binding == SymbolBinding::Global
                && symbol.flags.undefined
                && plain_processor_flags
                && symbol.flags.visibility == SymbolVisibility::Default
                && symbol.section.is_none()
                && symbol.size == 0
                && matches!(symbol.value, 2 | 3 | 6 | 7) => {}
        Some(13)
            if matches!(
                module.target().arch,
                Architecture::PaRisc | Architecture::PaRisc64
            ) && symbol.kind == SymbolKind::Function
                && matches!(
                    symbol.binding,
                    SymbolBinding::Local | SymbolBinding::Global | SymbolBinding::Weak
                )
                && plain_processor_flags
                && ((symbol.flags.undefined && symbol.section.is_none())
                    || (!symbol.flags.undefined && defined_code_symbol)) => {}
        Some(_) => return Err(Error::Unsupported("ELF processor-specific symbol type")),
    }
    if symbol.flags.elf_other != 0
        && !(module.target().arch == Architecture::PowerPc64
            && symbol.kind == SymbolKind::Function
            && plain_processor_flags
            && !symbol.flags.undefined
            && defined_code_symbol
            && symbol.flags.elf_other & !0xe0 == 0)
    {
        return Err(Error::Unsupported(
            "ELF processor-specific symbol other bits",
        ));
    }
    Ok(())
}

fn validate_elf_format_facts(module: &ObjectModule) -> Result<()> {
    let Some(facts) = module.format_facts() else {
        return Ok(());
    };
    let FormatFacts::Elf(facts) = facts else {
        return Err(Error::Unsupported("non-ELF format facts"));
    };
    let index = ElfFactIndex::new(module, Some(facts))?;
    validate_elf_section_type_facts(module, facts, &index)?;
    validate_elf_section_attribute_facts(module, facts, &index)?;
    validate_elf_dynamic_section_facts(module, facts, &index)?;
    validate_elf_section_group_facts(module, facts, &index)
}

#[expect(
    clippy::too_many_lines,
    reason = "section-type validation keeps target gates and payload-specific invariants together"
)]
fn validate_elf_section_type_facts(
    module: &ObjectModule,
    facts: &ElfFacts,
    index: &ElfFactIndex<'_>,
) -> Result<()> {
    let mut seen = bool_fact_slots(module.section_count())?;
    for fact in &facts.section_types {
        let generic = matches!(
            ElfSectionType::from_raw(fact.section_type),
            ElfSectionType::Note
                | ElfSectionType::Strtab
                | ElfSectionType::Hash
                | ElfSectionType::Dynamic
                | ElfSectionType::Dynsym
                | ElfSectionType::GnuHash
                | ElfSectionType::InitArray
                | ElfSectionType::FiniArray
                | ElfSectionType::PreinitArray
                | ElfSectionType::Group
                | ElfSectionType::GnuAttributes
                | ElfSectionType::LlvmAddrsig
        );
        let processor_attributes = fact.section_type == 0x7000_0003
            && matches!(
                module.target().arch,
                Architecture::Arm
                    | Architecture::Aarch64
                    | Architecture::Msp430
                    | Architecture::Riscv32
                    | Architecture::Riscv64
            );
        let mips_abi_section = matches!(
            ElfSectionType::from_raw(fact.section_type),
            ElfSectionType::MipsReginfo
                | ElfSectionType::MipsOptions
                | ElfSectionType::MipsAbiflags
        ) && matches!(
            module.target().arch,
            Architecture::Mips | Architecture::Mips64
        );
        let mips_dwarf = ElfSectionType::from_raw(fact.section_type) == ElfSectionType::MipsDwarf
            && matches!(
                module.target().arch,
                Architecture::Mips | Architecture::Mips64
            );
        let processor_unwind = fact.section_type == 0x7000_0001
            && matches!(
                module.target().arch,
                Architecture::Arm
                    | Architecture::X86_64
                    | Architecture::Ia64
                    | Architecture::PaRisc
                    | Architecture::PaRisc64
            );
        if !generic
            && !processor_attributes
            && !mips_abi_section
            && !mips_dwarf
            && !processor_unwind
        {
            return Err(Error::Unsupported("ELF section type fact"));
        }
        let section = module.get_section(fact.section).ok_or(Error::Malformed(
            "ELF section type fact references missing section",
        ))?;
        if section.kind == SectionKind::Bss {
            return Err(Error::Malformed(
                "explicit ELF section type is zero-fill storage",
            ));
        }
        if fact.section_type == 0x7000_0001
            && !valid_processor_unwind_section(
                module,
                section,
                index.section_attributes(fact.section),
            )
        {
            return Err(Error::Malformed("processor unwind section metadata"));
        }
        if ElfSectionType::from_raw(fact.section_type) == ElfSectionType::LlvmAddrsig {
            let attributes = index.section_attributes(fact.section);
            if module.kind() != ObjectKind::Relocatable
                || section.address != 0
                || section.align != 1
                || section.flags.read
                || section.flags.write
                || section.flags.execute
                || section.flags.tls
                || attributes.is_none_or(|attributes| {
                    !attributes.exclude
                        || attributes.merge
                        || attributes.strings
                        || attributes.entry_size != 0
                        || attributes.link_order.is_some()
                        || attributes.info_link.is_some()
                        || attributes.retain
                        || attributes.large
                        || attributes.processor_flags != 0
                })
            {
                return Err(Error::Malformed(
                    "LLVM address-significance section metadata",
                ));
            }
            validate_addrsig_symbol_indices(module, section)?;
        }
        if ElfSectionType::from_raw(fact.section_type) == ElfSectionType::MipsOptions {
            validate_mips_option_section_indices(module, section)?;
        }
        if fact.section_type == ElfSectionType::GnuAttributes.raw()
            || fact.section_type == 0x7000_0003
        {
            validate_file_scoped_elf_attributes(&section.data, module.target().endian)?;
        }
        let duplicate = seen.get_mut(fact.section.index()).ok_or(Error::Malformed(
            "ELF section type fact references missing section",
        ))?;
        if core::mem::replace(duplicate, true) {
            return Err(Error::Malformed("duplicate ELF section type fact"));
        }
    }
    Ok(())
}

fn valid_processor_unwind_section(
    module: &ObjectModule,
    section: &Section,
    attributes: Option<&ElfSectionAttributesFact>,
) -> bool {
    let base = module.kind() == ObjectKind::Relocatable
        && section.address == 0
        && section.flags.read
        && !section.flags.write
        && !section.flags.execute
        && !section.flags.tls;
    if !base {
        return false;
    }
    let no_extra_attributes = |attributes: &ElfSectionAttributesFact| {
        !attributes.merge
            && !attributes.strings
            && attributes.link.is_none()
            && attributes.info == 0
            && !attributes.exclude
            && !attributes.retain
            && !attributes.large
            && attributes.processor_flags == 0
    };
    match module.target().arch {
        Architecture::X86_64 => {
            section.align == 8
                && attributes.is_none_or(|attributes| {
                    no_extra_attributes(attributes)
                        && attributes.entry_size == 0
                        && attributes.link_order.is_none()
                        && attributes.info_link.is_none()
                })
        }
        Architecture::Arm => {
            section.align == 4
                && section.size.is_multiple_of(8)
                && attributes.is_some_and(|attributes| {
                    no_extra_attributes(attributes)
                        && attributes.entry_size == 0
                        && attributes.link_order.is_some()
                        && attributes.info_link.is_none()
                })
        }
        Architecture::Ia64 => {
            section.align == 8
                && attributes.is_some_and(|attributes| {
                    no_extra_attributes(attributes)
                        && attributes.entry_size == 0
                        && attributes.link_order.is_some()
                        && attributes.info_link == attributes.link_order
                })
        }
        Architecture::PaRisc | Architecture::PaRisc64 => {
            section.align == 4
                && section.size.is_multiple_of(16)
                && attributes.is_some_and(|attributes| {
                    no_extra_attributes(attributes)
                        && attributes.entry_size == 4
                        && attributes.link_order.is_none()
                        && attributes.info_link.is_some()
                })
        }
        _ => false,
    }
}

fn validate_elf_section_attribute_facts(
    module: &ObjectModule,
    facts: &ElfFacts,
    index: &ElfFactIndex<'_>,
) -> Result<()> {
    let mut seen = bool_fact_slots(module.section_count())?;
    for fact in &facts.section_attributes {
        if module.get_section(fact.section).is_none() {
            return Err(Error::Malformed(
                "ELF section attributes reference missing section",
            ));
        }
        let processor_mask = crate::native::processor_section_flags_mask(module.target().arch);
        let section_type = index
            .section_type(fact.section)
            .map(|section_type| section_type.section_type);
        if fact.processor_flags & !processor_mask != 0
            || fact.large && module.target().arch != Architecture::X86_64
            || !valid_section_attributes(section_type, fact)
            || fact
                .link_order
                .is_some_and(|linked| module.get_section(linked).is_none())
            || fact
                .info_link
                .is_some_and(|linked| module.get_section(linked).is_none())
            || fact
                .link
                .is_some_and(|linked| module.get_section(linked).is_none())
            || index.section_group(fact.section).is_some()
        {
            return Err(Error::Malformed("ELF merge/string section attributes"));
        }
        let duplicate = seen.get_mut(fact.section.index()).ok_or(Error::Malformed(
            "ELF section attributes reference missing section",
        ))?;
        if core::mem::replace(duplicate, true) {
            return Err(Error::Malformed("duplicate ELF section attributes"));
        }
        if fact.info_link.is_some() {
            let unwind = section_type == Some(0x7000_0001);
            let valid = match module.target().arch {
                Architecture::Ia64 => unwind && fact.link_order == fact.info_link,
                Architecture::PaRisc | Architecture::PaRisc64 => {
                    unwind && fact.link_order.is_none() && fact.entry_size == 4
                }
                _ => false,
            };
            if !valid {
                return Err(Error::Malformed("ELF sh_info section metadata"));
            }
        }
        if (fact.link.is_some() || fact.info != 0)
            && !matches!(
                section_type.map(ElfSectionType::from_raw),
                Some(
                    ElfSectionType::Hash
                        | ElfSectionType::Dynamic
                        | ElfSectionType::Dynsym
                        | ElfSectionType::GnuHash
                )
            )
        {
            return Err(Error::Malformed("ELF dynamic section link metadata"));
        }
    }
    Ok(())
}

fn valid_section_attributes(section_type: Option<u32>, fact: &ElfSectionAttributesFact) -> bool {
    let section_type = section_type.map(ElfSectionType::from_raw);
    let array = matches!(
        section_type,
        Some(ElfSectionType::InitArray | ElfSectionType::FiniArray | ElfSectionType::PreinitArray)
    );
    let processor_table = section_type.is_some_and(|section_type| {
        section_type.raw() == 0x7000_0001
            || matches!(
                section_type,
                ElfSectionType::MipsReginfo
                    | ElfSectionType::MipsOptions
                    | ElfSectionType::MipsAbiflags
            )
    });
    let dynamic_table = matches!(
        section_type,
        Some(ElfSectionType::Hash | ElfSectionType::Dynamic | ElfSectionType::Dynsym)
    );
    (!fact.strings || fact.merge)
        && (!fact.merge || fact.entry_size != 0)
        && (fact.merge || fact.entry_size == 0 || array || processor_table || dynamic_table)
}

#[expect(
    clippy::too_many_lines,
    reason = "dynamic-table validation keeps the linked section graph and each ABI payload invariant together"
)]
fn validate_elf_dynamic_section_facts(
    module: &ObjectModule,
    facts: &ElfFacts,
    index: &ElfFactIndex<'_>,
) -> Result<()> {
    #[derive(Clone, Copy)]
    enum DynamicSectionKind {
        Strtab,
        Hash,
        Dynamic,
        Dynsym,
        GnuHash,
    }

    for type_fact in &facts.section_types {
        let section_type = ElfSectionType::from_raw(type_fact.section_type);
        let kind = match section_type {
            ElfSectionType::Strtab => DynamicSectionKind::Strtab,
            ElfSectionType::Hash => DynamicSectionKind::Hash,
            ElfSectionType::Dynamic => DynamicSectionKind::Dynamic,
            ElfSectionType::Dynsym => DynamicSectionKind::Dynsym,
            ElfSectionType::GnuHash => DynamicSectionKind::GnuHash,
            _ => continue,
        };
        if !matches!(module.kind(), ObjectKind::Executable | ObjectKind::Shared) {
            return Err(Error::Unsupported(
                "ELF dynamic metadata requires a linked image",
            ));
        }
        let section = module
            .get_section(type_fact.section)
            .ok_or(Error::Malformed("ELF dynamic section fact"))?;
        let expected_flags = if matches!(kind, DynamicSectionKind::Dynamic) {
            SectionFlags::data()
        } else {
            SectionFlags::read_only()
        };
        if section.kind == SectionKind::Bss
            || section.flags != expected_flags
            || section.align == 0
            || !section.align.is_power_of_two()
            || !section.address.is_multiple_of(section.align)
            || section.file_size() != section.vm_size()
        {
            return Err(Error::Malformed("ELF dynamic section flags/alignment"));
        }
        let attributes = index.section_attributes(type_fact.section);
        let (entry_size, link, info) = attributes.map_or((0, None, 0), |attributes| {
            (attributes.entry_size, attributes.link, attributes.info)
        });
        if attributes.is_some_and(|attributes| {
            attributes.merge
                || attributes.strings
                || attributes.link_order.is_some()
                || attributes.info_link.is_some()
                || attributes.exclude
                || attributes.retain
                || attributes.large
                || attributes.processor_flags != 0
        }) {
            return Err(Error::Malformed("ELF dynamic section attributes"));
        }
        let expected_entry_size = match kind {
            DynamicSectionKind::Strtab | DynamicSectionKind::GnuHash => 0,
            DynamicSectionKind::Hash => 4,
            DynamicSectionKind::Dynamic => match module.target().ptr_width {
                PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => 8,
                PtrWidth::W64 => 16,
            },
            DynamicSectionKind::Dynsym => sym_size(module.target().ptr_width),
        };
        if entry_size != expected_entry_size {
            return Err(Error::Malformed("ELF dynamic section entry size"));
        }
        let linked_type = link.and_then(|linked| {
            index
                .section_type(linked)
                .map(|candidate| ElfSectionType::from_raw(candidate.section_type))
        });
        match kind {
            DynamicSectionKind::Strtab => {
                if link.is_some()
                    || info != 0
                    || section.data.first() != Some(&0)
                    || section.data.last() != Some(&0)
                {
                    return Err(Error::Malformed("ELF dynamic string table"));
                }
            }
            DynamicSectionKind::Hash => {
                if linked_type != Some(ElfSectionType::Dynsym)
                    || info != 0
                    || section.size < 8
                    || !section.size.is_multiple_of(4)
                {
                    return Err(Error::Malformed("ELF hash table"));
                }
            }
            DynamicSectionKind::GnuHash => {
                if linked_type != Some(ElfSectionType::Dynsym) || info != 0 || section.size < 16 {
                    return Err(Error::Malformed("ELF GNU hash table"));
                }
            }
            DynamicSectionKind::Dynamic => {
                if linked_type != Some(ElfSectionType::Strtab)
                    || info != 0
                    || !section.size.is_multiple_of(entry_size)
                {
                    return Err(Error::Malformed("ELF dynamic table"));
                }
            }
            DynamicSectionKind::Dynsym => {
                let entries = section.size / entry_size;
                let entry_size_usize = usize::try_from(entry_size)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("ELF dynamic symbol entry size"))?;
                if linked_type != Some(ElfSectionType::Strtab)
                    || info == 0
                    || u64::from(info) > entries
                    || !section.size.is_multiple_of(entry_size)
                    || section
                        .data
                        .get(..entry_size_usize)
                        .is_none_or(|first| first.iter().any(|byte| *byte != 0))
                {
                    return Err(Error::Malformed("ELF dynamic symbol table"));
                }
                validate_dynsym_section_indices(module, section, entry_size_usize)?;
            }
        }
    }
    Ok(())
}

fn validate_dynsym_section_indices(
    module: &ObjectModule,
    section: &Section,
    entry_size: usize,
) -> Result<()> {
    for entry in section.data.chunks_exact(entry_size) {
        let raw = u32::from(read_native_symbol_section_index(
            entry,
            module.target().ptr_width,
            module.target().endian,
        )?);
        if raw == ElfSectionIndex::Undef.raw()
            || raw == ElfSectionIndex::Abs.raw()
            || raw == ElfSectionIndex::Common.raw()
        {
            continue;
        }
        if raw >= ElfSectionIndex::Loreserve.raw() {
            return Err(Error::Unsupported("extended dynamic symbol section index"));
        }
        let index = raw - 1;
        if module.get_section(SectionId::from_raw(index)).is_none() {
            return Err(Error::Malformed(
                "dynamic symbol references missing section",
            ));
        }
    }
    Ok(())
}

fn validate_addrsig_symbol_indices(module: &ObjectModule, section: &Section) -> Result<()> {
    let mut cursor = 0;
    while let Some((next, index)) = next_addrsig_symbol_index(&section.data, cursor)? {
        let index = usize::try_from(index)
            .ok()
            .ok_or(Error::ValueOutOfRange("LLVM addrsig symbol index"))?;
        if index > module.symbol_count() {
            return Err(Error::Malformed("LLVM addrsig references missing symbol"));
        }
        cursor = next;
    }
    Ok(())
}

fn validate_mips_option_section_indices(module: &ObjectModule, section: &Section) -> Result<()> {
    let mut cursor = 0;
    while let Some((next, _, raw)) =
        next_mips_option_section_index(&section.data, cursor, module.target().endian)?
    {
        let raw = u32::from(raw);
        if raw != ElfSectionIndex::Undef.raw() {
            if raw >= ElfSectionIndex::Loreserve.raw() {
                return Err(Error::Unsupported("extended MIPS options section index"));
            }
            let index = raw
                .checked_sub(1)
                .ok_or(Error::Malformed("MIPS options section index"))?;
            if module.get_section(SectionId::from_raw(index)).is_none() {
                return Err(Error::Malformed("MIPS option references missing section"));
            }
        }
        cursor = next;
    }
    Ok(())
}

fn validate_elf_section_group_facts(
    module: &ObjectModule,
    facts: &ElfFacts,
    index: &ElfFactIndex<'_>,
) -> Result<()> {
    if !facts.section_groups.is_empty() && module.kind() != ObjectKind::Relocatable {
        return Err(Error::Unsupported(
            "ELF section groups require a relocatable object",
        ));
    }
    let mut seen_groups = bool_fact_slots(module.section_count())?;
    let mut claimed_members = bool_fact_slots(module.section_count())?;
    for group in &facts.section_groups {
        let section = module.get_section(group.section).ok_or(Error::Malformed(
            "ELF group references missing group section",
        ))?;
        if section.kind != SectionKind::Other
            || section.flags != SectionFlags::none()
            || section.address != 0
            || section.align != 4
            || group.members.is_empty()
        {
            return Err(Error::Malformed("ELF group section metadata"));
        }
        let seen = seen_groups
            .get_mut(group.section.index())
            .ok_or(Error::Malformed(
                "ELF group references missing group section",
            ))?;
        if core::mem::replace(seen, true) {
            return Err(Error::Malformed("duplicate ELF group section fact"));
        }
        if index
            .section_type(group.section)
            .is_none_or(|fact| fact.section_type != ElfSectionType::Group.raw())
        {
            return Err(Error::Malformed(
                "ELF group section lacks a GROUP type fact",
            ));
        }
        if module.get_symbol(group.signature).is_none() {
            return Err(Error::Malformed("ELF group signature symbol"));
        }
        for member in &group.members {
            if *member == group.section || module.get_section(*member).is_none() {
                return Err(Error::Malformed("ELF section group member"));
            }
            let claimed = claimed_members
                .get_mut(member.index())
                .ok_or(Error::Malformed("ELF section group member"))?;
            if core::mem::replace(claimed, true) {
                return Err(Error::Malformed("ELF section group member"));
            }
        }
        let expected = group_payload(module, group)?;
        if section.data != expected
            || section.size
                != u64::try_from(expected.len())
                    .ok()
                    .ok_or(Error::ValueOutOfRange("ELF group payload"))?
        {
            return Err(Error::Malformed("ELF section group payload"));
        }
    }
    for fact in &facts.section_types {
        if fact.section_type == ElfSectionType::Group.raw()
            && index.section_group(fact.section).is_none()
        {
            return Err(Error::Malformed("ELF GROUP type lacks a group fact"));
        }
    }
    Ok(())
}

fn group_payload(module: &ObjectModule, group: &ElfSectionGroupFact) -> Result<Vec<u8>> {
    let words = group
        .members
        .len()
        .checked_add(1)
        .ok_or(Error::ValueOutOfRange("ELF group payload"))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(
            words
                .checked_mul(4)
                .ok_or(Error::ValueOutOfRange("ELF group payload"))?,
        )
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF group payload"))?;
    append_group_word(&mut bytes, u32::from(group.comdat), module.target().endian);
    for member in &group.members {
        append_group_word(
            &mut bytes,
            u32_index(member.index() + 1, "ELF group member index")?,
            module.target().endian,
        );
    }
    Ok(bytes)
}

fn append_group_word(bytes: &mut Vec<u8>, word: u32, endian: Endianness) {
    match endian {
        Endianness::Little => bytes.extend_from_slice(&word.to_le_bytes()),
        Endianness::Big => bytes.extend_from_slice(&word.to_be_bytes()),
    }
}

fn validate_sections(module: &ObjectModule) -> Result<()> {
    let fact_index = ElfFactIndex::new(module, module.elf())?;
    for (section_id, section) in module.sections() {
        if section.align > 1 && !section.align.is_power_of_two() {
            return Err(Error::Malformed("section alignment is not a power of two"));
        }
        if section.address % section.align.max(1) != 0 {
            return Err(Error::Malformed("section address violates its alignment"));
        }
        if section.kind == SectionKind::Bss {
            if !section.data.is_empty() {
                return Err(Error::Malformed("BSS section contains initialized data"));
            }
        } else if section.file_size() != section.vm_size() {
            return Err(Error::Malformed(
                "initialized section data does not match declared size",
            ));
        }
        let name = module.resolve(section.name)?;
        let projected_kind = if section.kind == SectionKind::Bss {
            SectionKind::Bss
        } else if section.flags.execute {
            SectionKind::Text
        } else if section.flags.read && section.flags.write {
            SectionKind::Data
        } else if section.flags.read {
            SectionKind::ReadOnlyData
        } else if name.starts_with(".debug") {
            SectionKind::Debug
        } else {
            SectionKind::Other
        };
        let processor_alloc_section = fact_index.section_type(section_id).is_some_and(|fact| {
            matches!(
                module.target().arch,
                Architecture::Mips | Architecture::Mips64
            ) && matches!(
                ElfSectionType::from_raw(fact.section_type),
                ElfSectionType::MipsReginfo
                    | ElfSectionType::MipsOptions
                    | ElfSectionType::MipsAbiflags
            ) || matches!(
                module.target().arch,
                Architecture::Arm
                    | Architecture::Ia64
                    | Architecture::PaRisc
                    | Architecture::PaRisc64
            ) && fact.section_type == 0x7000_0001
        });
        if projected_kind != section.kind && !processor_alloc_section {
            return Err(Error::Unsupported("ELF section kind/flags projection"));
        }
    }
    Ok(())
}

fn validate_executable_entry(module: &ObjectModule) -> Result<()> {
    if module.kind() != ObjectKind::Executable {
        return Ok(());
    }
    let Some(entry) = module.entry() else {
        return Ok(());
    };
    for (_, section) in module.sections() {
        if section.kind != SectionKind::Text || !section.flags.read || !section.flags.execute {
            continue;
        }
        let end = section
            .address
            .checked_add(section.vm_size())
            .ok_or(Error::ValueOutOfRange("executable section end"))?;
        if entry >= section.address && entry < end {
            return Ok(());
        }
    }
    Err(Error::Malformed(
        "ELF entry point lies outside executable sections",
    ))
}

fn validate_relocations(module: &ObjectModule) -> Result<()> {
    for (id, relocation) in module.relocations() {
        let section = module
            .get_section(relocation.section)
            .ok_or(Error::Malformed("relocation references missing section"))?;
        validate_relocation_symbol(module, relocation.symbol)?;
        if let Some(width) = module.relocation_width(id) {
            let end = relocation
                .offset
                .checked_add(u64::from(width))
                .ok_or(Error::ValueOutOfRange("relocation field end"))?;
            if end > section.file_size() {
                return Err(Error::Malformed("relocation field exceeds section data"));
            }
        }
    }
    Ok(())
}

fn validate_relocation_symbol(module: &ObjectModule, symbol: SymbolId) -> Result<()> {
    if module.get_symbol(symbol).is_some() {
        Ok(())
    } else {
        Err(Error::Malformed("relocation references missing symbol"))
    }
}

fn validate_tls_metadata(module: &ObjectModule, file_type: ElfType) -> Result<()> {
    if file_type == ElfType::Relocatable && module.tls_template().is_some() {
        return Err(Error::Malformed(
            "relocatable ELF cannot contain PT_TLS metadata",
        ));
    }
    if module
        .sections()
        .any(|(_, section)| section.flags.tls && !section.flags.read)
    {
        return Err(Error::Malformed("TLS section is not allocated"));
    }
    if module.symbols().any(|(_, symbol)| {
        symbol.kind == SymbolKind::Tls
            && symbol.section.is_some_and(|symbol_section| {
                !module
                    .get_section(symbol_section)
                    .is_some_and(|section| section.flags.tls)
            })
    }) {
        return Err(Error::Malformed(
            "TLS symbol is not defined in a TLS section",
        ));
    }
    if module
        .tls_template()
        .is_some_and(|template| template.align > 1 && !template.align.is_power_of_two())
    {
        return Err(Error::Malformed("PT_TLS alignment is not a power of two"));
    }
    if module
        .tls_template()
        .is_some_and(|template| template.address.checked_add(template.memory_size).is_none())
    {
        return Err(Error::ValueOutOfRange("PT_TLS virtual end"));
    }
    Ok(())
}

fn output_file_type(module: &ObjectModule) -> ElfType {
    match module.kind() {
        ObjectKind::Relocatable => ElfType::Relocatable,
        ObjectKind::Executable => ElfType::Executable,
        ObjectKind::Shared => ElfType::Dynamic,
        ObjectKind::Core => ElfType::Core,
    }
}

#[derive(Debug, Clone, Copy)]
struct Phdr {
    typ: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

fn program_file_end(phdrs: &[Phdr]) -> Result<u64> {
    phdrs.iter().try_fold(0_u64, |end, header| {
        header
            .offset
            .checked_add(header.filesz)
            .map(|candidate| end.max(candidate))
            .ok_or(Error::ValueOutOfRange("program file end"))
    })
}

impl Phdr {
    fn write(&self, w: &mut ByteWriter, width: PtrWidth) -> Result<()> {
        match width {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => {
                w.write_u32(self.typ);
                w.write_u32(u32_value(self.offset, "program offset")?);
                let vaddr = u32_value(self.vaddr, "program vaddr")?;
                w.write_u32(vaddr);
                w.write_u32(vaddr);
                w.write_u32(u32_value(self.filesz, "program filesz")?);
                w.write_u32(u32_value(self.memsz, "program memsz")?);
                w.write_u32(self.flags);
                w.write_u32(u32_value(self.align, "program alignment")?);
            }
            PtrWidth::W64 => {
                w.write_u32(self.typ);
                w.write_u32(self.flags);
                w.write_u64(self.offset);
                w.write_u64(self.vaddr);
                w.write_u64(self.vaddr);
                w.write_u64(self.filesz);
                w.write_u64(self.memsz);
                w.write_u64(self.align);
            }
        }
        Ok(())
    }
}

fn phdr_count(
    module: &ObjectModule,
    sections: &[RealSection<'_>],
    facts: &ElfFactIndex<'_>,
) -> Result<u16> {
    if output_file_type(module) == ElfType::Relocatable {
        return Ok(0);
    }
    let segment_count = if module.segments().is_empty() {
        sections
            .iter()
            .filter(|entry| is_allocated(entry.section.kind))
            .count()
    } else {
        module.segments().len()
    };
    let have_tls =
        module.tls_template().is_some() || sections.iter().any(|entry| entry.section.flags.tls);
    let (note_count, property_count) = if derives_note_program_headers(module) {
        note_program_header_counts(module, sections, facts)?
    } else {
        (0, 0)
    };
    let count = segment_count
        .checked_add(usize::from(have_tls))
        .and_then(|count| count.checked_add(note_count))
        .and_then(|count| count.checked_add(property_count))
        .ok_or(Error::ValueOutOfRange("program header count"))?;
    u16_len(count, "program header count")
}

fn build_phdrs(
    module: &ObjectModule,
    sections: &[RealSection<'_>],
    layouts: &[SecLayout],
    facts: &ElfFactIndex<'_>,
) -> Result<Vec<Phdr>> {
    if output_file_type(module) == ElfType::Relocatable {
        return Ok(Vec::new());
    }
    validate_allocated_section_ranges(sections)?;
    let width = module.target().ptr_width;
    let header_prefix = ehdr_size(width)
        .checked_add(u64::from(phdr_count(module, sections, facts)?) * phdr_size(width))
        .ok_or(Error::ValueOutOfRange("ELF header prefix size"))?;
    let mut phdrs = if module.segments().is_empty() {
        sections
            .iter()
            .zip(layouts)
            .filter(|(entry, _)| is_allocated(entry.section.kind))
            .map(|(entry, layout)| automatic_section_to_phdr(entry, *layout, header_prefix, facts))
            .collect::<Vec<_>>()
    } else {
        validate_explicit_segment_membership(module, sections, facts)?;
        let section_lookup = SectionLookup::new(sections);
        let headers = module
            .segments()
            .iter()
            .map(|segment| {
                explicit_segment_to_phdr(module, segment, section_lookup, layouts, header_prefix)
            })
            .collect::<Result<Vec<_>>>()?;
        validate_explicit_segment_file_ranges(module, sections, layouts, &headers)?;
        headers
    };
    if let Some(tls) = tls_to_phdr(module, sections, layouts)? {
        phdrs.push(tls);
    }
    if derives_note_program_headers(module) {
        add_note_program_headers(module, sections, layouts, &mut phdrs, facts)?;
    }
    validate_load_ranges(&phdrs)?;
    Ok(phdrs)
}

/// Returns whether note overlays remain implicit.
///
/// A newly constructed module with no segment table uses canonical note-derived behavior.
///
/// Any explicit segment table is authoritative, including a load-only table projected from an
/// ELF that intentionally omitted note overlays.
fn derives_note_program_headers(module: &ObjectModule) -> bool {
    module.segments().is_empty()
}

fn note_program_header_counts(
    module: &ObjectModule,
    sections: &[RealSection<'_>],
    facts: &ElfFactIndex<'_>,
) -> Result<(usize, usize)> {
    let mut notes = 0_usize;
    let mut properties = 0_usize;
    for entry in sections {
        if !is_allocated(entry.section.kind)
            || elf_section_type(module, facts, entry.id, entry.section)?
                != ElfSectionType::Note.raw()
        {
            continue;
        }
        notes = notes
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("note program header count"))?;
        if section_contains_gnu_property(entry.section, module.target().endian)? {
            properties = properties
                .checked_add(1)
                .ok_or(Error::ValueOutOfRange("property program header count"))?;
        }
    }
    Ok((notes, properties))
}

fn add_note_program_headers(
    module: &ObjectModule,
    sections: &[RealSection<'_>],
    layouts: &[SecLayout],
    headers: &mut Vec<Phdr>,
    facts: &ElfFactIndex<'_>,
) -> Result<()> {
    if sections.len() != layouts.len() {
        return Err(Error::Malformed("note section layout count"));
    }
    for (entry, layout) in sections.iter().zip(layouts) {
        if is_allocated(entry.section.kind)
            && elf_section_type(module, facts, entry.id, entry.section)?
                == ElfSectionType::Note.raw()
        {
            headers.push(note_section_to_phdr(
                entry.section,
                *layout,
                ElfSegmentType::Note,
            ));
        }
    }
    for (entry, layout) in sections.iter().zip(layouts) {
        if is_allocated(entry.section.kind)
            && elf_section_type(module, facts, entry.id, entry.section)?
                == ElfSectionType::Note.raw()
            && section_contains_gnu_property(entry.section, module.target().endian)?
        {
            headers.push(note_section_to_phdr(
                entry.section,
                *layout,
                ElfSegmentType::GnuProperty,
            ));
        }
    }
    Ok(())
}

fn note_section_to_phdr(
    section: &Section,
    layout: SecLayout,
    segment_type: ElfSegmentType,
) -> Phdr {
    Phdr {
        typ: segment_type.raw(),
        flags: ph_flags(section.flags),
        offset: layout.file_offset,
        vaddr: section.address,
        filesz: section.file_size(),
        memsz: section.vm_size(),
        align: section.align.max(1),
    }
}

fn section_contains_gnu_property(section: &Section, endian: Endianness) -> Result<bool> {
    let mut reader = ByteReader::new(&section.data, endian);
    let mut found = false;
    while !reader.is_empty() {
        let name_size = usize::try_from(reader.read_u32()?)
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF note name size"))?;
        let descriptor_size = usize::try_from(reader.read_u32()?)
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF note descriptor size"))?;
        let note_type = reader.read_u32()?;
        let name = reader.read_bytes(name_size)?;
        let name_padding = (4 - reader.position() % 4) % 4;
        reader.skip(name_padding)?;
        reader.skip(descriptor_size)?;
        let descriptor_padding = (4 - reader.position() % 4) % 4;
        reader.skip(descriptor_padding)?;
        found |= note_type == 5 && name == b"GNU\0";
    }
    Ok(found)
}

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

fn validate_allocated_section_ranges(sections: &[RealSection<'_>]) -> Result<()> {
    let mut ranges = Vec::new();
    for entry in sections {
        let section = entry.section;
        if !is_allocated(section.kind) || section.vm_size() == 0 {
            continue;
        }
        let end = section
            .address
            .checked_add(section.vm_size())
            .ok_or(Error::ValueOutOfRange("allocated section virtual end"))?;
        ranges.push((section.address, end));
    }
    ranges.sort_unstable_by_key(|range| range.0);
    if ranges
        .windows(2)
        .any(|pair| matches!(pair, [previous, next] if next.0 < previous.1))
    {
        return Err(Error::Malformed("allocated ELF section ranges overlap"));
    }
    Ok(())
}

fn validate_explicit_segment_membership(
    module: &ObjectModule,
    sections: &[RealSection<'_>],
    facts: &ElfFactIndex<'_>,
) -> Result<()> {
    let section_lookup = SectionLookup::new(sections);
    let mut load_memberships = Vec::new();
    load_memberships
        .try_reserve_exact(sections.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("segment membership index"))?;
    load_memberships.resize(sections.len(), 0_u32);
    for segment in module.segments() {
        let segment_name = module.resolve(segment.name)?;
        segment
            .address
            .checked_add(segment.vm_size)
            .ok_or(Error::ValueOutOfRange("ELF segment virtual end"))?;
        if segment_name != "PT_LOAD" {
            validate_explicit_overlay_membership(
                module,
                segment,
                segment_name,
                section_lookup,
                facts,
            )?;
            continue;
        }
        for section_id in &segment.sections {
            let entry = section_lookup.get(*section_id, "segment references missing section")?;
            let memberships = load_memberships
                .get_mut(section_id.index())
                .ok_or(Error::Malformed("segment references missing section"))?;
            *memberships = memberships
                .checked_add(1)
                .ok_or(Error::ValueOutOfRange("section load membership count"))?;
            let section = entry.section;
            if !is_allocated(section.kind) {
                return Err(Error::Malformed("PT_LOAD contains non-allocated section"));
            }
            if (section.flags.read && !segment.flags.read)
                || (section.flags.write && !segment.flags.write)
                || (section.flags.execute && !segment.flags.execute)
            {
                return Err(Error::Malformed(
                    "PT_LOAD permissions omit section permissions",
                ));
            }
            let delta = section
                .address
                .checked_sub(segment.address)
                .ok_or(Error::Malformed("section address before segment"))?;
            let member_end = delta
                .checked_add(section.vm_size())
                .ok_or(Error::ValueOutOfRange("segment member virtual end"))?;
            if member_end > segment.vm_size {
                return Err(Error::Malformed("section exceeds declared PT_LOAD size"));
            }
        }
    }
    for entry in sections
        .iter()
        .filter(|entry| is_allocated(entry.section.kind))
    {
        if load_memberships.get(entry.id.index()).copied() != Some(1) {
            return Err(Error::Malformed(
                "allocated section must belong to exactly one PT_LOAD",
            ));
        }
    }
    Ok(())
}

fn validate_explicit_overlay_membership(
    module: &ObjectModule,
    segment: &Segment,
    name: &str,
    sections: SectionLookup<'_>,
    facts: &ElfFactIndex<'_>,
) -> Result<()> {
    if segment.sections.is_empty() {
        return Err(Error::Malformed("ELF overlay has no sections"));
    }
    let segment_end = segment
        .address
        .checked_add(segment.vm_size)
        .ok_or(Error::ValueOutOfRange("ELF overlay virtual end"))?;
    let mut expected_flags = SectionFlags::none();
    let mut cursor = segment.address;
    let mut seen = bool_fact_slots(sections.sections.len())?;
    for section_id in &segment.sections {
        let duplicate = seen
            .get_mut(section_id.index())
            .ok_or(Error::Malformed("segment references missing section"))?;
        if core::mem::replace(duplicate, true) {
            return Err(Error::Malformed("duplicate ELF overlay section"));
        }
        let entry = sections.get(*section_id, "segment references missing section")?;
        let section = entry.section;
        if !is_allocated(section.kind) || section.kind == SectionKind::Bss {
            return Err(Error::Malformed("ELF overlay contains non-file section"));
        }
        let end = section
            .address
            .checked_add(section.vm_size())
            .ok_or(Error::ValueOutOfRange("ELF overlay section end"))?;
        if section.address < segment.address || end > segment_end {
            return Err(Error::Malformed("section exceeds declared ELF overlay"));
        }
        expected_flags.read |= section.flags.read;
        expected_flags.write |= section.flags.write;
        expected_flags.execute |= section.flags.execute;
        expected_flags.tls |= section.flags.tls;
        let section_type =
            ElfSectionType::from_raw(elf_section_type(module, facts, entry.id, section)?);
        match name {
            "PT_DYNAMIC" if section_type != ElfSectionType::Dynamic => {
                return Err(Error::Malformed("PT_DYNAMIC contains non-DYNAMIC section"));
            }
            "PT_NOTE" | "PT_GNU_PROPERTY" if section_type != ElfSectionType::Note => {
                return Err(Error::Malformed(
                    "ELF note overlay contains non-NOTE section",
                ));
            }
            "PT_GNU_PROPERTY"
                if !section_contains_gnu_property(section, module.target().endian)? =>
            {
                return Err(Error::Malformed("PT_GNU_PROPERTY contains no GNU property"));
            }
            "PT_GNU_RELRO" => {
                if section.address != cursor {
                    return Err(Error::Malformed("PT_GNU_RELRO section coverage"));
                }
                cursor = end;
            }
            "PT_DYNAMIC" | "PT_NOTE" | "PT_GNU_PROPERTY" => {}
            _ => return Err(Error::Unsupported("ELF overlay segment name")),
        }
    }
    let exact_span = segment.sections.first().and_then(|first| {
        sections
            .get(*first, "segment references missing section")
            .ok()
            .map(|entry| entry.section.address == segment.address)
    }) == Some(true)
        && segment.sections.last().and_then(|last| {
            sections
                .get(*last, "segment references missing section")
                .ok()
                .and_then(|entry| {
                    entry
                        .section
                        .address
                        .checked_add(entry.section.vm_size())
                        .map(|end| end == segment_end)
                })
        }) == Some(true);
    if !exact_span {
        return Err(Error::Malformed("ELF overlay has unmodeled virtual bytes"));
    }
    match name {
        "PT_DYNAMIC" if segment.sections.len() != 1 || segment.flags != expected_flags => {
            Err(Error::Malformed("PT_DYNAMIC metadata"))
        }
        "PT_NOTE" | "PT_GNU_PROPERTY" => {
            if segment.flags == expected_flags {
                Ok(())
            } else {
                Err(Error::Malformed("ELF note overlay permissions"))
            }
        }
        "PT_GNU_RELRO" if segment.flags != SectionFlags::read_only() => {
            Err(Error::Malformed("PT_GNU_RELRO metadata"))
        }
        _ => Ok(()),
    }
}

fn validate_explicit_segment_file_ranges(
    module: &ObjectModule,
    sections: &[RealSection<'_>],
    layouts: &[SecLayout],
    headers: &[Phdr],
) -> Result<()> {
    let mut load_owners = Vec::new();
    load_owners
        .try_reserve_exact(sections.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("segment file-range index"))?;
    load_owners.resize(sections.len(), None);
    for (segment_index, (segment, header)) in module.segments().iter().zip(headers).enumerate() {
        if header.typ != ElfSegmentType::Load.raw() {
            continue;
        }
        for section in &segment.sections {
            let owner = load_owners
                .get_mut(section.index())
                .ok_or(Error::Malformed("segment references missing section"))?;
            *owner = Some(segment_index);
        }
    }

    let mut file_sections = Vec::new();
    file_sections
        .try_reserve_exact(sections.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("section file-range index"))?;
    for (entry, layout) in sections.iter().zip(layouts) {
        if entry.section.kind == SectionKind::Bss || entry.section.file_size() == 0 {
            continue;
        }
        let end = layout
            .file_offset
            .checked_add(entry.section.file_size())
            .ok_or(Error::ValueOutOfRange("section file end"))?;
        file_sections.push((layout.file_offset, end, entry.id));
    }
    file_sections.sort_unstable_by_key(|range| range.0);

    for (segment_index, (_, header)) in module.segments().iter().zip(headers).enumerate() {
        if header.typ != ElfSegmentType::Load.raw() {
            continue;
        }
        let load_end = header
            .offset
            .checked_add(header.filesz)
            .ok_or(Error::ValueOutOfRange("PT_LOAD file end"))?;
        let first = file_sections.partition_point(|(_, end, _)| *end <= header.offset);
        for (start, _, section) in file_sections.iter().skip(first) {
            if *start >= load_end {
                break;
            }
            if load_owners.get(section.index()).copied().flatten() != Some(segment_index) {
                return Err(Error::Malformed(
                    "PT_LOAD file image aliases an unrelated section",
                ));
            }
        }

        let segment = module
            .segments()
            .get(segment_index)
            .ok_or(Error::Malformed("segment index"))?;
        for section in &segment.sections {
            let entry = sections
                .get(section.index())
                .filter(|entry| entry.id == *section)
                .ok_or(Error::Malformed("segment references missing section"))?;
            if entry.section.kind == SectionKind::Bss {
                let delta = entry
                    .section
                    .address
                    .checked_sub(segment.address)
                    .ok_or(Error::Malformed("section address before segment"))?;
                if delta < header.filesz && entry.section.vm_size() != 0 {
                    return Err(Error::Malformed(
                        "PT_LOAD file image overlaps a NOBITS section",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_load_ranges(phdrs: &[Phdr]) -> Result<()> {
    let mut ranges = Vec::new();
    for header in phdrs
        .iter()
        .filter(|header| header.typ == ElfSegmentType::Load.raw() && header.memsz != 0)
    {
        let end = header
            .vaddr
            .checked_add(header.memsz)
            .ok_or(Error::ValueOutOfRange("PT_LOAD virtual end"))?;
        ranges.push((header.vaddr, end));
    }
    ranges.sort_unstable_by_key(|range| range.0);
    if ranges
        .windows(2)
        .any(|pair| matches!(pair, [previous, next] if next.0 < previous.1))
    {
        return Err(Error::Malformed("PT_LOAD virtual ranges overlap"));
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "PT_TLS validation keeps address, file-range, NOBITS, and pollution invariants together"
)]
fn tls_to_phdr(
    module: &ObjectModule,
    sections: &[RealSection<'_>],
    layouts: &[SecLayout],
) -> Result<Option<Phdr>> {
    if sections.len() != layouts.len() {
        return Err(Error::Malformed("TLS section layout count"));
    }
    let first_section = sections
        .iter()
        .zip(layouts)
        .filter(|(entry, _)| entry.section.flags.tls)
        .map(|(entry, layout)| (entry.section.address, layout.file_offset))
        .min_by_key(|(address, _)| *address);
    let template = module.tls_template();
    let Some(base) = template
        .map(|template| template.address)
        .or_else(|| first_section.map(|(address, _)| address))
    else {
        return Ok(None);
    };
    if template.is_some_and(|template| template.file_size > template.memory_size) {
        return Err(Error::Malformed("PT_TLS file size exceeds memory size"));
    }
    let base_offset = if let Some((section_address, section_offset)) = first_section {
        section_offset
            .checked_sub(
                section_address
                    .checked_sub(base)
                    .ok_or(Error::Malformed("TLS section precedes template"))?,
            )
            .ok_or(Error::Malformed("TLS file offset before template"))?
    } else {
        let template = template.ok_or(Error::Malformed("missing TLS template"))?;
        if template.file_size != 0 {
            return Err(Error::Malformed("initialized TLS template has no sections"));
        }
        template.address % template.align.max(1)
    };
    let mut offset = None;
    let mut derived_filesz = 0_u64;
    let mut derived_memsz = 0_u64;
    let mut align = template.map_or(1, |template| template.align.max(1));
    let mut flags = ElfSegmentFlags::PF_R.raw();
    for (entry, layout) in sections.iter().zip(layouts) {
        let section = entry.section;
        if !section.flags.tls {
            continue;
        }
        let delta = section
            .address
            .checked_sub(base)
            .ok_or(Error::Malformed("TLS section precedes template"))?;
        let candidate = layout
            .file_offset
            .checked_sub(delta)
            .ok_or(Error::Malformed("TLS file offset before template"))?;
        let memory_end = delta
            .checked_add(section.vm_size())
            .ok_or(Error::ValueOutOfRange("TLS template memory end"))?;
        derived_memsz = derived_memsz.max(memory_end);
        if section.kind != SectionKind::Bss {
            if section.file_size() > section.vm_size() {
                return Err(Error::Malformed("TLS section data exceeds memory size"));
            }
            if offset.is_some_and(|previous| previous != candidate) {
                return Err(Error::Malformed("incongruent TLS section file offsets"));
            }
            offset.get_or_insert(candidate);
            let file_end = delta
                .checked_add(section.file_size())
                .ok_or(Error::ValueOutOfRange("TLS template file end"))?;
            derived_filesz = derived_filesz.max(file_end);
        }
        align = align.max(section.align.max(1));
        flags |= ph_flags(section.flags);
    }
    let (filesz, memsz) = if let Some(template) = template {
        if derived_filesz > template.file_size || derived_memsz > template.memory_size {
            return Err(Error::Malformed("TLS sections exceed template bounds"));
        }
        if derived_filesz != template.file_size {
            return Err(Error::Malformed(
                "PT_TLS file size includes bytes outside TLS sections",
            ));
        }
        (template.file_size, template.memory_size)
    } else {
        (derived_filesz, derived_memsz)
    };
    let offset = offset.unwrap_or(base_offset);
    if align > 1 && offset % align != base % align {
        return Err(Error::Malformed(
            "incongruent PT_TLS address and file offset",
        ));
    }
    let file_end = offset
        .checked_add(filesz)
        .ok_or(Error::ValueOutOfRange("PT_TLS file end"))?;
    for (entry, layout) in sections.iter().zip(layouts) {
        let section = entry.section;
        if section.flags.tls {
            if section.kind == SectionKind::Bss && section.vm_size() != 0 {
                let delta = section
                    .address
                    .checked_sub(base)
                    .ok_or(Error::Malformed("TLS section precedes template"))?;
                if delta < filesz {
                    return Err(Error::Malformed(
                        "PT_TLS file image overlaps a NOBITS section",
                    ));
                }
            }
            continue;
        }
        if section.kind == SectionKind::Bss || section.file_size() == 0 {
            continue;
        }
        let section_end = layout
            .file_offset
            .checked_add(section.file_size())
            .ok_or(Error::ValueOutOfRange("section file end"))?;
        if ranges_overlap(offset, file_end, layout.file_offset, section_end) {
            return Err(Error::Malformed(
                "PT_TLS file image aliases a non-TLS section",
            ));
        }
    }
    Ok(Some(Phdr {
        typ: ElfSegmentType::Tls.raw(),
        flags,
        offset,
        vaddr: base,
        filesz,
        memsz,
        align,
    }))
}

fn explicit_segment_to_phdr(
    module: &ObjectModule,
    segment: &Segment,
    section_lookup: SectionLookup<'_>,
    layouts: &[SecLayout],
    header_prefix: u64,
) -> Result<Phdr> {
    let name = module.resolve(segment.name)?;
    let mut header = segment_to_phdr(segment, section_lookup, layouts)?;
    header.typ = match name {
        "PT_LOAD" => ElfSegmentType::Load.raw(),
        "PT_DYNAMIC" => ElfSegmentType::Dynamic.raw(),
        "PT_NOTE" => ElfSegmentType::Note.raw(),
        "PT_GNU_PROPERTY" => ElfSegmentType::GnuProperty.raw(),
        "PT_GNU_RELRO" => ElfSegmentType::GnuRelro.raw(),
        _ => return Err(Error::Unsupported("ELF segment name")),
    };
    if name == "PT_LOAD" {
        if segment.sections.is_empty()
            && segment.address.is_multiple_of(PAGE_SIZE)
            && segment.vm_size == header_prefix
            && segment.flags == SectionFlags::read_only()
        {
            header.offset = 0;
            header.filesz = header_prefix;
            header.memsz = header_prefix;
        }
        return Ok(header);
    }
    if segment.sections.is_empty() || header.filesz != header.memsz {
        return Err(Error::Malformed("ELF overlay segment storage"));
    }
    header.align = if name == "PT_GNU_RELRO" {
        1
    } else {
        let mut align = 1;
        for section in &segment.sections {
            let (entry, _) = section_lookup.layout(*section, layouts, "segment section id")?;
            align = align.max(entry.section.align.max(1));
        }
        align
    };
    Ok(header)
}

fn segment_to_phdr(
    segment: &Segment,
    section_lookup: SectionLookup<'_>,
    layouts: &[SecLayout],
) -> Result<Phdr> {
    let mut offset = None;
    let mut filesz = 0_u64;
    let mut memsz = segment.vm_size;
    for id in &segment.sections {
        let (entry, layout) = section_lookup.layout(*id, layouts, "segment section id")?;
        let section = entry.section;
        let section_delta = section
            .address
            .checked_sub(segment.address)
            .ok_or(Error::Malformed("section address before segment"))?;
        let end = section
            .address
            .checked_add(section.vm_size())
            .ok_or(Error::ValueOutOfRange("segment vm end"))?;
        memsz = memsz.max(end - segment.address);
        if section.kind != SectionKind::Bss {
            let candidate = layout
                .file_offset
                .checked_sub(section_delta)
                .ok_or(Error::Malformed("segment file offset before section"))?;
            if offset.is_some_and(|previous| previous != candidate) {
                return Err(Error::Malformed("incongruent segment section offsets"));
            }
            offset.get_or_insert(candidate);
            let file_end = section
                .address
                .checked_add(section.file_size())
                .ok_or(Error::ValueOutOfRange("segment file end"))?;
            filesz = filesz.max(file_end - segment.address);
        }
    }
    Ok(Phdr {
        typ: ElfSegmentType::Load.raw(),
        flags: ph_flags(segment.flags),
        offset: offset.unwrap_or(segment.address % PAGE_SIZE),
        vaddr: segment.address,
        filesz,
        memsz,
        align: PAGE_SIZE,
    })
}

fn section_to_phdr(section: &Section, layout: SecLayout) -> Phdr {
    let filesz = if section.kind == SectionKind::Bss {
        0
    } else {
        section.file_size()
    };
    Phdr {
        typ: ElfSegmentType::Load.raw(),
        flags: ph_flags(section.flags),
        offset: if section.kind == SectionKind::Bss {
            section.address % PAGE_SIZE
        } else {
            layout.file_offset
        },
        vaddr: section.address,
        filesz,
        memsz: section.size.max(filesz),
        align: PAGE_SIZE,
    }
}

fn automatic_section_to_phdr(
    entry: &RealSection<'_>,
    layout: SecLayout,
    header_prefix: u64,
    facts: &ElfFactIndex<'_>,
) -> Phdr {
    let section = entry.section;
    let is_note = facts
        .section_type(entry.id)
        .is_some_and(|fact| fact.section_type == ElfSectionType::Note.raw());
    if section.kind != SectionKind::Bss
        && layout.file_offset == header_prefix
        && layout.file_offset < PAGE_SIZE
        && is_note
        && section.address % PAGE_SIZE == layout.file_offset
    {
        let address = section.address - layout.file_offset;
        let size = layout.file_offset + section.file_size();
        return Phdr {
            typ: ElfSegmentType::Load.raw(),
            flags: ph_flags(section.flags),
            offset: 0,
            vaddr: address,
            filesz: size,
            memsz: size,
            align: PAGE_SIZE,
        };
    }
    section_to_phdr(section, layout)
}

fn ph_flags(flags: SectionFlags) -> u32 {
    let mut raw = 0;
    if flags.read {
        raw |= ElfSegmentFlags::PF_R.raw();
    }
    if flags.write {
        raw |= ElfSegmentFlags::PF_W.raw();
    }
    if flags.execute {
        raw |= ElfSegmentFlags::PF_X.raw();
    }
    raw
}

fn plan_sections(
    module: &ObjectModule,
    sections: &[RealSection<'_>],
    shstrtab: &mut StringTable,
    phnum: u16,
    width: PtrWidth,
) -> Result<Vec<SecLayout>> {
    let mut layouts: Vec<SecLayout> = Vec::with_capacity(sections.len());
    let mut cursor = ehdr_size(width) + u64::from(phnum) * phdr_size(width);
    let relocatable = output_file_type(module) == ElfType::Relocatable;
    for entry in sections {
        let section = entry.section;
        let name = module.resolve(section.name)?;
        let name_off = shstrtab.add(name)?;
        let allocated = !relocatable && is_allocated(section.kind);
        cursor = if allocated {
            let align = PAGE_SIZE.max(section.align.max(1));
            align_up_congruent(cursor, align, section.address % align)?
        } else {
            let file_align = if relocatable {
                section.align.max(1).min(u64::from(width.bytes()))
            } else {
                section.align.max(1)
            };
            align_up(cursor, file_align)?
        };
        layouts.push(SecLayout {
            file_offset: cursor,
            name_off,
        });
        if section.kind != SectionKind::Bss {
            cursor = cursor
                .checked_add(section.file_size())
                .ok_or(Error::ValueOutOfRange("section end"))?;
        }
    }
    Ok(layouts)
}

fn next_cursor(sections: &[RealSection<'_>], layouts: &[SecLayout]) -> Result<u64> {
    let mut cursor = 0;
    for (entry, layout) in sections.iter().zip(layouts) {
        cursor = layout.file_offset;
        if entry.section.kind != SectionKind::Bss {
            cursor = cursor
                .checked_add(entry.section.file_size())
                .ok_or(Error::ValueOutOfRange("section end"))?;
        }
    }
    Ok(cursor)
}

#[derive(Debug)]
struct NameOffsets {
    shstrtab: u32,
    symtab: u32,
    strtab: u32,
    relocations: Vec<u32>,
}

#[derive(Debug)]
struct Tables {
    have_symbols: bool,
    symtab_bytes: Vec<u8>,
    symtab_off: u64,
    strtab_bytes: Vec<u8>,
    strtab_off: u64,
    end: u64,
}

fn build_tables(
    module: &ObjectModule,
    endian: Endianness,
    width: PtrWidth,
    have_symbols: bool,
    cursor: u64,
) -> Result<Tables> {
    if !have_symbols {
        return Ok(Tables {
            have_symbols,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: cursor,
        });
    }
    let mut strtab = StringTable::new();
    let mut sw = ByteWriter::new(endian);
    let symbol_entries = module
        .symbol_count()
        .checked_add(1)
        .ok_or(Error::ValueOutOfRange("symbol table entry count"))?;
    let symbol_table_size = u64::try_from(symbol_entries)
        .ok()
        .ok_or(Error::ValueOutOfRange("symbol table entry count"))?
        .checked_mul(sym_size(width))
        .ok_or(Error::ValueOutOfRange("symbol table size"))?;
    sw.try_reserve_exact(usize_value(symbol_table_size, "symbol table size")?)?;
    sw.write_zeros(usize_value(sym_size(width), "symbol size")?)?;
    for (_, symbol) in symbols_in_table_order(module) {
        write_symbol(&mut sw, module, &mut strtab, symbol, width)?;
    }
    let symtab_bytes = sw.finish()?;
    let symtab_off = align_up(cursor, u64::from(width.bytes()))?;
    let strtab_off = symtab_off
        .checked_add(u64_len(&symtab_bytes))
        .ok_or(Error::ValueOutOfRange("symtab end"))?;
    let end = strtab_off
        .checked_add(u64_len(&strtab.bytes))
        .ok_or(Error::ValueOutOfRange("strtab end"))?;
    Ok(Tables {
        have_symbols,
        symtab_bytes,
        symtab_off,
        strtab_bytes: strtab.bytes,
        strtab_off,
        end,
    })
}

#[derive(Debug)]
struct RelocTable {
    bytes: Vec<u8>,
    offset: u64,
    target_shndx: u32,
    explicit_addend: bool,
}

#[derive(Debug)]
struct RelocTables {
    tables: Vec<RelocTable>,
    end: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "relocation emission keeps ABI width checks, dense table grouping, and file layout in one ordered pass"
)]
fn build_relocations(
    module: &ObjectModule,
    endian: Endianness,
    width: PtrWidth,
    tables: &Tables,
    section_lookup: SectionLookup<'_>,
    cursor: u64,
) -> Result<RelocTables> {
    let mut out: Vec<RelocTable> = Vec::new();
    let mut table_indices: Vec<[Option<usize>; 2]> = Vec::new();
    table_indices
        .try_reserve_exact(module.section_count())
        .ok()
        .ok_or(Error::ValueOutOfRange("relocation table index"))?;
    table_indices.resize(module.section_count(), [None; 2]);
    let mut next = cursor;
    if !tables.have_symbols {
        return Ok(RelocTables {
            tables: out,
            end: next,
        });
    }
    let symbol_indices = symbol_indices(module)?;
    let relocatable = output_file_type(module) == ElfType::Relocatable;
    for (relocation_id, reloc) in module.relocations() {
        let explicit_addend = module
            .relocation_explicit_addend(relocation_id)
            .unwrap_or(true);
        if let RelocKind::Other(raw) = reloc.kind {
            if width != PtrWidth::W64 && raw > u32::from(u8::MAX) {
                return Err(Error::ValueOutOfRange("ELF32 relocation type"));
            }
            let expected = crate::native::project_relocation_width_at(
                module,
                reloc.section,
                reloc.offset,
                raw,
                reloc.kind,
            )?;
            let actual = module.relocation_width(relocation_id);
            match (expected, actual) {
                (Some(expected), Some(actual)) if expected == actual => {}
                (Some(_), None) => {
                    return Err(Error::Unsupported("missing ELF relocation field width"));
                }
                (Some(_), Some(_)) => {
                    return Err(Error::Malformed("ELF relocation field width mismatch"));
                }
                (None, Some(_)) => {
                    return Err(Error::Unsupported("unknown ELF relocation field width"));
                }
                (None, None) => {}
            }
        }
        let mut rw = ByteWriter::new(endian);
        let relocation_offset = if relocatable {
            reloc.offset
        } else {
            section_lookup
                .get(reloc.section, "relocation section id")?
                .section
                .address
                .checked_add(reloc.offset)
                .ok_or(Error::ValueOutOfRange("relocation offset"))?
        };
        write_relocation_at(
            &mut rw,
            module,
            reloc,
            relocation_offset,
            width,
            &symbol_indices,
            explicit_addend,
        )?;
        let bytes = rw.finish()?;
        let target_shndx = section_lookup.shndx(reloc.section)?;
        let mode = usize::from(explicit_addend);
        let table_index = table_indices
            .get(reloc.section.index())
            .and_then(|indices| indices.get(mode))
            .copied()
            .flatten();
        if let Some(table_index) = table_index {
            let table = out
                .get_mut(table_index)
                .ok_or(Error::Malformed("relocation table index"))?;
            table
                .bytes
                .try_reserve(bytes.len())
                .ok()
                .ok_or(Error::ValueOutOfRange("relocation table size"))?;
            table.bytes.extend_from_slice(&bytes);
        } else {
            let table_index = out.len();
            out.try_reserve(1)
                .ok()
                .ok_or(Error::ValueOutOfRange("relocation table count"))?;
            out.push(RelocTable {
                bytes,
                offset: 0,
                target_shndx,
                explicit_addend,
            });
            let slot = table_indices
                .get_mut(reloc.section.index())
                .and_then(|indices| indices.get_mut(mode))
                .ok_or(Error::Malformed("relocation table index"))?;
            *slot = Some(table_index);
        }
    }
    for table in &mut out {
        next = align_up(next, u64::from(width.bytes()))?;
        table.offset = next;
        next = next
            .checked_add(u64_len(&table.bytes))
            .ok_or(Error::ValueOutOfRange("relocation table end"))?;
    }
    Ok(RelocTables {
        tables: out,
        end: next,
    })
}

fn symbols_in_table_order(module: &ObjectModule) -> impl Iterator<Item = (SymbolId, &SymbolEntry)> {
    module
        .symbols()
        .filter(|(_, symbol)| {
            symbol.binding == SymbolBinding::Local && symbol.kind == SymbolKind::File
        })
        .chain(module.symbols().filter(|(_, symbol)| {
            symbol.binding == SymbolBinding::Local && symbol.kind != SymbolKind::File
        }))
        .chain(
            module
                .symbols()
                .filter(|(_, symbol)| symbol.binding != SymbolBinding::Local),
        )
}

fn symbol_indices(module: &ObjectModule) -> Result<Vec<u32>> {
    let mut indices = vec![0; module.symbol_count()];
    for (position, (id, _)) in symbols_in_table_order(module).enumerate() {
        let index = u32_index(position + 1, "symbol index")?;
        let slot = indices
            .get_mut(id.index())
            .ok_or(Error::Malformed("symbol index"))?;
        *slot = index;
    }
    Ok(indices)
}

fn symbol_index(indices: &[u32], symbol: SymbolId) -> Result<u32> {
    indices
        .get(symbol.index())
        .copied()
        .filter(|index| *index != 0)
        .ok_or(Error::Malformed("relocation symbol"))
}

fn first_non_local_symbol_index(module: &ObjectModule) -> Result<u32> {
    let local_count = module
        .symbols()
        .filter(|(_, symbol)| symbol.binding == SymbolBinding::Local)
        .count();
    u32_index(local_count + 1, "first non-local symbol index")
}

#[derive(Clone, Copy)]
struct ShdrInputs<'module, 'index> {
    module: &'module ObjectModule,
    sections: &'module [RealSection<'module>],
    layouts: &'module [SecLayout],
    names: &'module NameOffsets,
    shstrtab_off: u64,
    shstrtab_bytes: &'module [u8],
    tables: &'module Tables,
    relocs: &'module RelocTables,
    fact_index: &'index ElfFactIndex<'module>,
    width: PtrWidth,
}

fn build_shdrs(inputs: ShdrInputs<'_, '_>) -> Result<Vec<Shdr>> {
    let ShdrInputs {
        module,
        sections,
        layouts,
        names,
        shstrtab_off,
        shstrtab_bytes,
        tables,
        relocs,
        fact_index,
        width,
    } = inputs;
    let mut shdrs: Vec<Shdr> = Vec::with_capacity(sections.len() + 4 + relocs.tables.len());
    let ordered_symbol_indices = if tables.have_symbols {
        Some(symbol_indices(module)?)
    } else {
        None
    };
    let projected_symtab_index = if tables.have_symbols {
        u32_index(sections.len() + 2, "symtab index")?
    } else {
        0
    };
    shdrs.push(Shdr::zeroed());
    for (entry, layout) in sections.iter().zip(layouts) {
        shdrs.push(real_section_shdr(
            module,
            entry,
            layout,
            projected_symtab_index,
            ordered_symbol_indices.as_deref(),
            fact_index,
        )?);
    }
    shdrs.push(Shdr {
        name: names.shstrtab,
        sh_type: ElfSectionType::Strtab.raw(),
        offset: shstrtab_off,
        size: u64_len(shstrtab_bytes),
        addralign: 1,
        ..Shdr::zeroed()
    });
    let symtab_index = if tables.have_symbols {
        let symtab_index = u32_index(shdrs.len(), "symtab index")?;
        let strtab_index = symtab_index
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("string table index"))?;
        shdrs.push(Shdr {
            name: names.symtab,
            sh_type: ElfSectionType::Symtab.raw(),
            offset: tables.symtab_off,
            size: u64_len(&tables.symtab_bytes),
            link: strtab_index,
            info: first_non_local_symbol_index(module)?,
            addralign: u64::from(width.bytes()),
            entsize: sym_size(width),
            ..Shdr::zeroed()
        });
        shdrs.push(Shdr {
            name: names.strtab,
            sh_type: ElfSectionType::Strtab.raw(),
            offset: tables.strtab_off,
            size: u64_len(&tables.strtab_bytes),
            addralign: 1,
            ..Shdr::zeroed()
        });
        symtab_index
    } else {
        0
    };
    for (table, name) in relocs.tables.iter().zip(&names.relocations) {
        let (section_type, entry_size) = if table.explicit_addend {
            (ElfSectionType::Rela, rela_size(width))
        } else {
            (ElfSectionType::Rel, rel_size(width))
        };
        shdrs.push(Shdr {
            name: *name,
            sh_type: section_type.raw(),
            flags: NativeSectionFlags::SHF_INFO_LINK.raw(),
            offset: table.offset,
            size: u64_len(&table.bytes),
            link: symtab_index,
            info: table.target_shndx,
            addralign: u64::from(width.bytes()),
            entsize: entry_size,
            ..Shdr::zeroed()
        });
    }
    Ok(shdrs)
}

fn real_section_shdr(
    module: &ObjectModule,
    entry: &RealSection<'_>,
    layout: &SecLayout,
    symtab_index: u32,
    symbol_indexes: Option<&[u32]>,
    facts: &ElfFactIndex<'_>,
) -> Result<Shdr> {
    let section = entry.section;
    let group = facts.section_group(entry.id);
    let group_info = match (group, symbol_indexes) {
        (Some(group), Some(indices)) => symbol_index(indices, group.signature)?,
        (Some(_), None) => return Err(Error::Malformed("ELF group has no symbol table")),
        (None, _) => 0,
    };
    let attributes = facts.section_attributes(entry.id);
    let section_index = |target: SectionId, field| {
        target
            .index()
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange(field))
            .and_then(|index| u32_index(index, field))
    };
    let link_order = attributes
        .and_then(|attributes| attributes.link_order)
        .map(|target| section_index(target, "ELF link-order section index"))
        .transpose()?;
    let info_link = attributes
        .and_then(|attributes| attributes.info_link)
        .map(|target| {
            target
                .index()
                .checked_add(1)
                .ok_or(Error::ValueOutOfRange("ELF info section index"))
                .and_then(|index| u32_index(index, "ELF info section index"))
        })
        .transpose()?;
    let ordinary_link = attributes
        .and_then(|attributes| attributes.link)
        .map(|target| section_index(target, "ELF linked section index"))
        .transpose()?;
    let ordinary_info = attributes.map_or(0, |attributes| attributes.info);
    let section_type = elf_section_type(module, facts, entry.id, section)?;
    let addrsig = section_type == ElfSectionType::LlvmAddrsig.raw();
    if addrsig && symtab_index == 0 {
        return Err(Error::Malformed(
            "LLVM address-significance section has no symbol table",
        ));
    }
    Ok(Shdr {
        name: layout.name_off,
        sh_type: section_type,
        flags: elf_section_flags(module, facts, entry.id, section),
        addr: section.address,
        offset: layout.file_offset,
        size: section.vm_size(),
        link: if group.is_some() || addrsig {
            symtab_index
        } else {
            ordinary_link.or(link_order).unwrap_or(0)
        },
        info: if group.is_some() {
            group_info
        } else {
            info_link.unwrap_or(ordinary_info)
        },
        addralign: section.align.max(1),
        entsize: if group.is_some() {
            4
        } else {
            section_entry_size(facts, entry.id)
        },
    })
}

#[derive(Debug, Clone, Copy)]
struct Emit<'a> {
    sections: &'a [RealSection<'a>],
    layouts: &'a [SecLayout],
    phdrs: &'a [Phdr],
    shdrs: &'a [Shdr],
    shstrtab: &'a [u8],
    shstrtab_off: u64,
    tables: &'a Tables,
    relocs: &'a RelocTables,
    shoff: u64,
    ehdr: Ehdr,
}

type EmitResult<S> = core::result::Result<(), ElfWriteError<<S as ElfSink>::Error>>;

#[derive(Debug)]
struct SinkWriter<'a, S: ElfSink + ?Sized> {
    sink: &'a mut S,
    position: u64,
}

impl<'a, S> SinkWriter<'a, S>
where
    S: ElfSink + ?Sized,
{
    fn new(sink: &'a mut S) -> Self {
        Self { sink, position: 0 }
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> EmitResult<S> {
        self.sink.write_all(bytes).map_err(ElfWriteError::Sink)?;
        self.position = self
            .position
            .checked_add(u64_len(bytes))
            .ok_or(Error::ValueOutOfRange("emitted ELF size"))?;
        Ok(())
    }

    fn write_zeros(&mut self, mut count: u64) -> EmitResult<S> {
        let zeros = [0_u8; 4096];
        let max_chunk = u64_len(&zeros);
        while count > 0 {
            let chunk = count.min(max_chunk);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "chunk is capped to the fixed zero buffer length"
            )]
            let chunk_len = chunk as usize;
            let bytes = zeros.split_at(chunk_len).0;
            self.write_bytes(bytes)?;
            count -= chunk;
        }
        Ok(())
    }

    fn pad_to(&mut self, target: u64) -> EmitResult<S> {
        if target < self.position {
            return Err(Error::Malformed("ELF layout went backwards").into());
        }
        self.write_zeros(target - self.position)
    }
}

fn write_record<S, F>(out: &mut SinkWriter<'_, S>, endian: Endianness, write: F) -> EmitResult<S>
where
    S: ElfSink + ?Sized,
    F: FnOnce(&mut ByteWriter) -> Result<()>,
{
    let mut writer = ByteWriter::new(endian);
    write(&mut writer)?;
    let bytes = writer.finish()?;
    out.write_bytes(&bytes)
}

#[cfg(test)]
fn emit(e: &Emit<'_>) -> Result<Vec<u8>> {
    let mut writer = ByteWriter::new(e.ehdr.endian);
    write_ehdr(&mut writer, &e.ehdr)?;
    for phdr in e.phdrs {
        phdr.write(&mut writer, e.ehdr.width)?;
    }
    for (entry, layout) in e.sections.iter().zip(e.layouts) {
        pad_writer_to(&mut writer, layout.file_offset)?;
        if entry.section.kind != SectionKind::Bss {
            writer.write_bytes(&entry.section.data);
        }
    }
    pad_writer_to(&mut writer, e.shstrtab_off)?;
    writer.write_bytes(e.shstrtab);
    if e.tables.have_symbols {
        pad_writer_to(&mut writer, e.tables.symtab_off)?;
        writer.write_bytes(&e.tables.symtab_bytes);
        pad_writer_to(&mut writer, e.tables.strtab_off)?;
        writer.write_bytes(&e.tables.strtab_bytes);
    }
    for table in &e.relocs.tables {
        pad_writer_to(&mut writer, table.offset)?;
        writer.write_bytes(&table.bytes);
    }
    pad_writer_to(&mut writer, e.shoff)?;
    for shdr in e.shdrs {
        shdr.write(&mut writer, e.ehdr.width)?;
    }
    writer.finish()
}

fn materialized_output_size(e: &Emit<'_>) -> Result<usize> {
    let section_header_count = u64::try_from(e.shdrs.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("section header count"))?;
    let section_header_bytes = section_header_count
        .checked_mul(shdr_size(e.ehdr.width))
        .ok_or(Error::ValueOutOfRange("section header table size"))?;
    let output_size = e
        .shoff
        .checked_add(section_header_bytes)
        .ok_or(Error::ValueOutOfRange("ELF output size"))?;
    let maximum_vec_len = u64::try_from(isize::MAX)
        .unwrap_or(u64::MAX)
        .min(MAX_MATERIALIZED_ELF_BYTES);
    usize_value_with_max(output_size, "ELF output size", maximum_vec_len)
}

fn emit_materialized(e: &Emit<'_>) -> Result<Vec<u8>> {
    let expected_size = materialized_output_size(e)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(expected_size)
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF output size"))?;
    match emit_to(e, &mut bytes) {
        Ok(()) => {}
        Err(ElfWriteError::Object(error)) => return Err(error),
        Err(ElfWriteError::Sink(never)) => match never {},
    }
    debug_assert_eq!(bytes.len(), expected_size);
    Ok(bytes)
}

fn emit_to<S>(e: &Emit<'_>, sink: &mut S) -> EmitResult<S>
where
    S: ElfSink + ?Sized,
{
    let mut out = SinkWriter::new(sink);
    write_record(&mut out, e.ehdr.endian, |writer| {
        write_ehdr(writer, &e.ehdr)
    })?;
    for phdr in e.phdrs {
        write_record(&mut out, e.ehdr.endian, |writer| {
            phdr.write(writer, e.ehdr.width)
        })?;
    }
    for (entry, layout) in e.sections.iter().zip(e.layouts) {
        out.pad_to(layout.file_offset)?;
        if entry.section.kind != SectionKind::Bss {
            out.write_bytes(&entry.section.data)?;
        }
    }
    out.pad_to(e.shstrtab_off)?;
    out.write_bytes(e.shstrtab)?;
    if e.tables.have_symbols {
        out.pad_to(e.tables.symtab_off)?;
        out.write_bytes(&e.tables.symtab_bytes)?;
        out.pad_to(e.tables.strtab_off)?;
        out.write_bytes(&e.tables.strtab_bytes)?;
    }
    for table in &e.relocs.tables {
        out.pad_to(table.offset)?;
        out.write_bytes(&table.bytes)?;
    }
    out.pad_to(e.shoff)?;
    for shdr in e.shdrs {
        write_record(&mut out, e.ehdr.endian, |writer| {
            shdr.write(writer, e.ehdr.width)
        })?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct Ehdr {
    endian: Endianness,
    width: PtrWidth,
    os_abi: u8,
    file_type: ElfType,
    machine: u16,
    flags: u32,
    entry: u64,
    phnum: u16,
    shoff: u64,
    shnum: u16,
    shstrndx: u16,
}

fn write_ehdr(w: &mut ByteWriter, ehdr: &Ehdr) -> Result<()> {
    w.write_bytes(&MAGIC);
    w.write_u8(class(ehdr.width));
    w.write_u8(match ehdr.endian {
        Endianness::Little => ElfDataEncoding::Little.raw(),
        Endianness::Big => ElfDataEncoding::Big.raw(),
    });
    w.write_u8(ElfVersion::Current.raw());
    w.write_u8(ehdr.os_abi);
    w.write_zeros(8)?;
    w.write_u16(ehdr.file_type.raw());
    w.write_u16(ehdr.machine);
    w.write_u32(u32::from(ElfVersion::Current.raw()));
    match ehdr.width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => {
            w.write_u32(u32_value(ehdr.entry, "entry")?);
            w.write_u32(if ehdr.phnum == 0 {
                0
            } else {
                format_size32(elf32::EHDR_SIZE)
            });
            w.write_u32(u32_value(ehdr.shoff, "section header offset")?);
        }
        PtrWidth::W64 => {
            w.write_u64(ehdr.entry);
            w.write_u64(if ehdr.phnum == 0 { 0 } else { elf64::EHDR_SIZE });
            w.write_u64(ehdr.shoff);
        }
    }
    w.write_u32(ehdr.flags);
    w.write_u16(format_size16(ehdr_size(ehdr.width)));
    w.write_u16(if ehdr.phnum == 0 {
        0
    } else {
        format_size16(phdr_size(ehdr.width))
    });
    w.write_u16(ehdr.phnum);
    w.write_u16(format_size16(shdr_size(ehdr.width)));
    w.write_u16(ehdr.shnum);
    w.write_u16(ehdr.shstrndx);
    Ok(())
}

fn elf_section_type(
    module: &ObjectModule,
    facts: &ElfFactIndex<'_>,
    section_id: SectionId,
    section: &Section,
) -> Result<u32> {
    let _ = module.resolve(section.name)?;
    if let Some(section_type) = facts.section_type(section_id) {
        return Ok(section_type.section_type);
    }
    Ok(match section.kind {
        SectionKind::Bss => ElfSectionType::Nobits.raw(),
        _ => ElfSectionType::Progbits.raw(),
    })
}

fn elf_section_flags(
    module: &ObjectModule,
    facts: &ElfFactIndex<'_>,
    section_id: SectionId,
    section: &Section,
) -> u64 {
    let mut flags = NativeSectionFlags::empty();
    if section.flags.read {
        flags |= NativeSectionFlags::SHF_ALLOC;
    }
    if section.flags.write {
        flags |= NativeSectionFlags::SHF_WRITE;
    }
    if section.flags.execute {
        flags |= NativeSectionFlags::SHF_EXECINSTR;
    }
    if section.flags.tls {
        flags |= NativeSectionFlags::SHF_TLS;
    }
    if let Some(attributes) = facts.section_attributes(section_id) {
        if attributes.merge {
            flags |= NativeSectionFlags::SHF_MERGE;
        }
        if attributes.strings {
            flags |= NativeSectionFlags::SHF_STRINGS;
        }
        if attributes.link_order.is_some() {
            flags |= NativeSectionFlags::SHF_LINK_ORDER;
        }
        if attributes.info_link.is_some()
            && matches!(
                module.target().arch,
                Architecture::PaRisc | Architecture::PaRisc64
            )
        {
            flags |= NativeSectionFlags::SHF_INFO_LINK;
        }
        if attributes.exclude {
            flags |= NativeSectionFlags::SHF_EXCLUDE;
        }
        if attributes.retain {
            flags |= NativeSectionFlags::SHF_GNU_RETAIN;
        }
        if attributes.large {
            flags |= NativeSectionFlags::SHF_X86_64_LARGE;
        }
        flags |= NativeSectionFlags::from_raw(attributes.processor_flags);
    }
    if facts.is_group_member(section_id) {
        flags |= NativeSectionFlags::SHF_GROUP;
    }
    flags.raw()
}

fn section_entry_size(facts: &ElfFactIndex<'_>, section: SectionId) -> u64 {
    facts
        .section_attributes(section)
        .map_or(0, |fact| fact.entry_size)
}

fn write_symbol(
    w: &mut ByteWriter,
    module: &ObjectModule,
    strtab: &mut StringTable,
    symbol: &SymbolEntry,
    width: PtrWidth,
) -> Result<()> {
    if symbol.kind == SymbolKind::File
        && (symbol.binding != SymbolBinding::Local
            || symbol.section.is_some()
            || symbol.flags.undefined
            || symbol.flags.imported
            || symbol.flags.common
            || symbol.flags.elf_type.is_some()
            || symbol.flags.elf_other != 0
            || symbol.flags.visibility != SymbolVisibility::Default
            || symbol.value != 0
            || symbol.size != 0)
    {
        return Err(Error::Malformed("ELF file symbol metadata"));
    }
    if symbol.flags.common
        && (symbol.section.is_some() || symbol.flags.undefined || symbol.flags.imported)
    {
        return Err(Error::Malformed("common symbol has conflicting definition"));
    }
    if (symbol.flags.undefined || symbol.flags.imported) && symbol.section.is_some() {
        return Err(Error::Malformed("undefined symbol has a section"));
    }
    let name = module.resolve(symbol.name)?;
    let name_off = strtab.add(name)?;
    let bind = match symbol.binding {
        SymbolBinding::Local => ElfSymbolBind::Local.raw(),
        SymbolBinding::Global => ElfSymbolBind::Global.raw(),
        SymbolBinding::Weak => ElfSymbolBind::Weak.raw(),
        SymbolBinding::Unique => ElfSymbolBind::GnuUnique.raw(),
    };
    let typ = symbol.flags.elf_type.unwrap_or(match symbol.kind {
        SymbolKind::Function => ElfSymbolType::Function.raw(),
        SymbolKind::IndirectFunction => ElfSymbolType::GnuIfunc.raw(),
        SymbolKind::Object => ElfSymbolType::Object.raw(),
        SymbolKind::Common => ElfSymbolType::Common.raw(),
        SymbolKind::File => ElfSymbolType::File.raw(),
        SymbolKind::Section => ElfSymbolType::Section.raw(),
        SymbolKind::Tls => ElfSymbolType::Tls.raw(),
        SymbolKind::None => ElfSymbolType::NoType.raw(),
    });
    let visibility = symbol.flags.elf_other
        | match symbol.flags.visibility {
            SymbolVisibility::Default => ElfSymbolVisibility::Default.raw(),
            SymbolVisibility::Internal => ElfSymbolVisibility::Internal.raw(),
            SymbolVisibility::Hidden => ElfSymbolVisibility::Hidden.raw(),
            SymbolVisibility::Protected => ElfSymbolVisibility::Protected.raw(),
        };
    let shndx = match symbol.section {
        Some(id) => {
            let index = u32_index(id.index() + 1, "shndx")?;
            if index >= ElfSectionIndex::Loreserve.raw() {
                return Err(Error::Unsupported("extended ELF symbol section index"));
            }
            if module.get_section(id).is_none() {
                return Err(Error::Malformed("symbol references missing section"));
            }
            u16::try_from(index)
                .ok()
                .ok_or(Error::ValueOutOfRange("shndx"))?
        }
        None if symbol.flags.common => u16::try_from(ElfSectionIndex::Common.raw())
            .ok()
            .ok_or(Error::ValueOutOfRange("shndx"))?,
        None if symbol.flags.undefined || symbol.flags.imported => {
            u16::try_from(ElfSectionIndex::Undef.raw())
                .ok()
                .ok_or(Error::ValueOutOfRange("shndx"))?
        }
        None => u16::try_from(ElfSectionIndex::Abs.raw())
            .ok()
            .ok_or(Error::ValueOutOfRange("shndx"))?,
    };
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => {
            w.write_u32(name_off);
            w.write_u32(elf32_symbol_value(symbol)?);
            w.write_u32(u32_value(symbol.size, "symbol size")?);
            w.write_u8((bind << 4) | (typ & 0x0f));
            w.write_u8(visibility);
            w.write_u16(shndx);
        }
        PtrWidth::W64 => {
            w.write_u32(name_off);
            w.write_u8((bind << 4) | (typ & 0x0f));
            w.write_u8(visibility);
            w.write_u16(shndx);
            w.write_u64(symbol.value);
            w.write_u64(symbol.size);
        }
    }
    Ok(())
}

fn elf32_symbol_value(symbol: &SymbolEntry) -> Result<u32> {
    if !symbol.flags.signed_absolute {
        return u32_value(symbol.value, "symbol value");
    }
    let signed = i64::from_ne_bytes(symbol.value.to_ne_bytes());
    let narrowed = i32::try_from(signed)
        .ok()
        .ok_or(Error::ValueOutOfRange("signed ELF32 symbol value"))?;
    Ok(u32::from_ne_bytes(narrowed.to_ne_bytes()))
}

#[cfg(test)]
fn write_rela(
    w: &mut ByteWriter,
    module: &ObjectModule,
    reloc: &Relocation,
    width: PtrWidth,
) -> Result<()> {
    write_relocation_at(
        w,
        module,
        reloc,
        reloc.offset,
        width,
        &symbol_indices(module)?,
        true,
    )
}

fn write_relocation_at(
    w: &mut ByteWriter,
    module: &ObjectModule,
    reloc: &Relocation,
    offset: u64,
    width: PtrWidth,
    symbol_indices: &[u32],
    explicit_addend: bool,
) -> Result<()> {
    let typ = relocation_type(module.target().arch, reloc.kind)?;
    let sym = if (matches!(
        module.target().arch,
        Architecture::Riscv32 | Architecture::Riscv64
    ) && (typ == ElfRelocationType::RRiscvRelax.raw()
        || typ == ElfRelocationType::RRiscvAlign.raw()))
        || (module.target().arch == Architecture::PowerPc64
            && typ == ElfRelocationType::RPpc64Toc.raw())
    {
        0
    } else {
        symbol_index(symbol_indices, reloc.symbol)?
    };
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => {
            if typ > u32::from(u8::MAX) {
                return Err(Error::ValueOutOfRange("ELF32 relocation type"));
            }
            w.write_u32(u32_value(offset, "relocation offset")?);
            w.write_u32((sym << 8) | (typ & 0xff));
            if explicit_addend {
                let addend = i32::try_from(reloc.addend)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("relocation addend"))?;
                w.write_u32(u32::from_ne_bytes(addend.to_ne_bytes()));
            }
        }
        PtrWidth::W64 => {
            w.write_u64(offset);
            if module.target().arch == Architecture::Mips64 {
                w.write_u32(sym);
                w.write_u8(u8::try_from(typ >> 24).unwrap_or(0));
                w.write_u8(u8::try_from((typ >> 16) & 0xff).unwrap_or(0));
                w.write_u8(u8::try_from((typ >> 8) & 0xff).unwrap_or(0));
                w.write_u8(u8::try_from(typ & 0xff).unwrap_or(0));
            } else {
                w.write_u64((u64::from(sym) << 32) | u64::from(typ));
            }
            if explicit_addend {
                w.write_u64(u64::from_ne_bytes(reloc.addend.to_ne_bytes()));
            }
        }
    }
    Ok(())
}

#[expect(
    clippy::match_same_arms,
    reason = "identical raw numbers are kept as explicit architecture-specific mappings"
)]
fn relocation_type(arch: Architecture, kind: RelocKind) -> Result<u32> {
    let raw = match (arch, kind) {
        (Architecture::X86_64, RelocKind::Absolute64) => 1,
        (Architecture::X86_64, RelocKind::Absolute32) => 10,
        (Architecture::X86_64, RelocKind::Relative32) => 2,
        (Architecture::X86_64, RelocKind::Relative64) => 24,
        (Architecture::X86_64, RelocKind::GotRelative) => 9,
        (Architecture::X86_64, RelocKind::PltRelative) => 4,
        (Architecture::X86, RelocKind::Absolute32) => 1,
        (Architecture::X86, RelocKind::Relative32) => 2,
        (Architecture::Aarch64, RelocKind::Absolute64) => 257,
        (Architecture::Aarch64, RelocKind::Absolute32) => 258,
        (Architecture::Aarch64, RelocKind::Relative32) => 261,
        (Architecture::Aarch64, RelocKind::Relative64) => 260,
        (Architecture::Arm, RelocKind::Absolute32) => 2,
        (Architecture::Arm, RelocKind::Relative32) => 3,
        (Architecture::Ia64, RelocKind::Absolute64) => 0x27,
        (Architecture::Ia64, RelocKind::Absolute32) => 0x25,
        (Architecture::Ia64, RelocKind::Relative64) => 0x4f,
        (Architecture::Ia64, RelocKind::Relative32) => 0x4d,
        (Architecture::Riscv32 | Architecture::Riscv64, RelocKind::Absolute64) => 2,
        (Architecture::Riscv32 | Architecture::Riscv64, RelocKind::Absolute32) => 1,
        (Architecture::Riscv32 | Architecture::Riscv64, RelocKind::Relative32) => 57,
        (Architecture::PowerPc | Architecture::PowerPc64, RelocKind::Absolute64) => 38,
        (Architecture::PowerPc | Architecture::PowerPc64, RelocKind::Relative32) => 26,
        (Architecture::PowerPc64, RelocKind::Relative64) => 44,
        (Architecture::PowerPc | Architecture::PowerPc64, RelocKind::Absolute32) => 1,
        (Architecture::Mips | Architecture::Mips64, RelocKind::Absolute32) => 2,
        (Architecture::Mips | Architecture::Mips64, RelocKind::Absolute64) => 18,
        (Architecture::Mips | Architecture::Mips64, RelocKind::Relative32) => 248,
        (Architecture::Alpha, RelocKind::Absolute64) => 2,
        (Architecture::Alpha, RelocKind::Absolute32) => 1,
        (Architecture::Alpha, RelocKind::Relative64) => 11,
        (Architecture::Alpha, RelocKind::Relative32) => 10,
        (Architecture::PaRisc | Architecture::PaRisc64, RelocKind::Absolute64) => 80,
        (Architecture::PaRisc | Architecture::PaRisc64, RelocKind::Absolute32) => 1,
        (Architecture::PaRisc | Architecture::PaRisc64, RelocKind::Relative64) => 72,
        (Architecture::PaRisc | Architecture::PaRisc64, RelocKind::Relative32) => 9,
        (Architecture::S390x, RelocKind::Absolute64) => 22,
        (Architecture::S390x, RelocKind::Absolute32) => 4,
        (Architecture::S390x, RelocKind::Relative32) => 5,
        (Architecture::S390x, RelocKind::Relative64) => 23,
        (Architecture::LoongArch32 | Architecture::LoongArch64, RelocKind::Absolute64) => 2,
        (Architecture::LoongArch32 | Architecture::LoongArch64, RelocKind::Absolute32) => 1,
        (Architecture::LoongArch32 | Architecture::LoongArch64, RelocKind::Relative64) => 109,
        (Architecture::LoongArch32 | Architecture::LoongArch64, RelocKind::Relative32) => 99,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::Absolute64) => 32,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::Absolute32) => 3,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::Relative64) => 46,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::Relative32) => 6,
        (Architecture::Avr, RelocKind::Absolute32) => 1,
        (Architecture::Bpf, RelocKind::Absolute32) => 3,
        (Architecture::Csky, RelocKind::Absolute32) => 1,
        (Architecture::Csky, RelocKind::Relative32) => 5,
        (Architecture::Arc, RelocKind::Absolute32) => 4,
        (Architecture::Arc, RelocKind::Relative32) => 49,
        (Architecture::Bfin, RelocKind::Absolute32) => 0x12,
        (Architecture::Cr16, RelocKind::Absolute32) => 3,
        (Architecture::Cris, RelocKind::Absolute32) => 3,
        (Architecture::Crx, RelocKind::Absolute32) => 15,
        (Architecture::D10v, RelocKind::Absolute32) => 6,
        (Architecture::D30v, RelocKind::Absolute32) => 12,
        (Architecture::Epiphany, RelocKind::Absolute32) => 3,
        (Architecture::Fr30, RelocKind::Absolute32) => 3,
        (Architecture::Frv, RelocKind::Absolute32) => 1,
        (Architecture::H8300, RelocKind::Absolute32) => 1,
        (Architecture::Ip2k, RelocKind::Absolute32) => 2,
        (Architecture::Iq2000, RelocKind::Absolute32) => 2,
        (Architecture::Kvx, RelocKind::Absolute32) => 2,
        (Architecture::M32c, RelocKind::Absolute32) => 3,
        (Architecture::M32r, RelocKind::Absolute32) => 34,
        (Architecture::M32r, RelocKind::Relative32) => 45,
        (Architecture::M68hc11, RelocKind::Absolute32) => 6,
        (Architecture::Mcore, RelocKind::Absolute32) => 1,
        (Architecture::Mep, RelocKind::Absolute32) => 4,
        (Architecture::Metag, RelocKind::Absolute32) => 2,
        (Architecture::Microblaze, RelocKind::Absolute32) => 1,
        (Architecture::Mn10200 | Architecture::Mn10300, RelocKind::Absolute32) => 1,
        (Architecture::Mt, RelocKind::Absolute32) => 2,
        (Architecture::Msp430, RelocKind::Absolute32) => 1,
        (Architecture::M68k, RelocKind::Absolute32) => 1,
        (Architecture::M68k, RelocKind::Relative32) => 4,
        (Architecture::Ft32, RelocKind::Absolute32) => 1,
        (Architecture::Lm32, RelocKind::Absolute32) => 3,
        (Architecture::Moxie, RelocKind::Absolute32) => 1,
        (Architecture::Hexagon, RelocKind::Absolute32) => 6,
        (Architecture::Hexagon, RelocKind::Relative32) => 31,
        (Architecture::Xtensa, RelocKind::Absolute32) => 1,
        (Architecture::Xtensa, RelocKind::Relative32) => 14,
        (Architecture::SuperH, RelocKind::Absolute32) => 1,
        (Architecture::SuperH, RelocKind::Relative32) => 2,
        (Architecture::Bpf, RelocKind::Absolute64) => 2,
        (_, RelocKind::Other(raw)) => raw,
        _ => return Err(Error::Unsupported("ELF relocation kind for target")),
    };
    Ok(raw)
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    use alloc::vec;
    use stratum_oir::{
        BinaryFormat, ByteWriter, ElfFacts, ElfSectionTypeFact, Relocation, SectionFlags, Segment,
        Symbol, SymbolFlags, TargetSpec, TlsTemplate, WasmFacts,
    };

    fn module(target: TargetSpec) -> ObjectModule {
        ObjectModule::new(BinaryFormat::Elf, target)
    }

    fn metadata_section(
        module: &mut ObjectModule,
        name: &str,
        kind: SectionKind,
        flags: SectionFlags,
        data: Vec<u8>,
    ) -> SectionId {
        let name = module.intern(name).unwrap();
        let size = u64::try_from(data.len()).unwrap();
        module
            .add_section(Section {
                name,
                kind,
                address: 0,
                align: 1,
                flags,
                data,
                size,
            })
            .unwrap()
    }

    #[test]
    fn relocatable_section_file_alignment_is_capped_at_pointer_width() {
        for (target, expected_offset) in [
            (TargetSpec::x86_64(), 0x40),
            (TargetSpec::aarch64(), 0x40),
            (TargetSpec::riscv64(), 0x40),
            (TargetSpec::arm(), 0x34),
            (TargetSpec::mips(), 0x34),
        ] {
            let mut object = module(target);
            object.set_kind(ObjectKind::Relocatable);
            let text = metadata_section(
                &mut object,
                ".text",
                SectionKind::Text,
                SectionFlags::code(),
                vec![0],
            );
            object.section_mut(text).align = 128;

            let bytes = write(&object).unwrap();
            let file = crate::native::ElfFile::parse(&bytes).unwrap();
            let header = file
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(b".text"))
                .unwrap();
            assert_eq!(
                (header.offset, header.address_align),
                (expected_offset, 128),
                "{target:?}"
            );
        }
    }

    #[test]
    fn direct_oir_writes_use_shared_mandatory_target_flags() {
        for target in [
            TargetSpec::arm(),
            TargetSpec::ia64(),
            TargetSpec::new(Architecture::Ia64, Endianness::Big, PtrWidth::W64),
            TargetSpec::parisc(),
            TargetSpec::parisc64(),
            TargetSpec::loongarch32(),
            TargetSpec::loongarch64(),
            TargetSpec::avr(),
            TargetSpec::bpf(),
            TargetSpec::csky(),
            TargetSpec::arc(),
            TargetSpec::cr16(),
            TargetSpec::cris(),
            TargetSpec::h8300(),
            TargetSpec::iq2000(),
            TargetSpec::mt(),
            TargetSpec::lm32(),
            TargetSpec::m32c(),
            TargetSpec::m68hc11(),
            TargetSpec::mn10300(),
            TargetSpec::hexagon(),
            TargetSpec::msp430(),
            TargetSpec::m68k(),
            TargetSpec::pj(),
            TargetSpec::superh(),
        ] {
            let expected = target.default_elf_header_flags().unwrap();
            let bytes = write(&module(target)).unwrap();
            let native = crate::native::ElfFile::parse(&bytes).unwrap();
            assert_eq!(native.header.flags, expected, "{target:?}");
        }

        let mut explicit_zero = module(TargetSpec::cris());
        explicit_zero.set_format_facts(FormatFacts::Elf(ElfFacts::new()));
        let bytes = write(&explicit_zero).unwrap();
        assert_eq!(
            crate::native::ElfFile::parse(&bytes).unwrap().header.flags,
            0
        );

        assert!(write(&module(TargetSpec::kvx())).is_err());
        let mut invalid_kvx = module(TargetSpec::kvx());
        invalid_kvx.set_format_facts(FormatFacts::Elf(ElfFacts {
            header_flags: 1,
            ..ElfFacts::default()
        }));
        assert!(header_flags(&invalid_kvx).is_err());
        let mut invalid_avr = module(TargetSpec::avr());
        invalid_avr.set_format_facts(FormatFacts::Elf(ElfFacts::new()));
        assert!(write(&invalid_avr).is_err());
    }

    const fn empty_attributes(section: SectionId) -> ElfSectionAttributesFact {
        ElfSectionAttributesFact {
            section,
            merge: false,
            strings: false,
            entry_size: 0,
            link_order: None,
            info_link: None,
            link: None,
            info: 0,
            exclude: false,
            retain: false,
            large: false,
            processor_flags: 0,
        }
    }

    fn group_fixture() -> (ObjectModule, SectionId, SectionId, SymbolId) {
        let mut object = module(TargetSpec::x86_64());
        object.set_kind(ObjectKind::Relocatable);
        let member = metadata_section(
            &mut object,
            ".member",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0],
        );
        let mut payload = Vec::new();
        append_group_word(&mut payload, 0, Endianness::Little);
        append_group_word(
            &mut payload,
            u32_index(member.index() + 1, "test group member").unwrap(),
            Endianness::Little,
        );
        let group = metadata_section(
            &mut object,
            ".group",
            SectionKind::Other,
            SectionFlags::none(),
            payload,
        );
        object.section_mut(group).align = 4;
        let name = object.intern("signature").unwrap();
        let signature = object
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        (object, group, member, signature)
    }

    fn relocation_fixture(
        target: TargetSpec,
        kind: RelocKind,
        addend: i64,
        file_size: usize,
        size: u64,
    ) -> (ObjectModule, Relocation) {
        let mut module = module(target);
        module.set_kind(ObjectKind::Relocatable);
        let section_name = module.intern(".data").unwrap();
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0; file_size],
                size,
            })
            .unwrap();
        let symbol_name = module.intern("external").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        (
            module,
            Relocation {
                section,
                offset: 0,
                symbol,
                kind,
                addend,
            },
        )
    }

    fn emit_vec(e: &Emit<'_>) -> Result<Vec<u8>> {
        emit(e)
    }

    #[test]
    fn model_projection_rejects_unrepresentable_segments_and_relocations() {
        let mut relocatable = module(TargetSpec::x86_64());
        relocatable.set_kind(ObjectKind::Relocatable);
        let segment_name = relocatable.intern("PT_LOAD").unwrap();
        relocatable.add_segment(Segment {
            name: segment_name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::read_only(),
            sections: Vec::new(),
        });
        assert!(validate_model_projection(&relocatable).is_err());

        let mut tls_segment = module(TargetSpec::x86_64());
        let segment_name = tls_segment.intern("PT_LOAD").unwrap();
        tls_segment.add_segment(Segment {
            name: segment_name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::read_only().with_tls(),
            sections: Vec::new(),
        });
        assert!(validate_model_projection(&tls_segment).is_err());

        let (mut relocation, record) =
            relocation_fixture(TargetSpec::x86_64(), RelocKind::Absolute64, 0, 8, 8);
        relocation.set_kind(ObjectKind::Relocatable);
        relocation.add_relocation(record).unwrap();
        relocation.section_mut(record.section).data.truncate(4);
        assert!(validate_relocations(&relocation).is_err());

        let mut unallocated_tls = module(TargetSpec::x86_64());
        let name = unallocated_tls.intern(".tdata").unwrap();
        unallocated_tls
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags {
                    read: false,
                    write: true,
                    execute: false,
                    tls: true,
                },
                data: vec![0],
                size: 1,
            })
            .unwrap();
        assert!(validate_tls_metadata(&unallocated_tls, ElfType::Executable).is_err());

        for flags in [SymbolFlags::imported(), SymbolFlags::exported()] {
            let mut dynamic_symbol = module(TargetSpec::x86_64());
            dynamic_symbol.set_kind(ObjectKind::Relocatable);
            let name = dynamic_symbol.intern("dynamic_symbol").unwrap();
            dynamic_symbol
                .add_symbol(SymbolEntry {
                    name,
                    value: 0,
                    size: 0,
                    section: None,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags,
                })
                .unwrap();
            assert!(validate_model_projection(&dynamic_symbol).is_err());
        }
    }

    #[test]
    fn processor_specific_symbol_metadata_is_target_checked() {
        fn symbol(module: &mut ObjectModule, value: u64) -> SymbolEntry {
            SymbolEntry {
                name: module.intern("processor_symbol").unwrap(),
                value,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            }
        }

        let mut sparc = module(TargetSpec::sparc64());
        let mut register = symbol(&mut sparc, 6);
        register.flags.elf_type = Some(13);
        assert!(validate_processor_symbol_metadata(&sparc, &register).is_ok());

        register.flags.visibility = SymbolVisibility::Hidden;
        assert!(validate_processor_symbol_metadata(&sparc, &register).is_err());
        register.flags.visibility = SymbolVisibility::Default;
        register.value = 1;
        assert!(validate_processor_symbol_metadata(&sparc, &register).is_err());

        let mut parisc = module(TargetSpec::parisc());
        let mut millicode = symbol(&mut parisc, 0);
        millicode.kind = SymbolKind::Function;
        millicode.flags.elf_type = Some(13);
        assert!(validate_processor_symbol_metadata(&parisc, &millicode).is_ok());
        let text_name = parisc.intern(".text").unwrap();
        let text = parisc
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        millicode.flags.undefined = false;
        millicode.section = Some(text);
        assert!(validate_processor_symbol_metadata(&parisc, &millicode).is_ok());
        millicode.binding = SymbolBinding::Weak;
        assert!(validate_processor_symbol_metadata(&parisc, &millicode).is_ok());
        millicode.binding = SymbolBinding::Local;
        assert!(validate_processor_symbol_metadata(&parisc, &millicode).is_ok());
        millicode.binding = SymbolBinding::Unique;
        assert!(validate_processor_symbol_metadata(&parisc, &millicode).is_err());
        millicode.binding = SymbolBinding::Local;
        millicode.kind = SymbolKind::Object;
        assert!(validate_processor_symbol_metadata(&parisc, &millicode).is_err());

        let mut x86 = module(TargetSpec::x86_64());
        let mut raw_type = symbol(&mut x86, 6);
        raw_type.flags.elf_type = Some(13);
        assert!(validate_processor_symbol_metadata(&x86, &raw_type).is_err());

        let mut ppc64 = module(TargetSpec::powerpc64le());
        let mut local_entry = symbol(&mut ppc64, 0);
        local_entry.flags.undefined = false;
        local_entry.kind = SymbolKind::Function;
        local_entry.flags.elf_other = 0x40;
        let text_name = ppc64.intern(".text").unwrap();
        local_entry.section = Some(
            ppc64
                .add_section(Section {
                    name: text_name,
                    kind: SectionKind::Text,
                    address: 0,
                    align: 4,
                    flags: SectionFlags::code(),
                    data: vec![0; 4],
                    size: 4,
                })
                .unwrap(),
        );
        assert!(validate_processor_symbol_metadata(&ppc64, &local_entry).is_ok());
        local_entry.flags.elf_other = 0x10;
        assert!(validate_processor_symbol_metadata(&ppc64, &local_entry).is_err());
        local_entry.flags.elf_other = 1;
        assert!(validate_processor_symbol_metadata(&ppc64, &local_entry).is_err());
    }

    #[test]
    fn elf_format_fact_validation_rejects_lossy_or_dangling_tables() {
        fn add_empty(module: &mut ObjectModule, kind: SectionKind) -> SectionId {
            let name = module.intern(".metadata").unwrap();
            module
                .add_section(Section {
                    name,
                    kind,
                    address: 0,
                    align: 1,
                    flags: if kind == SectionKind::Bss {
                        SectionFlags::data()
                    } else {
                        SectionFlags {
                            read: false,
                            write: false,
                            execute: false,
                            tls: false,
                        }
                    },
                    data: Vec::new(),
                    size: 0,
                })
                .unwrap()
        }

        let mut wasm = module(TargetSpec::x86_64());
        wasm.set_format_facts(FormatFacts::Wasm(WasmFacts::new()));
        assert!(validate_elf_format_facts(&wasm).is_err());

        let mut wrong_type = module(TargetSpec::x86_64());
        let metadata = add_empty(&mut wrong_type, SectionKind::Other);
        wrong_type.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: metadata,
                section_type: 0x6000_0000,
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_elf_format_facts(&wrong_type).is_err());

        let mut missing = module(TargetSpec::x86_64());
        missing.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: SectionId::from_raw(99),
                section_type: ElfSectionType::Note.raw(),
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_elf_format_facts(&missing).is_err());

        let mut bss = module(TargetSpec::x86_64());
        let bss_section = add_empty(&mut bss, SectionKind::Bss);
        bss.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: bss_section,
                section_type: ElfSectionType::Note.raw(),
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_elf_format_facts(&bss).is_err());

        let mut duplicate = module(TargetSpec::x86_64());
        let metadata = add_empty(&mut duplicate, SectionKind::Other);
        let fact = ElfSectionTypeFact {
            section: metadata,
            section_type: ElfSectionType::Note.raw(),
        };
        duplicate.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![fact, fact],
            ..ElfFacts::default()
        }));
        assert!(validate_elf_format_facts(&duplicate).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one metadata matrix covers independent ELF fact rejection boundaries"
    )]
    fn elf_fact_validators_cover_dynamic_attribute_and_group_edges() {
        let mut retained_mips = module(TargetSpec::mips());
        let options = metadata_section(
            &mut retained_mips,
            ".MIPS.options",
            SectionKind::Other,
            SectionFlags::read_only(),
            Vec::new(),
        );
        let mut attributes = empty_attributes(options);
        attributes.retain = true;
        retained_mips.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: options,
                section_type: ElfSectionType::MipsOptions.raw(),
            }],
            section_attributes: vec![attributes],
            ..ElfFacts::default()
        }));
        let index = ElfFactIndex::new(&retained_mips, retained_mips.elf()).unwrap();
        assert!(!uses_gnu_abi(&retained_mips, &index).unwrap());

        let mut malformed_dynsym = module(TargetSpec::x86_64());
        let dynsym = metadata_section(
            &mut malformed_dynsym,
            ".dynsym",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0],
        );
        malformed_dynsym.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: dynsym,
                section_type: ElfSectionType::Dynsym.raw(),
            }],
            ..ElfFacts::default()
        }));
        let index = ElfFactIndex::new(&malformed_dynsym, malformed_dynsym.elf()).unwrap();
        assert!(uses_gnu_abi(&malformed_dynsym, &index).is_err());

        for (target, section_type) in [
            (TargetSpec::mips(), ElfSectionType::MipsDwarf.raw()),
            (TargetSpec::x86_64(), 0x7000_0001),
        ] {
            let mut object = module(target);
            let section = metadata_section(
                &mut object,
                ".processor",
                SectionKind::Other,
                SectionFlags::none(),
                Vec::new(),
            );
            if object.target().arch == Architecture::X86_64 {
                object.set_kind(ObjectKind::Relocatable);
                object.section_mut(section).align = 8;
                object.section_mut(section).flags = SectionFlags::read_only();
            }
            object.set_format_facts(FormatFacts::Elf(ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section,
                    section_type,
                }],
                ..ElfFacts::default()
            }));
            let facts = object.elf().unwrap();
            let index = ElfFactIndex::new(&object, Some(facts)).unwrap();
            assert!(validate_elf_section_type_facts(&object, facts, &index).is_ok());
        }
        for (target, section_type) in [
            (TargetSpec::x86_64(), ElfSectionType::MipsDwarf.raw()),
            (TargetSpec::mips(), 0x7000_0001),
        ] {
            let mut object = module(target);
            let section = metadata_section(
                &mut object,
                ".wrong-processor",
                SectionKind::Other,
                SectionFlags::none(),
                Vec::new(),
            );
            object.set_format_facts(FormatFacts::Elf(ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section,
                    section_type,
                }],
                ..ElfFacts::default()
            }));
            let facts = object.elf().unwrap();
            let index = ElfFactIndex::new(&object, Some(facts)).unwrap();
            assert!(validate_elf_section_type_facts(&object, facts, &index).is_err());
        }

        let mut addrsig = module(TargetSpec::x86_64());
        addrsig.set_kind(ObjectKind::Relocatable);
        let section = metadata_section(
            &mut addrsig,
            ".llvm_addrsig",
            SectionKind::Other,
            SectionFlags::none(),
            Vec::new(),
        );
        addrsig.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section,
                section_type: ElfSectionType::LlvmAddrsig.raw(),
            }],
            ..ElfFacts::default()
        }));
        let facts = addrsig.elf().unwrap();
        let index = ElfFactIndex::new(&addrsig, Some(facts)).unwrap();
        assert!(validate_elf_section_type_facts(&addrsig, facts, &index).is_err());

        let mut invalid_attributes = module(TargetSpec::x86_64());
        let section = metadata_section(
            &mut invalid_attributes,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0],
        );
        let mut attributes = empty_attributes(section);
        attributes.processor_flags = u64::MAX;
        invalid_attributes.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_attributes: vec![attributes],
            ..ElfFacts::default()
        }));
        let facts = invalid_attributes.elf().unwrap();
        let index = ElfFactIndex::new(&invalid_attributes, Some(facts)).unwrap();
        assert!(validate_elf_section_attribute_facts(&invalid_attributes, facts, &index).is_err());

        let mut duplicate_attributes = module(TargetSpec::x86_64());
        let section = metadata_section(
            &mut duplicate_attributes,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0],
        );
        let attributes = empty_attributes(section);
        duplicate_attributes.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_attributes: vec![attributes, attributes],
            ..ElfFacts::default()
        }));
        let facts = duplicate_attributes.elf().unwrap();
        let index = ElfFactIndex::new(&duplicate_attributes, Some(facts)).unwrap();
        assert!(
            validate_elf_section_attribute_facts(&duplicate_attributes, facts, &index).is_err()
        );

        let mut invalid_info_link = module(TargetSpec::x86_64());
        let first = metadata_section(
            &mut invalid_info_link,
            ".first",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0],
        );
        let second = metadata_section(
            &mut invalid_info_link,
            ".second",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0],
        );
        let mut attributes = empty_attributes(first);
        attributes.info_link = Some(second);
        invalid_info_link.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_attributes: vec![attributes],
            ..ElfFacts::default()
        }));
        let facts = invalid_info_link.elf().unwrap();
        let index = ElfFactIndex::new(&invalid_info_link, Some(facts)).unwrap();
        assert!(validate_elf_section_attribute_facts(&invalid_info_link, facts, &index).is_err());

        let mut invalid_dynamic_link = module(TargetSpec::x86_64());
        let first = metadata_section(
            &mut invalid_dynamic_link,
            ".first",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0],
        );
        let second = metadata_section(
            &mut invalid_dynamic_link,
            ".second",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0],
        );
        let mut attributes = empty_attributes(first);
        attributes.link = Some(second);
        invalid_dynamic_link.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_attributes: vec![attributes],
            ..ElfFacts::default()
        }));
        let facts = invalid_dynamic_link.elf().unwrap();
        let index = ElfFactIndex::new(&invalid_dynamic_link, Some(facts)).unwrap();
        assert!(
            validate_elf_section_attribute_facts(&invalid_dynamic_link, facts, &index).is_err()
        );

        let validate_dynamic = |object: &ObjectModule| -> Result<()> {
            let facts = object.elf().ok_or(Error::Malformed("test ELF facts"))?;
            let index = ElfFactIndex::new(object, Some(facts))?;
            validate_elf_dynamic_section_facts(object, facts, &index)
        };

        let mut relocatable_dynamic = module(TargetSpec::x86_64());
        relocatable_dynamic.set_kind(ObjectKind::Relocatable);
        let section = metadata_section(
            &mut relocatable_dynamic,
            ".dynstr",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0],
        );
        relocatable_dynamic.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section,
                section_type: ElfSectionType::Strtab.raw(),
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_dynamic(&relocatable_dynamic).is_err());

        let mut wrong_flags = module(TargetSpec::x86_64());
        wrong_flags.set_kind(ObjectKind::Shared);
        let section = metadata_section(
            &mut wrong_flags,
            ".dynstr",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0],
        );
        wrong_flags.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section,
                section_type: ElfSectionType::Strtab.raw(),
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_dynamic(&wrong_flags).is_err());

        let mut bad_dynamic_attributes = module(TargetSpec::x86_64());
        bad_dynamic_attributes.set_kind(ObjectKind::Shared);
        let section = metadata_section(
            &mut bad_dynamic_attributes,
            ".dynstr",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0],
        );
        let mut attributes = empty_attributes(section);
        attributes.exclude = true;
        bad_dynamic_attributes.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section,
                section_type: ElfSectionType::Strtab.raw(),
            }],
            section_attributes: vec![attributes],
            ..ElfFacts::default()
        }));
        assert!(validate_dynamic(&bad_dynamic_attributes).is_err());

        for (section_type, size, entry_size) in [
            (ElfSectionType::Strtab, 1_usize, 1_u64),
            (ElfSectionType::Hash, 4, 4),
            (ElfSectionType::GnuHash, 8, 0),
            (ElfSectionType::Dynamic, 16, 16),
            (ElfSectionType::Dynsym, 24, 24),
        ] {
            let mut object = module(TargetSpec::x86_64());
            object.set_kind(ObjectKind::Shared);
            let flags = if section_type == ElfSectionType::Dynamic {
                SectionFlags::data()
            } else {
                SectionFlags::read_only()
            };
            let section = metadata_section(
                &mut object,
                ".dynamic-edge",
                if section_type == ElfSectionType::Dynamic {
                    SectionKind::Data
                } else {
                    SectionKind::ReadOnlyData
                },
                flags,
                vec![u8::from(section_type == ElfSectionType::Strtab); size],
            );
            let mut attributes = empty_attributes(section);
            attributes.entry_size = entry_size;
            object.set_format_facts(FormatFacts::Elf(ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section,
                    section_type: section_type.raw(),
                }],
                section_attributes: vec![attributes],
                ..ElfFacts::default()
            }));
            assert!(validate_dynamic(&object).is_err());
        }

        let mut malformed_strtab = module(TargetSpec::x86_64());
        malformed_strtab.set_kind(ObjectKind::Shared);
        let section = metadata_section(
            &mut malformed_strtab,
            ".dynstr",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![1],
        );
        malformed_strtab.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section,
                section_type: ElfSectionType::Strtab.raw(),
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_dynamic(&malformed_strtab).is_err());

        let mut dynamic32 = module(TargetSpec::x86());
        dynamic32.set_kind(ObjectKind::Shared);
        let strtab = metadata_section(
            &mut dynamic32,
            ".dynstr",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0],
        );
        let dynamic = metadata_section(
            &mut dynamic32,
            ".dynamic",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0; 8],
        );
        let mut attributes = empty_attributes(dynamic);
        attributes.entry_size = 8;
        attributes.link = Some(strtab);
        dynamic32.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![
                ElfSectionTypeFact {
                    section: strtab,
                    section_type: ElfSectionType::Strtab.raw(),
                },
                ElfSectionTypeFact {
                    section: dynamic,
                    section_type: ElfSectionType::Dynamic.raw(),
                },
            ],
            section_attributes: vec![attributes],
            ..ElfFacts::default()
        }));
        assert!(validate_dynamic(&dynamic32).is_ok());

        let mut short_dynsym_module = module(TargetSpec::x86_64());
        let section = metadata_section(
            &mut short_dynsym_module,
            ".dynsym",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0],
        );
        assert!(
            validate_dynsym_section_indices(
                &short_dynsym_module,
                short_dynsym_module.section(section),
                1
            )
            .is_err()
        );

        let mut mips = module(TargetSpec::mips());
        let options = metadata_section(
            &mut mips,
            ".MIPS.options",
            SectionKind::Other,
            SectionFlags::read_only(),
            vec![1, 8, 0, 0, 0, 0, 0, 0],
        );
        assert!(validate_mips_option_section_indices(&mips, mips.section(options)).is_ok());

        let validate_groups = |object: &ObjectModule| -> Result<()> {
            let facts = object.elf().ok_or(Error::Malformed("test ELF facts"))?;
            let index = ElfFactIndex::new(object, Some(facts))?;
            validate_elf_section_group_facts(object, facts, &index)
        };

        let (mut nonrel_group, group, member, signature) = group_fixture();
        nonrel_group.set_kind(ObjectKind::Shared);
        nonrel_group.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: group,
                section_type: ElfSectionType::Group.raw(),
            }],
            section_groups: vec![ElfSectionGroupFact {
                section: group,
                signature,
                members: vec![member],
                comdat: false,
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_groups(&nonrel_group).is_err());

        let (mut bad_group_metadata, group, member, signature) = group_fixture();
        bad_group_metadata.section_mut(group).align = 1;
        bad_group_metadata.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: group,
                section_type: ElfSectionType::Group.raw(),
            }],
            section_groups: vec![ElfSectionGroupFact {
                section: group,
                signature,
                members: vec![member],
                comdat: false,
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_groups(&bad_group_metadata).is_err());

        let (mut duplicate_group, group, member, signature) = group_fixture();
        let fact = ElfSectionGroupFact {
            section: group,
            signature,
            members: vec![member],
            comdat: false,
        };
        duplicate_group.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: group,
                section_type: ElfSectionType::Group.raw(),
            }],
            section_groups: vec![fact.clone(), fact],
            ..ElfFacts::default()
        }));
        assert!(validate_groups(&duplicate_group).is_err());

        let (mut missing_group_type, group, member, signature) = group_fixture();
        missing_group_type.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_groups: vec![ElfSectionGroupFact {
                section: group,
                signature,
                members: vec![member],
                comdat: false,
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_groups(&missing_group_type).is_err());

        let (mut missing_signature, group, member, _) = group_fixture();
        missing_signature.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: group,
                section_type: ElfSectionType::Group.raw(),
            }],
            section_groups: vec![ElfSectionGroupFact {
                section: group,
                signature: SymbolId::from_raw(99),
                members: vec![member],
                comdat: false,
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_groups(&missing_signature).is_err());

        for members in [vec![group], vec![member, member]] {
            let (mut object, group, _, signature) = group_fixture();
            object.set_format_facts(FormatFacts::Elf(ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section: group,
                    section_type: ElfSectionType::Group.raw(),
                }],
                section_groups: vec![ElfSectionGroupFact {
                    section: group,
                    signature,
                    members,
                    comdat: false,
                }],
                ..ElfFacts::default()
            }));
            assert!(validate_groups(&object).is_err());
        }

        let (mut bad_payload, group, member, signature) = group_fixture();
        bad_payload.section_mut(group).data.clear();
        bad_payload.section_mut(group).size = 0;
        bad_payload.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: group,
                section_type: ElfSectionType::Group.raw(),
            }],
            section_groups: vec![ElfSectionGroupFact {
                section: group,
                signature,
                members: vec![member],
                comdat: false,
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_groups(&bad_payload).is_err());

        let (mut missing_group_fact, group, _, _) = group_fixture();
        missing_group_fact.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: group,
                section_type: ElfSectionType::Group.raw(),
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_groups(&missing_group_fact).is_err());
    }

    #[test]
    fn processor_unwind_facts_require_self_readable_target_shapes() {
        for (target, align, size) in [
            (TargetSpec::x86_64(), 8, 0),
            (TargetSpec::arm(), 4, 8),
            (TargetSpec::ia64(), 8, 0),
            (TargetSpec::parisc(), 4, 16),
        ] {
            let mut object = module(target);
            object.set_kind(ObjectKind::Relocatable);
            let linked = metadata_section(
                &mut object,
                ".text",
                SectionKind::Text,
                SectionFlags::code(),
                Vec::new(),
            );
            let unwind = metadata_section(
                &mut object,
                ".unwind",
                SectionKind::ReadOnlyData,
                SectionFlags::read_only(),
                vec![0; size],
            );
            object.section_mut(unwind).align = align;
            let mut attributes = empty_attributes(unwind);
            match object.target().arch {
                Architecture::Arm => attributes.link_order = Some(linked),
                Architecture::Ia64 => {
                    attributes.link_order = Some(linked);
                    attributes.info_link = Some(linked);
                }
                Architecture::PaRisc | Architecture::PaRisc64 => {
                    attributes.entry_size = 4;
                    attributes.info_link = Some(linked);
                }
                _ => {}
            }
            object.set_format_facts(FormatFacts::Elf(ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section: unwind,
                    section_type: 0x7000_0001,
                }],
                section_attributes: vec![attributes],
                ..ElfFacts::default()
            }));
            let bytes = write(&object).unwrap();
            assert!(crate::read(&bytes).is_ok());
        }

        let mut malformed = module(TargetSpec::arm());
        malformed.set_kind(ObjectKind::Relocatable);
        let unwind = metadata_section(
            &mut malformed,
            ".ARM.exidx",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0],
        );
        malformed.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: unwind,
                section_type: 0x7000_0001,
            }],
            ..ElfFacts::default()
        }));
        assert!(write(&malformed).is_err());

        let mut wrong_base = module(TargetSpec::x86_64());
        let section = metadata_section(
            &mut wrong_base,
            ".unwind",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            Vec::new(),
        );
        assert!(!valid_processor_unwind_section(
            &wrong_base,
            wrong_base.section(section),
            None,
        ));

        let mut unsupported_target = module(TargetSpec::x86());
        unsupported_target.set_kind(ObjectKind::Relocatable);
        let section = metadata_section(
            &mut unsupported_target,
            ".unwind",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            Vec::new(),
        );
        assert!(!valid_processor_unwind_section(
            &unsupported_target,
            unsupported_target.section(section),
            None,
        ));
    }

    #[test]
    fn section_attribute_facts_reject_missing_sections() {
        let mut object = module(TargetSpec::x86_64());
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_attributes: vec![empty_attributes(SectionId::from_raw(99))],
            ..ElfFacts::default()
        }));
        let facts = object.elf().unwrap();
        let index = ElfFactIndex::new(&object, Some(facts)).unwrap();
        assert!(validate_elf_section_attribute_facts(&object, facts, &index).is_err());
    }

    #[test]
    fn thousands_of_elf_facts_and_group_members_validate_with_dense_indexes() {
        const GROUPS: usize = 4_096;

        let mut object = module(TargetSpec::x86_64());
        object.set_kind(ObjectKind::Relocatable);
        let signature_name = object.intern("group_signature").unwrap();
        let signature = object
            .add_symbol(SymbolEntry {
                name: signature_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let mut section_types = Vec::with_capacity(GROUPS);
        let mut section_attributes = Vec::with_capacity(GROUPS);
        let mut section_groups = Vec::with_capacity(GROUPS);
        for index in 0..GROUPS {
            let member_name = object.intern(&format!(".member.{index:04x}")).unwrap();
            let member = object
                .add_section(Section {
                    name: member_name,
                    kind: SectionKind::Data,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::data(),
                    data: vec![0],
                    size: 1,
                })
                .unwrap();
            section_attributes.push(ElfSectionAttributesFact {
                section: member,
                merge: false,
                strings: false,
                entry_size: 0,
                link_order: None,
                info_link: None,
                link: None,
                info: 0,
                exclude: false,
                retain: false,
                large: false,
                processor_flags: 0,
            });

            let mut payload = Vec::with_capacity(8);
            append_group_word(&mut payload, 0, Endianness::Little);
            append_group_word(
                &mut payload,
                u32_index(member.index() + 1, "scale group member").unwrap(),
                Endianness::Little,
            );
            let group_name = object.intern(&format!(".group.{index:04x}")).unwrap();
            let group = object
                .add_section(Section {
                    name: group_name,
                    kind: SectionKind::Other,
                    address: 0,
                    align: 4,
                    flags: SectionFlags::none(),
                    data: payload,
                    size: 8,
                })
                .unwrap();
            section_types.push(ElfSectionTypeFact {
                section: group,
                section_type: ElfSectionType::Group.raw(),
            });
            section_groups.push(ElfSectionGroupFact {
                section: group,
                signature,
                members: vec![member],
                comdat: false,
            });
        }
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            header_flags: 0,
            section_types,
            section_attributes,
            section_groups,
        }));

        validate_elf_format_facts(&object).unwrap();
        let bytes = write(&object).unwrap();
        assert_ne!(bytes, []);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one matrix covers mutually related PT_LOAD membership and file-range invariants"
    )]
    fn segment_range_validators_reject_lossy_layouts() {
        let mut overlapping = module(TargetSpec::x86_64());
        for (name, address) in [(".text", 0x1000), (".data", 0x1002)] {
            let name = overlapping.intern(name).unwrap();
            overlapping
                .add_section(Section {
                    name,
                    kind: SectionKind::Data,
                    address,
                    align: 1,
                    flags: SectionFlags::data(),
                    data: vec![0; 4],
                    size: 4,
                })
                .unwrap();
        }
        let sections: Vec<_> = overlapping
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        assert!(validate_allocated_section_ranges(&sections).is_err());

        for (kind, section_flags, segment_flags, segment_size) in [
            (
                SectionKind::Other,
                SectionFlags {
                    read: false,
                    write: false,
                    execute: false,
                    tls: false,
                },
                SectionFlags::read_only(),
                1,
            ),
            (
                SectionKind::Text,
                SectionFlags::code(),
                SectionFlags::read_only(),
                1,
            ),
            (
                SectionKind::Text,
                SectionFlags::code(),
                SectionFlags::code(),
                0,
            ),
        ] {
            let mut object = module(TargetSpec::x86_64());
            let name = object.intern(".member").unwrap();
            let section = object
                .add_section(Section {
                    name,
                    kind,
                    address: 0,
                    align: 1,
                    flags: section_flags,
                    data: vec![0],
                    size: 1,
                })
                .unwrap();
            let name = object.intern("PT_LOAD").unwrap();
            object.add_segment(Segment {
                name,
                address: 0,
                vm_size: segment_size,
                flags: segment_flags,
                sections: vec![section],
            });
            let sections: Vec<_> = object
                .sections()
                .map(|(id, section)| RealSection { id, section })
                .collect();
            let facts = ElfFactIndex::new(&object, object.elf()).unwrap();
            assert!(validate_explicit_segment_membership(&object, &sections, &facts).is_err());
        }

        let mut bss_object = module(TargetSpec::x86_64());
        let name = bss_object.intern(".bss").unwrap();
        let bss = bss_object
            .add_section(Section {
                name,
                kind: SectionKind::Bss,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 1,
            })
            .unwrap();
        let name = bss_object.intern("PT_LOAD").unwrap();
        bss_object.add_segment(Segment {
            name,
            address: 0,
            vm_size: 1,
            flags: SectionFlags::data(),
            sections: vec![bss],
        });
        let bss_sections: Vec<_> = bss_object
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let layouts = [SecLayout {
            file_offset: 0,
            name_off: 0,
        }];
        let headers = [Phdr {
            typ: ElfSegmentType::Load.raw(),
            flags: ElfSegmentFlags::PF_R.raw() | ElfSegmentFlags::PF_W.raw(),
            offset: 0,
            vaddr: 0,
            filesz: 1,
            memsz: 1,
            align: PAGE_SIZE,
        }];
        assert!(
            validate_explicit_segment_file_ranges(&bss_object, &bss_sections, &layouts, &headers)
                .is_err()
        );

        let mut alias = module(TargetSpec::x86_64());
        let mut ids = Vec::new();
        for (name, address, flags) in [
            (".text", 0, SectionFlags::code()),
            (".data", 1, SectionFlags::data()),
        ] {
            let name = alias.intern(name).unwrap();
            ids.push(
                alias
                    .add_section(Section {
                        name,
                        kind: if flags.execute {
                            SectionKind::Text
                        } else {
                            SectionKind::Data
                        },
                        address,
                        align: 1,
                        flags,
                        data: vec![0],
                        size: 1,
                    })
                    .unwrap(),
            );
        }
        let name = alias.intern("PT_LOAD").unwrap();
        alias.add_segment(Segment {
            name,
            address: 0,
            vm_size: 1,
            flags: SectionFlags::code(),
            sections: vec![*ids.first().unwrap()],
        });
        let sections: Vec<_> = alias
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let layouts = [
            SecLayout {
                file_offset: 0,
                name_off: 0,
            },
            SecLayout {
                file_offset: 1,
                name_off: 0,
            },
        ];
        let headers = [Phdr {
            typ: ElfSegmentType::Load.raw(),
            flags: ElfSegmentFlags::PF_R.raw() | ElfSegmentFlags::PF_X.raw(),
            offset: 0,
            vaddr: 0,
            filesz: 2,
            memsz: 2,
            align: PAGE_SIZE,
        }];
        assert!(
            validate_explicit_segment_file_ranges(&alias, &sections, &layouts, &headers).is_err()
        );

        let loads = [
            Phdr {
                typ: ElfSegmentType::Load.raw(),
                flags: 0,
                offset: 0,
                vaddr: 0,
                filesz: 0,
                memsz: 4,
                align: PAGE_SIZE,
            },
            Phdr {
                typ: ElfSegmentType::Load.raw(),
                flags: 0,
                offset: 0,
                vaddr: 2,
                filesz: 0,
                memsz: 4,
                align: PAGE_SIZE,
            },
        ];
        assert!(validate_load_ranges(&loads).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one explicit-overlay matrix covers each segment topology and metadata rejection"
    )]
    fn explicit_overlay_and_note_helpers_cover_every_validation_edge() {
        let mut dynamic = module(TargetSpec::x86_64());
        dynamic.set_kind(ObjectKind::Shared);
        let dynamic_section = metadata_section(
            &mut dynamic,
            ".dynamic",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0; 4],
        );
        dynamic.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: dynamic_section,
                section_type: ElfSectionType::Dynamic.raw(),
            }],
            ..ElfFacts::default()
        }));
        let segment_name = dynamic.intern("PT_DYNAMIC").unwrap();
        let dynamic_sections = dynamic
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect::<Vec<_>>();
        let dynamic_lookup = SectionLookup::new(&dynamic_sections);
        let dynamic_facts = ElfFactIndex::new(&dynamic, dynamic.elf()).unwrap();
        let baseline = Segment {
            name: segment_name,
            address: 0,
            vm_size: 4,
            flags: SectionFlags::data(),
            sections: vec![dynamic_section],
        };
        assert!(
            validate_explicit_overlay_membership(
                &dynamic,
                &baseline,
                "PT_DYNAMIC",
                dynamic_lookup,
                &dynamic_facts
            )
            .is_ok()
        );

        let mut empty = baseline.clone();
        empty.sections.clear();
        assert!(
            validate_explicit_overlay_membership(
                &dynamic,
                &empty,
                "PT_DYNAMIC",
                dynamic_lookup,
                &dynamic_facts
            )
            .is_err()
        );

        let mut duplicate = baseline.clone();
        duplicate.sections.push(dynamic_section);
        assert!(
            validate_explicit_overlay_membership(
                &dynamic,
                &duplicate,
                "PT_DYNAMIC",
                dynamic_lookup,
                &dynamic_facts
            )
            .is_err()
        );

        let mut too_short = baseline.clone();
        too_short.vm_size = 3;
        assert!(
            validate_explicit_overlay_membership(
                &dynamic,
                &too_short,
                "PT_DYNAMIC",
                dynamic_lookup,
                &dynamic_facts
            )
            .is_err()
        );

        assert!(
            validate_explicit_overlay_membership(
                &dynamic,
                &baseline,
                "PT_NOTE",
                dynamic_lookup,
                &dynamic_facts
            )
            .is_err()
        );
        assert!(
            validate_explicit_overlay_membership(
                &dynamic,
                &baseline,
                "UNKNOWN",
                dynamic_lookup,
                &dynamic_facts
            )
            .is_err()
        );

        let mut unmodeled = baseline.clone();
        unmodeled.vm_size = 5;
        assert!(
            validate_explicit_overlay_membership(
                &dynamic,
                &unmodeled,
                "PT_DYNAMIC",
                dynamic_lookup,
                &dynamic_facts
            )
            .is_err()
        );

        let mut wrong_dynamic_flags = baseline;
        wrong_dynamic_flags.flags = SectionFlags::read_only();
        assert!(
            validate_explicit_overlay_membership(
                &dynamic,
                &wrong_dynamic_flags,
                "PT_DYNAMIC",
                dynamic_lookup,
                &dynamic_facts
            )
            .is_err()
        );

        let mut plain = module(TargetSpec::x86_64());
        let plain_section = metadata_section(
            &mut plain,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0; 4],
        );
        let bss = metadata_section(
            &mut plain,
            ".bss",
            SectionKind::Bss,
            SectionFlags::data(),
            Vec::new(),
        );
        plain.section_mut(bss).size = 1;
        let plain_name = plain.intern("PT_DYNAMIC").unwrap();
        let plain_sections = plain
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect::<Vec<_>>();
        let plain_lookup = SectionLookup::new(&plain_sections);
        let plain_facts = ElfFactIndex::new(&plain, plain.elf()).unwrap();
        let plain_segment = Segment {
            name: plain_name,
            address: 0,
            vm_size: 4,
            flags: SectionFlags::data(),
            sections: vec![plain_section],
        };
        assert!(
            validate_explicit_overlay_membership(
                &plain,
                &plain_segment,
                "PT_DYNAMIC",
                plain_lookup,
                &plain_facts
            )
            .is_err()
        );
        let bss_segment = Segment {
            sections: vec![bss],
            vm_size: 1,
            ..plain_segment
        };
        assert!(
            validate_explicit_overlay_membership(
                &plain,
                &bss_segment,
                "PT_DYNAMIC",
                plain_lookup,
                &plain_facts
            )
            .is_err()
        );

        let mut note = module(TargetSpec::x86_64());
        let note_section = metadata_section(
            &mut note,
            ".note.gnu.property",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![4, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, b'G', b'N', b'U', 0],
        );
        note.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: note_section,
                section_type: ElfSectionType::Note.raw(),
            }],
            ..ElfFacts::default()
        }));
        let note_name = note.intern("PT_NOTE").unwrap();
        let note_sections = note
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect::<Vec<_>>();
        let note_lookup = SectionLookup::new(&note_sections);
        let note_facts = ElfFactIndex::new(&note, note.elf()).unwrap();
        assert_eq!(
            note_program_header_counts(&note, &note_sections, &note_facts).unwrap(),
            (1, 1)
        );
        assert!(
            add_note_program_headers(&note, &note_sections, &[], &mut Vec::new(), &note_facts)
                .is_err()
        );
        let note_segment = Segment {
            name: note_name,
            address: 0,
            vm_size: 16,
            flags: SectionFlags::read_only(),
            sections: vec![note_section],
        };
        assert!(
            validate_explicit_overlay_membership(
                &note,
                &note_segment,
                "PT_GNU_PROPERTY",
                note_lookup,
                &note_facts
            )
            .is_ok()
        );
        let mut wrong_note_flags = note_segment.clone();
        wrong_note_flags.flags = SectionFlags::data();
        assert!(
            validate_explicit_overlay_membership(
                &note,
                &wrong_note_flags,
                "PT_NOTE",
                note_lookup,
                &note_facts
            )
            .is_err()
        );

        let mut nonproperty = module(TargetSpec::x86_64());
        let nonproperty_section = metadata_section(
            &mut nonproperty,
            ".note.other",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![4, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, b'G', b'N', b'U', 0],
        );
        nonproperty.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: nonproperty_section,
                section_type: ElfSectionType::Note.raw(),
            }],
            ..ElfFacts::default()
        }));
        let name = nonproperty.intern("PT_NOTE").unwrap();
        let nonproperty_sections = nonproperty
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect::<Vec<_>>();
        let nonproperty_lookup = SectionLookup::new(&nonproperty_sections);
        let nonproperty_facts = ElfFactIndex::new(&nonproperty, nonproperty.elf()).unwrap();
        assert_eq!(
            note_program_header_counts(&nonproperty, &nonproperty_sections, &nonproperty_facts)
                .unwrap(),
            (1, 0)
        );
        let nonproperty_segment = Segment {
            name,
            address: 0,
            vm_size: 16,
            flags: SectionFlags::read_only(),
            sections: vec![nonproperty_section],
        };
        assert!(
            validate_explicit_overlay_membership(
                &nonproperty,
                &nonproperty_segment,
                "PT_GNU_PROPERTY",
                nonproperty_lookup,
                &nonproperty_facts
            )
            .is_err()
        );

        let mut ordinary_note = note_segment;
        ordinary_note.sections = vec![plain_section];
        ordinary_note.vm_size = 4;
        assert!(
            validate_explicit_overlay_membership(
                &plain,
                &ordinary_note,
                "PT_GNU_PROPERTY",
                plain_lookup,
                &plain_facts
            )
            .is_err()
        );

        let mut relro = module(TargetSpec::x86_64());
        let first = metadata_section(
            &mut relro,
            ".first",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0],
        );
        let second = metadata_section(
            &mut relro,
            ".second",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0],
        );
        relro.section_mut(second).address = 2;
        let relro_name = relro.intern("PT_GNU_RELRO").unwrap();
        let relro_sections = relro
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect::<Vec<_>>();
        let relro_lookup = SectionLookup::new(&relro_sections);
        let relro_facts = ElfFactIndex::new(&relro, relro.elf()).unwrap();
        let gap = Segment {
            name: relro_name,
            address: 0,
            vm_size: 3,
            flags: SectionFlags::read_only(),
            sections: vec![first, second],
        };
        assert!(
            validate_explicit_overlay_membership(
                &relro,
                &gap,
                "PT_GNU_RELRO",
                relro_lookup,
                &relro_facts
            )
            .is_err()
        );
        let mut wrong_relro_flags = gap;
        wrong_relro_flags.sections = vec![first];
        wrong_relro_flags.vm_size = 1;
        wrong_relro_flags.flags = SectionFlags::data();
        assert!(
            validate_explicit_overlay_membership(
                &relro,
                &wrong_relro_flags,
                "PT_GNU_RELRO",
                relro_lookup,
                &relro_facts
            )
            .is_err()
        );

        let mut propagated = module(TargetSpec::x86_64());
        let section = metadata_section(
            &mut propagated,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0],
        );
        let name = propagated.intern("UNKNOWN").unwrap();
        propagated.add_segment(Segment {
            name,
            address: 0,
            vm_size: 1,
            flags: SectionFlags::data(),
            sections: vec![section],
        });
        let sections = propagated
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect::<Vec<_>>();
        let facts = ElfFactIndex::new(&propagated, propagated.elf()).unwrap();
        assert!(validate_explicit_segment_membership(&propagated, &sections, &facts).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one builder-edge fixture covers segment, relocation, and section-header propagation"
    )]
    fn low_level_builder_errors_and_section_flags_are_covered() {
        let mut segments = module(TargetSpec::x86_64());
        let unknown_name = segments.intern("UNKNOWN").unwrap();
        let note_name = segments.intern("PT_NOTE").unwrap();
        let unknown = Segment {
            name: unknown_name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::none(),
            sections: Vec::new(),
        };
        assert!(
            explicit_segment_to_phdr(&segments, &unknown, SectionLookup::new(&[]), &[], 0).is_err()
        );
        let empty_note = Segment {
            name: note_name,
            ..unknown
        };
        assert!(
            explicit_segment_to_phdr(&segments, &empty_note, SectionLookup::new(&[]), &[], 0)
                .is_err()
        );

        let mut riscv = module(TargetSpec::riscv64());
        riscv.set_kind(ObjectKind::Relocatable);
        let section = metadata_section(
            &mut riscv,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0x80],
        );
        let symbol_name = riscv.intern("target").unwrap();
        let symbol = riscv
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: Some(section),
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        riscv
            .add_relocation(Relocation {
                section,
                offset: 0,
                symbol,
                kind: RelocKind::Other(60),
                addend: 0,
            })
            .unwrap();
        let sections = riscv
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect::<Vec<_>>();
        let tables = Tables {
            have_symbols: true,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        assert!(
            build_relocations(
                &riscv,
                Endianness::Little,
                PtrWidth::W64,
                &tables,
                SectionLookup::new(&sections),
                0
            )
            .is_err()
        );

        let mut addrsig = module(TargetSpec::x86_64());
        addrsig.set_kind(ObjectKind::Relocatable);
        let section = metadata_section(
            &mut addrsig,
            ".llvm_addrsig",
            SectionKind::Other,
            SectionFlags::none(),
            Vec::new(),
        );
        addrsig.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section,
                section_type: ElfSectionType::LlvmAddrsig.raw(),
            }],
            ..ElfFacts::default()
        }));
        let sections = addrsig
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect::<Vec<_>>();
        let layouts = [SecLayout {
            file_offset: 0,
            name_off: 0,
        }];
        let names = NameOffsets {
            shstrtab: 0,
            symtab: 0,
            strtab: 0,
            relocations: Vec::new(),
        };
        let tables = Tables {
            have_symbols: false,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        let relocs = RelocTables {
            tables: Vec::new(),
            end: 0,
        };
        let facts = ElfFactIndex::new(&addrsig, addrsig.elf()).unwrap();
        assert!(
            build_shdrs(ShdrInputs {
                module: &addrsig,
                sections: &sections,
                layouts: &layouts,
                names: &names,
                shstrtab_off: 0,
                shstrtab_bytes: &[],
                tables: &tables,
                relocs: &relocs,
                fact_index: &facts,
                width: PtrWidth::W64,
            })
            .is_err()
        );

        let (mut grouped, group, member, signature) = group_fixture();
        grouped.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: group,
                section_type: ElfSectionType::Group.raw(),
            }],
            section_groups: vec![ElfSectionGroupFact {
                section: group,
                signature,
                members: vec![member],
                comdat: false,
            }],
            ..ElfFacts::default()
        }));
        let facts = ElfFactIndex::new(&grouped, grouped.elf()).unwrap();
        let entry = RealSection {
            id: group,
            section: grouped.section(group),
        };
        assert!(
            real_section_shdr(
                &grouped,
                &entry,
                &SecLayout {
                    file_offset: 0,
                    name_off: 0,
                },
                0,
                None,
                &facts,
            )
            .is_err()
        );

        let mut large = module(TargetSpec::x86_64());
        let section = metadata_section(
            &mut large,
            ".ldata",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0],
        );
        let mut attributes = empty_attributes(section);
        attributes.large = true;
        large.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_attributes: vec![attributes],
            ..ElfFacts::default()
        }));
        let facts = ElfFactIndex::new(&large, large.elf()).unwrap();
        assert_ne!(
            elf_section_flags(&large, &facts, section, large.section(section))
                & NativeSectionFlags::SHF_X86_64_LARGE.raw(),
            0
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one matrix covers PT_TLS declared size, NOBITS, and file-pollution invariants"
    )]
    fn tls_projection_rejects_unmapped_file_bytes() {
        let mut extra = module(TargetSpec::x86_64());
        extra.set_tls_template(TlsTemplate {
            address: 0,
            file_size: 2,
            memory_size: 2,
            align: 1,
        });
        let name = extra.intern(".tdata").unwrap();
        extra
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data().with_tls(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let sections: Vec<_> = extra
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let layouts = [SecLayout {
            file_offset: 0,
            name_off: 0,
        }];
        assert!(tls_to_phdr(&extra, &sections, &layouts).is_err());

        let mut bss_overlap = module(TargetSpec::x86_64());
        bss_overlap.set_tls_template(TlsTemplate {
            address: 0,
            file_size: 8,
            memory_size: 8,
            align: 1,
        });
        let data_name = bss_overlap.intern(".tdata").unwrap();
        bss_overlap
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data().with_tls(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let bss_name = bss_overlap.intern(".tbss").unwrap();
        bss_overlap
            .add_section(Section {
                name: bss_name,
                kind: SectionKind::Bss,
                address: 4,
                align: 1,
                flags: SectionFlags::data().with_tls(),
                data: Vec::new(),
                size: 4,
            })
            .unwrap();
        let sections: Vec<_> = bss_overlap
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let layouts = [
            SecLayout {
                file_offset: 0,
                name_off: 0,
            },
            SecLayout {
                file_offset: 4,
                name_off: 0,
            },
        ];
        assert!(tls_to_phdr(&bss_overlap, &sections, &layouts).is_err());

        let mut pollution = module(TargetSpec::x86_64());
        pollution.set_tls_template(TlsTemplate {
            address: 0,
            file_size: 8,
            memory_size: 8,
            align: 1,
        });
        for (name, address, tls, data) in [
            (".tdata", 0, true, vec![0; 8]),
            (".data", 0x1000, false, vec![1]),
        ] {
            let name = pollution.intern(name).unwrap();
            let flags = if tls {
                SectionFlags::data().with_tls()
            } else {
                SectionFlags::data()
            };
            pollution
                .add_section(Section {
                    name,
                    kind: SectionKind::Data,
                    address,
                    align: 1,
                    flags,
                    size: u64::try_from(data.len()).unwrap(),
                    data,
                })
                .unwrap();
        }
        let sections: Vec<_> = pollution
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let layouts = [
            SecLayout {
                file_offset: 0,
                name_off: 0,
            },
            SecLayout {
                file_offset: 4,
                name_off: 0,
            },
        ];
        assert!(tls_to_phdr(&pollution, &sections, &layouts).is_err());

        let mut clean = module(TargetSpec::x86_64());
        clean.set_tls_template(TlsTemplate {
            address: 0,
            file_size: 8,
            memory_size: 8,
            align: 1,
        });
        for (name, kind, address, flags, data, size) in [
            (
                ".tdata",
                SectionKind::Data,
                0,
                SectionFlags::data().with_tls(),
                vec![0; 8],
                8,
            ),
            (
                ".bss",
                SectionKind::Bss,
                0x1000,
                SectionFlags::data(),
                Vec::new(),
                1,
            ),
            (
                ".data",
                SectionKind::Data,
                0x2000,
                SectionFlags::data(),
                vec![1],
                1,
            ),
        ] {
            let name = clean.intern(name).unwrap();
            clean
                .add_section(Section {
                    name,
                    kind,
                    address,
                    align: 1,
                    flags,
                    data,
                    size,
                })
                .unwrap();
        }
        let sections: Vec<_> = clean
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let layouts = [
            SecLayout {
                file_offset: 0,
                name_off: 0,
            },
            SecLayout {
                file_offset: 12,
                name_off: 0,
            },
            SecLayout {
                file_offset: 16,
                name_off: 0,
            },
        ];
        assert!(tls_to_phdr(&clean, &sections, &layouts).unwrap().is_some());
    }

    #[derive(Debug)]
    struct RecordingSink {
        bytes: Vec<u8>,
        remaining_ok: Option<u8>,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                remaining_ok: None,
            }
        }

        fn failing_after(remaining_ok: u8) -> Self {
            Self {
                bytes: Vec::new(),
                remaining_ok: Some(remaining_ok),
            }
        }
    }

    impl ElfSink for RecordingSink {
        type Error = ();

        fn write_all(&mut self, bytes: &[u8]) -> core::result::Result<(), Self::Error> {
            if let Some(remaining_ok) = self.remaining_ok.as_mut() {
                if *remaining_ok == 0 {
                    return Err(());
                }
                *remaining_ok -= 1;
            }
            self.bytes.extend_from_slice(bytes);
            Ok(())
        }
    }

    fn assert_emit_sink_error(e: &Emit<'_>, remaining_ok: u8) {
        assert!(
            emit_to(e, &mut RecordingSink::failing_after(remaining_ok)).is_err(),
            "sink should fail after {remaining_ok} successful write(s)"
        );
    }

    fn assert_emit_object_error(e: &Emit<'_>) {
        assert!(
            emit_to(e, &mut RecordingSink::new()).is_err(),
            "streaming emit should reject malformed layout"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single table-style helper test keeps ELF machine coverage visible"
    )]
    fn small_helpers_and_errors_are_covered() {
        assert!(
            validate_relocation_symbol(&module(TargetSpec::x86_64()), SymbolId::from_raw(99))
                .is_err()
        );
        assert_eq!(align_up(7, 1).unwrap(), 7);
        assert_eq!(align_up_congruent(7, 1, 3).unwrap(), 7);
        assert_eq!(align_up(8, 4).unwrap(), 8);
        assert!(align_up((1_u64 << 63) + 1, 1_u64 << 63).is_err());
        assert!(usize_value_with_max(2, "usize", 1).is_err());
        assert!(u32_index(usize::MAX, "index").is_err());
        assert!(u32_value(u64::from(u32::MAX) + 1, "u32").is_err());
        assert!(u16_len(usize::from(u16::MAX) + 1, "u16").is_err());
        assert_eq!(u16_len(usize::from(u16::MAX), "u16").unwrap(), u16::MAX);
        assert_eq!(machine(Architecture::Other(0x1234)).unwrap(), 0x1234);
        assert_eq!(machine(Architecture::Arm).unwrap(), ElfMachine::Arm.raw());
        assert_eq!(
            machine(Architecture::Alpha).unwrap(),
            ElfMachine::Alpha.raw()
        );
        assert_eq!(machine(Architecture::Ia64).unwrap(), ElfMachine::Ia64.raw());
        assert!(machine(Architecture::I8085).is_err());
        assert_eq!(
            machine(Architecture::Riscv64).unwrap(),
            ElfMachine::Riscv.raw()
        );
        assert_eq!(
            machine(Architecture::PowerPc64).unwrap(),
            ElfMachine::PowerPc64.raw()
        );
        assert_eq!(
            machine(Architecture::PaRisc64).unwrap(),
            ElfMachine::Parisc.raw()
        );
        assert_eq!(machine(Architecture::Mips).unwrap(), ElfMachine::Mips.raw());
        assert_eq!(
            machine(Architecture::Mips64).unwrap(),
            ElfMachine::Mips.raw()
        );
        assert_eq!(
            machine(Architecture::S390x).unwrap(),
            ElfMachine::S390.raw()
        );
        assert_eq!(
            machine(Architecture::LoongArch64).unwrap(),
            ElfMachine::LoongArch.raw()
        );
        assert_eq!(
            machine(Architecture::Sparc).unwrap(),
            ElfMachine::Sparc.raw()
        );
        assert_eq!(
            machine(Architecture::Sparc64).unwrap(),
            ElfMachine::SparcV9.raw()
        );
        assert_eq!(machine(Architecture::Avr).unwrap(), ElfMachine::Avr.raw());
        assert_eq!(machine(Architecture::Bpf).unwrap(), ElfMachine::Bpf.raw());
        assert_eq!(machine(Architecture::Csky).unwrap(), ElfMachine::Csky.raw());
        assert_eq!(
            machine(Architecture::Arc).unwrap(),
            ElfMachine::ArcCompact2.raw()
        );
        assert_eq!(
            machine(Architecture::Bfin).unwrap(),
            ElfMachine::Blackfin.raw()
        );
        assert_eq!(machine(Architecture::Cr16).unwrap(), ElfMachine::Cr16.raw());
        assert_eq!(machine(Architecture::Cris).unwrap(), ElfMachine::Cris.raw());
        assert_eq!(machine(Architecture::Crx).unwrap(), ElfMachine::Crx.raw());
        assert_eq!(machine(Architecture::D10v).unwrap(), ElfMachine::D10V.raw());
        assert_eq!(machine(Architecture::D30v).unwrap(), ElfMachine::D30V.raw());
        assert_eq!(machine(Architecture::Dlx).unwrap(), ElfMachine::Dlx.raw());
        assert_eq!(
            machine(Architecture::Epiphany).unwrap(),
            ElfMachine::Epiphany.raw()
        );
        assert_eq!(machine(Architecture::Fr30).unwrap(), ElfMachine::Fr30.raw());
        assert_eq!(machine(Architecture::Frv).unwrap(), ElfMachine::Frv.raw());
        assert_eq!(
            machine(Architecture::H8300).unwrap(),
            ElfMachine::H8300.raw()
        );
        assert_eq!(machine(Architecture::Ip2k).unwrap(), ElfMachine::Ip2K.raw());
        assert_eq!(
            machine(Architecture::Iq2000).unwrap(),
            ElfMachine::Iq2000.raw()
        );
        assert_eq!(machine(Architecture::Kvx).unwrap(), ElfMachine::Kvx.raw());
        assert_eq!(machine(Architecture::M32c).unwrap(), ElfMachine::M32C.raw());
        assert_eq!(machine(Architecture::M32r).unwrap(), ElfMachine::M32R.raw());
        assert_eq!(
            machine(Architecture::M68hc11).unwrap(),
            ElfMachine::X68Hc11.raw()
        );
        assert_eq!(
            machine(Architecture::Mcore).unwrap(),
            ElfMachine::Mcore.raw()
        );
        assert_eq!(machine(Architecture::Mep).unwrap(), ElfMachine::Mep.raw());
        assert_eq!(
            machine(Architecture::Metag).unwrap(),
            ElfMachine::Metag.raw()
        );
        assert_eq!(
            machine(Architecture::Microblaze).unwrap(),
            ElfMachine::Microblaze.raw()
        );
        assert_eq!(
            machine(Architecture::Mn10200).unwrap(),
            ElfMachine::Mn10200.raw()
        );
        assert_eq!(
            machine(Architecture::Mn10300).unwrap(),
            ElfMachine::Mn10300.raw()
        );
        assert_eq!(machine(Architecture::Mt).unwrap(), ElfMachine::Mt.raw());
        assert_eq!(
            machine(Architecture::Xtensa).unwrap(),
            ElfMachine::Xtensa.raw()
        );
        assert_eq!(
            machine(Architecture::Hexagon).unwrap(),
            ElfMachine::Hexagon.raw()
        );
        assert_eq!(
            machine(Architecture::Msp430).unwrap(),
            ElfMachine::Msp430.raw()
        );
        assert_eq!(machine(Architecture::M68k).unwrap(), ElfMachine::X68K.raw());
        assert_eq!(machine(Architecture::Z80).unwrap(), ElfMachine::Z80.raw());
        assert!(machine(Architecture::Pdp11).is_err());
        assert_eq!(machine(Architecture::Ft32).unwrap(), ElfMachine::Ft32.raw());
        assert_eq!(
            machine(Architecture::Lm32).unwrap(),
            ElfMachine::Latticemico32.raw()
        );
        assert_eq!(machine(Architecture::Mmix).unwrap(), ElfMachine::Mmix.raw());
        assert_eq!(
            machine(Architecture::Moxie).unwrap(),
            ElfMachine::Moxie.raw()
        );
        assert_eq!(machine(Architecture::Pj).unwrap(), ElfMachine::Pj.raw());
        assert_eq!(
            machine(Architecture::Mcs51).unwrap(),
            ElfMachine::X8051.raw()
        );
        assert_eq!(
            machine(Architecture::Mcs48).unwrap(),
            ElfMachine::Mcs48.raw()
        );
        assert_eq!(machine(Architecture::SuperH).unwrap(), ElfMachine::Sh.raw());
        assert_eq!(
            machine(Architecture::Nds32).unwrap(),
            ElfMachine::Nds32.raw()
        );
        assert_eq!(
            machine(Architecture::Nios2).unwrap(),
            ElfMachine::AlteraNios2.raw()
        );
        assert_eq!(
            machine(Architecture::Ns32k).unwrap(),
            ElfMachine::Ns32K.raw()
        );
        assert_eq!(
            machine(Architecture::Or1k).unwrap(),
            ElfMachine::Openrisc.raw()
        );
        assert_eq!(machine(Architecture::Pru).unwrap(), ElfMachine::TiPru.raw());
        assert_eq!(machine(Architecture::Rl78).unwrap(), ElfMachine::Rl78.raw());
        assert_eq!(machine(Architecture::Rx).unwrap(), ElfMachine::Rx.raw());
        assert_eq!(machine(Architecture::S12z).unwrap(), ElfMachine::S12z.raw());
        assert_eq!(
            machine(Architecture::Score).unwrap(),
            ElfMachine::Score7.raw()
        );
        assert_eq!(machine(Architecture::Spu).unwrap(), ElfMachine::Spu.raw());
        assert_eq!(
            machine(Architecture::Tic6x).unwrap(),
            ElfMachine::TiC6000.raw()
        );
        assert_eq!(
            machine(Architecture::TileGx).unwrap(),
            ElfMachine::Tilegx.raw()
        );
        assert_eq!(
            machine(Architecture::TilePro).unwrap(),
            ElfMachine::Tilepro.raw()
        );
        assert_eq!(machine(Architecture::V850).unwrap(), ElfMachine::V850.raw());
        assert_eq!(machine(Architecture::Vax).unwrap(), ElfMachine::Vax.raw());
        assert_eq!(
            machine(Architecture::Visium).unwrap(),
            ElfMachine::Visium.raw()
        );
        assert_eq!(
            machine(Architecture::Xgate).unwrap(),
            ElfMachine::Xgate.raw()
        );
        assert_eq!(
            machine(Architecture::Xstormy16).unwrap(),
            ElfMachine::Xstormy16.raw()
        );
        assert!(machine(Architecture::Tic30).is_err());
        assert!(machine(Architecture::Tic4x).is_err());
        assert!(machine(Architecture::Tic54x).is_err());
        assert!(machine(Architecture::Z8k).is_err());
        assert!(machine(Architecture::Other(u32::MAX)).is_err());
        assert!(machine(Architecture::Wasm32).is_err());
        assert_eq!(
            ph_flags(SectionFlags {
                read: false,
                write: false,
                execute: false,
                tls: false,
            }),
            0
        );
        let mut table = StringTable::new();
        assert_eq!(table.add("").unwrap(), 0);
        let mut sink = Vec::new();
        let mut writer = SinkWriter::new(&mut sink);
        writer.write_bytes(&[1, 2, 3]).unwrap();
        assert!(writer.pad_to(2).is_err());
        writer.position = u64::MAX;
        assert!(writer.write_bytes(&[0]).is_err());

        let overflowing_header = Phdr {
            typ: ElfSegmentType::Load.raw(),
            flags: 0,
            offset: u64::MAX,
            vaddr: 0,
            filesz: 1,
            memsz: 1,
            align: 1,
        };
        assert!(program_file_end(&[overflowing_header]).is_err());

        let mut record_sink = Vec::new();
        let mut record_writer = SinkWriter::new(&mut record_sink);
        assert!(
            write_record(&mut record_writer, Endianness::Little, |writer| {
                writer.fixup_u32(1, 0);
                Ok(())
            })
            .is_err()
        );
    }

    #[test]
    fn section_type_rejects_unresolved_section_name() {
        let mut module = module(TargetSpec::x86_64());
        let bad_name_section = Section {
            name: Symbol::default(),
            kind: SectionKind::Text,
            address: 0,
            align: 1,
            flags: SectionFlags::code(),
            data: Vec::new(),
            size: 0,
        };
        let section = module.add_section(bad_name_section).unwrap();
        let facts = ElfFactIndex::new(&module, module.elf()).unwrap();
        assert!(elf_section_type(&module, &facts, section, module.section(section)).is_err());
    }

    #[test]
    fn vec_sink_appends_bytes() {
        let mut bytes = Vec::new();
        ElfSink::write_all(&mut bytes, &[1, 2, 3]).unwrap();
        assert_eq!(bytes, vec![1, 2, 3]);
    }

    #[test]
    fn narrow_targets_use_elf32_writer_layouts() {
        let width = PtrWidth::W16;
        let mut writer = ByteWriter::new(Endianness::Little);
        write_ehdr(
            &mut writer,
            &Ehdr {
                endian: Endianness::Little,
                width,
                os_abi: ElfOsAbi::SystemV.raw(),
                file_type: ElfType::Relocatable,
                machine: ElfMachine::X86.raw(),
                flags: 0,
                entry: 0,
                phnum: 0,
                shoff: 0,
                shnum: 0,
                shstrndx: 0,
            },
        )
        .unwrap();
        assert_eq!(writer.as_bytes().get(4), Some(&ElfClass::Class32.raw()));
        assert_eq!(
            writer.as_bytes().len(),
            usize::try_from(elf32::EHDR_SIZE).unwrap()
        );
        assert_eq!(class(width), ElfClass::Class32.raw());
        assert_eq!(class(PtrWidth::W8), ElfClass::Class32.raw());
        assert_eq!(ehdr_size(PtrWidth::W8), elf32::EHDR_SIZE);
        assert_eq!(ehdr_size(width), elf32::EHDR_SIZE);
        assert_eq!(phdr_size(width), elf32::PHDR_SIZE);
        assert_eq!(shdr_size(width), elf32::SHDR_SIZE);
        assert_eq!(sym_size(width), elf32::SYM_SIZE);
        assert_eq!(rel_size(width), elf32::REL_SIZE);
        assert_eq!(rel_size(PtrWidth::W64), elf64::REL_SIZE);
        assert_eq!(rela_size(width), elf32::RELA_SIZE);
    }

    #[test]
    #[expect(
        clippy::indexing_slicing,
        reason = "the test writes fixed fields in known-size synthetic symbol entries"
    )]
    fn dynsym_section_index_validation_covers_elf32_be_and_elf64_le() {
        for (target, entry_size, offset, encoded) in [
            (TargetSpec::mips(), 16_usize, 14_usize, [0_u8, 1]),
            (TargetSpec::x86_64(), 24, 6, [1, 0]),
        ] {
            let mut module = module(target);
            let name = module.intern(".text").unwrap();
            module
                .add_section(Section {
                    name,
                    kind: SectionKind::Text,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::code(),
                    data: vec![0],
                    size: 1,
                })
                .unwrap();
            let mut dynsym = Section {
                name,
                kind: SectionKind::ReadOnlyData,
                address: 0,
                align: target.ptr_width.bytes().into(),
                flags: SectionFlags::read_only(),
                data: vec![0; entry_size],
                size: u64::try_from(entry_size).unwrap(),
            };
            dynsym.data[offset..offset + 2].copy_from_slice(&encoded);
            validate_dynsym_section_indices(&module, &dynsym, entry_size).unwrap();

            let missing = match target.endian {
                Endianness::Little => 2_u16.to_le_bytes(),
                Endianness::Big => 2_u16.to_be_bytes(),
            };
            dynsym.data[offset..offset + 2].copy_from_slice(&missing);
            assert!(validate_dynsym_section_indices(&module, &dynsym, entry_size).is_err());

            let extended = match target.endian {
                Endianness::Little => u16::MAX.to_le_bytes(),
                Endianness::Big => u16::MAX.to_be_bytes(),
            };
            dynsym.data[offset..offset + 2].copy_from_slice(&extended);
            assert!(validate_dynsym_section_indices(&module, &dynsym, entry_size).is_err());
        }
    }

    #[test]
    fn direct_header_writers_cover_32_bit_overflows() {
        let too_large = u64::from(u32::MAX) + 1;

        macro_rules! assert_shdr_error {
            ($field:ident) => {{
                let mut shdr = Shdr::zeroed();
                shdr.$field = too_large;
                let mut writer = ByteWriter::new(Endianness::Little);
                assert!(shdr.write(&mut writer, PtrWidth::W32).is_err());
            }};
        }
        assert_shdr_error!(flags);
        assert_shdr_error!(addr);
        assert_shdr_error!(offset);
        assert_shdr_error!(size);
        assert_shdr_error!(addralign);
        assert_shdr_error!(entsize);

        macro_rules! assert_phdr_error {
            ($field:ident) => {{
                let mut phdr = Phdr {
                    typ: ElfSegmentType::Load.raw(),
                    flags: ElfSegmentFlags::PF_R.raw(),
                    offset: 0,
                    vaddr: 0,
                    filesz: 0,
                    memsz: 0,
                    align: PAGE_SIZE,
                };
                phdr.$field = too_large;
                let mut writer = ByteWriter::new(Endianness::Little);
                assert!(phdr.write(&mut writer, PtrWidth::W32).is_err());
            }};
        }
        assert_phdr_error!(offset);
        assert_phdr_error!(vaddr);
        assert_phdr_error!(filesz);
        assert_phdr_error!(memsz);
        assert_phdr_error!(align);

        let mut writer = ByteWriter::new(Endianness::Little);
        let ehdr = Ehdr {
            endian: Endianness::Little,
            width: PtrWidth::W32,
            os_abi: ElfOsAbi::SystemV.raw(),
            file_type: ElfType::Executable,
            machine: ElfMachine::X86.raw(),
            flags: 0,
            entry: too_large,
            phnum: 0,
            shoff: 0,
            shnum: 0,
            shstrndx: 0,
        };
        assert!(write_ehdr(&mut writer, &ehdr).is_err());

        let mut writer = ByteWriter::new(Endianness::Little);
        let ehdr = Ehdr {
            entry: 0,
            shoff: too_large,
            ..ehdr
        };
        assert!(write_ehdr(&mut writer, &ehdr).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single fixture keeps direct symbol and relocation error-edge coverage local"
    )]
    fn direct_symbol_and_relocation_errors_are_covered() {
        let too_large = u64::from(u32::MAX) + 1;
        let mut object = module(TargetSpec::x86());
        let text_name = object.intern(".text").unwrap();
        let text = object
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0x1000,
                align: PAGE_SIZE,
                flags: SectionFlags::code(),
                data: vec![0xc3],
                size: 1,
            })
            .unwrap();
        let name = object.intern("sym").unwrap();
        let symbol = SymbolEntry {
            name,
            value: 0,
            size: 0,
            section: Some(text),
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::none(),
        };

        let mut writer = ByteWriter::new(Endianness::Little);
        let invalid_name = SymbolEntry {
            name: Symbol::default(),
            ..symbol
        };
        let empty_module = module(TargetSpec::x86());
        assert!(
            write_symbol(
                &mut writer,
                &empty_module,
                &mut StringTable::new(),
                &invalid_name,
                PtrWidth::W32
            )
            .is_err()
        );

        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(
            write_symbol(
                &mut writer,
                &object,
                &mut StringTable::new(),
                &SymbolEntry {
                    flags: SymbolFlags::undefined(),
                    ..symbol
                },
                PtrWidth::W32
            )
            .is_err()
        );

        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(
            write_symbol(
                &mut writer,
                &object,
                &mut StringTable::new(),
                &SymbolEntry {
                    value: too_large,
                    ..symbol
                },
                PtrWidth::W32
            )
            .is_err()
        );

        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(
            write_symbol(
                &mut writer,
                &object,
                &mut StringTable::new(),
                &SymbolEntry {
                    size: too_large,
                    ..symbol
                },
                PtrWidth::W32
            )
            .is_err()
        );

        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(
            write_symbol(
                &mut writer,
                &object,
                &mut StringTable::new(),
                &SymbolEntry {
                    section: Some(SectionId::from_raw(ElfSectionIndex::Loreserve.raw() - 1,)),
                    ..symbol
                },
                PtrWidth::W32
            )
            .is_err()
        );

        let mut writer = ByteWriter::new(Endianness::Little);
        let mut overflowing_strtab = StringTable::new();
        overflowing_strtab.next_offset = u32::MAX;
        assert!(
            write_symbol(
                &mut writer,
                &object,
                &mut overflowing_strtab,
                &symbol,
                PtrWidth::W32
            )
            .is_err()
        );

        let mut writer = ByteWriter::new(Endianness::Little);
        write_symbol(
            &mut writer,
            &object,
            &mut StringTable::new(),
            &SymbolEntry {
                section: None,
                kind: SymbolKind::None,
                ..symbol.clone()
            },
            PtrWidth::W32,
        )
        .unwrap();

        let sym = object
            .add_symbol(SymbolEntry {
                flags: SymbolFlags::none(),
                ..symbol
            })
            .unwrap();
        let reloc = Relocation {
            section: text,
            offset: 0,
            symbol: sym,
            kind: RelocKind::Absolute32,
            addend: 0,
        };
        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(
            write_rela(
                &mut writer,
                &object,
                &Relocation {
                    offset: too_large,
                    ..reloc
                },
                PtrWidth::W32
            )
            .is_err()
        );

        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(
            write_rela(
                &mut writer,
                &object,
                &Relocation {
                    symbol: SymbolId::from_raw(u32::MAX),
                    ..reloc
                },
                PtrWidth::W32
            )
            .is_err()
        );

        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(
            write_rela(
                &mut writer,
                &object,
                &Relocation {
                    kind: RelocKind::Other(0x123),
                    ..reloc
                },
                PtrWidth::W32
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one writer-level matrix exercises each propagated builder error"
    )]
    fn public_writer_reaches_symbol_and_relocation_builder_errors() {
        let too_large = u64::from(u32::MAX) + 1;

        let mut symbol_overflow = module(TargetSpec::x86());
        let text = add_text_section(&mut symbol_overflow);
        let name = symbol_overflow.intern("sym").unwrap();
        symbol_overflow
            .add_symbol(SymbolEntry {
                name,
                value: too_large,
                size: 0,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(write(&symbol_overflow).is_err());

        let mut reloc_overflow = module(TargetSpec::x86());
        let text = add_text_section(&mut reloc_overflow);
        let name = reloc_overflow.intern("sym").unwrap();
        let symbol = reloc_overflow
            .add_symbol(SymbolEntry {
                name,
                value: 0x1000,
                size: 1,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(
            reloc_overflow
                .add_relocation(Relocation {
                    section: text,
                    offset: too_large,
                    symbol,
                    kind: RelocKind::Absolute32,
                    addend: 0,
                })
                .is_err()
        );

        let mut bad_relocation_section = module(TargetSpec::x86_64());
        let text = add_text_section(&mut bad_relocation_section);
        let name = bad_relocation_section.intern("sym").unwrap();
        let symbol = bad_relocation_section
            .add_symbol(SymbolEntry {
                name,
                value: 0x1000,
                size: 1,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(
            bad_relocation_section
                .add_relocation(Relocation {
                    section: SectionId::from_raw(99),
                    offset: 0,
                    symbol,
                    kind: RelocKind::Absolute64,
                    addend: 0,
                })
                .is_err()
        );

        let mut addend_overflow = module(TargetSpec::x86());
        addend_overflow.set_kind(ObjectKind::Relocatable);
        let name = addend_overflow.intern(".data").unwrap();
        let data = addend_overflow
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let name = addend_overflow.intern("ext").unwrap();
        let symbol = addend_overflow
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        addend_overflow
            .add_relocation(Relocation {
                section: data,
                offset: 0,
                symbol,
                kind: RelocKind::Absolute32,
                addend: i64::from(i32::MAX) + 1,
            })
            .unwrap();
        assert!(write(&addend_overflow).is_err());
    }

    #[test]
    fn table_builder_offset_errors_are_covered() {
        let mut object = module(TargetSpec::x86_64());
        let text = add_text_section(&mut object);
        object.section_mut(text).data.resize(8, 0);
        object.section_mut(text).size = 8;
        let name = object.intern("sym").unwrap();
        object
            .add_symbol(SymbolEntry {
                name,
                value: 0x1000,
                size: 1,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        assert!(build_tables(&object, Endianness::Little, PtrWidth::W64, true, u64::MAX).is_err());
        let symtab_fits_but_strtab_does_not = u64::MAX - (sym_size(PtrWidth::W64) * 2);
        assert!(
            build_tables(
                &object,
                Endianness::Little,
                PtrWidth::W64,
                true,
                symtab_fits_but_strtab_does_not
            )
            .is_err()
        );
    }

    #[test]
    fn relocation_builder_offset_errors_are_covered() {
        let mut object = module(TargetSpec::x86_64());
        let text = add_text_section(&mut object);
        object.section_mut(text).data.resize(8, 0);
        object.section_mut(text).size = 8;
        let name = object.intern("sym").unwrap();
        let symbol = object
            .add_symbol(SymbolEntry {
                name,
                value: 0x1000,
                size: 1,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        object
            .add_relocation(Relocation {
                section: text,
                offset: 0,
                symbol,
                kind: RelocKind::Absolute64,
                addend: 0,
            })
            .unwrap();
        let sections: Vec<RealSection<'_>> = object
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let tables = Tables {
            have_symbols: true,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        let cursor = u64::MAX - rela_size(PtrWidth::W64) + 1;
        assert!(
            build_relocations(
                &object,
                Endianness::Little,
                PtrWidth::W64,
                &tables,
                SectionLookup::new(&sections),
                cursor
            )
            .is_err()
        );

        let mut bad_target = module(TargetSpec::x86_64());
        let text = add_text_section(&mut bad_target);
        let name = bad_target.intern("bad_target").unwrap();
        let symbol = bad_target
            .add_symbol(SymbolEntry {
                name,
                value: 0x1000,
                size: 1,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(
            bad_target
                .add_relocation(Relocation {
                    section: SectionId::from_raw(99),
                    offset: 0,
                    symbol,
                    kind: RelocKind::Absolute64,
                    addend: 0,
                })
                .is_err()
        );
        let empty_sections: [RealSection<'_>; 0] = [];
        assert!(
            SectionLookup::new(&empty_sections)
                .shndx(SectionId::from_raw(0))
                .is_err()
        );
    }

    #[test]
    fn segment_program_header_rejects_incongruent_file_offsets() {
        let mut object = module(TargetSpec::x86_64());
        let text = add_text_section(&mut object);
        let data_name = object.intern(".data").unwrap();
        let data = object
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0x1010,
                align: 16,
                flags: SectionFlags::data(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
        let name = object.intern("LOAD").unwrap();
        let sections: Vec<RealSection<'_>> = object
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let layouts = vec![
            SecLayout {
                file_offset: 0x1000,
                name_off: 0,
            },
            SecLayout {
                file_offset: 0x3000,
                name_off: 0,
            },
        ];
        let segment = Segment {
            name,
            address: 0x1000,
            vm_size: 0x100,
            flags: SectionFlags::data(),
            sections: vec![text, data],
        };

        assert!(segment_to_phdr(&segment, SectionLookup::new(&sections), &layouts).is_err());
    }

    #[test]
    fn segment_program_header_rejects_bad_section_offsets() {
        let mut object = module(TargetSpec::x86_64());
        let text = add_text_section(&mut object);
        let name = object.intern("LOAD").unwrap();
        let sections: Vec<RealSection<'_>> = object
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let layouts = [SecLayout {
            file_offset: 0x1000,
            name_off: 0,
        }];

        let before_segment = Segment {
            name,
            address: 0x2000,
            vm_size: 0,
            flags: SectionFlags::data(),
            sections: vec![text],
        };
        assert!(segment_to_phdr(&before_segment, SectionLookup::new(&sections), &layouts).is_err());

        let before_file_offset = Segment {
            name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::data(),
            sections: vec![text],
        };
        let small_layout = [SecLayout {
            file_offset: 0x10,
            name_off: 0,
        }];
        assert!(
            segment_to_phdr(
                &before_file_offset,
                SectionLookup::new(&sections),
                &small_layout
            )
            .is_err()
        );
    }

    #[test]
    fn segment_program_header_rejects_segment_end_overflows() {
        let mut vm_overflow = module(TargetSpec::x86_64());
        let segment_name = vm_overflow.intern("LOAD").unwrap();
        let overflow_name = vm_overflow.intern(".overflow").unwrap();
        let overflow_text = vm_overflow
            .add_section(Section {
                name: overflow_name,
                kind: SectionKind::Text,
                address: u64::MAX,
                align: 1,
                flags: SectionFlags::code(),
                data: Vec::new(),
                size: 1,
            })
            .unwrap();
        let overflow_sections: Vec<RealSection<'_>> = vm_overflow
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let overflow_layouts = [SecLayout {
            file_offset: u64::MAX,
            name_off: 0,
        }];
        let overflow_segment = Segment {
            name: segment_name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::data(),
            sections: vec![overflow_text],
        };
        assert!(
            segment_to_phdr(
                &overflow_segment,
                SectionLookup::new(&overflow_sections),
                &overflow_layouts,
            )
            .is_err()
        );

        let mut file_overflow = module(TargetSpec::x86_64());
        let segment_name = file_overflow.intern("LOAD").unwrap();
        let overflow_name = file_overflow.intern(".overflow").unwrap();
        let overflow_text = file_overflow
            .add_section(Section {
                name: overflow_name,
                kind: SectionKind::Text,
                address: u64::MAX,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0],
                size: 0,
            })
            .unwrap();
        let overflow_sections: Vec<RealSection<'_>> = file_overflow
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let overflow_segment = Segment {
            name: segment_name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::data(),
            sections: vec![overflow_text],
        };
        assert!(
            segment_to_phdr(
                &overflow_segment,
                SectionLookup::new(&overflow_sections),
                &overflow_layouts,
            )
            .is_err()
        );
    }

    #[test]
    fn public_write_to_streams_and_reports_errors() {
        let object = crate::samples::hello_world_x86_64_linux().unwrap();
        let expected = write(&object).unwrap();
        let mut streamed = RecordingSink::new();
        write_to(&object, &mut streamed).unwrap();
        assert_eq!(streamed.bytes, expected);

        assert!(
            write_to(&object, &mut RecordingSink::failing_after(0)).is_err(),
            "failing sink should reject streamed output"
        );

        let unsupported = module(TargetSpec::wasm32());
        let mut ignored = RecordingSink::new();
        assert!(
            write_to(&unsupported, &mut ignored).is_err(),
            "unsupported targets should report object errors"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "direct emit fixtures cover each private layout propagation edge"
    )]
    fn direct_emit_errors_are_covered() {
        let empty_tables = Tables {
            have_symbols: false,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        let empty_relocs = RelocTables {
            tables: Vec::new(),
            end: 0,
        };
        let shdrs = [Shdr::zeroed()];
        let entry_too_large = Ehdr {
            entry: u64::from(u32::MAX) + 1,
            ..ehdr(PtrWidth::W32)
        };
        let bad_entry_emit = Emit {
            sections: &[],
            layouts: &[],
            phdrs: &[],
            shdrs: &shdrs,
            shstrtab: &[],
            shstrtab_off: elf32::EHDR_SIZE,
            tables: &empty_tables,
            relocs: &empty_relocs,
            shoff: elf32::EHDR_SIZE,
            ehdr: entry_too_large,
        };
        assert!(emit_vec(&bad_entry_emit).is_err());
        assert!(emit_materialized(&bad_entry_emit).is_err());
        let overflow_phdrs = [Phdr {
            typ: ElfSegmentType::Load.raw(),
            flags: ElfSegmentFlags::PF_R.raw(),
            offset: u64::from(u32::MAX) + 1,
            vaddr: 0,
            filesz: 0,
            memsz: 0,
            align: PAGE_SIZE,
        }];
        assert!(
            emit_vec(&Emit {
                sections: &[],
                layouts: &[],
                phdrs: &overflow_phdrs,
                shdrs: &shdrs,
                shstrtab: &[],
                shstrtab_off: elf32::EHDR_SIZE,
                tables: &empty_tables,
                relocs: &empty_relocs,
                shoff: elf32::EHDR_SIZE,
                ehdr: ehdr(PtrWidth::W32),
            })
            .is_err()
        );

        let section_name = Symbol::default();
        let section = Section {
            name: section_name,
            kind: SectionKind::Text,
            address: 0x1000,
            align: PAGE_SIZE,
            flags: SectionFlags::code(),
            data: vec![0],
            size: 1,
        };
        let sections = [RealSection {
            id: SectionId::from_raw(0),
            section: &section,
        }];
        let layouts = [SecLayout {
            file_offset: 0,
            name_off: 0,
        }];
        assert!(
            emit_vec(&Emit {
                sections: &sections,
                layouts: &layouts,
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[],
                shstrtab_off: elf64::EHDR_SIZE,
                tables: &empty_tables,
                relocs: &empty_relocs,
                shoff: elf64::EHDR_SIZE,
                ehdr: ehdr(PtrWidth::W64),
            })
            .is_err()
        );

        assert!(
            emit_vec(&Emit {
                sections: &[],
                layouts: &[],
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[],
                shstrtab_off: 0,
                tables: &empty_tables,
                relocs: &empty_relocs,
                shoff: elf64::EHDR_SIZE,
                ehdr: ehdr(PtrWidth::W64),
            })
            .is_err()
        );

        let symbol_tables = Tables {
            have_symbols: true,
            symtab_bytes: vec![0],
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        assert!(
            emit_vec(&Emit {
                sections: &[],
                layouts: &[],
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[],
                shstrtab_off: elf64::EHDR_SIZE,
                tables: &symbol_tables,
                relocs: &empty_relocs,
                shoff: elf64::EHDR_SIZE,
                ehdr: ehdr(PtrWidth::W64),
            })
            .is_err()
        );

        let symbol_tables = Tables {
            have_symbols: true,
            symtab_bytes: vec![0],
            symtab_off: elf64::EHDR_SIZE,
            strtab_bytes: Vec::new(),
            strtab_off: elf64::EHDR_SIZE,
            end: 0,
        };
        assert!(
            emit_vec(&Emit {
                sections: &[],
                layouts: &[],
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[],
                shstrtab_off: elf64::EHDR_SIZE,
                tables: &symbol_tables,
                relocs: &empty_relocs,
                shoff: elf64::EHDR_SIZE,
                ehdr: ehdr(PtrWidth::W64),
            })
            .is_err()
        );

        let reloc_tables = RelocTables {
            tables: vec![RelocTable {
                bytes: vec![0],
                offset: 0,
                target_shndx: 1,
                explicit_addend: true,
            }],
            end: 0,
        };
        assert!(
            emit_vec(&Emit {
                sections: &[],
                layouts: &[],
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[],
                shstrtab_off: elf64::EHDR_SIZE,
                tables: &empty_tables,
                relocs: &reloc_tables,
                shoff: elf64::EHDR_SIZE,
                ehdr: ehdr(PtrWidth::W64),
            })
            .is_err()
        );

        assert!(
            emit_vec(&Emit {
                sections: &[],
                layouts: &[],
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[0],
                shstrtab_off: elf64::EHDR_SIZE,
                tables: &empty_tables,
                relocs: &empty_relocs,
                shoff: elf64::EHDR_SIZE,
                ehdr: ehdr(PtrWidth::W64),
            })
            .is_err()
        );

        let mut flags_too_large = Shdr::zeroed();
        flags_too_large.flags = u64::from(u32::MAX) + 1;
        let flag_records = [flags_too_large];
        assert!(
            emit_vec(&Emit {
                sections: &[],
                layouts: &[],
                phdrs: &[],
                shdrs: &flag_records,
                shstrtab: &[],
                shstrtab_off: elf32::EHDR_SIZE,
                tables: &empty_tables,
                relocs: &empty_relocs,
                shoff: elf32::EHDR_SIZE,
                ehdr: ehdr(PtrWidth::W32),
            })
            .is_err()
        );
    }

    #[test]
    fn direct_emit_success_and_padding_sink_error_are_covered() {
        let empty_tables = Tables {
            have_symbols: false,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        let empty_relocs = RelocTables {
            tables: Vec::new(),
            end: 0,
        };
        let shdrs = [Shdr::zeroed()];
        let emit_input = Emit {
            sections: &[],
            layouts: &[],
            phdrs: &[],
            shdrs: &shdrs,
            shstrtab: &[],
            shstrtab_off: elf64::EHDR_SIZE,
            tables: &empty_tables,
            relocs: &empty_relocs,
            shoff: elf64::EHDR_SIZE,
            ehdr: ehdr(PtrWidth::W64),
        };
        let emitted = emit_vec(&emit_input).unwrap();
        assert_eq!(
            u64_len(&emitted),
            elf64::EHDR_SIZE + shdr_size(PtrWidth::W64)
        );

        let padded = Emit {
            shstrtab_off: elf64::EHDR_SIZE + 1,
            shoff: elf64::EHDR_SIZE + 1,
            ..emit_input
        };
        assert_emit_sink_error(&padded, 1);
    }

    #[test]
    fn streaming_emit_success_covers_all_payload_groups() {
        let phdrs = [Phdr {
            typ: ElfSegmentType::Load.raw(),
            flags: ElfSegmentFlags::PF_R.raw(),
            offset: 0,
            vaddr: 0,
            filesz: 1,
            memsz: 1,
            align: PAGE_SIZE,
        }];
        let section = Section {
            name: Symbol::default(),
            kind: SectionKind::Text,
            address: 0,
            align: 1,
            flags: SectionFlags::code(),
            data: vec![0],
            size: 1,
        };
        let bss = Section {
            name: Symbol::default(),
            kind: SectionKind::Bss,
            address: 0,
            align: 1,
            flags: SectionFlags::data(),
            data: Vec::new(),
            size: 1,
        };
        let sections = [
            RealSection {
                id: SectionId::from_raw(0),
                section: &section,
            },
            RealSection {
                id: SectionId::from_raw(1),
                section: &bss,
            },
        ];
        let section_off = elf64::EHDR_SIZE + elf64::PHDR_SIZE;
        let layouts = [
            SecLayout {
                file_offset: section_off,
                name_off: 0,
            },
            SecLayout {
                file_offset: section_off + 1,
                name_off: 0,
            },
        ];
        let tables = Tables {
            have_symbols: true,
            symtab_bytes: vec![0],
            symtab_off: section_off + 2,
            strtab_bytes: vec![0],
            strtab_off: section_off + 3,
            end: 0,
        };
        let relocs = RelocTables {
            tables: vec![RelocTable {
                bytes: vec![0],
                offset: section_off + 4,
                target_shndx: 1,
                explicit_addend: true,
            }],
            end: 0,
        };
        let shdrs = [Shdr::zeroed()];
        let emit_input = Emit {
            sections: &sections,
            layouts: &layouts,
            phdrs: &phdrs,
            shdrs: &shdrs,
            shstrtab: &[0],
            shstrtab_off: section_off + 1,
            tables: &tables,
            relocs: &relocs,
            shoff: section_off + 5,
            ehdr: Ehdr {
                phnum: 1,
                shnum: 1,
                ..ehdr(PtrWidth::W64)
            },
        };
        let mut sink = RecordingSink::new();
        emit_to(&emit_input, &mut sink).unwrap();
        assert_ne!(sink.bytes, []);
        assert_ne!(emit_vec(&emit_input).unwrap(), []);
    }

    #[test]
    fn streaming_emit_record_errors_are_covered() {
        let empty_tables = Tables {
            have_symbols: false,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        let empty_relocs = RelocTables {
            tables: Vec::new(),
            end: 0,
        };
        let shdrs = [Shdr::zeroed()];
        let bad_header = Emit {
            sections: &[],
            layouts: &[],
            phdrs: &[],
            shdrs: &shdrs,
            shstrtab: &[],
            shstrtab_off: elf32::EHDR_SIZE,
            tables: &empty_tables,
            relocs: &empty_relocs,
            shoff: elf32::EHDR_SIZE,
            ehdr: Ehdr {
                entry: u64::from(u32::MAX) + 1,
                ..ehdr(PtrWidth::W32)
            },
        };
        assert!(emit_to(&bad_header, &mut RecordingSink::new()).is_err());

        let overflow_program_headers = [Phdr {
            typ: ElfSegmentType::Load.raw(),
            flags: ElfSegmentFlags::PF_R.raw(),
            offset: u64::from(u32::MAX) + 1,
            vaddr: 0,
            filesz: 0,
            memsz: 0,
            align: PAGE_SIZE,
        }];
        let overflow_program_header_emit = Emit {
            phdrs: &overflow_program_headers,
            ehdr: Ehdr {
                phnum: 1,
                ..ehdr(PtrWidth::W32)
            },
            ..bad_header
        };
        assert!(emit_to(&overflow_program_header_emit, &mut RecordingSink::new()).is_err());

        let mut flags_too_large = Shdr::zeroed();
        flags_too_large.flags = u64::from(u32::MAX) + 1;
        let overflow_section_headers = [flags_too_large];
        let overflow_section_header_emit = Emit {
            shdrs: &overflow_section_headers,
            ehdr: ehdr(PtrWidth::W32),
            ..bad_header
        };
        assert!(emit_to(&overflow_section_header_emit, &mut RecordingSink::new()).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single fixture covers each streaming padding error continuation"
    )]
    fn streaming_emit_padding_errors_are_covered() {
        let empty_tables = Tables {
            have_symbols: false,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        let empty_relocs = RelocTables {
            tables: Vec::new(),
            end: 0,
        };
        let shdrs = [Shdr::zeroed()];
        let section = Section {
            name: Symbol::default(),
            kind: SectionKind::Text,
            address: 0,
            align: 1,
            flags: SectionFlags::code(),
            data: Vec::new(),
            size: 0,
        };
        let sections = [RealSection {
            id: SectionId::from_raw(0),
            section: &section,
        }];
        let layouts = [SecLayout {
            file_offset: 0,
            name_off: 0,
        }];
        assert_emit_object_error(&Emit {
            sections: &sections,
            layouts: &layouts,
            phdrs: &[],
            shdrs: &shdrs,
            shstrtab: &[],
            shstrtab_off: elf64::EHDR_SIZE,
            tables: &empty_tables,
            relocs: &empty_relocs,
            shoff: elf64::EHDR_SIZE,
            ehdr: ehdr(PtrWidth::W64),
        });

        let symtab_backwards = Tables {
            have_symbols: true,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: elf64::EHDR_SIZE,
            end: 0,
        };
        assert_emit_object_error(&Emit {
            sections: &[],
            layouts: &[],
            phdrs: &[],
            shdrs: &shdrs,
            shstrtab: &[],
            shstrtab_off: elf64::EHDR_SIZE,
            tables: &symtab_backwards,
            relocs: &empty_relocs,
            shoff: elf64::EHDR_SIZE,
            ehdr: ehdr(PtrWidth::W64),
        });

        let strtab_backwards = Tables {
            have_symbols: true,
            symtab_bytes: vec![0],
            symtab_off: elf64::EHDR_SIZE,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        assert_emit_object_error(&Emit {
            sections: &[],
            layouts: &[],
            phdrs: &[],
            shdrs: &shdrs,
            shstrtab: &[],
            shstrtab_off: elf64::EHDR_SIZE,
            tables: &strtab_backwards,
            relocs: &empty_relocs,
            shoff: elf64::EHDR_SIZE,
            ehdr: ehdr(PtrWidth::W64),
        });

        let relocation_backwards = RelocTables {
            tables: vec![RelocTable {
                bytes: Vec::new(),
                offset: 0,
                target_shndx: 1,
                explicit_addend: true,
            }],
            end: 0,
        };
        assert_emit_object_error(&Emit {
            sections: &[],
            layouts: &[],
            phdrs: &[],
            shdrs: &shdrs,
            shstrtab: &[],
            shstrtab_off: elf64::EHDR_SIZE,
            tables: &empty_tables,
            relocs: &relocation_backwards,
            shoff: elf64::EHDR_SIZE,
            ehdr: ehdr(PtrWidth::W64),
        });

        assert_emit_object_error(&Emit {
            sections: &[],
            layouts: &[],
            phdrs: &[],
            shdrs: &shdrs,
            shstrtab: &[],
            shstrtab_off: elf64::EHDR_SIZE,
            tables: &empty_tables,
            relocs: &empty_relocs,
            shoff: 0,
            ehdr: ehdr(PtrWidth::W64),
        });
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single fixture covers sink error propagation at each payload write site"
    )]
    fn emit_payload_write_sites_propagate_sink_errors() {
        let empty_tables = Tables {
            have_symbols: false,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        let empty_relocs = RelocTables {
            tables: Vec::new(),
            end: 0,
        };
        let shdrs = [Shdr::zeroed()];
        let section = Section {
            name: Symbol::default(),
            kind: SectionKind::Text,
            address: 0,
            align: 1,
            flags: SectionFlags::code(),
            data: vec![0],
            size: 1,
        };
        let sections = [RealSection {
            id: SectionId::from_raw(0),
            section: &section,
        }];
        let layouts = [SecLayout {
            file_offset: elf64::EHDR_SIZE,
            name_off: 0,
        }];
        assert_emit_sink_error(
            &Emit {
                sections: &sections,
                layouts: &layouts,
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[],
                shstrtab_off: elf64::EHDR_SIZE + 1,
                tables: &empty_tables,
                relocs: &empty_relocs,
                shoff: elf64::EHDR_SIZE + 1,
                ehdr: ehdr(PtrWidth::W64),
            },
            1,
        );

        assert_emit_sink_error(
            &Emit {
                sections: &[],
                layouts: &[],
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[0],
                shstrtab_off: elf64::EHDR_SIZE,
                tables: &empty_tables,
                relocs: &empty_relocs,
                shoff: elf64::EHDR_SIZE + 1,
                ehdr: ehdr(PtrWidth::W64),
            },
            1,
        );

        let symtab_tables = Tables {
            have_symbols: true,
            symtab_bytes: vec![0],
            symtab_off: elf64::EHDR_SIZE,
            strtab_bytes: Vec::new(),
            strtab_off: elf64::EHDR_SIZE + 1,
            end: 0,
        };
        assert_emit_sink_error(
            &Emit {
                sections: &[],
                layouts: &[],
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[],
                shstrtab_off: elf64::EHDR_SIZE,
                tables: &symtab_tables,
                relocs: &empty_relocs,
                shoff: elf64::EHDR_SIZE + 1,
                ehdr: ehdr(PtrWidth::W64),
            },
            2,
        );

        let strtab_tables = Tables {
            have_symbols: true,
            symtab_bytes: Vec::new(),
            symtab_off: elf64::EHDR_SIZE,
            strtab_bytes: vec![0],
            strtab_off: elf64::EHDR_SIZE,
            end: 0,
        };
        assert_emit_sink_error(
            &Emit {
                sections: &[],
                layouts: &[],
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[],
                shstrtab_off: elf64::EHDR_SIZE,
                tables: &strtab_tables,
                relocs: &empty_relocs,
                shoff: elf64::EHDR_SIZE + 1,
                ehdr: ehdr(PtrWidth::W64),
            },
            3,
        );

        let reloc_tables = RelocTables {
            tables: vec![RelocTable {
                bytes: vec![0],
                offset: elf64::EHDR_SIZE,
                target_shndx: 1,
                explicit_addend: true,
            }],
            end: 0,
        };
        assert_emit_sink_error(
            &Emit {
                sections: &[],
                layouts: &[],
                phdrs: &[],
                shdrs: &shdrs,
                shstrtab: &[],
                shstrtab_off: elf64::EHDR_SIZE,
                tables: &empty_tables,
                relocs: &reloc_tables,
                shoff: elf64::EHDR_SIZE + 1,
                ehdr: ehdr(PtrWidth::W64),
            },
            2,
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single fixture keeps high-level writer construction error-edge coverage local"
    )]
    fn writer_build_errors_are_covered() {
        let mut missing_section = module(TargetSpec::x86_64());
        let seg_name = missing_section.intern("LOAD").unwrap();
        missing_section.add_segment(Segment {
            name: seg_name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::read_only(),
            sections: vec![SectionId::from_raw(99)],
        });
        assert!(write(&missing_section).is_err());

        let mut vm_overflow = module(TargetSpec::x86_64());
        let name = vm_overflow.intern(".text").unwrap();
        let text = vm_overflow
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: u64::MAX,
                align: 1,
                flags: SectionFlags::code(),
                data: Vec::new(),
                size: 1,
            })
            .unwrap();
        let seg_name = vm_overflow.intern("LOAD").unwrap();
        vm_overflow.add_segment(Segment {
            name: seg_name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::read_only(),
            sections: vec![text],
        });
        assert!(write(&vm_overflow).is_err());

        let mut file_overflow = module(TargetSpec::x86_64());
        let name = file_overflow.intern(".text").unwrap();
        let text = file_overflow
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: u64::MAX,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0],
                size: 0,
            })
            .unwrap();
        let seg_name = file_overflow.intern("LOAD").unwrap();
        file_overflow.add_segment(Segment {
            name: seg_name,
            address: 0,
            vm_size: 0,
            flags: SectionFlags::read_only(),
            sections: vec![text],
        });
        assert!(write(&file_overflow).is_err());

        let mut many_program_headers = module(TargetSpec::x86_64());
        let seg_name = many_program_headers.intern("LOAD").unwrap();
        for _ in 0..=u16::MAX {
            many_program_headers.add_segment(Segment {
                name: seg_name,
                address: 0,
                vm_size: 0,
                flags: SectionFlags::read_only(),
                sections: Vec::new(),
            });
        }
        assert!(write(&many_program_headers).is_err());

        let mut many_section_headers = module(TargetSpec::x86_64());
        let name = many_section_headers.intern(".x").unwrap();
        for _ in 0..(usize::from(u16::MAX) - 1) {
            many_section_headers
                .add_section(Section {
                    name,
                    kind: SectionKind::Other,
                    address: 0,
                    align: 1,
                    flags: SectionFlags {
                        read: false,
                        write: false,
                        execute: false,
                        tls: false,
                    },
                    data: Vec::new(),
                    size: 0,
                })
                .unwrap();
        }
        assert!(write(&many_section_headers).is_err());

        let mut section_end = module(TargetSpec::x86_64());
        let name = section_end.intern(".debug").unwrap();
        section_end
            .add_section(Section {
                name,
                kind: SectionKind::Debug,
                address: 0,
                align: u64::MAX,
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
        assert!(write(&section_end).is_err());
    }

    fn add_text_section(module: &mut ObjectModule) -> SectionId {
        let text_name = module.intern(".text").unwrap();
        module
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0x1000,
                align: PAGE_SIZE,
                flags: SectionFlags::code(),
                data: vec![0xc3],
                size: 1,
            })
            .unwrap()
    }

    const fn ehdr(width: PtrWidth) -> Ehdr {
        Ehdr {
            endian: Endianness::Little,
            width,
            os_abi: ElfOsAbi::SystemV.raw(),
            file_type: ElfType::Relocatable,
            machine: ElfMachine::X86_64.raw(),
            flags: 0,
            entry: 0,
            phnum: 0,
            shoff: 0,
            shnum: 0,
            shstrndx: 0,
        }
    }

    #[test]
    fn automatic_program_headers_cover_allocated_sections() {
        let mut module = module(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        module
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0x40_1000,
                align: PAGE_SIZE,
                flags: SectionFlags::code(),
                data: vec![0xc3],
                size: 1,
            })
            .unwrap();
        let bss_name = module.intern(".bss").unwrap();
        module
            .add_section(Section {
                name: bss_name,
                kind: SectionKind::Bss,
                address: 0x40_2000,
                align: PAGE_SIZE,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 16,
            })
            .unwrap();
        let bytes = write(&module).unwrap();
        assert!(bytes.starts_with(&MAGIC));
    }

    #[test]
    fn tls_sections_emit_shf_tls_and_a_complete_pt_tls_template() {
        let mut module = module(TargetSpec::x86_64());
        module.set_tls_template(TlsTemplate {
            address: 0x40_0ff0,
            file_size: 0x14,
            memory_size: 0x1018,
            align: 16,
        });
        let tdata_name = module.intern(".tdata").unwrap();
        let tdata = module
            .add_section(Section {
                name: tdata_name,
                kind: SectionKind::Data,
                address: 0x40_1000,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: vec![1, 2, 3, 4],
                size: 4,
            })
            .unwrap();
        let tbss_name = module.intern(".tbss").unwrap();
        let tbss = module
            .add_section(Section {
                name: tbss_name,
                kind: SectionKind::Bss,
                address: 0x40_2000,
                align: 16,
                flags: SectionFlags::data().with_tls(),
                data: Vec::new(),
                size: 8,
            })
            .unwrap();
        let name = module.intern("tls_initialized").unwrap();
        module
            .add_symbol(SymbolEntry {
                name,
                value: 0x10,
                size: 4,
                section: Some(tdata),
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let name = module.intern("tls_zeroed").unwrap();
        module
            .add_symbol(SymbolEntry {
                name,
                value: 0x1010,
                size: 8,
                section: Some(tbss),
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        let bytes = write(&module).unwrap();
        let file = crate::native::ElfFile::parse(&bytes).unwrap();
        let tls = file
            .program_headers
            .iter()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap();
        assert_eq!(tls.virtual_address, 0x40_0ff0);
        assert_eq!(tls.file_size, 0x14);
        assert_eq!(tls.memory_size, 0x1018);
        assert_eq!(tls.align, 16);

        assert_eq!(
            file.section_headers
                .iter()
                .filter(|header| header.flags.contains(NativeSectionFlags::SHF_TLS))
                .count(),
            2
        );

        let projected = file.to_oir().unwrap();
        assert!(projected.sections().all(|(_, section)| section.flags.tls));
        assert_eq!(projected.tls_template().unwrap().address, 0x40_0ff0);
        let rewritten = write(&projected).unwrap();
        let reparsed = crate::native::ElfFile::parse(&rewritten).unwrap();
        assert_eq!(
            reparsed
                .program_headers
                .iter()
                .filter(|header| header.segment_type == ElfSegmentType::Tls)
                .count(),
            1
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table-style TLS fixture exercises each independently malformed metadata shape"
    )]
    fn tls_writer_rejects_inconsistent_metadata_and_supports_zero_only_templates() {
        let template = TlsTemplate {
            address: 0x40_1000,
            file_size: 0,
            memory_size: 8,
            align: 8,
        };

        let mut relocatable = module(TargetSpec::x86_64());
        relocatable.set_kind(ObjectKind::Relocatable);
        relocatable.set_tls_template(template);
        assert!(write(&relocatable).is_err());

        let mut initialized_without_sections = module(TargetSpec::x86_64());
        initialized_without_sections.set_tls_template(TlsTemplate {
            file_size: 1,
            ..template
        });
        assert!(write(&initialized_without_sections).is_err());

        let mut oversized_file = module(TargetSpec::x86_64());
        oversized_file.set_tls_template(TlsTemplate {
            file_size: 9,
            ..template
        });
        assert!(write(&oversized_file).is_err());

        let mut bad_alignment = module(TargetSpec::x86_64());
        bad_alignment.set_tls_template(TlsTemplate {
            align: 3,
            ..template
        });
        assert!(write(&bad_alignment).is_err());

        let mut overflowing_range = module(TargetSpec::x86_64());
        overflowing_range.set_tls_template(TlsTemplate {
            address: u64::MAX,
            file_size: 0,
            memory_size: 1,
            align: 1,
        });
        assert!(write(&overflowing_range).is_err());

        let mut zero_only = module(TargetSpec::x86_64());
        zero_only.set_tls_template(template);
        let bytes = write(&zero_only).unwrap();
        let file = crate::native::ElfFile::parse(&bytes).unwrap();
        let header = file
            .program_headers
            .iter()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap();
        assert_eq!((header.file_size, header.memory_size), (0, 8));

        let mut unallocated = module(TargetSpec::x86_64());
        let name = unallocated.intern(".tdata").unwrap();
        unallocated
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x40_1000,
                align: 8,
                flags: SectionFlags {
                    read: false,
                    write: true,
                    execute: false,
                    tls: true,
                },
                data: vec![0],
                size: 1,
            })
            .unwrap();
        assert!(write(&unallocated).is_err());

        let mut mismatched_symbol = module(TargetSpec::x86_64());
        let name = mismatched_symbol.intern(".data").unwrap();
        let section = mismatched_symbol
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x40_1000,
                align: 8,
                flags: SectionFlags::data(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let name = mismatched_symbol.intern("bad_tls").unwrap();
        mismatched_symbol
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 1,
                section: Some(section),
                kind: SymbolKind::Tls,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(write(&mismatched_symbol).is_err());

        let mut too_much_data = module(TargetSpec::x86_64());
        let name = too_much_data.intern(".tdata").unwrap();
        too_much_data
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x40_1000,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: vec![0, 1],
                size: 1,
            })
            .unwrap();
        assert!(write(&too_much_data).is_err());

        let mut stale_bounds = module(TargetSpec::x86_64());
        stale_bounds.set_tls_template(TlsTemplate {
            address: 0x40_1000,
            file_size: 0,
            memory_size: 0,
            align: 8,
        });
        let name = stale_bounds.intern(".tdata").unwrap();
        stale_bounds
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x40_1000,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        assert!(write(&stale_bounds).is_err());

        let mut derived_bss = module(TargetSpec::x86_64());
        let name = derived_bss.intern(".tbss").unwrap();
        derived_bss
            .add_section(Section {
                name,
                kind: SectionKind::Bss,
                address: 0x40_1000,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: Vec::new(),
                size: 8,
            })
            .unwrap();
        assert_ne!(write(&derived_bss).unwrap(), []);
    }

    #[test]
    fn tls_writer_rejects_unrepresentable_multi_section_layouts() {
        let mut incongruent = module(TargetSpec::x86_64());
        for (name, address) in [(".tdata", 0x40_1000), (".tdata.more", 0x40_3000)] {
            let name = incongruent.intern(name).unwrap();
            incongruent
                .add_section(Section {
                    name,
                    kind: SectionKind::Data,
                    address,
                    align: PAGE_SIZE,
                    flags: SectionFlags::data().with_tls(),
                    data: vec![0],
                    size: 1,
                })
                .unwrap();
        }
        assert!(write(&incongruent).is_err());

        let mut prefix_too_large = module(TargetSpec::x86_64());
        prefix_too_large.set_tls_template(TlsTemplate {
            address: 0,
            file_size: 0x40_1001,
            memory_size: 0x40_1001,
            align: PAGE_SIZE,
        });
        let name = prefix_too_large.intern(".tdata").unwrap();
        prefix_too_large
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x40_1000,
                align: PAGE_SIZE,
                flags: SectionFlags::data().with_tls(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        assert!(write(&prefix_too_large).is_err());
    }

    #[test]
    fn tls_program_header_helper_checks_layout_shape_and_alignment() {
        let empty = module(TargetSpec::x86_64());
        let stray_layout = [SecLayout {
            file_offset: 0,
            name_off: 0,
        }];
        assert!(tls_to_phdr(&empty, &[], &stray_layout).is_err());

        let mut module = module(TargetSpec::x86_64());
        module.set_tls_template(TlsTemplate {
            address: 0x1000,
            file_size: 0,
            memory_size: 8,
            align: 8,
        });
        let data_name = module.intern(".data").unwrap();
        let data = module
            .add_section(Section {
                name: data_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let tls_name = module.intern(".tbss").unwrap();
        let tls = module
            .add_section(Section {
                name: tls_name,
                kind: SectionKind::Bss,
                address: 0x1000,
                align: 8,
                flags: SectionFlags::data().with_tls(),
                data: Vec::new(),
                size: 8,
            })
            .unwrap();
        let sections = [
            RealSection {
                id: data,
                section: module.section(data),
            },
            RealSection {
                id: tls,
                section: module.section(tls),
            },
        ];
        let layouts = [
            SecLayout {
                file_offset: 0,
                name_off: 0,
            },
            SecLayout {
                file_offset: 1,
                name_off: 0,
            },
        ];
        assert!(tls_to_phdr(&module, &sections, &layouts).is_err());

        let mut oversized = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = oversized.intern(".tdata").unwrap();
        let id = oversized
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x1000,
                align: 1,
                flags: SectionFlags::data().with_tls(),
                data: vec![1],
                size: 0,
            })
            .unwrap();
        let sections = [RealSection {
            id,
            section: oversized.section(id),
        }];
        let layouts = [SecLayout {
            file_offset: 0,
            name_off: 0,
        }];
        assert!(tls_to_phdr(&oversized, &sections, &layouts).is_err());
    }

    #[test]
    fn writer_rejects_incongruent_allocated_section() {
        let mut module = module(TargetSpec::x86_64());
        let name = module.intern(".text").unwrap();
        module
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: 0x40_1001,
                align: PAGE_SIZE,
                flags: SectionFlags::code(),
                data: vec![0xc3],
                size: 1,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    #[test]
    fn writer_propagates_section_header_errors() {
        let mut module = module(TargetSpec::x86_64());
        module
            .add_section(Section {
                name: Symbol::default(),
                kind: SectionKind::Other,
                address: 0,
                align: 1,
                flags: SectionFlags {
                    read: false,
                    write: false,
                    execute: false,
                    tls: false,
                },
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        assert!(write(&module).is_err());
    }

    #[test]
    fn symbols_without_relocations_and_symbol_forms_are_covered() {
        let mut module = module(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0x40_1000,
                align: PAGE_SIZE,
                flags: SectionFlags::code(),
                data: vec![0xc3],
                size: 1,
            })
            .unwrap();
        let weak_name = module.intern("weak_obj").unwrap();
        module
            .add_symbol(SymbolEntry {
                name: weak_name,
                value: 0x40_1000,
                size: 1,
                section: Some(text),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Weak,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let section_name = module.intern("section_sym").unwrap();
        module
            .add_symbol(SymbolEntry {
                name: section_name,
                value: 0,
                size: 0,
                section: Some(text),
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let undef_name = module.intern("extern_sym").unwrap();
        module
            .add_symbol(SymbolEntry {
                name: undef_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let bytes = write(&module).unwrap();
        assert!(bytes.starts_with(&MAGIC));
    }

    #[test]
    fn relocation_table_disabled_path_is_covered() {
        let module = module(TargetSpec::x86_64());
        let tables = Tables {
            have_symbols: false,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 5,
        };
        let sections: [RealSection<'_>; 0] = [];
        let relocs = build_relocations(
            &module,
            Endianness::Little,
            PtrWidth::W64,
            &tables,
            SectionLookup::new(&sections),
            5,
        )
        .unwrap();
        assert_eq!(relocs.end, 5);
    }

    #[test]
    fn relocation_builder_groups_entries_by_target_and_addend_style() {
        let mut object = module(TargetSpec::x86_64());
        object.set_kind(ObjectKind::Relocatable);
        let text = add_text_section(&mut object);
        object.section_mut(text).data.resize(16, 0);
        object.section_mut(text).size = 16;
        let name = object.intern("external").unwrap();
        let symbol = object
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        for offset in [0, 8] {
            object
                .add_relocation(Relocation {
                    section: text,
                    offset,
                    symbol,
                    kind: RelocKind::Absolute64,
                    addend: 0,
                })
                .unwrap();
        }
        let sections: Vec<RealSection<'_>> = object
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let tables = Tables {
            have_symbols: true,
            symtab_bytes: Vec::new(),
            symtab_off: 0,
            strtab_bytes: Vec::new(),
            strtab_off: 0,
            end: 0,
        };
        let relocations = build_relocations(
            &object,
            Endianness::Little,
            PtrWidth::W64,
            &tables,
            SectionLookup::new(&sections),
            0,
        )
        .unwrap();
        assert_eq!(relocations.tables.len(), 1);
        assert_eq!(
            relocations.tables.first().map(|table| table.bytes.len()),
            Some(usize::try_from(rela_size(PtrWidth::W64) * 2).unwrap())
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the test builds and verifies the complete PA-RISC unwind ELF record"
    )]
    fn parisc_unwind_emits_exact_header_and_grouped_segrel32_relocations() {
        let mut object = module(TargetSpec::parisc());
        object.set_kind(ObjectKind::Relocatable);
        let text_name = object.intern(".text").unwrap();
        let text = object
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let unwind_name = object.intern(".PARISC.unwind").unwrap();
        let unwind = object
            .add_section(Section {
                name: unwind_name,
                kind: SectionKind::ReadOnlyData,
                address: 0,
                align: 4,
                flags: SectionFlags::read_only(),
                data: vec![0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0, 0, 0, 0, 0, 0, 0],
                size: 16,
            })
            .unwrap();
        let section_symbol_name = object.intern("").unwrap();
        let section_symbol = object
            .add_symbol(SymbolEntry {
                name: section_symbol_name,
                value: 0,
                size: 0,
                section: Some(text),
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        for offset in [0, 4] {
            let relocation = object
                .add_relocation_with_width(
                    Relocation {
                        section: unwind,
                        offset,
                        symbol: section_symbol,
                        kind: RelocKind::Other(49),
                        addend: 0,
                    },
                    4,
                )
                .unwrap();
            object
                .set_relocation_explicit_addend(relocation, true)
                .unwrap();
        }
        object.set_format_facts(FormatFacts::Elf(ElfFacts {
            header_flags: 0x020b,
            section_types: vec![ElfSectionTypeFact {
                section: unwind,
                section_type: 0x7000_0001,
            }],
            section_attributes: vec![ElfSectionAttributesFact {
                section: unwind,
                merge: false,
                strings: false,
                entry_size: 4,
                link_order: None,
                info_link: Some(text),
                link: None,
                info: 0,
                exclude: false,
                retain: false,
                large: false,
                processor_flags: 0,
            }],
            section_groups: Vec::new(),
        }));

        let bytes = write(&object).unwrap();
        let file = crate::native::ElfFile::parse(&bytes).unwrap();
        let unwind_header = file
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".PARISC.unwind"))
            .unwrap();
        assert_eq!(unwind_header.section_type.raw(), 0x7000_0001);
        assert_eq!(
            unwind_header.flags,
            NativeSectionFlags::SHF_ALLOC | NativeSectionFlags::SHF_INFO_LINK
        );
        assert_eq!(unwind_header.info, u32::try_from(text.index()).unwrap() + 1);
        assert_eq!((unwind_header.link, unwind_header.address_align), (0, 4));
        assert_eq!((unwind_header.entry_size, unwind_header.size), (4, 16));

        assert_eq!(
            file.section_headers
                .iter()
                .filter(|header| {
                    header.section_type == ElfSectionType::Rela
                        && header.info == unwind_header.index
                })
                .count(),
            1
        );
        assert_eq!(file.relocations.len(), 2);
        assert!(
            file.relocations
                .iter()
                .all(|relocation| relocation.relocation_type.raw() == 49)
        );

        let projected = file.to_oir().unwrap();
        assert_eq!(projected.relocations().count(), 2);
        let rewritten = write(&projected).unwrap();
        let reparsed = crate::native::ElfFile::parse(&rewritten).unwrap();
        assert_eq!(
            reparsed
                .section_headers
                .iter()
                .filter(|header| {
                    header.section_type == ElfSectionType::Rela
                        && header.info
                            == reparsed
                                .section_headers
                                .iter()
                                .find(|candidate| {
                                    candidate.name.as_deref() == Some(b".PARISC.unwind")
                                })
                                .map_or(0, |candidate| candidate.index)
                })
                .count(),
            1
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the table keeps every architecture-to-relocation mapping under one audited exhaustiveness contract"
    )]
    fn relocation_type_mapping_is_covered() {
        let cases = [
            (Architecture::X86_64, RelocKind::Absolute32, 10),
            (Architecture::X86_64, RelocKind::Relative32, 2),
            (Architecture::X86_64, RelocKind::Relative64, 24),
            (Architecture::X86_64, RelocKind::GotRelative, 9),
            (Architecture::X86_64, RelocKind::PltRelative, 4),
            (Architecture::X86, RelocKind::Relative32, 2),
            (Architecture::Aarch64, RelocKind::Absolute64, 257),
            (Architecture::Aarch64, RelocKind::Absolute32, 258),
            (Architecture::Aarch64, RelocKind::Relative32, 261),
            (Architecture::Aarch64, RelocKind::Relative64, 260),
            (Architecture::Arm, RelocKind::Absolute32, 2),
            (Architecture::Arm, RelocKind::Relative32, 3),
            (Architecture::Ia64, RelocKind::Absolute64, 0x27),
            (Architecture::Ia64, RelocKind::Absolute32, 0x25),
            (Architecture::Ia64, RelocKind::Relative32, 0x4d),
            (Architecture::Ia64, RelocKind::Relative64, 0x4f),
            (Architecture::Riscv32, RelocKind::Absolute64, 2),
            (Architecture::Riscv64, RelocKind::Absolute64, 2),
            (Architecture::Riscv64, RelocKind::Absolute32, 1),
            (Architecture::Riscv64, RelocKind::Relative32, 57),
            (Architecture::PowerPc, RelocKind::Absolute64, 38),
            (Architecture::PowerPc64, RelocKind::Absolute64, 38),
            (Architecture::PowerPc64, RelocKind::Relative32, 26),
            (Architecture::PowerPc64, RelocKind::Relative64, 44),
            (Architecture::PowerPc, RelocKind::Absolute32, 1),
            (Architecture::Mips, RelocKind::Absolute32, 2),
            (Architecture::Mips64, RelocKind::Absolute32, 2),
            (Architecture::Mips64, RelocKind::Absolute64, 18),
            (Architecture::Mips, RelocKind::Absolute64, 18),
            (Architecture::Mips, RelocKind::Relative32, 248),
            (Architecture::Alpha, RelocKind::Absolute64, 2),
            (Architecture::Alpha, RelocKind::Absolute32, 1),
            (Architecture::Alpha, RelocKind::Relative32, 10),
            (Architecture::Alpha, RelocKind::Relative64, 11),
            (Architecture::PaRisc, RelocKind::Absolute64, 80),
            (Architecture::PaRisc, RelocKind::Absolute32, 1),
            (Architecture::PaRisc64, RelocKind::Absolute32, 1),
            (Architecture::PaRisc64, RelocKind::Relative32, 9),
            (Architecture::PaRisc64, RelocKind::Relative64, 72),
            (Architecture::S390x, RelocKind::Absolute64, 22),
            (Architecture::S390x, RelocKind::Absolute32, 4),
            (Architecture::S390x, RelocKind::Relative32, 5),
            (Architecture::S390x, RelocKind::Relative64, 23),
            (Architecture::LoongArch32, RelocKind::Absolute64, 2),
            (Architecture::LoongArch64, RelocKind::Absolute64, 2),
            (Architecture::LoongArch32, RelocKind::Absolute32, 1),
            (Architecture::LoongArch64, RelocKind::Absolute32, 1),
            (Architecture::LoongArch32, RelocKind::Relative32, 99),
            (Architecture::LoongArch64, RelocKind::Relative64, 109),
            (Architecture::Sparc, RelocKind::Absolute64, 32),
            (Architecture::Sparc64, RelocKind::Absolute64, 32),
            (Architecture::Sparc, RelocKind::Absolute32, 3),
            (Architecture::Sparc64, RelocKind::Absolute32, 3),
            (Architecture::Sparc, RelocKind::Relative32, 6),
            (Architecture::Sparc64, RelocKind::Relative64, 46),
            (Architecture::Avr, RelocKind::Absolute32, 1),
            (Architecture::Bpf, RelocKind::Absolute32, 3),
            (Architecture::Csky, RelocKind::Absolute32, 1),
            (Architecture::Csky, RelocKind::Relative32, 5),
            (Architecture::Arc, RelocKind::Absolute32, 4),
            (Architecture::Arc, RelocKind::Relative32, 49),
            (Architecture::Bfin, RelocKind::Absolute32, 0x12),
            (Architecture::Cr16, RelocKind::Absolute32, 3),
            (Architecture::Cris, RelocKind::Absolute32, 3),
            (Architecture::Crx, RelocKind::Absolute32, 15),
            (Architecture::D10v, RelocKind::Absolute32, 6),
            (Architecture::D30v, RelocKind::Absolute32, 12),
            (Architecture::Epiphany, RelocKind::Absolute32, 3),
            (Architecture::Fr30, RelocKind::Absolute32, 3),
            (Architecture::Frv, RelocKind::Absolute32, 1),
            (Architecture::H8300, RelocKind::Absolute32, 1),
            (Architecture::Ip2k, RelocKind::Absolute32, 2),
            (Architecture::Iq2000, RelocKind::Absolute32, 2),
            (Architecture::Kvx, RelocKind::Absolute32, 2),
            (Architecture::M32c, RelocKind::Absolute32, 3),
            (Architecture::M32r, RelocKind::Absolute32, 34),
            (Architecture::M32r, RelocKind::Relative32, 45),
            (Architecture::M68hc11, RelocKind::Absolute32, 6),
            (Architecture::Mcore, RelocKind::Absolute32, 1),
            (Architecture::Mep, RelocKind::Absolute32, 4),
            (Architecture::Metag, RelocKind::Absolute32, 2),
            (Architecture::Microblaze, RelocKind::Absolute32, 1),
            (Architecture::Mn10200, RelocKind::Absolute32, 1),
            (Architecture::Mn10300, RelocKind::Absolute32, 1),
            (Architecture::Mt, RelocKind::Absolute32, 2),
            (Architecture::Msp430, RelocKind::Absolute32, 1),
            (Architecture::M68k, RelocKind::Absolute32, 1),
            (Architecture::M68k, RelocKind::Relative32, 4),
            (Architecture::Ft32, RelocKind::Absolute32, 1),
            (Architecture::Lm32, RelocKind::Absolute32, 3),
            (Architecture::Moxie, RelocKind::Absolute32, 1),
            (Architecture::Hexagon, RelocKind::Absolute32, 6),
            (Architecture::Hexagon, RelocKind::Relative32, 31),
            (Architecture::Xtensa, RelocKind::Absolute32, 1),
            (Architecture::Xtensa, RelocKind::Relative32, 14),
            (Architecture::SuperH, RelocKind::Absolute32, 1),
            (Architecture::SuperH, RelocKind::Relative32, 2),
            (Architecture::Bpf, RelocKind::Absolute64, 2),
            (Architecture::Other(0), RelocKind::Other(77), 77),
        ];
        for (arch, kind, raw) in cases {
            assert_eq!(relocation_type(arch, kind).unwrap(), raw);
        }

        for kind in [
            RelocKind::Absolute64,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            RelocKind::Relative64,
            RelocKind::GotRelative,
            RelocKind::PltRelative,
        ] {
            let arch = Architecture::Other(0);
            assert!(relocation_type(arch, kind).is_err());
        }
    }

    #[test]
    fn direct_writers_cover_32_bit_relocation_addend_error() {
        let mut module = module(TargetSpec::x86());
        let name = module.intern(".text").unwrap();
        let text = module
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: 0x1000,
                align: PAGE_SIZE,
                flags: SectionFlags::code(),
                data: vec![0xc3],
                size: 1,
            })
            .unwrap();
        let sym_name = module.intern("sym").unwrap();
        let sym = module
            .add_symbol(SymbolEntry {
                name: sym_name,
                value: 0x1000,
                size: 1,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let reloc = Relocation {
            section: text,
            offset: 0,
            symbol: sym,
            kind: RelocKind::Absolute32,
            addend: i64::from(i32::MAX) + 1,
        };
        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(write_rela(&mut writer, &module, &reloc, PtrWidth::W32).is_err());
    }

    #[test]
    fn elf32_signed_absolute_symbols_use_checked_twos_complement_values() {
        let mut object = module(TargetSpec::x86());
        let name = object.intern("negative").unwrap();
        let mut flags = SymbolFlags::none();
        flags.signed_absolute = true;
        let symbol = SymbolEntry {
            name,
            value: u64::MAX,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags,
        };

        let mut writer = ByteWriter::new(Endianness::Little);
        write_symbol(
            &mut writer,
            &object,
            &mut StringTable::new(),
            &symbol,
            PtrWidth::W32,
        )
        .unwrap();
        let bytes = writer.finish().unwrap();
        assert_eq!(bytes.get(4..8), Some(&[0xff; 4][..]));

        let mut direct = module(TargetSpec::x86());
        let name = direct.intern("negative").unwrap();
        direct
            .add_symbol(SymbolEntry {
                name,
                ..symbol.clone()
            })
            .unwrap();
        let bytes = write(&direct).unwrap();
        let file = crate::native::ElfFile::parse(&bytes).unwrap();
        assert_eq!(
            file.symbols
                .iter()
                .find(|entry| entry.name.as_deref() == Some(b"negative"))
                .map(|entry| entry.value),
            Some(u64::from(u32::MAX))
        );

        let below_i32 = i64::from(i32::MIN) - 1;
        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(
            write_symbol(
                &mut writer,
                &object,
                &mut StringTable::new(),
                &SymbolEntry {
                    value: u64::from_ne_bytes(below_i32.to_ne_bytes()),
                    ..symbol.clone()
                },
                PtrWidth::W32,
            )
            .is_err()
        );

        let mut writer = ByteWriter::new(Endianness::Little);
        assert!(
            write_symbol(
                &mut writer,
                &object,
                &mut StringTable::new(),
                &SymbolEntry {
                    value: u64::from(u32::MAX) + 1,
                    flags: SymbolFlags::none(),
                    ..symbol
                },
                PtrWidth::W32,
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one unit-build matrix covers every REL and raw-width writer invariant"
    )]
    fn rel_and_raw_width_paths_are_covered_in_the_unit_build() {
        let (mut rel, relocation) =
            relocation_fixture(TargetSpec::x86_64(), RelocKind::Relative32, 0, 4, 4);
        let relocation = rel.add_relocation(relocation).unwrap();
        rel.set_relocation_explicit_addend(relocation, false)
            .unwrap();
        assert_ne!(write(&rel).unwrap(), []);
        let mut bytes = Vec::new();
        write_to(&rel, &mut bytes).unwrap();
        assert_ne!(bytes, []);
        let mut sink = RecordingSink::new();
        write_to(&rel, &mut sink).unwrap();
        assert_ne!(sink.bytes, []);

        let (mut nonzero_rel, relocation) =
            relocation_fixture(TargetSpec::x86_64(), RelocKind::Relative32, 4, 4, 4);
        let relocation = nonzero_rel.add_relocation(relocation).unwrap();
        assert!(
            nonzero_rel
                .set_relocation_explicit_addend(relocation, false)
                .is_err()
        );

        let (mut raw32_overflow, relocation) =
            relocation_fixture(TargetSpec::x86(), RelocKind::Other(0x123), 0, 4, 4);
        raw32_overflow
            .add_relocation_with_width(relocation, 4)
            .unwrap();
        assert!(write(&raw32_overflow).is_err());

        let (mut known, relocation) =
            relocation_fixture(TargetSpec::x86_64(), RelocKind::Other(11), 0, 4, 4);
        known.add_relocation_with_width(relocation, 4).unwrap();
        assert_ne!(write(&known).unwrap(), []);

        let (mut known_without_width, relocation) =
            relocation_fixture(TargetSpec::x86_64(), RelocKind::Other(11), 0, 4, 4);
        known_without_width.add_relocation(relocation).unwrap();
        assert!(write(&known_without_width).is_err());

        let (mut known_wrong_width, relocation) =
            relocation_fixture(TargetSpec::x86_64(), RelocKind::Other(11), 0, 4, 4);
        known_wrong_width
            .add_relocation_with_width(relocation, 2)
            .unwrap();
        assert!(write(&known_wrong_width).is_err());

        let (mut unknown_with_width, relocation) =
            relocation_fixture(TargetSpec::x86_64(), RelocKind::Other(0x123), 0, 4, 4);
        unknown_with_width
            .add_relocation_with_width(relocation, 4)
            .unwrap();
        assert!(write(&unknown_with_width).is_err());

        let (mut unknown_without_width, relocation) =
            relocation_fixture(TargetSpec::x86_64(), RelocKind::Other(0x123), 0, 4, 4);
        unknown_without_width.add_relocation(relocation).unwrap();
        assert_ne!(write(&unknown_without_width).unwrap(), []);

        let (mut short_data, relocation) =
            relocation_fixture(TargetSpec::x86_64(), RelocKind::Absolute32, 0, 4, 4);
        let section = relocation.section;
        short_data.add_relocation(relocation).unwrap();
        short_data.section_mut(section).data.truncate(1);
        assert!(write(&short_data).is_err());

        let (mut explicit_elf32, relocation) =
            relocation_fixture(TargetSpec::x86(), RelocKind::Relative32, 1, 4, 4);
        explicit_elf32.add_relocation(relocation).unwrap();
        assert_ne!(write(&explicit_elf32).unwrap(), []);

        let (mut implicit_elf32, relocation) =
            relocation_fixture(TargetSpec::x86(), RelocKind::Relative32, 0, 4, 4);
        let relocation = implicit_elf32.add_relocation(relocation).unwrap();
        implicit_elf32
            .set_relocation_explicit_addend(relocation, false)
            .unwrap();
        assert_ne!(write(&implicit_elf32).unwrap(), []);

        let mut conflicting_common = module(TargetSpec::x86_64());
        let name = conflicting_common.intern("conflicting").unwrap();
        conflicting_common
            .add_symbol(SymbolEntry {
                name,
                value: 4,
                size: 4,
                section: None,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags {
                    undefined: true,
                    imported: false,
                    exported: false,
                    common: true,
                    signed_absolute: false,
                    elf_type: None,
                    elf_other: 0,
                    visibility: SymbolVisibility::Default,
                },
            })
            .unwrap();
        assert!(write(&conflicting_common).is_err());

        let mut common = module(TargetSpec::x86_64());
        let name = common.intern("common").unwrap();
        common
            .add_symbol(SymbolEntry {
                name,
                value: 4,
                size: 4,
                section: None,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::common(),
            })
            .unwrap();
        assert_ne!(write(&common).unwrap(), []);

        let mut dangling = module(TargetSpec::x86_64());
        let name = dangling.intern("dangling").unwrap();
        dangling
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: Some(SectionId::from_raw(99)),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert!(write(&dangling).is_err());
    }

    #[test]
    fn group_fact_bounds_and_explicit_segment_errors() {
        // Out-of-bounds group section and member IDs exercise the `None` arms in
        // `ElfFactIndex::new` and are then rejected by validation.
        let mut oob_group = module(TargetSpec::x86_64());
        let text_name = oob_group.intern(".text").unwrap();
        let text_id = oob_group
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0x90],
                size: 1,
            })
            .unwrap();
        let sig_name = oob_group.intern("sig").unwrap();
        let sig_id = oob_group
            .add_symbol(SymbolEntry {
                name: sig_name,
                value: 0,
                size: 0,
                section: Some(text_id),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        oob_group.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_groups: vec![ElfSectionGroupFact {
                section: SectionId::from_raw(99),
                signature: sig_id,
                members: vec![SectionId::from_raw(98)],
                comdat: true,
            }],
            ..ElfFacts::default()
        }));
        assert!(write(&oob_group).is_err());

        // Explicit PT_LOAD segment with incongruent section address vs. file offset triggers an
        // error from `explicit_segment_to_phdr` inside `build_phdrs`.
        let mut bad_seg = module(TargetSpec::x86_64());
        bad_seg.set_kind(ObjectKind::Executable);
        let s1_name = bad_seg.intern(".rodata").unwrap();
        let s1 = bad_seg
            .add_section(Section {
                name: s1_name,
                kind: SectionKind::ReadOnlyData,
                address: 0x0040_2100,
                align: 1,
                flags: SectionFlags::read_only(),
                data: vec![1, 2, 3, 4],
                size: 4,
            })
            .unwrap();
        let s2_name = bad_seg.intern(".rodata2").unwrap();
        let s2 = bad_seg
            .add_section(Section {
                name: s2_name,
                kind: SectionKind::ReadOnlyData,
                address: 0x0040_2000,
                align: 1,
                flags: SectionFlags::read_only(),
                data: vec![5, 6, 7, 8],
                size: 4,
            })
            .unwrap();
        let load_name = bad_seg.intern("PT_LOAD").unwrap();
        bad_seg.add_segment(Segment {
            name: load_name,
            address: 0x0040_2000,
            vm_size: 0x104,
            flags: SectionFlags::read_only(),
            sections: vec![s1, s2],
        });
        assert!(write(&bad_seg).is_err());
    }

    #[test]
    fn real_section_shdr_rejects_u32_index_overflow() {
        // `real_section_shdr` returns `ValueOutOfRange` when `link_order`, `info_link`, or `link`
        // overflows `u32` after adding 1.
        let max_section = SectionId::from_raw(u32::MAX);
        for (link_order, info_link, link) in [
            (Some(max_section), None, None),
            (None, Some(max_section), None),
            (None, None, Some(max_section)),
        ] {
            let mut shdr_mod = module(TargetSpec::x86_64());
            let name = shdr_mod.intern(".custom").unwrap();
            let id = shdr_mod
                .add_section(Section {
                    name,
                    kind: SectionKind::Other,
                    address: 0,
                    align: 1,
                    flags: SectionFlags::none(),
                    data: Vec::new(),
                    size: 0,
                })
                .unwrap();
            shdr_mod.set_format_facts(FormatFacts::Elf(ElfFacts {
                section_attributes: vec![ElfSectionAttributesFact {
                    link_order,
                    info_link,
                    link,
                    ..empty_attributes(id)
                }],
                ..ElfFacts::default()
            }));
            let facts = ElfFactIndex::new(&shdr_mod, shdr_mod.elf()).unwrap();
            let entry = RealSection {
                id,
                section: shdr_mod.section(id),
            };
            let layout = SecLayout {
                file_offset: 0,
                name_off: 1,
            };
            assert!(real_section_shdr(&shdr_mod, &entry, &layout, 0, None, &facts).is_err());
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive processor symbol metadata branch coverage test"
    )]
    fn branch_cov_processor_symbol_metadata() {
        let mut sparc = module(TargetSpec::sparc64());
        let text = metadata_section(
            &mut sparc,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            vec![0],
        );
        let sym_name = sparc.intern("s").unwrap();
        let base_sparc = SymbolEntry {
            name: sym_name,
            value: 2,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags {
                undefined: true,
                elf_type: Some(13),
                ..SymbolFlags::none()
            },
        };
        assert!(validate_processor_symbol_metadata(&sparc, &base_sparc).is_ok());

        let mut s = base_sparc.clone();
        s.flags.imported = true;
        assert!(validate_processor_symbol_metadata(&sparc, &s).is_err());
        let mut s = base_sparc.clone();
        s.flags.exported = true;
        assert!(validate_processor_symbol_metadata(&sparc, &s).is_err());
        let mut s = base_sparc.clone();
        s.kind = SymbolKind::Object;
        assert!(validate_processor_symbol_metadata(&sparc, &s).is_err());
        let mut s = base_sparc.clone();
        s.binding = SymbolBinding::Local;
        assert!(validate_processor_symbol_metadata(&sparc, &s).is_err());
        let mut s = base_sparc.clone();
        s.flags.undefined = false;
        assert!(validate_processor_symbol_metadata(&sparc, &s).is_err());
        let mut s = base_sparc.clone();
        s.flags.common = true;
        assert!(validate_processor_symbol_metadata(&sparc, &s).is_err());
        let mut s = base_sparc.clone();
        s.section = Some(text);
        assert!(validate_processor_symbol_metadata(&sparc, &s).is_err());
        let mut s = base_sparc;
        s.size = 4;
        assert!(validate_processor_symbol_metadata(&sparc, &s).is_err());

        let mut pa = module(TargetSpec::parisc());
        let pa_text = metadata_section(
            &mut pa,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            vec![0],
        );
        let pa_name = pa.intern("m").unwrap();
        let base_pa = SymbolEntry {
            name: pa_name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags {
                undefined: true,
                elf_type: Some(13),
                ..SymbolFlags::none()
            },
        };
        assert!(validate_processor_symbol_metadata(&pa, &base_pa).is_ok());
        let mut s = base_pa.clone();
        s.flags.common = true;
        assert!(validate_processor_symbol_metadata(&pa, &s).is_err());
        let mut s = base_pa.clone();
        s.section = Some(pa_text);
        assert!(validate_processor_symbol_metadata(&pa, &s).is_err());
        let mut s = base_pa;
        s.flags.undefined = false;
        assert!(validate_processor_symbol_metadata(&pa, &s).is_err());

        let mut ppc = module(TargetSpec::powerpc64());
        let ppc_text = metadata_section(
            &mut ppc,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            vec![0],
        );
        let ppc_name = ppc.intern("f").unwrap();
        let base_ppc = SymbolEntry {
            name: ppc_name,
            value: 0,
            size: 0,
            section: Some(ppc_text),
            kind: SymbolKind::Function,
            binding: SymbolBinding::Global,
            flags: SymbolFlags {
                elf_other: 0x20,
                ..SymbolFlags::none()
            },
        };
        assert!(validate_processor_symbol_metadata(&ppc, &base_ppc).is_ok());
        assert!(validate_processor_symbol_metadata(&sparc, &base_ppc).is_err());
        let mut s = base_ppc.clone();
        s.kind = SymbolKind::Object;
        assert!(validate_processor_symbol_metadata(&ppc, &s).is_err());
        let mut s = base_ppc.clone();
        s.flags.common = true;
        assert!(validate_processor_symbol_metadata(&ppc, &s).is_err());
        let mut s = base_ppc.clone();
        s.flags.undefined = true;
        assert!(validate_processor_symbol_metadata(&ppc, &s).is_err());
        let mut s = base_ppc;
        s.section = None;
        assert!(validate_processor_symbol_metadata(&ppc, &s).is_err());
    }

    #[test]
    fn branch_cov_addrsig_section_type_facts() {
        let make_addrsig = || {
            let mut m = module(TargetSpec::x86_64());
            m.set_kind(ObjectKind::Relocatable);
            let sec = metadata_section(
                &mut m,
                ".llvm_addrsig",
                SectionKind::Other,
                SectionFlags::none(),
                vec![0],
            );
            let facts = ElfFacts {
                section_types: vec![ElfSectionTypeFact {
                    section: sec,
                    section_type: ElfSectionType::LlvmAddrsig.raw(),
                }],
                section_attributes: vec![ElfSectionAttributesFact {
                    exclude: true,
                    ..empty_attributes(sec)
                }],
                ..ElfFacts::default()
            };
            (m, sec, facts)
        };
        let check = |m: &ObjectModule, facts: &ElfFacts| {
            let idx = ElfFactIndex::new(m, Some(facts)).unwrap();
            validate_elf_section_type_facts(m, facts, &idx)
        };

        let (m, _, facts) = make_addrsig();
        assert!(check(&m, &facts).is_ok());

        let (mut m, _, facts) = make_addrsig();
        m.set_kind(ObjectKind::Executable);
        assert!(check(&m, &facts).is_err());

        let (mut m, sec, facts) = make_addrsig();
        m.section_mut(sec).address = 4;
        assert!(check(&m, &facts).is_err());

        let (mut m, sec, facts) = make_addrsig();
        m.section_mut(sec).align = 4;
        assert!(check(&m, &facts).is_err());

        let (mut m, sec, facts) = make_addrsig();
        m.section_mut(sec).flags.read = true;
        assert!(check(&m, &facts).is_err());

        let (mut m, sec, facts) = make_addrsig();
        m.section_mut(sec).flags.write = true;
        assert!(check(&m, &facts).is_err());

        let (mut m, sec, facts) = make_addrsig();
        m.section_mut(sec).flags.execute = true;
        assert!(check(&m, &facts).is_err());

        let (mut m, sec, facts) = make_addrsig();
        m.section_mut(sec).flags.tls = true;
        assert!(check(&m, &facts).is_err());

        let (m, _, mut facts) = make_addrsig();
        facts.section_attributes.first_mut().unwrap().exclude = false;
        assert!(check(&m, &facts).is_err());

        let (m, _, mut facts) = make_addrsig();
        facts.section_attributes.first_mut().unwrap().merge = true;
        assert!(check(&m, &facts).is_err());

        let (m, _, mut facts) = make_addrsig();
        facts.section_attributes.first_mut().unwrap().strings = true;
        assert!(check(&m, &facts).is_err());

        let (m, _, mut facts) = make_addrsig();
        facts.section_attributes.first_mut().unwrap().entry_size = 4;
        assert!(check(&m, &facts).is_err());

        let (m, sec, mut facts) = make_addrsig();
        facts.section_attributes.first_mut().unwrap().link_order = Some(sec);
        assert!(check(&m, &facts).is_err());

        let (m, sec, mut facts) = make_addrsig();
        facts.section_attributes.first_mut().unwrap().info_link = Some(sec);
        assert!(check(&m, &facts).is_err());

        let (m, _, mut facts) = make_addrsig();
        facts.section_attributes.first_mut().unwrap().retain = true;
        assert!(check(&m, &facts).is_err());

        let (m, _, mut facts) = make_addrsig();
        facts.section_attributes.first_mut().unwrap().large = true;
        assert!(check(&m, &facts).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive unwind section validation branch coverage test"
    )]
    fn branch_cov_unwind_section_validation() {
        let mut x86 = module(TargetSpec::x86_64());
        x86.set_kind(ObjectKind::Relocatable);
        let id = metadata_section(
            &mut x86,
            ".eh",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0; 16],
        );
        let mut sec = x86.section(id).clone();
        sec.align = 8;
        assert!(valid_processor_unwind_section(&x86, &sec, None));

        let mut bad = sec.clone();
        bad.address = 8;
        assert!(!valid_processor_unwind_section(&x86, &bad, None));
        let mut bad = sec.clone();
        bad.flags.read = false;
        assert!(!valid_processor_unwind_section(&x86, &bad, None));
        let mut bad = sec.clone();
        bad.flags.write = true;
        assert!(!valid_processor_unwind_section(&x86, &bad, None));
        let mut bad = sec.clone();
        bad.flags.execute = true;
        assert!(!valid_processor_unwind_section(&x86, &bad, None));
        let mut bad = sec.clone();
        bad.align = 4;
        assert!(!valid_processor_unwind_section(&x86, &bad, None));

        let base_attr = empty_attributes(id);
        assert!(valid_processor_unwind_section(&x86, &sec, Some(&base_attr)));
        for bad_attr in [
            ElfSectionAttributesFact {
                merge: true,
                ..base_attr
            },
            ElfSectionAttributesFact {
                strings: true,
                ..base_attr
            },
            ElfSectionAttributesFact {
                link: Some(id),
                ..base_attr
            },
            ElfSectionAttributesFact {
                info: 1,
                ..base_attr
            },
            ElfSectionAttributesFact {
                exclude: true,
                ..base_attr
            },
            ElfSectionAttributesFact {
                retain: true,
                ..base_attr
            },
            ElfSectionAttributesFact {
                large: true,
                ..base_attr
            },
            ElfSectionAttributesFact {
                entry_size: 4,
                ..base_attr
            },
            ElfSectionAttributesFact {
                link_order: Some(id),
                ..base_attr
            },
        ] {
            assert!(!valid_processor_unwind_section(&x86, &sec, Some(&bad_attr)));
        }

        let mut arm = module(TargetSpec::arm());
        arm.set_kind(ObjectKind::Relocatable);
        let mut arm_sec = sec.clone();
        arm_sec.align = 4;
        let arm_attr = ElfSectionAttributesFact {
            link_order: Some(id),
            ..base_attr
        };
        assert!(valid_processor_unwind_section(
            &arm,
            &arm_sec,
            Some(&arm_attr)
        ));
        let mut bad_arm = arm_sec.clone();
        bad_arm.size = 4;
        assert!(!valid_processor_unwind_section(
            &arm,
            &bad_arm,
            Some(&arm_attr)
        ));
        assert!(!valid_processor_unwind_section(
            &arm,
            &arm_sec,
            Some(&ElfSectionAttributesFact {
                merge: true,
                ..arm_attr
            })
        ));
        assert!(!valid_processor_unwind_section(
            &arm,
            &arm_sec,
            Some(&ElfSectionAttributesFact {
                entry_size: 4,
                ..arm_attr
            })
        ));
        assert!(!valid_processor_unwind_section(
            &arm,
            &arm_sec,
            Some(&base_attr)
        ));

        let mut ia64 = module(TargetSpec::ia64());
        ia64.set_kind(ObjectKind::Relocatable);
        let ia64_attr = ElfSectionAttributesFact {
            link_order: Some(id),
            info_link: Some(id),
            ..base_attr
        };
        assert!(valid_processor_unwind_section(
            &ia64,
            &sec,
            Some(&ia64_attr)
        ));
        let mut bad_ia64 = sec.clone();
        bad_ia64.align = 4;
        assert!(!valid_processor_unwind_section(
            &ia64,
            &bad_ia64,
            Some(&ia64_attr)
        ));
        assert!(!valid_processor_unwind_section(
            &ia64,
            &sec,
            Some(&ElfSectionAttributesFact {
                merge: true,
                ..ia64_attr
            })
        ));
        assert!(!valid_processor_unwind_section(
            &ia64,
            &sec,
            Some(&ElfSectionAttributesFact {
                entry_size: 4,
                ..ia64_attr
            })
        ));
        assert!(!valid_processor_unwind_section(
            &ia64,
            &sec,
            Some(&ElfSectionAttributesFact {
                link_order: None,
                ..ia64_attr
            })
        ));

        let mut pa = module(TargetSpec::parisc());
        pa.set_kind(ObjectKind::Relocatable);
        let pa_attr = ElfSectionAttributesFact {
            entry_size: 4,
            info_link: Some(id),
            ..base_attr
        };
        assert!(valid_processor_unwind_section(
            &pa,
            &arm_sec,
            Some(&pa_attr)
        ));
        assert!(!valid_processor_unwind_section(&pa, &sec, Some(&pa_attr)));
        let mut bad_pa = arm_sec.clone();
        bad_pa.size = 8;
        assert!(!valid_processor_unwind_section(
            &pa,
            &bad_pa,
            Some(&pa_attr)
        ));
        assert!(!valid_processor_unwind_section(
            &pa,
            &arm_sec,
            Some(&ElfSectionAttributesFact {
                merge: true,
                ..pa_attr
            })
        ));
        assert!(!valid_processor_unwind_section(
            &pa,
            &arm_sec,
            Some(&ElfSectionAttributesFact {
                entry_size: 8,
                ..pa_attr
            })
        ));
        assert!(!valid_processor_unwind_section(
            &pa,
            &arm_sec,
            Some(&ElfSectionAttributesFact {
                link_order: Some(id),
                ..pa_attr
            })
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive section attribute facts branch coverage test"
    )]
    fn branch_cov_section_attribute_facts() {
        let mut x86 = module(TargetSpec::x86_64());
        x86.set_kind(ObjectKind::Relocatable);
        let sec = metadata_section(
            &mut x86,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0; 4],
        );
        let grp_sec = metadata_section(
            &mut x86,
            ".group",
            SectionKind::Other,
            SectionFlags::none(),
            vec![0; 8],
        );
        let sig_name = x86.intern("sig").unwrap();
        let sig = x86
            .add_symbol(SymbolEntry {
                name: sig_name,
                value: 0,
                size: 0,
                section: Some(sec),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        assert!(!valid_section_attributes(
            None,
            &ElfSectionAttributesFact {
                strings: true,
                ..empty_attributes(sec)
            }
        ));
        assert!(!valid_section_attributes(
            None,
            &ElfSectionAttributesFact {
                merge: true,
                ..empty_attributes(sec)
            }
        ));
        assert!(valid_section_attributes(
            Some(ElfSectionType::InitArray.raw()),
            &ElfSectionAttributesFact {
                entry_size: 8,
                ..empty_attributes(sec)
            }
        ));

        let check_attr = |m: &ObjectModule, facts: &ElfFacts| {
            let idx = ElfFactIndex::new(m, Some(facts)).unwrap();
            validate_elf_section_attribute_facts(m, facts, &idx)
        };

        let ok_large = ElfFacts {
            section_attributes: vec![ElfSectionAttributesFact {
                large: true,
                ..empty_attributes(sec)
            }],
            ..ElfFacts::default()
        };
        assert!(check_attr(&x86, &ok_large).is_ok());

        let mut arm64 = module(TargetSpec::aarch64());
        let asec = metadata_section(
            &mut arm64,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0; 4],
        );
        assert!(
            check_attr(
                &arm64,
                &ElfFacts {
                    section_attributes: vec![ElfSectionAttributesFact {
                        large: true,
                        ..empty_attributes(asec)
                    }],
                    ..ElfFacts::default()
                }
            )
            .is_err()
        );

        for bad in [
            ElfSectionAttributesFact {
                strings: true,
                ..empty_attributes(sec)
            },
            ElfSectionAttributesFact {
                link_order: Some(SectionId::from_raw(99)),
                ..empty_attributes(sec)
            },
            ElfSectionAttributesFact {
                info_link: Some(SectionId::from_raw(99)),
                ..empty_attributes(sec)
            },
            ElfSectionAttributesFact {
                link: Some(SectionId::from_raw(99)),
                ..empty_attributes(sec)
            },
            ElfSectionAttributesFact {
                info: 1,
                ..empty_attributes(sec)
            },
        ] {
            let facts = ElfFacts {
                section_attributes: vec![bad],
                ..ElfFacts::default()
            };
            assert!(check_attr(&x86, &facts).is_err());
        }

        let grp_facts = ElfFacts {
            section_attributes: vec![empty_attributes(grp_sec)],
            section_groups: vec![ElfSectionGroupFact {
                section: grp_sec,
                signature: sig,
                members: vec![sec],
                comdat: true,
            }],
            ..ElfFacts::default()
        };
        assert!(check_attr(&x86, &grp_facts).is_err());
    }

    #[test]
    fn branch_cov_info_link_attribute_facts() {
        let check_attr = |m: &ObjectModule, facts: &ElfFacts| {
            let idx = ElfFactIndex::new(m, Some(facts)).unwrap();
            validate_elf_section_attribute_facts(m, facts, &idx)
        };
        let mut ia64 = module(TargetSpec::ia64());
        let isec = metadata_section(
            &mut ia64,
            ".rodata",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0; 8],
        );
        assert!(
            check_attr(
                &ia64,
                &ElfFacts {
                    section_attributes: vec![ElfSectionAttributesFact {
                        info_link: Some(isec),
                        link_order: Some(isec),
                        ..empty_attributes(isec)
                    }],
                    ..ElfFacts::default()
                }
            )
            .is_err()
        );

        let mut pa = module(TargetSpec::parisc());
        let psec = metadata_section(
            &mut pa,
            ".rodata",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0; 16],
        );
        assert!(
            check_attr(
                &pa,
                &ElfFacts {
                    section_attributes: vec![ElfSectionAttributesFact {
                        info_link: Some(psec),
                        entry_size: 0,
                        ..empty_attributes(psec)
                    }],
                    ..ElfFacts::default()
                }
            )
            .is_err()
        );
        assert!(
            check_attr(
                &pa,
                &ElfFacts {
                    section_types: vec![ElfSectionTypeFact {
                        section: psec,
                        section_type: 0x7000_0001
                    }],
                    section_attributes: vec![ElfSectionAttributesFact {
                        info_link: Some(psec),
                        link_order: Some(psec),
                        entry_size: 4,
                        ..empty_attributes(psec)
                    }],
                    ..ElfFacts::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive dynamic section facts branch coverage test"
    )]
    fn branch_cov_dynamic_section_facts() {
        let make_dyn = || {
            let mut m = module(TargetSpec::x86_64());
            m.set_kind(ObjectKind::Executable);
            let dynstr = metadata_section(
                &mut m,
                ".dynstr",
                SectionKind::ReadOnlyData,
                SectionFlags::read_only(),
                vec![0, b'a', 0],
            );
            let dynsym = metadata_section(
                &mut m,
                ".dynsym",
                SectionKind::ReadOnlyData,
                SectionFlags::read_only(),
                vec![0; 24],
            );
            m.section_mut(dynsym).align = 8;
            let hash = metadata_section(
                &mut m,
                ".hash",
                SectionKind::ReadOnlyData,
                SectionFlags::read_only(),
                vec![0; 8],
            );
            m.section_mut(hash).align = 4;
            let gnuhash = metadata_section(
                &mut m,
                ".gnu.hash",
                SectionKind::ReadOnlyData,
                SectionFlags::read_only(),
                vec![0; 16],
            );
            m.section_mut(gnuhash).align = 8;
            let dynamic = metadata_section(
                &mut m,
                ".dynamic",
                SectionKind::Data,
                SectionFlags::data(),
                vec![0; 16],
            );
            m.section_mut(dynamic).align = 8;
            let facts = ElfFacts {
                section_types: vec![
                    ElfSectionTypeFact {
                        section: dynstr,
                        section_type: ElfSectionType::Strtab.raw(),
                    },
                    ElfSectionTypeFact {
                        section: dynsym,
                        section_type: ElfSectionType::Dynsym.raw(),
                    },
                    ElfSectionTypeFact {
                        section: hash,
                        section_type: ElfSectionType::Hash.raw(),
                    },
                    ElfSectionTypeFact {
                        section: gnuhash,
                        section_type: ElfSectionType::GnuHash.raw(),
                    },
                    ElfSectionTypeFact {
                        section: dynamic,
                        section_type: ElfSectionType::Dynamic.raw(),
                    },
                ],
                section_attributes: vec![
                    empty_attributes(dynstr),
                    ElfSectionAttributesFact {
                        entry_size: 24,
                        link: Some(dynstr),
                        info: 1,
                        ..empty_attributes(dynsym)
                    },
                    ElfSectionAttributesFact {
                        entry_size: 4,
                        link: Some(dynsym),
                        ..empty_attributes(hash)
                    },
                    ElfSectionAttributesFact {
                        link: Some(dynsym),
                        ..empty_attributes(gnuhash)
                    },
                    ElfSectionAttributesFact {
                        entry_size: 16,
                        link: Some(dynstr),
                        ..empty_attributes(dynamic)
                    },
                ],
                ..ElfFacts::default()
            };
            (m, [dynstr, dynsym, hash, gnuhash, dynamic], facts)
        };
        let check = |m: &ObjectModule, facts: &ElfFacts| {
            let idx = ElfFactIndex::new(m, Some(facts)).unwrap();
            validate_elf_dynamic_section_facts(m, facts, &idx)
        };

        let (mut m, _, facts) = make_dyn();
        assert!(check(&m, &facts).is_ok());
        m.set_format_facts(FormatFacts::Elf(facts));
        let idx = ElfFactIndex::new(&m, m.elf()).unwrap();
        assert!(!uses_gnu_abi(&m, &idx).unwrap());

        let (mut m, ids, facts) = make_dyn();
        m.section_mut(ids[0]).kind = SectionKind::Bss;
        assert!(check(&m, &facts).is_err());
        let (mut m, ids, facts) = make_dyn();
        m.section_mut(ids[0]).align = 0;
        assert!(check(&m, &facts).is_err());
        let (mut m, ids, facts) = make_dyn();
        m.section_mut(ids[0]).align = 3;
        assert!(check(&m, &facts).is_err());
        let (mut m, ids, facts) = make_dyn();
        m.section_mut(ids[0]).align = 4;
        m.section_mut(ids[0]).address = 1;
        assert!(check(&m, &facts).is_err());
        let (mut m, ids, facts) = make_dyn();
        m.section_mut(ids[0]).size = 99;
        assert!(check(&m, &facts).is_err());

        for bad_attr in [
            ElfSectionAttributesFact {
                merge: true,
                ..empty_attributes(ids[0])
            },
            ElfSectionAttributesFact {
                strings: true,
                ..empty_attributes(ids[0])
            },
            ElfSectionAttributesFact {
                link_order: Some(ids[0]),
                ..empty_attributes(ids[0])
            },
            ElfSectionAttributesFact {
                info_link: Some(ids[0]),
                ..empty_attributes(ids[0])
            },
            ElfSectionAttributesFact {
                retain: true,
                ..empty_attributes(ids[0])
            },
            ElfSectionAttributesFact {
                large: true,
                ..empty_attributes(ids[0])
            },
            ElfSectionAttributesFact {
                link: Some(ids[1]),
                ..empty_attributes(ids[0])
            },
            ElfSectionAttributesFact {
                info: 1,
                ..empty_attributes(ids[0])
            },
        ] {
            let (m, _, mut f) = make_dyn();
            *f.section_attributes.first_mut().unwrap() = bad_attr;
            assert!(check(&m, &f).is_err());
        }

        let (mut m, ids, facts) = make_dyn();
        m.section_mut(ids[0]).data = vec![0, b'a'];
        m.section_mut(ids[0]).size = 2;
        assert!(check(&m, &facts).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive dynamic tables validation branch coverage test"
    )]
    fn branch_cov_dynamic_tables_validation() {
        let mut m = module(TargetSpec::x86_64());
        m.set_kind(ObjectKind::Executable);
        let dynstr = metadata_section(
            &mut m,
            ".dynstr",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0],
        );
        let dynsym = metadata_section(
            &mut m,
            ".dynsym",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0; 24],
        );
        let hash = metadata_section(
            &mut m,
            ".hash",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0; 8],
        );
        let gnuhash = metadata_section(
            &mut m,
            ".gnu.hash",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0; 16],
        );
        let dynamic = metadata_section(
            &mut m,
            ".dynamic",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0; 16],
        );
        let base_facts = ElfFacts {
            section_types: vec![
                ElfSectionTypeFact {
                    section: dynstr,
                    section_type: ElfSectionType::Strtab.raw(),
                },
                ElfSectionTypeFact {
                    section: dynsym,
                    section_type: ElfSectionType::Dynsym.raw(),
                },
                ElfSectionTypeFact {
                    section: hash,
                    section_type: ElfSectionType::Hash.raw(),
                },
                ElfSectionTypeFact {
                    section: gnuhash,
                    section_type: ElfSectionType::GnuHash.raw(),
                },
                ElfSectionTypeFact {
                    section: dynamic,
                    section_type: ElfSectionType::Dynamic.raw(),
                },
            ],
            section_attributes: vec![
                ElfSectionAttributesFact {
                    entry_size: 24,
                    link: Some(dynstr),
                    info: 1,
                    ..empty_attributes(dynsym)
                },
                ElfSectionAttributesFact {
                    entry_size: 4,
                    link: Some(dynsym),
                    ..empty_attributes(hash)
                },
                ElfSectionAttributesFact {
                    link: Some(dynsym),
                    ..empty_attributes(gnuhash)
                },
                ElfSectionAttributesFact {
                    entry_size: 16,
                    link: Some(dynstr),
                    ..empty_attributes(dynamic)
                },
            ],
            ..ElfFacts::default()
        };
        let check = |m: &ObjectModule, facts: &ElfFacts| {
            let idx = ElfFactIndex::new(m, Some(facts)).unwrap();
            validate_elf_dynamic_section_facts(m, facts, &idx)
        };

        let mut f = base_facts.clone();
        f.section_attributes.get_mut(1).unwrap().info = 1;
        assert!(check(&m, &f).is_err());
        m.section_mut(hash).data = vec![0; 4];
        m.section_mut(hash).size = 4;
        assert!(check(&m, &base_facts).is_err());
        m.section_mut(hash).data = vec![0; 9];
        m.section_mut(hash).size = 9;
        assert!(check(&m, &base_facts).is_err());
        m.section_mut(hash).data = vec![0; 8];
        m.section_mut(hash).size = 8;

        let mut f = base_facts.clone();
        f.section_attributes.get_mut(2).unwrap().info = 1;
        assert!(check(&m, &f).is_err());
        m.section_mut(gnuhash).data = vec![0; 8];
        m.section_mut(gnuhash).size = 8;
        assert!(check(&m, &base_facts).is_err());
        m.section_mut(gnuhash).data = vec![0; 16];
        m.section_mut(gnuhash).size = 16;

        let mut f = base_facts.clone();
        f.section_attributes.get_mut(3).unwrap().info = 1;
        assert!(check(&m, &f).is_err());
        m.section_mut(dynamic).data = vec![0; 8];
        m.section_mut(dynamic).size = 8;
        assert!(check(&m, &base_facts).is_err());
        m.section_mut(dynamic).data = vec![0; 16];
        m.section_mut(dynamic).size = 16;

        let mut f = base_facts.clone();
        f.section_attributes.first_mut().unwrap().info = 0;
        assert!(check(&m, &f).is_err());
        let mut f = base_facts.clone();
        f.section_attributes.first_mut().unwrap().info = 2;
        assert!(check(&m, &f).is_err());
        m.section_mut(dynsym).data = vec![0; 25];
        m.section_mut(dynsym).size = 25;
        assert!(check(&m, &base_facts).is_err());
        m.section_mut(dynsym).data = vec![0; 24];
        m.section_mut(dynsym).size = 24;
        *m.section_mut(dynsym).data.first_mut().unwrap() = 1;
        assert!(check(&m, &base_facts).is_err());
    }

    #[test]
    fn branch_cov_groups_and_sections_validation() {
        let mut gm = module(TargetSpec::x86_64());
        gm.set_kind(ObjectKind::Relocatable);
        let member = metadata_section(
            &mut gm,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            vec![0],
        );
        let grp = metadata_section(
            &mut gm,
            ".group",
            SectionKind::Other,
            SectionFlags::none(),
            vec![1, 0, 0, 0, 1, 0, 0, 0],
        );
        gm.section_mut(grp).align = 4;
        let sig_name = gm.intern("sig").unwrap();
        let sig = gm
            .add_symbol(SymbolEntry {
                name: sig_name,
                value: 0,
                size: 0,
                section: Some(member),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let base_gfacts = ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: grp,
                section_type: ElfSectionType::Group.raw(),
            }],
            section_groups: vec![ElfSectionGroupFact {
                section: grp,
                signature: sig,
                members: vec![member],
                comdat: true,
            }],
            ..ElfFacts::default()
        };
        let check_grp = |m: &ObjectModule, facts: &ElfFacts| {
            let idx = ElfFactIndex::new(m, Some(facts)).unwrap();
            validate_elf_section_group_facts(m, facts, &idx)
        };
        assert!(check_grp(&gm, &base_gfacts).is_ok());

        gm.section_mut(grp).kind = SectionKind::Data;
        assert!(check_grp(&gm, &base_gfacts).is_err());
        gm.section_mut(grp).kind = SectionKind::Other;
        gm.section_mut(grp).flags = SectionFlags::read_only();
        assert!(check_grp(&gm, &base_gfacts).is_err());
        gm.section_mut(grp).flags = SectionFlags::none();
        gm.section_mut(grp).address = 4;
        assert!(check_grp(&gm, &base_gfacts).is_err());
        gm.section_mut(grp).address = 0;
        let mut gf = base_gfacts.clone();
        gf.section_groups.first_mut().unwrap().members.clear();
        assert!(check_grp(&gm, &gf).is_err());
        let mut gf = base_gfacts.clone();
        gf.section_groups.first_mut().unwrap().members = vec![SectionId::from_raw(99)];
        assert!(check_grp(&gm, &gf).is_err());
        gm.section_mut(grp).size = 16;
        assert!(check_grp(&gm, &base_gfacts).is_err());

        let mut mips = module(TargetSpec::mips());
        mips.set_kind(ObjectKind::Relocatable);
        let reg = metadata_section(
            &mut mips,
            ".reginfo",
            SectionKind::Other,
            SectionFlags::read_only(),
            vec![0; 24],
        );
        mips.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: reg,
                section_type: ElfSectionType::MipsReginfo.raw(),
            }],
            ..ElfFacts::default()
        }));
        assert!(validate_sections(&mips).is_ok());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive entry and automatic notes branch coverage test"
    )]
    fn branch_cov_entry_and_automatic_notes() {
        let mut em = module(TargetSpec::x86_64());
        em.set_kind(ObjectKind::Executable);
        em.set_entry(0x1000);
        let t1 = metadata_section(
            &mut em,
            ".t1",
            SectionKind::Text,
            SectionFlags {
                read: false,
                write: false,
                execute: true,
                tls: false,
            },
            vec![0x90],
        );
        em.section_mut(t1).address = 0x1000;
        let t2 = metadata_section(
            &mut em,
            ".t2",
            SectionKind::Text,
            SectionFlags {
                read: true,
                write: false,
                execute: false,
                tls: false,
            },
            vec![0x90],
        );
        em.section_mut(t2).address = 0x1000;
        let t3 = metadata_section(
            &mut em,
            ".t3",
            SectionKind::Text,
            SectionFlags::code(),
            vec![0x90],
        );
        em.section_mut(t3).address = 0x2000;
        assert!(validate_executable_entry(&em).is_err());

        let mut nm = module(TargetSpec::x86_64());
        nm.set_kind(ObjectKind::Executable);
        let mut note_bytes = Vec::new();
        note_bytes.extend_from_slice(&4_u32.to_le_bytes());
        note_bytes.extend_from_slice(&4_u32.to_le_bytes());
        note_bytes.extend_from_slice(&1_u32.to_le_bytes());
        note_bytes.extend_from_slice(b"TST\0");
        note_bytes.extend_from_slice(&[1, 2, 3, 4]);
        let note_id = metadata_section(
            &mut nm,
            ".note.test",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            note_bytes,
        );
        nm.section_mut(note_id).address = 0x40_1000;
        nm.section_mut(note_id).align = 4;
        let ro_id = metadata_section(
            &mut nm,
            ".rodata",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![1, 2, 3, 4],
        );
        nm.section_mut(ro_id).address = 0x40_2000;
        nm.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![ElfSectionTypeFact {
                section: note_id,
                section_type: ElfSectionType::Note.raw(),
            }],
            ..ElfFacts::default()
        }));
        assert!(write(&nm).is_ok());

        let facts = ElfFactIndex::new(&nm, nm.elf()).unwrap();
        let note_entry = RealSection {
            id: note_id,
            section: nm.section(note_id),
        };
        let ro_entry = RealSection {
            id: ro_id,
            section: nm.section(ro_id),
        };
        let _ = automatic_section_to_phdr(
            &note_entry,
            SecLayout {
                file_offset: PAGE_SIZE,
                name_off: 1,
            },
            PAGE_SIZE,
            &facts,
        );
        let _ = automatic_section_to_phdr(
            &ro_entry,
            SecLayout {
                file_offset: 0x100,
                name_off: 1,
            },
            0x100,
            &facts,
        );
        let _ = automatic_section_to_phdr(
            &note_entry,
            SecLayout {
                file_offset: 0x100,
                name_off: 1,
            },
            0x100,
            &facts,
        );
        assert!(!ranges_overlap(10, 20, 0, 10));
    }

    #[test]
    fn branch_cov_segments_and_tls() {
        let make_seg_mod = |seg_flags: SectionFlags, use_both: bool| {
            let mut m = module(TargetSpec::x86_64());
            m.set_kind(ObjectKind::Executable);
            let s_noread = metadata_section(
                &mut m,
                ".nr",
                SectionKind::ReadOnlyData,
                SectionFlags::none(),
                vec![1],
            );
            m.section_mut(s_noread).address = 0x40_1000;
            let s_data = metadata_section(
                &mut m,
                ".data",
                SectionKind::Data,
                SectionFlags::data(),
                vec![1],
            );
            m.section_mut(s_data).address = 0x40_1004;
            let load = m.intern("PT_LOAD").unwrap();
            let secs = if use_both {
                vec![s_noread, s_data]
            } else {
                vec![s_data]
            };
            m.add_segment(Segment {
                name: load,
                address: 0x40_1000,
                vm_size: 8,
                flags: seg_flags,
                sections: secs,
            });
            m
        };
        let m1 = make_seg_mod(SectionFlags::data(), true);
        let secs1: Vec<RealSection<'_>> = m1
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let facts1 = ElfFactIndex::new(&m1, m1.elf()).unwrap();
        assert!(validate_explicit_segment_membership(&m1, &secs1, &facts1).is_ok());

        let m2 = make_seg_mod(SectionFlags::none(), false);
        let secs2: Vec<RealSection<'_>> = m2
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let facts2 = ElfFactIndex::new(&m2, m2.elf()).unwrap();
        assert!(validate_explicit_segment_membership(&m2, &secs2, &facts2).is_err());

        let m3 = make_seg_mod(SectionFlags::read_only(), false);
        let secs3: Vec<RealSection<'_>> = m3
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let facts3 = ElfFactIndex::new(&m3, m3.elf()).unwrap();
        assert!(validate_explicit_segment_membership(&m3, &secs3, &facts3).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive overlay and explicit phdr branch coverage test"
    )]
    fn branch_cov_overlay_and_explicit_phdr() {
        let mut om = module(TargetSpec::x86_64());
        om.set_kind(ObjectKind::Executable);
        let other = metadata_section(
            &mut om,
            ".other",
            SectionKind::Other,
            SectionFlags::none(),
            vec![1],
        );
        let n1 = metadata_section(
            &mut om,
            ".note1",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            vec![0; 4],
        );
        om.section_mut(n1).address = 0x40_1004;
        let d1 = metadata_section(
            &mut om,
            ".dyn1",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0; 16],
        );
        om.section_mut(d1).address = 0x40_2000;
        let d2 = metadata_section(
            &mut om,
            ".dyn2",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0; 16],
        );
        om.section_mut(d2).address = 0x40_2010;
        let bss0 = metadata_section(
            &mut om,
            ".bss0",
            SectionKind::Bss,
            SectionFlags::data(),
            Vec::new(),
        );
        om.section_mut(bss0).address = 0x40_1004;
        om.set_format_facts(FormatFacts::Elf(ElfFacts {
            section_types: vec![
                ElfSectionTypeFact {
                    section: n1,
                    section_type: ElfSectionType::Note.raw(),
                },
                ElfSectionTypeFact {
                    section: d1,
                    section_type: ElfSectionType::Dynamic.raw(),
                },
                ElfSectionTypeFact {
                    section: d2,
                    section_type: ElfSectionType::Dynamic.raw(),
                },
            ],
            ..ElfFacts::default()
        }));
        let note_name = om.intern("PT_NOTE").unwrap();
        let dyn_name = om.intern("PT_DYNAMIC").unwrap();
        let oload = om.intern("PT_LOAD").unwrap();
        let osecs: Vec<RealSection<'_>> = om
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let olookup = SectionLookup::new(&osecs);
        let ofacts = ElfFactIndex::new(&om, om.elf()).unwrap();

        assert!(
            validate_explicit_overlay_membership(
                &om,
                &Segment {
                    name: note_name,
                    address: 0,
                    vm_size: 1,
                    flags: SectionFlags::read_only(),
                    sections: vec![other]
                },
                "PT_NOTE",
                olookup,
                &ofacts
            )
            .is_err()
        );
        assert!(
            validate_explicit_overlay_membership(
                &om,
                &Segment {
                    name: note_name,
                    address: 0x40_1008,
                    vm_size: 4,
                    flags: SectionFlags::read_only(),
                    sections: vec![n1]
                },
                "PT_NOTE",
                olookup,
                &ofacts
            )
            .is_err()
        );
        assert!(
            validate_explicit_overlay_membership(
                &om,
                &Segment {
                    name: note_name,
                    address: 0x40_1000,
                    vm_size: 8,
                    flags: SectionFlags::read_only(),
                    sections: vec![n1]
                },
                "PT_NOTE",
                olookup,
                &ofacts
            )
            .is_err()
        );
        assert!(
            validate_explicit_overlay_membership(
                &om,
                &Segment {
                    name: dyn_name,
                    address: 0x40_2000,
                    vm_size: 32,
                    flags: SectionFlags::data(),
                    sections: vec![d1, d2]
                },
                "PT_DYNAMIC",
                olookup,
                &ofacts
            )
            .is_err()
        );

        let layouts = vec![
            SecLayout {
                file_offset: 0x80,
                name_off: 1,
            },
            SecLayout {
                file_offset: 0x1004,
                name_off: 1,
            },
            SecLayout {
                file_offset: 0x2000,
                name_off: 1,
            },
            SecLayout {
                file_offset: 0x2010,
                name_off: 1,
            },
            SecLayout {
                file_offset: 0x1004,
                name_off: 1,
            },
        ];
        assert!(
            explicit_segment_to_phdr(
                &om,
                &Segment {
                    name: oload,
                    address: 1,
                    vm_size: 0x80,
                    flags: SectionFlags::read_only(),
                    sections: Vec::new()
                },
                olookup,
                &layouts,
                0x80
            )
            .is_ok()
        );
        assert!(
            explicit_segment_to_phdr(
                &om,
                &Segment {
                    name: oload,
                    address: 0x40_0000,
                    vm_size: 0x40,
                    flags: SectionFlags::read_only(),
                    sections: Vec::new()
                },
                olookup,
                &layouts,
                0x80
            )
            .is_ok()
        );
        assert!(
            explicit_segment_to_phdr(
                &om,
                &Segment {
                    name: oload,
                    address: 0x40_0000,
                    vm_size: 0x80,
                    flags: SectionFlags::code(),
                    sections: Vec::new()
                },
                olookup,
                &layouts,
                0x80
            )
            .is_ok()
        );
        assert!(
            explicit_segment_to_phdr(
                &om,
                &Segment {
                    name: note_name,
                    address: 0x40_1004,
                    vm_size: 8,
                    flags: SectionFlags::read_only(),
                    sections: vec![n1]
                },
                olookup,
                &layouts,
                0x80
            )
            .is_err()
        );

        let mut fm = om;
        fm.add_segment(Segment {
            name: oload,
            address: 0x40_1004,
            vm_size: 4,
            flags: SectionFlags::data(),
            sections: vec![n1, bss0],
        });
        let fsecs: Vec<RealSection<'_>> = fm
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let fphdr = Phdr {
            typ: ElfSegmentType::Load.raw(),
            flags: 6,
            offset: 0x1004,
            vaddr: 0x40_1004,
            filesz: 4,
            memsz: 4,
            align: PAGE_SIZE,
        };
        assert!(validate_explicit_segment_file_ranges(&fm, &fsecs, &layouts, &[fphdr]).is_ok());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive TLS phdr and write_symbol branch coverage test"
    )]
    fn branch_cov_tls_phdr_and_write_symbol() {
        let mut tm = module(TargetSpec::x86_64());
        tm.set_kind(ObjectKind::Executable);
        let tdata = metadata_section(
            &mut tm,
            ".tdata",
            SectionKind::Data,
            SectionFlags {
                read: true,
                write: true,
                execute: false,
                tls: true,
            },
            vec![1; 4],
        );
        tm.section_mut(tdata).address = 0x40_1000;
        let tbss = metadata_section(
            &mut tm,
            ".tbss",
            SectionKind::Bss,
            SectionFlags {
                read: true,
                write: true,
                execute: false,
                tls: true,
            },
            Vec::new(),
        );
        tm.section_mut(tbss).address = 0x40_1004;
        tm.section_mut(tbss).size = 0;
        let empty_ro = metadata_section(
            &mut tm,
            ".rodata",
            SectionKind::ReadOnlyData,
            SectionFlags::read_only(),
            Vec::new(),
        );
        tm.section_mut(empty_ro).address = 0x40_2000;
        tm.set_tls_template(TlsTemplate {
            address: 0x40_1000,
            file_size: 4,
            memory_size: 4,
            align: 4,
        });
        let tsecs: Vec<RealSection<'_>> = tm
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        let tlayouts = [
            SecLayout {
                file_offset: 0x1000,
                name_off: 1,
            },
            SecLayout {
                file_offset: 0x1004,
                name_off: 1,
            },
            SecLayout {
                file_offset: 0x2000,
                name_off: 1,
            },
        ];
        assert!(tls_to_phdr(&tm, &tsecs, &tlayouts).unwrap().is_some());

        tm.section_mut(tbss).size = 4;
        let tsecs2: Vec<RealSection<'_>> = tm
            .sections()
            .map(|(id, section)| RealSection { id, section })
            .collect();
        assert!(tls_to_phdr(&tm, &tsecs2, &tlayouts).is_err());

        let mut sm = module(TargetSpec::x86_64());
        let sec = metadata_section(
            &mut sm,
            ".data",
            SectionKind::Data,
            SectionFlags::data(),
            vec![0; 4],
        );
        let sname = sm.intern("f.c").unwrap();
        let file_base = SymbolEntry {
            name: sname,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::File,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        };
        for bad in [
            SymbolEntry {
                section: Some(sec),
                ..file_base.clone()
            },
            SymbolEntry {
                flags: SymbolFlags {
                    undefined: true,
                    ..SymbolFlags::none()
                },
                ..file_base.clone()
            },
            SymbolEntry {
                flags: SymbolFlags {
                    imported: true,
                    ..SymbolFlags::none()
                },
                ..file_base.clone()
            },
            SymbolEntry {
                flags: SymbolFlags {
                    common: true,
                    ..SymbolFlags::none()
                },
                ..file_base.clone()
            },
            SymbolEntry {
                flags: SymbolFlags {
                    elf_type: Some(1),
                    ..SymbolFlags::none()
                },
                ..file_base.clone()
            },
            SymbolEntry {
                flags: SymbolFlags {
                    elf_other: 0x20,
                    ..SymbolFlags::none()
                },
                ..file_base.clone()
            },
            SymbolEntry {
                flags: SymbolFlags {
                    visibility: SymbolVisibility::Hidden,
                    ..SymbolFlags::none()
                },
                ..file_base.clone()
            },
            SymbolEntry {
                value: 1,
                ..file_base.clone()
            },
            SymbolEntry {
                size: 1,
                ..file_base
            },
            SymbolEntry {
                name: sname,
                value: 0,
                size: 0,
                section: Some(sec),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags {
                    common: true,
                    ..SymbolFlags::none()
                },
            },
            SymbolEntry {
                name: sname,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags {
                    common: true,
                    imported: true,
                    ..SymbolFlags::none()
                },
            },
            SymbolEntry {
                name: sname,
                value: 0,
                size: 0,
                section: Some(sec),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags {
                    imported: true,
                    ..SymbolFlags::none()
                },
            },
        ] {
            let mut w = ByteWriter::new(Endianness::Little);
            let mut st = StringTable::new();
            assert!(write_symbol(&mut w, &sm, &mut st, &bad, PtrWidth::W64).is_err());
        }
        let imported_sym = SymbolEntry {
            name: sname,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::Object,
            binding: SymbolBinding::Global,
            flags: SymbolFlags {
                imported: true,
                ..SymbolFlags::none()
            },
        };
        let mut w = ByteWriter::new(Endianness::Little);
        let mut st = StringTable::new();
        assert!(write_symbol(&mut w, &sm, &mut st, &imported_sym, PtrWidth::W64).is_ok());

        let mut rv = module(TargetSpec::riscv64());
        rv.set_kind(ObjectKind::Relocatable);
        let rtext = metadata_section(
            &mut rv,
            ".text",
            SectionKind::Text,
            SectionFlags::code(),
            vec![0; 8],
        );
        let rsym_name = rv.intern("fn0").unwrap();
        let rsym = rv
            .add_symbol(SymbolEntry {
                name: rsym_name,
                value: 0,
                size: 0,
                section: Some(rtext),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        rv.add_relocation_with_width(
            Relocation {
                section: rtext,
                offset: 0,
                symbol: rsym,
                kind: RelocKind::Other(ElfRelocationType::RRiscvRelax.raw()),
                addend: 0,
            },
            4,
        )
        .unwrap();
        assert!(write(&rv).is_ok());
    }
}

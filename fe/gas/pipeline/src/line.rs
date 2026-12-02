//! Address-aware DWARF line-table emission for indexed GAS `.file` and `.loc` directives.

use crate::alloc_prelude::*;
use alloc::collections::BTreeMap;
use stratum_asm::{
    AsmItem, AsmModule, AsmSection, AsmSectionId, AsmSymbol, AsmSymbolId, Data, Expr, Fixup, Symbol,
};
use stratum_diagnostics::Span;
use stratum_gas_cfi::{DebugModel, FileEntry, LocEntry, LocOptions, LocView};
use stratum_gas_layout::Layout;
use stratum_oir::{
    Architecture, Endianness, PtrWidth, RelocKind, SectionFlags, SectionKind, SymbolBinding,
    SymbolFlags, SymbolKind,
};

const DW_LNS_COPY: u8 = 1;
const DW_LNS_ADVANCE_PC: u8 = 2;
const DW_LNS_ADVANCE_LINE: u8 = 3;
const DW_LNS_SET_FILE: u8 = 4;
const DW_LNS_SET_COLUMN: u8 = 5;
const DW_LNS_NEGATE_STMT: u8 = 6;
const DW_LNS_SET_BASIC_BLOCK: u8 = 7;
const DW_LNS_SET_PROLOGUE_END: u8 = 10;
const DW_LNS_SET_EPILOGUE_BEGIN: u8 = 11;
const DW_LNS_SET_ISA: u8 = 12;
const DW_LNE_END_SEQUENCE: u8 = 1;
const DW_LNE_SET_ADDRESS: u8 = 2;
const DW_LNE_SET_DISCRIMINATOR: u8 = 4;

const DW_LNCT_PATH: u128 = 1;
const DW_LNCT_DIRECTORY_INDEX: u128 = 2;
const DW_LNCT_MD5: u128 = 5;
const DW_FORM_UDATA: u128 = 0x0f;
const DW_FORM_DATA16: u128 = 0x1e;
const DW_FORM_LINE_STRP: u128 = 0x1f;

#[derive(Clone, Copy, Debug)]
struct LineTarget {
    endian: Endianness,
    address_size: u8,
    address_relocation: RelocKind,
    dwarf_offset_relocation: RelocKind,
    explicit_addend: bool,
}

#[derive(Clone, Debug)]
struct LocatedRow {
    section: AsmSectionId,
    offset: u64,
    source_position: u32,
    location: LocEntry,
}

#[derive(Clone, Copy, Debug)]
struct LocationCandidate {
    source_position: u32,
    section: AsmSectionId,
    offset: u64,
}

#[derive(Clone, Copy, Debug)]
struct LineFixup {
    offset: u64,
    width: u8,
    section: AsmSectionId,
    section_offset: u64,
    kind: RelocKind,
    explicit_addend: bool,
    span: Span,
}

#[derive(Debug)]
struct LineStringTable {
    section: AsmSectionId,
    base_offset: u64,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct DirectoryTable<'a> {
    ordered: Vec<&'a str>,
    indices: BTreeMap<&'a str, usize>,
}

impl<'a> DirectoryTable<'a> {
    fn from_files(files: impl Iterator<Item = &'a FileEntry>) -> Self {
        let mut ordered = Vec::new();
        let mut indices = BTreeMap::new();
        for directory in files.filter_map(|file| file.directory.as_deref()) {
            if let alloc::collections::btree_map::Entry::Vacant(entry) = indices.entry(directory) {
                let index = ordered.len();
                ordered.push(directory);
                entry.insert(index);
            }
        }
        Self { ordered, indices }
    }

    fn index(&self, directory: Option<&str>) -> Option<usize> {
        directory.and_then(|directory| self.indices.get(directory).copied())
    }
}

impl LineStringTable {
    fn append(&mut self, value: &str, span: Span) -> Result<u64, EmissionError> {
        let offset = self
            .base_offset
            .checked_add(self.bytes.len() as u64)
            .ok_or_else(|| EmissionError::new("DWARF line string offset overflows", span))?;
        if u32::try_from(offset).is_err() {
            return Err(EmissionError::new(
                "DWARF line string offset exceeds 32 bits",
                span,
            ));
        }
        append_c_string(&mut self.bytes, value);
        Ok(offset)
    }
}

#[derive(Clone, Copy, Debug)]
struct LineState {
    address: u64,
    file: u32,
    line: i128,
    column: u32,
    is_stmt: bool,
    isa: u32,
    view: u128,
}

impl Default for LineState {
    fn default() -> Self {
        Self {
            address: 0,
            file: 1,
            line: 1,
            column: 0,
            is_stmt: true,
            isa: 0,
            view: 0,
        }
    }
}

/// A line-table integration failure tied to the directive that owns it.
#[derive(Debug)]
pub(crate) struct EmissionError {
    pub(crate) message: String,
    pub(crate) span: Span,
}

impl EmissionError {
    fn new(message: impl Into<String>, span: Span) -> Self {
        Self {
            message: message.into(),
            span,
        }
    }
}

fn map_emission_error<T, E>(
    result: Result<T, E>,
    message: &'static str,
    span: Span,
) -> Result<T, EmissionError> {
    match result {
        Ok(value) => Ok(value),
        Err(_) => Err(EmissionError::new(message, span)),
    }
}

fn require_emission<T>(
    value: Option<T>,
    message: &'static str,
    span: Span,
) -> Result<T, EmissionError> {
    match value {
        Some(value) => Ok(value),
        None => Err(EmissionError::new(message, span)),
    }
}

/// Encodes retained source-line directives after instruction and data addresses are known.
pub(crate) fn attach_debug_line(
    module: &mut AsmModule,
    layout: &Layout,
    model: &DebugModel,
) -> Result<(), EmissionError> {
    let fallback_span = model
        .lines
        .locations
        .first()
        .map(|location| location.span)
        .or_else(|| {
            model
                .lines
                .files
                .iter()
                .find(|file| file.number.is_some())
                .map(|file| file.span)
        });
    let Some(fallback_span) = fallback_span else {
        return Ok(());
    };
    let target = target_profile(module, fallback_span)?;
    let files = validate_files(model, fallback_span)?;
    let mut rows = locate_rows(module, layout, model);
    add_marked_label_rows(module, layout, model, &mut rows);
    rows.sort_by_key(|row| (row.source_position, row.offset));
    let sequences = split_sequences(rows);

    let dwarf5 = files.keys().next().is_some_and(|number| *number == 0)
        || files
            .values()
            .any(|file| file.directory.is_some() || file.md5.is_some());
    let line_section = select_debug_line_section(module, layout, fallback_span)?;
    let mut string_table = if dwarf5 {
        Some(select_debug_line_string_table(
            module,
            layout,
            fallback_span,
        )?)
    } else {
        None
    };
    let mut fixups = Vec::new();
    let (mut bytes, _program_start) = line_header(
        &files,
        target,
        dwarf5,
        string_table.as_mut(),
        &mut fixups,
        fallback_span,
    )?;
    let mut view_symbols = symbol_name_index(module);
    for sequence in &sequences {
        append_sequence(
            module,
            layout,
            &mut view_symbols,
            &mut bytes,
            &mut fixups,
            sequence,
            target,
        )?;
    }
    patch_header_lengths(&mut bytes, target.endian, fallback_span)?;
    if let Some(table) = string_table {
        append_debug_line_strings(module, table, fallback_span)?;
    }
    append_debug_line(module, line_section, bytes, fixups, fallback_span)
}

fn symbol_name_index(module: &AsmModule) -> BTreeMap<Symbol, AsmSymbolId> {
    let mut symbols = BTreeMap::new();
    for (id, symbol) in module.symbols() {
        symbols.entry(symbol.name).or_insert(id);
    }
    symbols
}

#[expect(
    clippy::too_many_lines,
    reason = "the exhaustive ELF architecture table keeps family fallbacks and width validation together"
)]
fn target_profile(module: &AsmModule, span: Span) -> Result<LineTarget, EmissionError> {
    let fallback = match module.target().family {
        stratum_asm::IsaFamily::X86 => (Architecture::X86_64, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::Aarch64 => {
            (Architecture::Aarch64, Endianness::Little, PtrWidth::W64)
        }
        stratum_asm::IsaFamily::Arm => (Architecture::Arm, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Riscv => (Architecture::Riscv64, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::Mips => (Architecture::Mips, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::PowerPc => (Architecture::PowerPc, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::SystemZ => (Architecture::S390x, Endianness::Big, PtrWidth::W64),
        stratum_asm::IsaFamily::Sparc => (Architecture::Sparc, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::LoongArch => {
            (Architecture::LoongArch64, Endianness::Little, PtrWidth::W64)
        }
        stratum_asm::IsaFamily::Alpha => (Architecture::Alpha, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::PaRisc => (Architecture::PaRisc, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Ia64 => (Architecture::Ia64, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::M68k => (Architecture::M68k, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::SuperH => (Architecture::SuperH, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Xtensa => (Architecture::Xtensa, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Microblaze => {
            (Architecture::Microblaze, Endianness::Big, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::Csky => (Architecture::Csky, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Bpf => (Architecture::Bpf, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::Arc => (Architecture::Arc, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Bfin => (Architecture::Bfin, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Cr16 => (Architecture::Cr16, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Cris => (Architecture::Cris, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Kvx => (Architecture::Kvx, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::Avr => (Architecture::Avr, Endianness::Little, PtrWidth::W16),
        stratum_asm::IsaFamily::Msp430 => (Architecture::Msp430, Endianness::Little, PtrWidth::W16),
        stratum_asm::IsaFamily::Or1k => (Architecture::Or1k, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Nios2 => (Architecture::Nios2, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Nds32 => (Architecture::Nds32, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::V850 => (Architecture::V850, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Rx => (Architecture::Rx, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Rl78 => (Architecture::Rl78, Endianness::Little, PtrWidth::W16),
        stratum_asm::IsaFamily::Pru => (Architecture::Pru, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Lm32 => (Architecture::Lm32, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Moxie => (Architecture::Moxie, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Ft32 => (Architecture::Ft32, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::TileGx => (Architecture::TileGx, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::TilePro => {
            (Architecture::TilePro, Endianness::Little, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::H8300 => (Architecture::H8300, Endianness::Big, PtrWidth::W16),
        stratum_asm::IsaFamily::M32r => (Architecture::M32r, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::M32c => (Architecture::M32c, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::M68hc11 => (Architecture::M68hc11, Endianness::Big, PtrWidth::W16),
        stratum_asm::IsaFamily::Fr30 => (Architecture::Fr30, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Frv => (Architecture::Frv, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Mcore => (Architecture::Mcore, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Mn10300 => {
            (Architecture::Mn10300, Endianness::Little, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::Mep => (Architecture::Mep, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Metag => (Architecture::Metag, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Spu => (Architecture::Spu, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Tic6x => (Architecture::Tic6x, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Visium => (Architecture::Visium, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Xstormy16 => {
            (Architecture::Xstormy16, Endianness::Little, PtrWidth::W16)
        }
        stratum_asm::IsaFamily::Vax => (Architecture::Vax, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Crx => (Architecture::Crx, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::D10v => (Architecture::D10v, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::D30v => (Architecture::D30v, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Dlx => (Architecture::Dlx, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Epiphany => {
            (Architecture::Epiphany, Endianness::Little, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::Ip2k => (Architecture::Ip2k, Endianness::Big, PtrWidth::W16),
        stratum_asm::IsaFamily::Iq2000 => (Architecture::Iq2000, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Mn10200 => {
            (Architecture::Mn10200, Endianness::Little, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::Mt => (Architecture::Mt, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Pj => (Architecture::Pj, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::S12z => (Architecture::S12z, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Score => (Architecture::Score, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Xgate => (Architecture::Xgate, Endianness::Big, PtrWidth::W16),
        stratum_asm::IsaFamily::Hexagon => {
            (Architecture::Hexagon, Endianness::Little, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::Z80 => (Architecture::Z80, Endianness::Little, PtrWidth::W16),
        stratum_asm::IsaFamily::Mmix => (Architecture::Mmix, Endianness::Big, PtrWidth::W64),
        stratum_asm::IsaFamily::Ns32k => (Architecture::Ns32k, Endianness::Little, PtrWidth::W32),
        _ => {
            return Err(EmissionError::new(
                "DWARF line emission is not implemented for this target",
                span,
            ));
        }
    };
    let (architecture, endian, width) = module
        .target()
        .spec
        .map_or(fallback, |spec| (spec.arch, spec.endian, spec.ptr_width));
    let expected_width = match architecture {
        Architecture::X86_64
        | Architecture::Aarch64
        | Architecture::Riscv64
        | Architecture::Mips64
        | Architecture::PowerPc64
        | Architecture::S390x
        | Architecture::Sparc64
        | Architecture::LoongArch64
        | Architecture::Alpha
        | Architecture::PaRisc64
        | Architecture::Ia64
        | Architecture::Bpf
        | Architecture::Kvx
        | Architecture::TileGx
        | Architecture::Mmix => PtrWidth::W64,
        Architecture::Avr
        | Architecture::Msp430
        | Architecture::Rl78
        | Architecture::H8300
        | Architecture::M68hc11
        | Architecture::Xstormy16
        | Architecture::Ip2k
        | Architecture::Xgate
        | Architecture::Z80 => PtrWidth::W16,
        Architecture::X86
        | Architecture::Arm
        | Architecture::Riscv32
        | Architecture::Mips
        | Architecture::PowerPc
        | Architecture::Sparc
        | Architecture::LoongArch32
        | Architecture::PaRisc
        | Architecture::M68k
        | Architecture::SuperH
        | Architecture::Xtensa
        | Architecture::Microblaze
        | Architecture::Csky
        | Architecture::Arc
        | Architecture::Bfin
        | Architecture::Cr16
        | Architecture::Cris
        | Architecture::Or1k
        | Architecture::Nios2
        | Architecture::Nds32
        | Architecture::V850
        | Architecture::Rx
        | Architecture::Pru
        | Architecture::Lm32
        | Architecture::Moxie
        | Architecture::Ft32
        | Architecture::TilePro
        | Architecture::M32r
        | Architecture::M32c
        | Architecture::Fr30
        | Architecture::Frv
        | Architecture::Mcore
        | Architecture::Mn10300
        | Architecture::Mep
        | Architecture::Metag
        | Architecture::Spu
        | Architecture::Tic6x
        | Architecture::Visium
        | Architecture::Vax
        | Architecture::Crx
        | Architecture::D10v
        | Architecture::D30v
        | Architecture::Dlx
        | Architecture::Epiphany
        | Architecture::Iq2000
        | Architecture::Mn10200
        | Architecture::Mt
        | Architecture::Pj
        | Architecture::S12z
        | Architecture::Score
        | Architecture::Hexagon
        | Architecture::Ns32k => PtrWidth::W32,
        _ => {
            return Err(EmissionError::new(
                "DWARF line emission is not implemented for this target configuration",
                span,
            ));
        }
    };
    if width != expected_width {
        return Err(EmissionError::new(
            "DWARF line emission does not match the target address width",
            span,
        ));
    }
    let address_relocation = match (architecture, width) {
        (Architecture::Sparc, PtrWidth::W32) => RelocKind::Other(3),
        (Architecture::Sparc64, PtrWidth::W64) => RelocKind::Other(32),
        (_, PtrWidth::W64) => RelocKind::Absolute64,
        (_, PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32) => RelocKind::Absolute32,
    };
    let dwarf_offset_relocation = match architecture {
        Architecture::Sparc | Architecture::Sparc64 => RelocKind::Other(3),
        _ => RelocKind::Absolute32,
    };
    let explicit_addend = !matches!(
        architecture,
        Architecture::X86
            | Architecture::Arm
            | Architecture::Mips
            | Architecture::Bpf
            | Architecture::Score
    );
    Ok(LineTarget {
        endian,
        address_size: width.bytes(),
        address_relocation,
        dwarf_offset_relocation,
        explicit_addend,
    })
}

fn validate_files<'a>(
    model: &'a DebugModel,
    fallback_span: Span,
) -> Result<BTreeMap<u32, &'a FileEntry>, EmissionError> {
    let mut files: BTreeMap<u32, &'a FileEntry> = BTreeMap::new();
    for file in model
        .lines
        .files
        .iter()
        .filter(|file| file.number.is_some())
    {
        if file.name.contains('\0')
            || file
                .directory
                .as_deref()
                .is_some_and(|dir| dir.contains('\0'))
        {
            return Err(EmissionError::new(
                "DWARF file names cannot contain NUL bytes",
                file.span,
            ));
        }
        if let Some(md5) = file.md5.as_deref() {
            parse_md5(md5, file.span)?;
        }
        let number = file.number.unwrap_or(0);
        match files.entry(number) {
            alloc::collections::btree_map::Entry::Occupied(prior)
                if prior.get().name != file.name
                    || prior.get().directory != file.directory
                    || prior.get().md5 != file.md5 =>
            {
                return Err(EmissionError::new(
                    "DWARF file number is already assigned to a different file",
                    file.span,
                ));
            }
            alloc::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(file);
            }
            alloc::collections::btree_map::Entry::Occupied(_) => {}
        }
    }
    for location in &model.lines.locations {
        if !files.contains_key(&location.file) {
            return Err(EmissionError::new(
                "`.loc` refers to an unassigned DWARF file number",
                location.span,
            ));
        }
        if location.options.view.is_some_and(|view| view != 0) {
            return Err(EmissionError::new(
                "numeric `.loc view` can only assert view zero",
                location.span,
            ));
        }
    }
    if files.is_empty() {
        return Err(EmissionError::new(
            "DWARF line program has no indexed `.file` declaration",
            fallback_span,
        ));
    }

    let starts_at_zero = files.keys().next().is_some_and(|number| *number == 0);
    let first = u32::from(!starts_at_zero);
    let mut expected = first;
    for number in files.keys().copied() {
        if number != expected {
            return Err(EmissionError::new(
                "DWARF file numbers must not contain gaps",
                fallback_span,
            ));
        }
        expected = expected.saturating_add(1);
    }
    Ok(files)
}

fn locate_rows(module: &AsmModule, layout: &Layout, model: &DebugModel) -> Vec<LocatedRow> {
    let candidates = location_candidates(module, layout);
    let mut rows = Vec::new();
    for location in &model.lines.locations {
        let candidate =
            candidates.partition_point(|candidate| candidate.source_position < location.span.end());
        if let Some(candidate) = candidates.get(candidate) {
            rows.push(LocatedRow {
                section: candidate.section,
                offset: candidate.offset,
                source_position: location.span.start(),
                location: location.clone(),
            });
        }
    }
    rows
}

fn location_candidates(module: &AsmModule, layout: &Layout) -> Vec<LocationCandidate> {
    let mut candidates = Vec::new();
    for (section_id, section) in module.sections() {
        if !layout.section_sizes.contains_key(&section_id) {
            continue;
        }
        for item_id in &section.items {
            let span = module.span(*item_id);
            if matches!(
                module.item(*item_id),
                AsmItem::Align(_) | AsmItem::Directive(_) | AsmItem::FileLine(_)
            ) {
                continue;
            }
            let offset = layout.item_offsets.get(item_id).copied().unwrap_or(0);
            candidates.push(LocationCandidate {
                source_position: span.start(),
                section: section_id,
                offset,
            });
        }
    }
    candidates.sort_by_key(|candidate| candidate.source_position);
    candidates
}

fn add_marked_label_rows(
    module: &AsmModule,
    layout: &Layout,
    model: &DebugModel,
    rows: &mut Vec<LocatedRow>,
) {
    if model.lines.mark_label_events.is_empty() {
        return;
    }
    let mut events = model.lines.mark_label_events.iter().collect::<Vec<_>>();
    events.sort_by_key(|event| event.span.end());
    let mut locations = model.lines.locations.iter().collect::<Vec<_>>();
    locations.sort_by_key(|location| location.span.end());
    let mut row_by_address = rows
        .iter()
        .enumerate()
        .map(|(index, row)| ((row.section, row.offset), index))
        .collect::<BTreeMap<_, _>>();
    for (section_id, section) in module.sections() {
        if section.kind != SectionKind::Text {
            continue;
        }
        for item_id in &section.items {
            let AsmItem::Label(_) = module.item(*item_id) else {
                continue;
            };
            let span = module.span(*item_id);
            let event_index = events.partition_point(|event| event.span.end() <= span.start());
            let marking = event_index
                .checked_sub(1)
                .and_then(|index| events.get(index).copied())
                .is_some_and(|event| event.enabled);
            if !marking {
                continue;
            }
            let location_index =
                locations.partition_point(|location| location.span.end() <= span.start());
            let Some(active) = location_index
                .checked_sub(1)
                .and_then(|index| locations.get(index).copied())
            else {
                continue;
            };
            let offset = layout.item_offsets.get(item_id).copied().unwrap_or(0);
            if let Some(existing) = row_by_address
                .get(&(section_id, offset))
                .and_then(|index| rows.get_mut(*index))
            {
                existing.location.options.basic_block = true;
                continue;
            }
            let mut location = (*active).clone();
            location.options = persistent_options(&location.options);
            location.options.basic_block = true;
            location.span = span;
            rows.push(LocatedRow {
                section: section_id,
                offset,
                source_position: span.start(),
                location,
            });
            row_by_address.insert((section_id, offset), rows.len().saturating_sub(1));
        }
    }
}

fn persistent_options(options: &LocOptions) -> LocOptions {
    LocOptions {
        is_stmt: options.is_stmt,
        isa: options.isa,
        ..LocOptions::default()
    }
}

fn split_sequences(rows: Vec<LocatedRow>) -> Vec<Vec<LocatedRow>> {
    let mut sequences: Vec<Vec<LocatedRow>> = Vec::new();
    for row in rows {
        match sequences.last_mut() {
            Some(sequence)
                if sequence.last().is_some_and(|prior| {
                    prior.section == row.section && row.offset >= prior.offset
                }) =>
            {
                sequence.push(row);
            }
            _ => sequences.push(vec![row]),
        }
    }
    sequences
}

fn line_header(
    files: &BTreeMap<u32, &FileEntry>,
    target: LineTarget,
    dwarf5: bool,
    string_table: Option<&mut LineStringTable>,
    fixups: &mut Vec<LineFixup>,
    span: Span,
) -> Result<(Vec<u8>, usize), EmissionError> {
    let mut bytes = vec![0; 4];
    append_u16(&mut bytes, if dwarf5 { 5 } else { 3 }, target.endian);
    if dwarf5 {
        bytes.push(target.address_size);
        bytes.push(0);
    }
    let header_length_offset = bytes.len();
    bytes.extend_from_slice(&[0; 4]);
    let header_body = bytes.len();
    bytes.extend_from_slice(&[1, 1]);
    if !dwarf5 {
        bytes.pop();
    }
    bytes.push(1);
    bytes.push(0xfb);
    bytes.push(14);
    bytes.push(13);
    bytes.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]);
    if dwarf5 {
        let string_table = string_table.ok_or_else(|| {
            EmissionError::new("DWARF5 line emission has no line string table", span)
        })?;
        append_v5_files(&mut bytes, files, string_table, fixups, target, span)?;
    } else {
        append_v3_files(&mut bytes, files);
    }
    let program_start = bytes.len();
    let header_length = u32::try_from(program_start.saturating_sub(header_body));
    let message = "DWARF line header exceeds 32 bits";
    let header_length = map_emission_error(header_length, message, span)?;
    let patch = patch_u32_at(
        &mut bytes,
        header_length_offset,
        header_length,
        target.endian,
        span,
    );
    patch?;
    Ok((bytes, program_start))
}

fn append_v3_files(bytes: &mut Vec<u8>, files: &BTreeMap<u32, &FileEntry>) {
    let directories = DirectoryTable::from_files(files.values().copied());
    for directory in &directories.ordered {
        append_c_string(bytes, directory);
    }
    bytes.push(0);
    for file in files.values() {
        append_c_string(bytes, &file.name);
        let directory = directories
            .index(file.directory.as_deref())
            .map_or(0, |index| index.saturating_add(1) as u128);
        append_uleb(bytes, directory);
        append_uleb(bytes, 0);
        append_uleb(bytes, 0);
    }
    bytes.push(0);
}

fn append_v5_files(
    bytes: &mut Vec<u8>,
    files: &BTreeMap<u32, &FileEntry>,
    string_table: &mut LineStringTable,
    fixups: &mut Vec<LineFixup>,
    target: LineTarget,
    span: Span,
) -> Result<(), EmissionError> {
    let directories = DirectoryTable::from_files(files.values().copied());
    bytes.push(1);
    append_uleb(bytes, DW_LNCT_PATH);
    append_uleb(bytes, DW_FORM_LINE_STRP);
    append_uleb(bytes, directories.ordered.len() as u128);
    for directory in &directories.ordered {
        append_line_string_reference(bytes, string_table, fixups, directory, target, span)?;
    }

    let has_directory = !directories.ordered.is_empty();
    let has_md5 = files.values().any(|file| file.md5.is_some());
    bytes.push(1 + u8::from(has_directory) + u8::from(has_md5));
    append_uleb(bytes, DW_LNCT_PATH);
    append_uleb(bytes, DW_FORM_LINE_STRP);
    if has_directory {
        append_uleb(bytes, DW_LNCT_DIRECTORY_INDEX);
        append_uleb(bytes, DW_FORM_UDATA);
    }
    if has_md5 {
        append_uleb(bytes, DW_LNCT_MD5);
        append_uleb(bytes, DW_FORM_DATA16);
    }

    let mut ordered = Vec::new();
    if let Some((&1, &first)) = files.iter().next() {
        ordered.push(first);
    }
    ordered.extend(files.values().copied());
    append_uleb(bytes, ordered.len() as u128);
    for file in ordered {
        append_line_string_reference(bytes, string_table, fixups, &file.name, target, file.span)?;
        if has_directory {
            let directory = directories.index(file.directory.as_deref()).unwrap_or(0);
            append_uleb(bytes, directory as u128);
        }
        if has_md5 {
            let digest = match file.md5.as_deref() {
                Some(value) => parse_md5(value, file.span)?,
                None => [0; 16],
            };
            bytes.extend_from_slice(&digest);
        }
    }
    Ok(())
}

fn append_line_string_reference(
    bytes: &mut Vec<u8>,
    string_table: &mut LineStringTable,
    fixups: &mut Vec<LineFixup>,
    value: &str,
    target: LineTarget,
    span: Span,
) -> Result<(), EmissionError> {
    let section_offset = string_table.append(value, span)?;
    let offset = bytes.len() as u64;
    bytes.extend_from_slice(&[0; 4]);
    fixups.push(LineFixup {
        offset,
        width: 4,
        section: string_table.section,
        section_offset,
        kind: target.dwarf_offset_relocation,
        explicit_addend: target.explicit_addend,
        span,
    });
    Ok(())
}

fn parse_md5(text: &str, span: Span) -> Result<[u8; 16], EmissionError> {
    let digits = text
        .trim()
        .strip_prefix("0x")
        .or_else(|| text.trim().strip_prefix("0X"))
        .unwrap_or_else(|| text.trim());
    if digits.len() != 32 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(EmissionError::new(
            "DWARF MD5 checksum must contain exactly 16 bytes",
            span,
        ));
    }
    let mut digest = [0_u8; 16];
    for (index, slot) in digest.iter_mut().enumerate() {
        let start = index.saturating_mul(2);
        let pair = digits.get(start..start.saturating_add(2)).unwrap_or("");
        let byte = u8::from_str_radix(pair, 16);
        *slot = map_emission_error(byte, "invalid DWARF MD5 checksum", span)?;
    }
    Ok(digest)
}

fn append_sequence(
    module: &mut AsmModule,
    layout: &Layout,
    view_symbols: &mut BTreeMap<Symbol, AsmSymbolId>,
    bytes: &mut Vec<u8>,
    fixups: &mut Vec<LineFixup>,
    rows: &[LocatedRow],
    target: LineTarget,
) -> Result<(), EmissionError> {
    let Some(first) = rows.first() else {
        return Ok(());
    };
    bytes.push(0);
    append_uleb(bytes, u128::from(target.address_size).saturating_add(1));
    bytes.push(DW_LNE_SET_ADDRESS);
    let address_offset = bytes.len() as u64;
    bytes.resize(
        bytes.len().saturating_add(usize::from(target.address_size)),
        0,
    );
    fixups.push(LineFixup {
        offset: address_offset,
        width: target.address_size,
        section: first.section,
        section_offset: first.offset,
        kind: target.address_relocation,
        explicit_addend: target.explicit_addend,
        span: first.location.span,
    });

    let mut state = LineState {
        address: first.offset,
        ..LineState::default()
    };
    for row in rows {
        append_row(module, view_symbols, bytes, &mut state, row)?;
    }
    let end = layout
        .section_sizes
        .get(&first.section)
        .copied()
        .unwrap_or(state.address);
    if end < state.address {
        return Err(EmissionError::new(
            "DWARF line sequence ends before its final row",
            first.location.span,
        ));
    }
    if end != state.address {
        bytes.push(DW_LNS_ADVANCE_PC);
        append_uleb(bytes, u128::from(end - state.address));
    }
    bytes.extend_from_slice(&[0, 1, DW_LNE_END_SEQUENCE]);
    Ok(())
}

fn append_row(
    module: &mut AsmModule,
    view_symbols: &mut BTreeMap<Symbol, AsmSymbolId>,
    bytes: &mut Vec<u8>,
    state: &mut LineState,
    row: &LocatedRow,
) -> Result<(), EmissionError> {
    let location = &row.location;
    if row.offset < state.address {
        return Err(EmissionError::new(
            "DWARF line addresses are not monotonic",
            location.span,
        ));
    }
    if row.offset != state.address {
        bytes.push(DW_LNS_ADVANCE_PC);
        append_uleb(bytes, u128::from(row.offset - state.address));
    }
    let line = i128::from(location.line);
    if line != state.line {
        bytes.push(DW_LNS_ADVANCE_LINE);
        append_sleb(bytes, line - state.line);
    }
    if location.file != state.file {
        bytes.push(DW_LNS_SET_FILE);
        append_uleb(bytes, u128::from(location.file));
    }
    let column = location.column.unwrap_or(state.column);
    if column != state.column {
        bytes.push(DW_LNS_SET_COLUMN);
        append_uleb(bytes, u128::from(column));
    }
    if location
        .options
        .is_stmt
        .is_some_and(|is_stmt| is_stmt != state.is_stmt)
    {
        bytes.push(DW_LNS_NEGATE_STMT);
    }
    if location.options.basic_block {
        bytes.push(DW_LNS_SET_BASIC_BLOCK);
    }
    if location.options.prologue_end {
        bytes.push(DW_LNS_SET_PROLOGUE_END);
    }
    if location.options.epilogue_begin {
        bytes.push(DW_LNS_SET_EPILOGUE_BEGIN);
    }
    if let Some(isa) = location.options.isa
        && isa != state.isa
    {
        bytes.push(DW_LNS_SET_ISA);
        append_uleb(bytes, u128::from(isa));
    }
    if let Some(discriminator) = location.options.discriminator {
        bytes.push(0);
        let mut payload = Vec::new();
        payload.push(DW_LNE_SET_DISCRIMINATOR);
        append_uleb(&mut payload, u128::from(discriminator));
        append_uleb(bytes, payload.len() as u128);
        bytes.extend_from_slice(&payload);
    }

    let computed_view = if row.offset == state.address {
        state.view
    } else {
        0
    };
    let view = if matches!(location.options.view_extra, Some(LocView::Reset)) {
        0
    } else {
        computed_view
    };
    if location.options.view == Some(0) && location.options.view_extra.is_none() && view != 0 {
        return Err(EmissionError::new(
            "`.loc view 0` does not match the computed view",
            location.span,
        ));
    }
    if let Some(LocView::Label(name)) = &location.options.view_extra {
        define_view_symbol(module, view_symbols, name, view, location.span)?;
    }
    bytes.push(DW_LNS_COPY);
    let same_address = row.offset == state.address;
    state.address = row.offset;
    state.file = location.file;
    state.line = line;
    state.column = column;
    state.is_stmt = location.options.is_stmt.unwrap_or(state.is_stmt);
    state.isa = location.options.isa.unwrap_or(state.isa);
    state.view = if same_address {
        view.saturating_add(1)
    } else {
        1
    };
    Ok(())
}

fn define_view_symbol(
    module: &mut AsmModule,
    view_symbols: &mut BTreeMap<Symbol, AsmSymbolId>,
    name: &str,
    view: u128,
    span: Span,
) -> Result<(), EmissionError> {
    let value = u64::try_from(view);
    let value = map_emission_error(value, "DWARF view number exceeds 64 bits", span)?;
    let name = module.intern(name);
    let name = map_emission_error(name, "cannot intern DWARF view label", span)?;
    if let Some(symbol) = view_symbols.get(&name).copied() {
        let symbol = module.symbol_mut(symbol);
        if symbol.section.is_some()
            || (!symbol.flags.undefined && symbol.offset != value)
            || symbol.flags.common
        {
            return Err(EmissionError::new(
                "DWARF view label conflicts with an existing symbol",
                span,
            ));
        }
        symbol.section = None;
        symbol.offset = value;
        symbol.binding = SymbolBinding::Local;
        symbol.flags = SymbolFlags::default();
        return Ok(());
    }
    let symbol = module.add_symbol(AsmSymbol {
        name,
        section: None,
        offset: value,
        size: 0,
        kind: SymbolKind::None,
        binding: SymbolBinding::Local,
        flags: SymbolFlags::default(),
    });
    let symbol = map_emission_error(symbol, "cannot add DWARF view label", span)?;
    view_symbols.insert(name, symbol);
    Ok(())
}

fn patch_header_lengths(
    bytes: &mut [u8],
    endian: Endianness,
    span: Span,
) -> Result<(), EmissionError> {
    let length = bytes
        .len()
        .checked_sub(4)
        .and_then(|length| u32::try_from(length).ok());
    let length = require_emission(length, "DWARF line section exceeds 32 bits", span)?;
    patch_u32_at(bytes, 0, length, endian, span)
}

fn select_debug_line_section(
    module: &mut AsmModule,
    layout: &Layout,
    span: Span,
) -> Result<AsmSectionId, EmissionError> {
    let existing = module.sections().find_map(|(id, section)| {
        (module.resolve(section.name).ok() == Some(".debug_line")).then_some(id)
    });
    if let Some(section) = existing {
        let size = layout.section_sizes.get(&section).copied().ok_or_else(|| {
            EmissionError::new("cannot locate source-defined `.debug_line` section", span)
        })?;
        if size != 0 {
            return Err(EmissionError::new(
                "source-defined `.debug_line` conflicts with generated line information",
                span,
            ));
        }
        return Ok(section);
    }
    let name = module.intern(".debug_line");
    let name = map_emission_error(name, "cannot intern `.debug_line`", span)?;
    let section = module.add_section(AsmSection::new(
        name,
        SectionKind::Debug,
        1,
        SectionFlags::none(),
    ));
    map_emission_error(section, "cannot add `.debug_line` section", span)
}

fn select_debug_line_string_table(
    module: &mut AsmModule,
    layout: &Layout,
    span: Span,
) -> Result<LineStringTable, EmissionError> {
    let existing = module.sections().find_map(|(id, section)| {
        (module.resolve(section.name).ok() == Some(".debug_line_str")).then_some(id)
    });
    let (section, base_offset) = if let Some(section) = existing {
        let size = layout.section_sizes.get(&section).copied().ok_or_else(|| {
            EmissionError::new(
                "cannot locate source-defined `.debug_line_str` section",
                span,
            )
        })?;
        (section, size)
    } else {
        let name = module.intern(".debug_line_str");
        let name = map_emission_error(name, "cannot intern `.debug_line_str`", span)?;
        let mut generated = AsmSection::new(name, SectionKind::Debug, 1, SectionFlags::none());
        generated.elf.merge = true;
        generated.elf.strings = true;
        generated.elf.entsize = 1;
        let section = module.add_section(generated);
        let section = map_emission_error(section, "cannot add `.debug_line_str` section", span)?;
        (section, 0)
    };
    if u32::try_from(base_offset).is_err() {
        return Err(EmissionError::new(
            "DWARF line string table exceeds 32 bits",
            span,
        ));
    }
    Ok(LineStringTable {
        section,
        base_offset,
        bytes: Vec::new(),
    })
}

fn append_debug_line_strings(
    module: &mut AsmModule,
    table: LineStringTable,
    span: Span,
) -> Result<(), EmissionError> {
    if table.bytes.is_empty() {
        return Ok(());
    }
    let item = module.add_item(table.section, AsmItem::Data(Data::bytes(table.bytes)), span);
    map_emission_error(item, "cannot add `.debug_line_str` data", span)?;
    Ok(())
}

fn append_debug_line(
    module: &mut AsmModule,
    section: AsmSectionId,
    bytes: Vec<u8>,
    fixups: Vec<LineFixup>,
    span: Span,
) -> Result<(), EmissionError> {
    let item = module.add_item(section, AsmItem::Data(Data::bytes(bytes)), span);
    let item = map_emission_error(item, "cannot add `.debug_line` data", span)?;
    for planned in fixups {
        let fixup = Fixup {
            section,
            item,
            offset: planned.offset,
            width: planned.width,
            target: Expr::SectionOffset {
                section: planned.section,
                offset: planned.section_offset,
            },
            kind: planned.kind,
            addend: 0,
        };
        let id = module.add_fixup(fixup);
        let id = map_emission_error(id, "cannot add `.debug_line` relocation", planned.span)?;
        let tagged = module.set_fixup_explicit_addend(id, planned.explicit_addend);
        map_emission_error(tagged, "cannot tag `.debug_line` relocation", planned.span)?;
    }
    Ok(())
}

fn append_c_string(bytes: &mut Vec<u8>, value: &str) {
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
}

fn append_u16(bytes: &mut Vec<u8>, value: u16, endian: Endianness) {
    match endian {
        Endianness::Little => bytes.extend_from_slice(&value.to_le_bytes()),
        Endianness::Big => bytes.extend_from_slice(&value.to_be_bytes()),
    }
}

fn patch_u32_at(
    bytes: &mut [u8],
    offset: usize,
    value: u32,
    endian: Endianness,
    span: Span,
) -> Result<(), EmissionError> {
    let end = offset.saturating_add(4);
    let field = bytes
        .get_mut(offset..end)
        .ok_or_else(|| EmissionError::new("malformed DWARF line header", span))?;
    let encoded = match endian {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    };
    field.copy_from_slice(&encoded);
    Ok(())
}

fn append_uleb(bytes: &mut Vec<u8>, mut value: u128) {
    loop {
        let byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        bytes.push(if value == 0 { byte } else { byte | 0x80 });
        if value == 0 {
            break;
        }
    }
}

fn append_sleb(bytes: &mut Vec<u8>, mut value: i128) {
    loop {
        let byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
        bytes.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DirectoryTable, EmissionError, LineFixup, LineState, LineStringTable, LocatedRow,
        append_debug_line_strings, append_row, append_sequence, append_sleb, append_u16,
        append_uleb, attach_debug_line, line_header, map_emission_error, parse_md5, patch_u32_at,
        require_emission, select_debug_line_section, select_debug_line_string_table,
        target_profile, validate_files,
    };
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        Align, AsmItem, AsmModule, AsmSection, AsmSymbol, AsmTarget, Data, IsaFamily,
    };
    use stratum_diagnostics::{FileId, Span};
    use stratum_gas_cfi::{DebugModel, FileEntry, LocEntry, LocOptions, LocView, MarkLabelsEntry};
    use stratum_gas_layout::Layout;
    use stratum_oir::{
        Architecture, Endianness, PtrWidth, RelocKind, SectionFlags, SectionKind, SymbolBinding,
        SymbolFlags, SymbolKind, TargetSpec,
    };

    fn span(start: u32, end: u32) -> Span {
        Span::new(FileId::from_raw(0), start, end)
    }

    fn layout() -> Layout {
        Layout {
            section_sizes: BTreeMap::new(),
            item_offsets: BTreeMap::new(),
            symbol_values: BTreeMap::new(),
            fixups: Vec::new(),
            materialized_data_values: BTreeMap::new(),
        }
    }

    fn module_with_section(
        target: AsmTarget,
        name: &str,
        kind: SectionKind,
    ) -> (AsmModule, stratum_asm::AsmSectionId) {
        let mut module = AsmModule::new(target);
        let name = module.intern(name).unwrap();
        let section = module
            .add_section(AsmSection::new(name, kind, 1, SectionFlags::none()))
            .unwrap();
        (module, section)
    }

    fn file(number: u32, name: &str, at: Span) -> FileEntry {
        FileEntry {
            number: Some(number),
            name: String::from(name),
            directory: None,
            md5: None,
            span: at,
        }
    }

    #[test]
    fn directory_indices_scale_and_preserve_first_seen_order() {
        const DIRECTORY_COUNT: u32 = 16_384;
        let span = Span::point(FileId::from_raw(0), 0);
        let mut files = (0..DIRECTORY_COUNT)
            .map(|index| FileEntry {
                number: Some(index),
                name: alloc::format!("file_{index}.c"),
                directory: Some(alloc::format!("dir_{index}")),
                md5: None,
                span,
            })
            .collect::<Vec<_>>();
        files.push(FileEntry {
            number: Some(DIRECTORY_COUNT),
            name: String::from("duplicate.c"),
            directory: Some(String::from("dir_0")),
            md5: None,
            span,
        });

        let directories = DirectoryTable::from_files(files.iter());
        let directory_count = usize::try_from(DIRECTORY_COUNT).unwrap_or(0);
        assert_eq!(directories.ordered.len(), directory_count);
        for (expected, file) in files.iter().take(directory_count).enumerate() {
            assert_eq!(directories.index(file.directory.as_deref()), Some(expected));
        }
        assert_eq!(directories.index(Some("dir_0")), Some(0));
        assert_eq!(directories.index(None), None);
    }

    #[test]
    fn target_profiles_cover_fallbacks_relocations_and_rejections() {
        for (family, width) in [
            (IsaFamily::X86, 8),
            (IsaFamily::Aarch64, 8),
            (IsaFamily::Arm, 4),
            (IsaFamily::Riscv, 8),
            (IsaFamily::Mips, 4),
            (IsaFamily::PowerPc, 4),
            (IsaFamily::SystemZ, 8),
            (IsaFamily::Sparc, 4),
        ] {
            let module = AsmModule::new(AsmTarget::new(family));
            assert_eq!(
                target_profile(&module, span(0, 1)).unwrap().address_size,
                width
            );
        }

        for (spec, address, offset) in [
            (
                TargetSpec::sparc(),
                RelocKind::Other(3),
                RelocKind::Other(3),
            ),
            (
                TargetSpec::sparc64(),
                RelocKind::Other(32),
                RelocKind::Other(3),
            ),
            (
                TargetSpec::aarch64(),
                RelocKind::Absolute64,
                RelocKind::Absolute32,
            ),
            (
                TargetSpec::arm(),
                RelocKind::Absolute32,
                RelocKind::Absolute32,
            ),
        ] {
            let profile =
                target_profile(&AsmModule::new(AsmTarget::from_spec(spec)), span(0, 1)).unwrap();
            assert_eq!(profile.address_relocation, address);
            assert_eq!(profile.dwarf_offset_relocation, offset);
        }

        let unsupported = AsmModule::new(AsmTarget::new(IsaFamily::Other(0xffff)));
        assert!(target_profile(&unsupported, span(0, 1)).is_err());

        let narrow = AsmModule::new(AsmTarget::from_spec(TargetSpec::new(
            Architecture::X86,
            Endianness::Little,
            PtrWidth::W16,
        )));
        assert!(target_profile(&narrow, span(0, 1)).is_err());

        let mut mismatched = AsmTarget::new(IsaFamily::X86);
        mismatched.spec = Some(TargetSpec::wasm32());
        assert!(target_profile(&AsmModule::new(mismatched), span(0, 1)).is_err());
    }

    #[test]
    fn file_validation_rejects_ambiguous_and_malformed_programs() {
        let fallback = span(90, 91);
        let mut model = DebugModel::default();
        assert!(validate_files(&model, fallback).is_err());

        model.lines.files.push(file(1, "bad\0name", span(0, 1)));
        assert!(validate_files(&model, fallback).is_err());

        model.lines.files.clear();
        model.lines.files.push(file(1, "a.c", span(0, 1)));
        model.lines.files.push(file(1, "a.c", span(1, 2)));
        assert_eq!(validate_files(&model, fallback).unwrap().len(), 1);
        model.lines.files.get_mut(1).unwrap().directory = Some(String::from("src"));
        assert!(validate_files(&model, fallback).is_err());

        model.lines.files = vec![file(1, "a.c", span(0, 1)), file(3, "c.c", span(2, 3))];
        assert!(validate_files(&model, fallback).is_err());

        model.lines.files = vec![file(1, "a.c", span(0, 1))];
        model.lines.locations.push(LocEntry {
            file: 2,
            line: 1,
            column: None,
            options: LocOptions::default(),
            span: fallback,
        });
        assert!(validate_files(&model, fallback).is_err());
        model.lines.locations.first_mut().unwrap().file = 1;
        model.lines.locations.first_mut().unwrap().options.view = Some(2);
        assert!(validate_files(&model, fallback).is_err());

        assert!(parse_md5("0X00112233445566778899aabbccddeeff", fallback).is_ok());
        assert!(parse_md5("0011", fallback).is_err());
    }

    #[test]
    fn string_tables_headers_and_integer_helpers_cover_bounds_and_endianness() {
        let (module, section) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".debug_line_str",
            SectionKind::Debug,
        );
        let mut table = LineStringTable {
            section,
            base_offset: u64::from(u32::MAX) + 1,
            bytes: Vec::new(),
        };
        assert!(table.append("x", span(0, 1)).is_err());
        table.base_offset = u64::MAX;
        table.bytes.push(0);
        assert!(table.append("x", span(0, 1)).is_err());

        let target = target_profile(&module, span(0, 1)).unwrap();
        let source_file = file(1, "a.c", span(0, 1));
        let files = BTreeMap::from([(1, &source_file)]);
        let mut fixups = Vec::new();
        assert!(line_header(&files, target, true, None, &mut fixups, span(0, 1)).is_err());

        let mut bytes = Vec::new();
        append_u16(&mut bytes, 0x1234, Endianness::Big);
        append_uleb(&mut bytes, 0x80);
        append_sleb(&mut bytes, -65);
        assert_eq!(bytes.get(..2), Some([0x12, 0x34].as_slice()));
        assert_eq!(bytes.get(2..4), Some([0x80, 0x01].as_slice()));
        assert_eq!(bytes.get(4..), Some([0xbf, 0x7f].as_slice()));
        assert!(patch_u32_at(&mut [0; 3], 0, 1, Endianness::Little, span(0, 1)).is_err());
        let mut word = [0; 4];
        patch_u32_at(&mut word, 0, 0x1234_5678, Endianness::Big, span(0, 1)).unwrap();
        assert_eq!(word, [0x12, 0x34, 0x56, 0x78]);
    }

    #[test]
    fn row_state_machine_covers_flags_views_and_failure_modes() {
        let (mut module, section) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let mut symbols = BTreeMap::new();
        let mut bytes = Vec::new();
        let mut state = LineState::default();
        let options = LocOptions {
            basic_block: true,
            prologue_end: true,
            epilogue_begin: true,
            is_stmt: Some(false),
            isa: Some(3),
            discriminator: Some(9),
            view: None,
            view_extra: Some(LocView::Label(String::from(".LV0"))),
        };
        let row = LocatedRow {
            section,
            offset: 4,
            source_position: 1,
            location: LocEntry {
                file: 2,
                line: 8,
                column: Some(5),
                options,
                span: span(1, 2),
            },
        };
        append_row(&mut module, &mut symbols, &mut bytes, &mut state, &row).unwrap();
        assert_eq!(state.address, 4);
        assert_eq!(state.view, 1);

        let mut reset = row.clone();
        reset.location.options = LocOptions {
            view_extra: Some(LocView::Reset),
            ..LocOptions::default()
        };
        append_row(&mut module, &mut symbols, &mut bytes, &mut state, &reset).unwrap();

        let mut asserted_zero = reset.clone();
        asserted_zero.location.options = LocOptions {
            view: Some(0),
            ..LocOptions::default()
        };
        assert!(
            append_row(
                &mut module,
                &mut symbols,
                &mut bytes,
                &mut state,
                &asserted_zero,
            )
            .is_err()
        );

        let mut backwards = row;
        backwards.offset = 3;
        assert!(
            append_row(
                &mut module,
                &mut symbols,
                &mut bytes,
                &mut state,
                &backwards,
            )
            .is_err()
        );

        let existing_name = module.intern(".LVconflict").unwrap();
        let existing = module
            .add_symbol(AsmSymbol {
                name: existing_name,
                section: Some(section),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        symbols.insert(existing_name, existing);
        let mut conflict = reset;
        conflict.offset = state.address;
        conflict.location.options.view_extra = Some(LocView::Label(String::from(".LVconflict")));
        assert!(append_row(&mut module, &mut symbols, &mut bytes, &mut state, &conflict,).is_err());

        let undefined_name = module.intern(".LVundefined").unwrap();
        let undefined = module
            .add_symbol(AsmSymbol {
                name: undefined_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        symbols.insert(undefined_name, undefined);
        conflict.location.options.view_extra = Some(LocView::Label(String::from(".LVundefined")));
        append_row(&mut module, &mut symbols, &mut bytes, &mut state, &conflict).unwrap();
        assert!(!module.symbol(undefined).flags.undefined);
    }

    #[test]
    fn sequence_and_section_selection_reject_inconsistent_layouts() {
        let (mut module, section) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let target = target_profile(&module, span(0, 1)).unwrap();
        let mut symbols = BTreeMap::new();
        let mut bytes = Vec::new();
        let mut fixups = Vec::new();
        assert!(
            append_sequence(
                &mut module,
                &layout(),
                &mut symbols,
                &mut bytes,
                &mut fixups,
                &[],
                target,
            )
            .is_ok()
        );
        let row = LocatedRow {
            section,
            offset: 8,
            source_position: 1,
            location: LocEntry {
                file: 1,
                line: 1,
                column: None,
                options: LocOptions::default(),
                span: span(1, 2),
            },
        };
        let mut short = layout();
        short.section_sizes.insert(section, 4);
        assert!(
            append_sequence(
                &mut module,
                &short,
                &mut symbols,
                &mut bytes,
                &mut fixups,
                &[row],
                target,
            )
            .is_err()
        );

        let name = module.intern(".debug_line").unwrap();
        let debug = module
            .add_section(AsmSection::new(
                name,
                SectionKind::Debug,
                1,
                SectionFlags::none(),
            ))
            .unwrap();
        assert!(select_debug_line_section(&mut module, &layout(), span(0, 1)).is_err());
        let mut nonempty = layout();
        nonempty.section_sizes.insert(debug, 1);
        assert!(select_debug_line_section(&mut module, &nonempty, span(0, 1)).is_err());

        let string_name = module.intern(".debug_line_str").unwrap();
        let strings = module
            .add_section(AsmSection::new(
                string_name,
                SectionKind::Debug,
                1,
                SectionFlags::none(),
            ))
            .unwrap();
        assert!(select_debug_line_string_table(&mut module, &layout(), span(0, 1)).is_err());
        let mut oversized = layout();
        oversized
            .section_sizes
            .insert(strings, u64::from(u32::MAX) + 1);
        assert!(select_debug_line_string_table(&mut module, &oversized, span(0, 1)).is_err());

        let empty = LineStringTable {
            section: strings,
            base_offset: 0,
            bytes: Vec::new(),
        };
        assert!(append_debug_line_strings(&mut module, empty, span(0, 1)).is_ok());

        let (mut reusable, existing) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".debug_line",
            SectionKind::Debug,
        );
        let mut zero = layout();
        zero.section_sizes.insert(existing, 0);
        assert_eq!(
            select_debug_line_section(&mut reusable, &zero, span(0, 1)).unwrap(),
            existing
        );
    }

    #[test]
    fn dwarf3_and_dwarf5_file_headers_cover_directory_numbering() {
        let module = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let target = target_profile(&module, span(0, 1)).unwrap();
        let mut first = file(1, "one.c", span(0, 1));
        first.directory = Some(String::from("src"));
        let files = BTreeMap::from([(1, &first)]);
        let mut fixups = Vec::new();
        let (dwarf3, _) =
            line_header(&files, target, false, None, &mut fixups, span(0, 1)).unwrap();
        assert_eq!(dwarf3.get(4..6), Some([3, 0].as_slice()));

        let big_module = AsmModule::new(AsmTarget::from_spec(TargetSpec::mips()));
        let big_target = target_profile(&big_module, span(0, 1)).unwrap();
        let (big_dwarf3, _) =
            line_header(&files, big_target, false, None, &mut fixups, span(0, 1)).unwrap();
        assert_eq!(big_dwarf3.get(4..6), Some([0, 3].as_slice()));

        let (mut owner, section) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".debug_line_str",
            SectionKind::Debug,
        );
        let mut first = file(1, "one.c", span(0, 1));
        first.directory = Some(String::from("src"));
        first.md5 = Some(String::from("00112233445566778899aabbccddeeff"));
        let second = file(2, "two.c", span(1, 2));
        let files = BTreeMap::from([(1, &first), (2, &second)]);
        let mut table = LineStringTable {
            section,
            base_offset: 0,
            bytes: Vec::new(),
        };
        let mut fixups = Vec::new();
        let (dwarf5, _) = line_header(
            &files,
            target,
            true,
            Some(&mut table),
            &mut fixups,
            span(0, 1),
        )
        .unwrap();
        assert_eq!(dwarf5.get(4..6), Some([5, 0].as_slice()));
        assert_ne!(table.bytes, [] as [u8; 0]);
        append_debug_line_strings(&mut owner, table, span(0, 1)).unwrap();

        let files_without_md5 = BTreeMap::from([(2, &second)]);
        let mut table = LineStringTable {
            section,
            base_offset: 0,
            bytes: Vec::new(),
        };
        let mut fixups = Vec::new();
        line_header(
            &files_without_md5,
            target,
            true,
            Some(&mut table),
            &mut fixups,
            span(0, 1),
        )
        .unwrap();
    }

    #[test]
    fn sequence_advances_to_the_laid_out_section_end() {
        let (mut module, section) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let target = target_profile(&module, span(0, 1)).unwrap();
        let row = LocatedRow {
            section,
            offset: 0,
            source_position: 1,
            location: LocEntry {
                file: 1,
                line: 1,
                column: None,
                options: LocOptions::default(),
                span: span(1, 2),
            },
        };
        let mut positions = layout();
        positions.section_sizes.insert(section, 9);
        let mut symbols = BTreeMap::new();
        let mut bytes = Vec::new();
        let mut fixups = Vec::new();
        append_sequence(
            &mut module,
            &positions,
            &mut symbols,
            &mut bytes,
            &mut fixups,
            &[row],
            target,
        )
        .unwrap();
        assert!(bytes.windows(2).any(|window| window == [2, 9]));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the end-to-end fixture keeps marked-label ordering and DWARF5 metadata together"
    )]
    fn attachment_emits_dwarf5_rows_marked_labels_and_relocations() {
        let (mut module, section) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let item = module
            .add_item(
                section,
                AsmItem::Data(Data::bytes(vec![0x90; 4])),
                span(20, 21),
            )
            .unwrap();
        let early_name = module.intern(".Learly").unwrap();
        let early = module
            .add_symbol(AsmSymbol {
                name: early_name,
                section: Some(section),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        let early_item = module
            .add_item(section, AsmItem::Label(early), span(5, 6))
            .unwrap();
        let align_item = module
            .add_item(
                section,
                AsmItem::Align(Align {
                    bytes: 1,
                    fill: None,
                }),
                span(6, 7),
            )
            .unwrap();
        let label_name = module.intern(".Lmarked").unwrap();
        let label = module
            .add_symbol(AsmSymbol {
                name: label_name,
                section: Some(section),
                offset: 4,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        let label_item = module
            .add_item(section, AsmItem::Label(label), span(30, 31))
            .unwrap();
        let inserted_name = module.intern(".Linserted").unwrap();
        let inserted = module
            .add_symbol(AsmSymbol {
                name: inserted_name,
                section: Some(section),
                offset: 2,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        let inserted_item = module
            .add_item(section, AsmItem::Label(inserted), span(22, 23))
            .unwrap();
        let disabled_name = module.intern(".Ldisabled").unwrap();
        let disabled = module
            .add_symbol(AsmSymbol {
                name: disabled_name,
                section: Some(section),
                offset: 4,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        let disabled_item = module
            .add_item(section, AsmItem::Label(disabled), span(40, 41))
            .unwrap();
        let mut addresses = layout();
        addresses.item_offsets.insert(item, 0);
        addresses.item_offsets.insert(early_item, 0);
        addresses.item_offsets.insert(align_item, 0);
        addresses.item_offsets.insert(label_item, 4);
        addresses.item_offsets.insert(inserted_item, 2);
        addresses.item_offsets.insert(disabled_item, 4);
        addresses.section_sizes.insert(section, 4);

        let mut model = DebugModel::default();
        let mut source_file = file(0, "main.c", span(0, 1));
        source_file.directory = Some(String::from("src"));
        source_file.md5 = Some(String::from("00112233445566778899aabbccddeeff"));
        model.lines.files.push(source_file);
        model.lines.locations.push(LocEntry {
            file: 0,
            line: 7,
            column: Some(3),
            options: LocOptions::default(),
            span: span(10, 11),
        });
        model.lines.locations.push(LocEntry {
            file: 0,
            line: 8,
            column: None,
            options: LocOptions::default(),
            span: span(25, 26),
        });
        model.lines.mark_label_events.push(MarkLabelsEntry {
            enabled: true,
            span: span(2, 3),
        });
        model.lines.mark_label_events.push(MarkLabelsEntry {
            enabled: true,
            span: span(12, 13),
        });
        model.lines.mark_label_events.push(MarkLabelsEntry {
            enabled: false,
            span: span(35, 36),
        });

        let data_name = module.intern(".data").unwrap();
        module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();

        attach_debug_line(&mut module, &addresses, &model).unwrap();
        assert!(
            module
                .sections()
                .any(|(_, section)| { module.resolve(section.name).ok() == Some(".debug_line") })
        );
        assert!(
            module.sections().any(|(_, section)| {
                module.resolve(section.name).ok() == Some(".debug_line_str")
            })
        );
        assert!(module.fixups().count() >= 3);

        assert!(
            attach_debug_line(
                &mut AsmModule::new(AsmTarget::new(IsaFamily::X86)),
                &layout(),
                &DebugModel::default()
            )
            .is_ok()
        );

        let mut files_only = DebugModel::default();
        files_only
            .lines
            .files
            .push(file(1, "declarations.c", span(20, 21)));
        assert!(
            attach_debug_line(
                &mut AsmModule::from_target_spec(TargetSpec::x86_64()),
                &layout(),
                &files_only,
            )
            .is_ok()
        );
    }

    #[test]
    fn attachment_emits_a_dwarf3_program_without_a_string_table() {
        let (mut module, section) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let item = module
            .add_item(
                section,
                AsmItem::Data(Data::bytes(vec![0x90])),
                span(10, 11),
            )
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(item, 0);
        positions.section_sizes.insert(section, 1);
        let mut model = DebugModel::default();
        model.lines.files.push(file(1, "main.c", span(0, 1)));
        model.lines.locations.push(LocEntry {
            file: 1,
            line: 1,
            column: None,
            options: LocOptions::default(),
            span: span(2, 3),
        });
        attach_debug_line(&mut module, &positions, &model).unwrap();
        assert!(
            !module.sections().any(|(_, section)| {
                module.resolve(section.name).ok() == Some(".debug_line_str")
            })
        );
    }

    #[test]
    fn attachment_propagates_string_header_and_sequence_failures() {
        fn model(dwarf5: bool) -> DebugModel {
            let mut model = DebugModel::default();
            let mut source = file(u32::from(!dwarf5), "main.c", span(0, 1));
            if dwarf5 {
                source.directory = Some(String::from("src"));
            }
            model.lines.files.push(source);
            model.lines.locations.push(LocEntry {
                file: u32::from(!dwarf5),
                line: 1,
                column: None,
                options: LocOptions::default(),
                span: span(2, 3),
            });
            model
        }

        let (mut missing_layout, text) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let item = missing_layout
            .add_item(text, AsmItem::Data(Data::bytes(vec![0x90])), span(10, 11))
            .unwrap();
        let strings = missing_layout.intern(".debug_line_str").unwrap();
        missing_layout
            .add_section(AsmSection::new(
                strings,
                SectionKind::Debug,
                1,
                SectionFlags::none(),
            ))
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(item, 0);
        positions.section_sizes.insert(text, 1);
        assert!(attach_debug_line(&mut missing_layout, &positions, &model(true)).is_err());

        let (mut overflowing_header, text) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let item = overflowing_header
            .add_item(text, AsmItem::Data(Data::bytes(vec![0x90])), span(10, 11))
            .unwrap();
        let strings = overflowing_header.intern(".debug_line_str").unwrap();
        let strings = overflowing_header
            .add_section(AsmSection::new(
                strings,
                SectionKind::Debug,
                1,
                SectionFlags::none(),
            ))
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(item, 0);
        positions.section_sizes.insert(text, 1);
        positions.section_sizes.insert(strings, u64::from(u32::MAX));
        assert!(attach_debug_line(&mut overflowing_header, &positions, &model(true)).is_err());

        let (mut short_section, text) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let item = short_section
            .add_item(text, AsmItem::Data(Data::bytes(vec![0x90])), span(10, 11))
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(item, 8);
        positions.section_sizes.insert(text, 4);
        assert!(attach_debug_line(&mut short_section, &positions, &model(false)).is_err());
    }

    #[test]
    fn emission_errors_retain_their_message_and_span() {
        assert!(map_emission_error::<(), ()>(Ok(()), "mapped", span(4, 5)).is_ok());
        assert!(map_emission_error::<(), ()>(Err(()), "mapped", span(4, 5)).is_err());
        assert!(require_emission(Some(()), "required", span(4, 5)).is_ok());
        assert!(require_emission::<()>(None, "required", span(4, 5)).is_err());
        let error = EmissionError::new("line failure", span(4, 5));
        assert_eq!(error.message, "line failure");
        assert_eq!(error.span, span(4, 5));
        let fixup = LineFixup {
            offset: 1,
            width: 4,
            section: stratum_asm::AsmSectionId::from_raw(0),
            section_offset: 2,
            kind: RelocKind::Absolute32,
            explicit_addend: true,
            span: error.span,
        };
        assert_eq!(fixup.offset, 1);

        // Trailing .loc after the last item produces no located row.
        let (mut module, text) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let item = module
            .add_item(text, AsmItem::Data(Data::bytes(vec![0x90])), span(1, 2))
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(item, 0);
        positions.section_sizes.insert(text, 1);
        let mut trailing_model = DebugModel::default();
        trailing_model.lines.locations.push(LocEntry {
            file: 1,
            line: 10,
            column: None,
            options: LocOptions::default(),
            span: span(50, 60),
        });
        assert!(super::locate_rows(&module, &positions, &trailing_model).is_empty());
    }

    #[test]
    fn dwarf5_directory_validation_md5_and_sleb_boundaries() {
        // File number 1 with a directory (and no file 0) triggers DWARF 5 via file.directory.
        let (mut module, section) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let item = module
            .add_item(
                section,
                AsmItem::Data(Data::bytes(vec![0x90])),
                span(10, 11),
            )
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(item, 0);
        positions.section_sizes.insert(section, 1);
        let mut model = DebugModel::default();
        let mut dir_file = file(1, "main.c", span(0, 1));
        dir_file.directory = Some(String::from("src"));
        model.lines.files.push(dir_file);
        model.lines.locations.push(LocEntry {
            file: 1,
            line: 1,
            column: None,
            options: LocOptions::default(),
            span: span(2, 3),
        });
        attach_debug_line(&mut module, &positions, &model).unwrap();
        assert!(
            module
                .sections()
                .any(|(_, sec)| { module.resolve(sec.name).ok() == Some(".debug_line_str") })
        );

        // Directory containing NUL byte is rejected.
        let mut nul_dir_model = DebugModel::default();
        let mut nul_dir = file(1, "ok.c", span(0, 1));
        nul_dir.directory = Some(String::from("bad\0dir"));
        nul_dir_model.lines.files.push(nul_dir);
        assert!(validate_files(&nul_dir_model, span(0, 1)).is_err());

        // Reassigning a file number with the same name and directory but a different MD5 fails.
        let mut md5_conflict = DebugModel::default();
        let mut first = file(1, "main.c", span(0, 1));
        first.directory = Some(String::from("src"));
        first.md5 = Some(String::from("0123456789abcdef0123456789abcdef"));
        let mut second = first.clone();
        second.md5 = Some(String::from("fedcba9876543210fedcba9876543210"));
        md5_conflict.lines.files.push(first);
        md5_conflict.lines.files.push(second);
        assert!(validate_files(&md5_conflict, span(0, 1)).is_err());

        // 32-character non-hex MD5 string fails validation.
        assert!(parse_md5("0123456789abcdef0123456789abcdez", span(0, 1)).is_err());

        // SLEB128 sign-extension boundary values (64 needs 0x00, -65 needs 0x7f).
        let mut sleb = Vec::new();
        append_sleb(&mut sleb, 64);
        assert_eq!(sleb, [0xc0, 0x00]);
        sleb.clear();
        append_sleb(&mut sleb, -65);
        assert_eq!(sleb, [0xbf, 0x7f]);
    }

    #[test]
    fn sequence_splitting_row_options_and_view_symbol_conflicts() {
        let sec0 = stratum_asm::AsmSectionId::from_raw(0);
        let sec1 = stratum_asm::AsmSectionId::from_raw(1);
        let make_row = |section, offset, pos| LocatedRow {
            section,
            offset,
            source_position: pos,
            location: LocEntry {
                file: 1,
                line: 1,
                column: None,
                options: LocOptions::default(),
                span: span(pos, pos + 1),
            },
        };
        let split = super::split_sequences(vec![
            make_row(sec0, 8, 0),
            make_row(sec1, 16, 1),
            make_row(sec1, 4, 2),
        ]);
        assert_eq!(split.len(), 3);

        // append_row: unchanged isa, valid view 0, and view 0 combined with view_extra.
        let (mut module, section) = module_with_section(
            AsmTarget::from_spec(TargetSpec::x86_64()),
            ".text",
            SectionKind::Text,
        );
        let mut symbols = BTreeMap::new();
        let mut bytes = Vec::new();
        let mut state = LineState::default();
        let mut row = make_row(section, 0, 0);
        row.location.options.isa = Some(0);
        row.location.options.view = Some(0);
        append_row(&mut module, &mut symbols, &mut bytes, &mut state, &row).unwrap();
        assert_eq!(state.isa, 0);

        // view == Some(0) with view_extra == Some(Reset) bypasses the numeric view-0 check.
        row.location.options.view_extra = Some(LocView::Reset);
        append_row(&mut module, &mut symbols, &mut bytes, &mut state, &row).unwrap();

        // Existing absolute defined symbol with matching offset succeeds.
        let same_name = module.intern(".LVsame").unwrap();
        let same_id = module
            .add_symbol(AsmSymbol {
                name: same_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        symbols.insert(same_name, same_id);
        super::define_view_symbol(&mut module, &mut symbols, ".LVsame", 0, span(0, 1)).unwrap();

        // Existing absolute defined symbol with differing offset fails.
        assert!(
            super::define_view_symbol(&mut module, &mut symbols, ".LVsame", 1, span(0, 1)).is_err()
        );

        // Existing common symbol fails.
        let common_name = module.intern(".LVcommon").unwrap();
        let mut common_flags = SymbolFlags::undefined();
        common_flags.common = true;
        let common_id = module
            .add_symbol(AsmSymbol {
                name: common_name,
                section: None,
                offset: 0,
                size: 4,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: common_flags,
            })
            .unwrap();
        symbols.insert(common_name, common_id);
        assert!(
            super::define_view_symbol(&mut module, &mut symbols, ".LVcommon", 0, span(0, 1))
                .is_err()
        );
    }
}

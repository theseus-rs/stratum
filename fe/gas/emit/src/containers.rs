//! Non-ELF relocatable object container writers: Mach-O, COFF (PE/TI/Z8000), `a.out`, and WebAssembly.
//!
//! Call [`write_macho`], [`write_coff`], [`write_aout`], or [`write_wasm`] directly, or use
//! [`write_object`] and [`write_default_object`] to dispatch across ELF and non-ELF formats.

use crate::alloc_prelude::*;
use crate::error::{Error, ErrorKind, Result};
use crate::writer::{
    MAX_EMITTED_OBJECT_SIZE, MaterializedSection, align_up, ensure_budget,
    materialize_sections_for_container, merged_fixups_for_container, resolve_fixup_offset,
    u64_from_len, write_elf,
};
use alloc::collections::BTreeMap;
use stratum_asm::{AsmModule, AsmSectionId, AsmSymbolId, Expr, FixupId};
use stratum_gas_layout::Layout;
use stratum_oir::{
    Architecture, BinaryFormat, Endianness, RelocKind, SectionFlags, SymbolBinding, SymbolKind,
};

// ---------------------------------------------------------------------------
// Endian-aware integer and buffer helpers
// ---------------------------------------------------------------------------

fn push_u16(out: &mut Vec<u8>, value: u16, big_endian: bool) {
    if big_endian {
        out.extend_from_slice(&value.to_be_bytes());
    } else {
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn push_i16(out: &mut Vec<u8>, value: i16, big_endian: bool) {
    if big_endian {
        out.extend_from_slice(&value.to_be_bytes());
    } else {
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn push_u32(out: &mut Vec<u8>, value: u32, big_endian: bool) {
    if big_endian {
        out.extend_from_slice(&value.to_be_bytes());
    } else {
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn push_u64(out: &mut Vec<u8>, value: u64, big_endian: bool) {
    if big_endian {
        out.extend_from_slice(&value.to_be_bytes());
    } else {
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn fixed_ascii<const N: usize>(text: &str) -> [u8; N] {
    let mut buf = [0u8; N];
    for (dst, &src) in buf.iter_mut().zip(text.as_bytes()) {
        *dst = src;
    }
    buf
}

fn push_fixed_ascii<const N: usize>(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&fixed_ascii::<N>(text));
}

fn coff_offset_name(offset: u32, big_endian: bool) -> [u8; 8] {
    let [b0, b1, b2, b3] = if big_endian {
        offset.to_be_bytes()
    } else {
        offset.to_le_bytes()
    };
    [0, 0, 0, 0, b0, b1, b2, b3]
}

fn u32_bounded(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn u32_len_bounded(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn u16_bounded(value: usize) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

fn usize_bounded(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

fn align_up_bounded(value: u64, alignment: u64) -> u64 {
    align_up(value, alignment).unwrap_or(u64::MAX)
}

fn reserve_object(total: u64, limit: u64) -> Result<Vec<u8>> {
    if total > limit {
        return Err(Error::new(ErrorKind::OutputTooLarge));
    }
    let mut out = Vec::new();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "total is pre-checked against limit above; preallocation is best-effort"
    )]
    let _ = ensure_budget(&mut out, usize_bounded(total));
    Ok(out)
}

fn pad_to_offset(out: &mut Vec<u8>, target: usize) {
    if out.len() < target {
        out.resize(target, 0);
    }
}

/// Resolves a module symbol's offset, preferring `layout.symbol_values`.
fn resolved_symbol_offset(layout: &Layout, id: AsmSymbolId, fallback: u64) -> u64 {
    layout
        .symbol_values
        .get(&id)
        .map_or(fallback, |resolved| resolved.offset)
}

/// Resolves a fixup target to its 0-based symbol table index, if it references a named symbol.
fn lookup_fixup_symbol(
    module: &AsmModule,
    sym_by_id: &BTreeMap<AsmSymbolId, u32>,
    sym_by_name: &BTreeMap<stratum_arena::Symbol, u32>,
    fixup_id: Option<FixupId>,
    target: &Expr,
) -> Result<Option<u32>> {
    if let Some(id) = fixup_id.and_then(|fid| module.fixup_symbol(fid)) {
        return sym_by_id
            .get(&id)
            .copied()
            .ok_or(Error::new(ErrorKind::DanglingReference))
            .map(Some);
    }
    match target {
        Expr::Symbol(name) => sym_by_name
            .get(name)
            .copied()
            .ok_or(Error::new(ErrorKind::DanglingReference))
            .map(Some),
        Expr::SectionOffset { .. } | Expr::Integer(0) => Ok(None),
        _ => Err(Error::new(ErrorKind::Unsupported)),
    }
}

/// Ensures at least a default `.text` section is present when the module has no sections.
fn materialize_or_default(
    module: &AsmModule,
    layout: &Layout,
    arch: Architecture,
    big_endian: bool,
) -> Result<Vec<MaterializedSection>> {
    let mut sections = materialize_sections_for_container(module, layout, arch, big_endian)?;
    if sections.is_empty() {
        sections.push(MaterializedSection {
            source: AsmSectionId::from_raw(u32::MAX),
            name: String::from(".text"),
            flags: SectionFlags::code(),
            addralign: 1,
            content: Vec::new(),
            size: 0,
            nobits: false,
        });
    }
    Ok(sections)
}

// ===========================================================================
// 1. Mach-O Object Writer (32/64-bit, LE/BE, MH_OBJECT)
// ===========================================================================

const MH_MAGIC: u32 = 0xfeed_face;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_OBJECT: u32 = 1;
const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_SEGMENT_64: u32 = 0x19;

const CPU_TYPE_I386: u32 = 0x0000_0007;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM: u32 = 0x0000_000c;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_TYPE_POWERPC: u32 = 0x0000_0012;
const CPU_TYPE_POWERPC64: u32 = 0x0100_0012;

const S_REGULAR: u32 = 0x0;
const S_ZEROFILL: u32 = 0x1;
const S_TEXT_FLAGS: u32 = 0x8000_0400;

const N_EXT: u8 = 0x01;
const N_UNDF: u8 = 0x00;
const N_ABS: u8 = 0x02;
const N_SECT: u8 = 0x0e;
const N_WEAK_DEF: u16 = 0x0080;

struct MachoSym {
    strx: u32,
    n_type: u8,
    n_sect: u8,
    n_desc: u16,
    n_value: u64,
}

struct MachoSectionPlan {
    sec: MaterializedSection,
    vmaddr: u64,
    fileoff: u32,
    reloff: u32,
    relocs: Vec<(u32, u32)>,
}

fn macho_arch_info(arch: Architecture) -> Result<(bool, u32, u32)> {
    match arch {
        Architecture::X86 => Ok((false, CPU_TYPE_I386, 3)),
        Architecture::X86_64 => Ok((true, CPU_TYPE_X86_64, 3)),
        Architecture::Arm => Ok((false, CPU_TYPE_ARM, 0)),
        Architecture::Aarch64 => Ok((true, CPU_TYPE_ARM64, 0)),
        Architecture::PowerPc => Ok((false, CPU_TYPE_POWERPC, 0)),
        Architecture::PowerPc64 => Ok((true, CPU_TYPE_POWERPC64, 0)),
        _ => Err(Error::new(ErrorKind::Unsupported)),
    }
}

fn macho_section_flags(section: &MaterializedSection) -> u32 {
    if section.nobits {
        S_ZEROFILL
    } else if section.flags.execute {
        S_TEXT_FLAGS
    } else {
        S_REGULAR
    }
}

fn macho_section_names_and_flags(section: &MaterializedSection) -> (&str, &str, u32) {
    if let Some((seg, sect)) = section.name.split_once(',') {
        return (seg, sect, macho_section_flags(section));
    }
    match section.name.as_str() {
        ".text" => ("__TEXT", "__text", S_TEXT_FLAGS),
        ".data" => ("__DATA", "__data", S_REGULAR),
        ".bss" => ("__DATA", "__bss", S_ZEROFILL),
        ".rodata" => ("__TEXT", "__const", S_REGULAR),
        other => {
            let seg = if section.flags.execute || !section.flags.write {
                "__TEXT"
            } else {
                "__DATA"
            };
            (seg, other, macho_section_flags(section))
        }
    }
}

fn macho_reloc_type(arch: Architecture, kind: RelocKind) -> (u8, bool) {
    match (arch, kind) {
        (Architecture::X86_64, RelocKind::Relative32 | RelocKind::Relative64) => (1, true),
        (Architecture::X86_64 | Architecture::Aarch64, RelocKind::PltRelative) => (2, true),
        (Architecture::X86_64, RelocKind::GotRelative) => (4, true),
        (Architecture::Aarch64, RelocKind::GotRelative) => (5, true),
        (_, RelocKind::Relative32 | RelocKind::Relative64 | RelocKind::PltRelative) => (0, true),
        (_, RelocKind::Other(raw)) => (u8::try_from(raw & 0x0f).unwrap_or(0), false),
        (_, RelocKind::GotRelative | RelocKind::Absolute64 | RelocKind::Absolute32) => (0, false),
    }
}

fn macho_reloc_length(width: u8) -> u8 {
    match width {
        1 => 0,
        2 => 1,
        8 => 3,
        _ => 2,
    }
}

/// Writes `module` (already laid out as `layout`) to a Mach-O `MH_OBJECT` relocatable file.
///
/// Supports 32-bit and 64-bit, little-endian and big-endian Mach-O for `X86`, `X86_64`, `Arm`,
/// `Aarch64`, `PowerPc`, and `PowerPc64`.
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] if the target spec is missing or not supported by Mach-O,
/// or [`ErrorKind::FieldOverflow`] / [`ErrorKind::DanglingReference`] / [`ErrorKind::Interner`]
/// / [`ErrorKind::OutputTooLarge`] if layout or symbol resolution fails.
pub fn write_macho(module: &AsmModule, layout: &Layout) -> Result<Vec<u8>> {
    write_macho_with_limit(module, layout, MAX_EMITTED_OBJECT_SIZE)
}

#[expect(
    clippy::too_many_lines,
    reason = "Mach-O object assembly coordinates header, segment, sections, relocations, symtab, and strtab offsets in one pass"
)]
fn write_macho_with_limit(module: &AsmModule, layout: &Layout, limit: u64) -> Result<Vec<u8>> {
    let Some(spec) = module.target().spec else {
        return Err(Error::new(ErrorKind::Unsupported));
    };
    let (is_64, cputype, cpusubtype) = macho_arch_info(spec.arch)?;
    let big_endian = spec.endian == Endianness::Big;
    let raw_sections = materialize_or_default(module, layout, spec.arch, big_endian)?;
    let fixups = merged_fixups_for_container(module, layout);

    let mut sec_ordinals: BTreeMap<AsmSectionId, (u8, u64)> = BTreeMap::new();
    let mut plans: Vec<MachoSectionPlan> = Vec::new();
    let mut vm_cursor = 0u64;
    for (idx, sec) in raw_sections.into_iter().enumerate() {
        vm_cursor = align_up_bounded(vm_cursor, sec.addralign.max(1));
        let ordinal = u8::try_from(idx + 1).map_err(|_| Error::new(ErrorKind::FieldOverflow))?;
        sec_ordinals.insert(sec.source, (ordinal, vm_cursor));
        let vmaddr = vm_cursor;
        vm_cursor = vm_cursor.saturating_add(sec.size);
        plans.push(MachoSectionPlan {
            sec,
            vmaddr,
            fileoff: 0,
            reloff: 0,
            relocs: Vec::new(),
        });
    }
    let vmsize = vm_cursor;

    // Build symbol table and string table
    let mut strtab: Vec<u8> = vec![0];
    let mut syms: Vec<MachoSym> = Vec::new();
    let mut sym_by_id: BTreeMap<AsmSymbolId, u32> = BTreeMap::new();
    let mut sym_by_name: BTreeMap<stratum_arena::Symbol, u32> = BTreeMap::new();
    for (id, sym) in module.symbols() {
        let name = module.resolve(sym.name).unwrap_or("");
        let sym_idx = u32_len_bounded(syms.len());
        let strx = u32_len_bounded(strtab.len());
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        let ext_bit = if sym.binding == SymbolBinding::Local {
            0
        } else {
            N_EXT
        };
        let n_desc = if sym.binding == SymbolBinding::Weak {
            N_WEAK_DEF
        } else {
            0
        };
        let (n_type, n_sect, n_value) = match sym.section {
            Some(sec_id) => {
                let &(ord, sec_base) = sec_ordinals
                    .get(&sec_id)
                    .ok_or(Error::new(ErrorKind::DanglingReference))?;
                let off = resolved_symbol_offset(layout, id, sym.offset);
                (N_SECT | ext_bit, ord, sec_base.saturating_add(off))
            }
            None if sym.flags.undefined => (N_UNDF | N_EXT, 0, 0),
            None if sym.flags.common => (N_UNDF | N_EXT, 0, sym.size.max(sym.offset)),
            None => (N_ABS | ext_bit, 0, sym.offset),
        };
        sym_by_id.insert(id, sym_idx);
        sym_by_name.entry(sym.name).or_insert(sym_idx);
        syms.push(MachoSym {
            strx,
            n_type,
            n_sect,
            n_desc,
            n_value,
        });
    }

    // Build relocations per section
    let mut relocs_by_sec: BTreeMap<AsmSectionId, Vec<(u32, u32)>> = BTreeMap::new();
    for (fixup_id, fixup) in &fixups {
        if !sec_ordinals.contains_key(&fixup.section) {
            return Err(Error::new(ErrorKind::DanglingReference));
        }
        let r_address = u32_bounded(resolve_fixup_offset(layout, fixup)?);
        let (r_type, r_pcrel) = macho_reloc_type(spec.arch, fixup.kind);
        let r_length = macho_reloc_length(fixup.width);
        let (r_symbolnum, r_extern) = if let Some(sym_idx) =
            lookup_fixup_symbol(module, &sym_by_id, &sym_by_name, *fixup_id, &fixup.target)?
        {
            (sym_idx, 1u32)
        } else {
            let target_ord = match &fixup.target {
                Expr::SectionOffset { section, .. } => sec_ordinals
                    .get(section)
                    .map(|&(ord, _)| ord)
                    .ok_or(Error::new(ErrorKind::DanglingReference))?,
                _ => 0,
            };
            (u32::from(target_ord), 0u32)
        };
        let packed = if big_endian {
            ((r_symbolnum & 0x00ff_ffff) << 8)
                | (u32::from(r_pcrel) << 7)
                | (u32::from(r_length) << 5)
                | (r_extern << 4)
                | u32::from(r_type & 0x0f)
        } else {
            (r_symbolnum & 0x00ff_ffff)
                | (u32::from(r_pcrel) << 24)
                | (u32::from(r_length) << 25)
                | (r_extern << 27)
                | (u32::from(r_type & 0x0f) << 28)
        };
        relocs_by_sec
            .entry(fixup.section)
            .or_default()
            .push((r_address, packed));
    }
    for plan in &mut plans {
        if let Some(list) = relocs_by_sec.remove(&plan.sec.source) {
            plan.relocs = list;
        }
    }

    // Compute file layout
    let hdr_size: u64 = if is_64 { 32 } else { 28 };
    let seg_cmd_base: u64 = if is_64 { 72 } else { 56 };
    let sect_hdr_size: u64 = if is_64 { 80 } else { 68 };
    let nsects = u32_len_bounded(plans.len());
    let seg_cmd_size = seg_cmd_base + u64::from(nsects) * sect_hdr_size;
    let sizeofcmds = u32_bounded(seg_cmd_size + 24);

    let mut cursor = hdr_size + u64::from(sizeofcmds);
    let seg_fileoff = cursor;
    let word_align: u64 = if is_64 { 8 } else { 4 };
    for plan in &mut plans {
        if !plan.sec.nobits {
            cursor = align_up_bounded(cursor, plan.sec.addralign.clamp(1, word_align));
            plan.fileoff = u32_bounded(cursor);
            cursor = cursor.saturating_add(u64_from_len(plan.sec.content.len()));
        }
    }
    let seg_filesize = cursor - seg_fileoff;

    for plan in &mut plans {
        if !plan.relocs.is_empty() {
            cursor = align_up_bounded(cursor, 4);
            plan.reloff = u32_bounded(cursor);
            cursor = cursor.saturating_add(u64_from_len(plan.relocs.len()) * 8);
        }
    }

    cursor = align_up_bounded(cursor, word_align);
    let symoff = u32_bounded(cursor);
    let nlist_size: u64 = if is_64 { 16 } else { 12 };
    cursor = cursor.saturating_add(u64_from_len(syms.len()) * nlist_size);
    let stroff = u32_bounded(cursor);
    let strsize = u32_len_bounded(strtab.len());
    let total_size = cursor.saturating_add(u64::from(strsize));

    let mut out = reserve_object(total_size, limit)?;

    // Header
    push_u32(
        &mut out,
        if is_64 { MH_MAGIC_64 } else { MH_MAGIC },
        big_endian,
    );
    push_u32(&mut out, cputype, big_endian);
    push_u32(&mut out, cpusubtype, big_endian);
    push_u32(&mut out, MH_OBJECT, big_endian);
    push_u32(&mut out, 2, big_endian);
    push_u32(&mut out, sizeofcmds, big_endian);
    push_u32(&mut out, 0, big_endian);
    if is_64 {
        push_u32(&mut out, 0, big_endian);
    }

    // LC_SEGMENT / LC_SEGMENT_64
    push_u32(
        &mut out,
        if is_64 { LC_SEGMENT_64 } else { LC_SEGMENT },
        big_endian,
    );
    push_u32(&mut out, u32_bounded(seg_cmd_size), big_endian);
    out.extend_from_slice(&[0u8; 16]);
    if is_64 {
        push_u64(&mut out, 0, big_endian);
        push_u64(&mut out, vmsize, big_endian);
        push_u64(&mut out, seg_fileoff, big_endian);
        push_u64(&mut out, seg_filesize, big_endian);
    } else {
        push_u32(&mut out, 0, big_endian);
        push_u32(&mut out, u32_bounded(vmsize), big_endian);
        push_u32(&mut out, u32_bounded(seg_fileoff), big_endian);
        push_u32(&mut out, u32_bounded(seg_filesize), big_endian);
    }
    push_u32(&mut out, 7, big_endian);
    push_u32(&mut out, 7, big_endian);
    push_u32(&mut out, nsects, big_endian);
    push_u32(&mut out, 0, big_endian);

    // Section headers
    for plan in &plans {
        let (segname, sectname, flags) = macho_section_names_and_flags(&plan.sec);
        let align_log2 = plan.sec.addralign.max(1).trailing_zeros();
        push_fixed_ascii::<16>(&mut out, sectname);
        push_fixed_ascii::<16>(&mut out, segname);
        if is_64 {
            push_u64(&mut out, plan.vmaddr, big_endian);
            push_u64(&mut out, plan.sec.size, big_endian);
        } else {
            push_u32(&mut out, u32_bounded(plan.vmaddr), big_endian);
            push_u32(&mut out, u32_bounded(plan.sec.size), big_endian);
        }
        push_u32(&mut out, plan.fileoff, big_endian);
        push_u32(&mut out, align_log2, big_endian);
        push_u32(&mut out, plan.reloff, big_endian);
        push_u32(&mut out, u32_len_bounded(plan.relocs.len()), big_endian);
        push_u32(&mut out, flags, big_endian);
        push_u32(&mut out, 0, big_endian);
        push_u32(&mut out, 0, big_endian);
        if is_64 {
            push_u32(&mut out, 0, big_endian);
        }
    }

    // LC_SYMTAB
    push_u32(&mut out, LC_SYMTAB, big_endian);
    push_u32(&mut out, 24, big_endian);
    push_u32(&mut out, symoff, big_endian);
    push_u32(&mut out, u32_len_bounded(syms.len()), big_endian);
    push_u32(&mut out, stroff, big_endian);
    push_u32(&mut out, strsize, big_endian);

    // Section bodies
    for plan in &plans {
        if plan.sec.nobits {
            continue;
        }
        pad_to_offset(&mut out, usize::try_from(plan.fileoff).unwrap_or(0));
        out.extend_from_slice(&plan.sec.content);
    }

    // Relocations
    for plan in &plans {
        if plan.relocs.is_empty() {
            continue;
        }
        pad_to_offset(&mut out, usize::try_from(plan.reloff).unwrap_or(0));
        for &(r_address, packed) in &plan.relocs {
            push_u32(&mut out, r_address, big_endian);
            push_u32(&mut out, packed, big_endian);
        }
    }

    // Symtab + Strtab
    pad_to_offset(&mut out, usize::try_from(symoff).unwrap_or(0));
    for sym in &syms {
        push_u32(&mut out, sym.strx, big_endian);
        out.push(sym.n_type);
        out.push(sym.n_sect);
        push_u16(&mut out, sym.n_desc, big_endian);
        if is_64 {
            push_u64(&mut out, sym.n_value, big_endian);
        } else {
            push_u32(&mut out, u32_bounded(sym.n_value), big_endian);
        }
    }
    out.extend_from_slice(&strtab);
    Ok(out)
}

// ===========================================================================
// 2. COFF Object Writer (PE/COFF, TI-COFF, Z8000 COFF)
// ===========================================================================

#[derive(Clone, Copy)]
struct CoffProfile {
    magic: u16,
    target_id: Option<u16>,
    big_endian: bool,
    ti_coff2: bool,
}

struct CoffSym {
    name: [u8; 8],
    value: u32,
    scnum: i16,
    sym_type: u16,
    sclass: u8,
}

struct CoffSectionPlan {
    sec: MaterializedSection,
    name: [u8; 8],
    scnptr: u32,
    relptr: u32,
    relocs: Vec<(u32, u32, u16)>,
}

fn coff_profile(arch: Architecture) -> Result<CoffProfile> {
    match arch {
        Architecture::X86 => Ok(CoffProfile {
            magic: 0x014c,
            target_id: None,
            big_endian: false,
            ti_coff2: false,
        }),
        Architecture::X86_64 => Ok(CoffProfile {
            magic: 0x8664,
            target_id: None,
            big_endian: false,
            ti_coff2: false,
        }),
        Architecture::Arm => Ok(CoffProfile {
            magic: 0x01c4,
            target_id: None,
            big_endian: false,
            ti_coff2: false,
        }),
        Architecture::Aarch64 => Ok(CoffProfile {
            magic: 0xaa64,
            target_id: None,
            big_endian: false,
            ti_coff2: false,
        }),
        Architecture::Tic30 => Ok(CoffProfile {
            magic: 0x0093,
            target_id: None,
            big_endian: false,
            ti_coff2: false,
        }),
        Architecture::Tic4x => Ok(CoffProfile {
            magic: 0x00c2,
            target_id: Some(0x0093),
            big_endian: false,
            ti_coff2: true,
        }),
        Architecture::Tic54x => Ok(CoffProfile {
            magic: 0x00c2,
            target_id: Some(0x0098),
            big_endian: false,
            ti_coff2: true,
        }),
        Architecture::Z8k => Ok(CoffProfile {
            magic: 0x8000,
            target_id: None,
            big_endian: true,
            ti_coff2: false,
        }),
        _ => Err(Error::new(ErrorKind::Unsupported)),
    }
}

#[expect(
    clippy::match_same_arms,
    reason = "COFF relocation type codes are kept explicit per architecture"
)]
fn coff_reloc_type(arch: Architecture, kind: RelocKind) -> Result<u16> {
    if let RelocKind::Other(raw) = kind {
        return u16::try_from(raw).map_err(|_| Error::new(ErrorKind::FieldOverflow));
    }
    let code = match (arch, kind) {
        (Architecture::X86, RelocKind::Absolute32) => 0x0006,
        (Architecture::X86, RelocKind::Relative32 | RelocKind::PltRelative) => 0x0014,
        (Architecture::X86_64, RelocKind::Absolute64) => 0x0001,
        (Architecture::X86_64, RelocKind::Absolute32) => 0x0002,
        (
            Architecture::X86_64,
            RelocKind::Relative32 | RelocKind::PltRelative | RelocKind::GotRelative,
        ) => 0x0004,
        (Architecture::Arm, RelocKind::Absolute32) => 0x0001,
        (Architecture::Arm, RelocKind::Relative32 | RelocKind::PltRelative) => 0x0003,
        (Architecture::Aarch64, RelocKind::Absolute32) => 0x0001,
        (Architecture::Aarch64, RelocKind::Absolute64) => 0x0002,
        (Architecture::Aarch64, RelocKind::Relative32 | RelocKind::PltRelative) => 0x0011,
        (
            Architecture::Tic30 | Architecture::Tic4x | Architecture::Tic54x,
            RelocKind::Absolute32,
        ) => 0x0011,
        (
            Architecture::Tic30 | Architecture::Tic4x | Architecture::Tic54x,
            RelocKind::Relative32,
        ) => 0x0015,
        (Architecture::Z8k, RelocKind::Absolute32) => 0x0001,
        (Architecture::Z8k, RelocKind::Relative32) => 0x0002,
        _ => return Err(Error::new(ErrorKind::Unsupported)),
    };
    Ok(code)
}

fn coff_section_flags(section: &MaterializedSection) -> u32 {
    if section.nobits {
        0xc000_0080
    } else if section.flags.execute {
        0x6000_0020
    } else if section.flags.write {
        0xc000_0040
    } else {
        0x4000_0040
    }
}

/// Writes `module` (already laid out as `layout`) to a COFF object file.
///
/// Supports PE/COFF (`X86`, `X86_64`, `Arm`, `Aarch64`), TI-COFF (`Tic30`, `Tic4x`, `Tic54x`),
/// and Z8000 COFF (`Z8k`).
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] if the target spec is missing or not supported by COFF,
/// or [`ErrorKind::FieldOverflow`] / [`ErrorKind::DanglingReference`] / [`ErrorKind::Interner`]
/// / [`ErrorKind::OutputTooLarge`] on encoding failures.
pub fn write_coff(module: &AsmModule, layout: &Layout) -> Result<Vec<u8>> {
    write_coff_with_limit(module, layout, MAX_EMITTED_OBJECT_SIZE)
}

#[expect(
    clippy::too_many_lines,
    reason = "COFF emission coordinates file header, section headers, payloads, relocations, symtab, and strtab in one pass"
)]
fn write_coff_with_limit(module: &AsmModule, layout: &Layout, limit: u64) -> Result<Vec<u8>> {
    let Some(spec) = module.target().spec else {
        return Err(Error::new(ErrorKind::Unsupported));
    };
    let profile = coff_profile(spec.arch)?;
    let big_endian = profile.big_endian;
    // TI COFF addresses and lengths are in target words; file pointers stay in bytes.
    let word_bytes = match spec.arch {
        Architecture::Tic4x => 4,
        Architecture::Tic54x => 2,
        _ => 1,
    };
    let word_address = |offset: u64| {
        if offset.is_multiple_of(word_bytes) {
            Ok(u32_bounded(offset / word_bytes))
        } else {
            Err(Error::new(ErrorKind::Unsupported))
        }
    };
    let raw_sections = materialize_or_default(module, layout, spec.arch, big_endian)?;
    let fixups = merged_fixups_for_container(module, layout);

    let mut strtab_body: Vec<u8> = Vec::new();
    let mut intern_str = |name: &str| -> u32 {
        let off = 4u32.saturating_add(u32_len_bounded(strtab_body.len()));
        strtab_body.extend_from_slice(name.as_bytes());
        strtab_body.push(0);
        off
    };

    let mut sec_ordinals: BTreeMap<AsmSectionId, i16> = BTreeMap::new();
    let mut plans: Vec<CoffSectionPlan> = Vec::new();
    for (idx, sec) in raw_sections.into_iter().enumerate() {
        let ord = i16::try_from(idx + 1).map_err(|_| Error::new(ErrorKind::FieldOverflow))?;
        sec_ordinals.insert(sec.source, ord);
        let name = if sec.name.len() <= 8 {
            fixed_ascii::<8>(&sec.name)
        } else {
            let off = intern_str(&sec.name);
            if profile.ti_coff2 || big_endian {
                coff_offset_name(off, big_endian)
            } else {
                fixed_ascii::<8>(&format!("/{off}"))
            }
        };
        plans.push(CoffSectionPlan {
            sec,
            name,
            scnptr: 0,
            relptr: 0,
            relocs: Vec::new(),
        });
    }

    // Symbols
    let mut syms: Vec<CoffSym> = Vec::new();
    let mut sym_by_id: BTreeMap<AsmSymbolId, u32> = BTreeMap::new();
    let mut sym_by_name: BTreeMap<stratum_arena::Symbol, u32> = BTreeMap::new();
    for (id, sym) in module.symbols() {
        let name_str = module.resolve(sym.name).unwrap_or("");
        let sym_idx = u32_len_bounded(syms.len());
        let name = if name_str.len() <= 8 {
            fixed_ascii::<8>(name_str)
        } else {
            coff_offset_name(intern_str(name_str), big_endian)
        };
        let (scnum, value) = match sym.section {
            Some(sec_id) => {
                let ord = sec_ordinals
                    .get(&sec_id)
                    .copied()
                    .ok_or(Error::new(ErrorKind::DanglingReference))?;
                let off = resolved_symbol_offset(layout, id, sym.offset);
                (ord, word_address(off)?)
            }
            None if sym.flags.undefined => (0, 0),
            None if sym.flags.common => (
                0,
                u32_bounded(sym.size.max(sym.offset).div_ceil(word_bytes)),
            ),
            None => (-1, u32_bounded(sym.offset)),
        };
        let sym_type = if sym.kind == SymbolKind::Function {
            0x20
        } else {
            0
        };
        let sclass = if sym.binding == SymbolBinding::Local {
            3
        } else {
            2
        };
        sym_by_id.insert(id, sym_idx);
        sym_by_name.entry(sym.name).or_insert(sym_idx);
        syms.push(CoffSym {
            name,
            value,
            scnum,
            sym_type,
            sclass,
        });
    }

    // Relocations per section
    let mut relocs_by_sec: BTreeMap<AsmSectionId, Vec<(u32, u32, u16)>> = BTreeMap::new();
    for (fixup_id, fixup) in &fixups {
        if !sec_ordinals.contains_key(&fixup.section) {
            return Err(Error::new(ErrorKind::DanglingReference));
        }
        let vaddr = word_address(resolve_fixup_offset(layout, fixup)?)?;
        let symndx =
            lookup_fixup_symbol(module, &sym_by_id, &sym_by_name, *fixup_id, &fixup.target)?
                .unwrap_or(0);
        let rtype = coff_reloc_type(spec.arch, fixup.kind)?;
        relocs_by_sec
            .entry(fixup.section)
            .or_default()
            .push((vaddr, symndx, rtype));
    }
    for plan in &mut plans {
        if let Some(list) = relocs_by_sec.remove(&plan.sec.source) {
            plan.relocs = list;
        }
    }

    // Compute offsets
    let strtab_len = 4u32.saturating_add(u32_len_bounded(strtab_body.len()));
    let hdr_size: u64 = if profile.target_id.is_some() { 22 } else { 20 };
    let shdr_size: u64 = if profile.ti_coff2 { 48 } else { 40 };
    let reloc_size: u64 = if profile.ti_coff2 { 12 } else { 10 };
    let nscns = u16_bounded(plans.len());
    let mut cursor = hdr_size + u64::from(nscns) * shdr_size;

    for plan in &mut plans {
        if !plan.sec.nobits && !plan.sec.content.is_empty() {
            cursor = align_up_bounded(cursor, 4);
            plan.scnptr = u32_bounded(cursor);
            cursor = cursor.saturating_add(align_up_bounded(
                u64_from_len(plan.sec.content.len()),
                word_bytes,
            ));
        }
        if !plan.relocs.is_empty() {
            plan.relptr = u32_bounded(cursor);
            cursor = cursor.saturating_add(u64_from_len(plan.relocs.len()) * reloc_size);
        }
    }

    let symptr = if syms.is_empty() {
        0
    } else {
        u32_bounded(cursor)
    };
    let nsyms = u32_len_bounded(syms.len());
    let total_size = cursor
        .saturating_add(u64::from(nsyms) * 18)
        .saturating_add(u64::from(strtab_len));

    let mut out = reserve_object(total_size, limit)?;

    // File header
    push_u16(&mut out, profile.magic, big_endian);
    push_u16(&mut out, nscns, big_endian);
    push_u32(&mut out, 0, big_endian);
    push_u32(&mut out, symptr, big_endian);
    push_u32(&mut out, nsyms, big_endian);
    push_u16(&mut out, 0, big_endian);
    push_u16(&mut out, 0, big_endian);
    if let Some(target_id) = profile.target_id {
        push_u16(&mut out, target_id, big_endian);
    }

    // Section headers
    for plan in &plans {
        let flags = coff_section_flags(&plan.sec);
        out.extend_from_slice(&plan.name);
        push_u32(&mut out, 0, big_endian);
        push_u32(&mut out, 0, big_endian);
        push_u32(
            &mut out,
            u32_bounded(plan.sec.size.div_ceil(word_bytes)),
            big_endian,
        );
        push_u32(&mut out, plan.scnptr, big_endian);
        push_u32(&mut out, plan.relptr, big_endian);
        push_u32(&mut out, 0, big_endian);
        if profile.ti_coff2 {
            push_u32(&mut out, u32_len_bounded(plan.relocs.len()), big_endian);
            push_u32(&mut out, 0, big_endian);
            push_u32(&mut out, flags, big_endian);
            push_u16(&mut out, 0, big_endian);
            push_u16(&mut out, 0, big_endian);
        } else {
            push_u16(&mut out, u16_bounded(plan.relocs.len()), big_endian);
            push_u16(&mut out, 0, big_endian);
            push_u32(&mut out, flags, big_endian);
        }
    }

    // Section data + relocations
    for plan in &plans {
        if !plan.sec.nobits && !plan.sec.content.is_empty() {
            pad_to_offset(&mut out, usize::try_from(plan.scnptr).unwrap_or(0));
            out.extend_from_slice(&plan.sec.content);
            let end = align_up_bounded(u64_from_len(out.len()), word_bytes);
            pad_to_offset(&mut out, usize_bounded(end));
        }
        for &(vaddr, symndx, rtype) in &plan.relocs {
            push_u32(&mut out, vaddr, big_endian);
            push_u32(&mut out, symndx, big_endian);
            if profile.ti_coff2 {
                push_u16(&mut out, 0, big_endian);
            }
            push_u16(&mut out, rtype, big_endian);
        }
    }

    // Symbol table + String table
    for sym in &syms {
        out.extend_from_slice(&sym.name);
        push_u32(&mut out, sym.value, big_endian);
        push_i16(&mut out, sym.scnum, big_endian);
        push_u16(&mut out, sym.sym_type, big_endian);
        out.push(sym.sclass);
        out.push(0);
    }
    push_u32(&mut out, strtab_len, big_endian);
    out.extend_from_slice(&strtab_body);
    Ok(out)
}

// ===========================================================================
// 3. a.out Object Writer (PDP-11 16-bit OMAGIC 0407 + NS32K 32-bit a.out)
// ===========================================================================

const AOUT_OMAGIC: u16 = 0o407;
const AOUT_N_EXT: u8 = 0x01;
const AOUT_N_UNDF: u8 = 0x00;
const AOUT_N_ABS: u8 = 0x02;
const AOUT_N_TEXT: u8 = 0x04;
const AOUT_N_DATA: u8 = 0x06;
const AOUT_N_BSS: u8 = 0x08;

#[derive(Clone, Copy)]
enum AoutSeg {
    Text,
    Data,
    Bss,
}

struct AoutSym {
    strx: u32,
    n_type: u8,
    n_value: u64,
}

/// Writes `module` (already laid out as `layout`) to an `a.out` relocatable object.
///
/// Emits 16-bit `OMAGIC` (`0407`) `a.out` for [`Architecture::Pdp11`] and 32-bit `OMAGIC`
/// `a.out` for [`Architecture::Ns32k`].
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] if the target spec is missing or neither `Pdp11` nor
/// `Ns32k`, or [`ErrorKind::FieldOverflow`] / [`ErrorKind::DanglingReference`] /
/// [`ErrorKind::Interner`] / [`ErrorKind::OutputTooLarge`] on encoding failures.
pub fn write_aout(module: &AsmModule, layout: &Layout) -> Result<Vec<u8>> {
    write_aout_with_limit(module, layout, MAX_EMITTED_OBJECT_SIZE)
}

#[expect(
    clippy::too_many_lines,
    reason = "a.out combines text/data/bss buckets, relocations, symtab, and strtab for 16-bit PDP-11 and 32-bit NS32K"
)]
fn write_aout_with_limit(module: &AsmModule, layout: &Layout, limit: u64) -> Result<Vec<u8>> {
    let Some(spec) = module.target().spec else {
        return Err(Error::new(ErrorKind::Unsupported));
    };
    let is_pdp11 = match spec.arch {
        Architecture::Pdp11 => true,
        Architecture::Ns32k => false,
        _ => return Err(Error::new(ErrorKind::Unsupported)),
    };
    let sections = materialize_sections_for_container(module, layout, spec.arch, false)?;
    let fixups = merged_fixups_for_container(module, layout);

    let mut text_bytes: Vec<u8> = Vec::new();
    let mut data_bytes: Vec<u8> = Vec::new();
    let mut bss_size: u64 = 0;

    let mut sec_map: BTreeMap<AsmSectionId, (AoutSeg, u64)> = BTreeMap::new();
    for sec in &sections {
        if sec.nobits {
            bss_size = align_up_bounded(bss_size, sec.addralign.max(1));
            sec_map.insert(sec.source, (AoutSeg::Bss, bss_size));
            bss_size = bss_size.saturating_add(sec.size);
        } else if sec.flags.execute {
            let base = align_up_bounded(u64_from_len(text_bytes.len()), sec.addralign.max(1));
            text_bytes.resize(usize_bounded(base), 0);
            sec_map.insert(sec.source, (AoutSeg::Text, base));
            text_bytes.extend_from_slice(&sec.content);
        } else {
            let base = align_up_bounded(u64_from_len(data_bytes.len()), sec.addralign.max(1));
            data_bytes.resize(usize_bounded(base), 0);
            sec_map.insert(sec.source, (AoutSeg::Data, base));
            data_bytes.extend_from_slice(&sec.content);
        }
    }
    if is_pdp11 {
        if !text_bytes.len().is_multiple_of(2) {
            text_bytes.push(0);
        }
        if !data_bytes.len().is_multiple_of(2) {
            data_bytes.push(0);
        }
        if !bss_size.is_multiple_of(2) {
            bss_size = bss_size.saturating_add(1);
        }
    }
    let text_len = u64_from_len(text_bytes.len());
    let data_len = u64_from_len(data_bytes.len());

    // Symbols and string table
    let mut strtab_body: Vec<u8> = Vec::new();
    let mut syms: Vec<AoutSym> = Vec::new();
    let mut sym_by_id: BTreeMap<AsmSymbolId, u32> = BTreeMap::new();
    let mut sym_by_name: BTreeMap<stratum_arena::Symbol, u32> = BTreeMap::new();
    for (id, sym) in module.symbols() {
        let name = module.resolve(sym.name).unwrap_or("");
        let sym_idx = u32_len_bounded(syms.len());
        let strx = 4u32.saturating_add(u32_len_bounded(strtab_body.len()));
        strtab_body.extend_from_slice(name.as_bytes());
        strtab_body.push(0);
        let ext = if sym.binding == SymbolBinding::Local {
            0
        } else {
            AOUT_N_EXT
        };
        let (n_type, n_value) = match sym.section {
            Some(sec_id) => {
                let &(seg, seg_off) = sec_map
                    .get(&sec_id)
                    .ok_or(Error::new(ErrorKind::DanglingReference))?;
                let local_off = resolved_symbol_offset(layout, id, sym.offset);
                let (kind, val) = match seg {
                    AoutSeg::Text => (AOUT_N_TEXT, seg_off.saturating_add(local_off)),
                    AoutSeg::Data => (
                        AOUT_N_DATA,
                        text_len.saturating_add(seg_off).saturating_add(local_off),
                    ),
                    AoutSeg::Bss => (
                        AOUT_N_BSS,
                        text_len
                            .saturating_add(data_len)
                            .saturating_add(seg_off)
                            .saturating_add(local_off),
                    ),
                };
                (kind | ext, val)
            }
            None if sym.flags.undefined => (AOUT_N_UNDF | AOUT_N_EXT, 0),
            None if sym.flags.common => (AOUT_N_UNDF | AOUT_N_EXT, sym.size.max(sym.offset)),
            None => (AOUT_N_ABS | ext, sym.offset),
        };
        sym_by_id.insert(id, sym_idx);
        sym_by_name.entry(sym.name).or_insert(sym_idx);
        syms.push(AoutSym {
            strx,
            n_type,
            n_value,
        });
    }
    let strtab_len = 4u32.saturating_add(u32_len_bounded(strtab_body.len()));

    if is_pdp11 {
        let mut text_relocs = vec![0u8; text_bytes.len()];
        let mut data_relocs = vec![0u8; data_bytes.len()];
        for (fixup_id, fixup) in &fixups {
            let &(seg, seg_base) = sec_map
                .get(&fixup.section)
                .ok_or(Error::new(ErrorKind::DanglingReference))?;
            let off = seg_base.saturating_add(resolve_fixup_offset(layout, fixup)?);
            let pcrel = matches!(
                fixup.kind,
                RelocKind::Relative32 | RelocKind::Relative64 | RelocKind::PltRelative
            );
            let sym_opt =
                lookup_fixup_symbol(module, &sym_by_id, &sym_by_name, *fixup_id, &fixup.target)?;
            let rel_word: u16 = if let Some(sym_idx) = sym_opt {
                let idx12 = u16::try_from(sym_idx)
                    .ok()
                    .filter(|&v| v < 4096)
                    .ok_or(Error::new(ErrorKind::FieldOverflow))?;
                (idx12 << 4) | 0x08 | u16::from(pcrel)
            } else {
                0x02 | u16::from(pcrel)
            };
            let pos = usize_bounded(off);
            let target_buf = match seg {
                AoutSeg::Text => &mut text_relocs,
                AoutSeg::Data => &mut data_relocs,
                AoutSeg::Bss => return Err(Error::new(ErrorKind::Unsupported)),
            };
            let slot = target_buf
                .get_mut(pos..pos + 2)
                .ok_or(Error::new(ErrorKind::FieldOverflow))?;
            slot.copy_from_slice(&rel_word.to_le_bytes());
        }
        let a_text = u16::try_from(text_len).map_err(|_| Error::new(ErrorKind::FieldOverflow))?;
        let a_data = u16::try_from(data_len).map_err(|_| Error::new(ErrorKind::FieldOverflow))?;
        let a_bss = u16::try_from(bss_size).map_err(|_| Error::new(ErrorKind::FieldOverflow))?;
        let a_syms = u16::try_from(u64_from_len(syms.len()) * 8)
            .map_err(|_| Error::new(ErrorKind::FieldOverflow))?;
        let total = 16u64
            + u64_from_len(text_bytes.len()) * 2
            + u64_from_len(data_bytes.len()) * 2
            + u64::from(a_syms)
            + u64::from(strtab_len);
        let mut out = reserve_object(total, limit)?;
        out.extend_from_slice(&AOUT_OMAGIC.to_le_bytes());
        out.extend_from_slice(&a_text.to_le_bytes());
        out.extend_from_slice(&a_data.to_le_bytes());
        out.extend_from_slice(&a_bss.to_le_bytes());
        out.extend_from_slice(&a_syms.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&text_bytes);
        out.extend_from_slice(&data_bytes);
        out.extend_from_slice(&text_relocs);
        out.extend_from_slice(&data_relocs);
        for sym in &syms {
            let val16 =
                u16::try_from(sym.n_value).map_err(|_| Error::new(ErrorKind::FieldOverflow))?;
            out.extend_from_slice(&sym.strx.to_le_bytes());
            out.push(sym.n_type);
            out.push(0);
            out.extend_from_slice(&val16.to_le_bytes());
        }
        out.extend_from_slice(&strtab_len.to_le_bytes());
        out.extend_from_slice(&strtab_body);
        Ok(out)
    } else {
        let mut text_relocs: Vec<(u32, u32)> = Vec::new();
        let mut data_relocs: Vec<(u32, u32)> = Vec::new();
        for (fixup_id, fixup) in &fixups {
            let &(seg, seg_base) = sec_map
                .get(&fixup.section)
                .ok_or(Error::new(ErrorKind::DanglingReference))?;
            let off = u32_bounded(seg_base.saturating_add(resolve_fixup_offset(layout, fixup)?));
            let pcrel = matches!(
                fixup.kind,
                RelocKind::Relative32 | RelocKind::Relative64 | RelocKind::PltRelative
            );
            let length = u32::from(macho_reloc_length(fixup.width));
            let sym_opt =
                lookup_fixup_symbol(module, &sym_by_id, &sym_by_name, *fixup_id, &fixup.target)?;
            let (symnum, is_extern) = match sym_opt {
                Some(idx) => (idx & 0x00ff_ffff, 1u32),
                None => (u32::from(AOUT_N_TEXT), 0u32),
            };
            let info = symnum | (u32::from(pcrel) << 24) | (length << 25) | (is_extern << 27);
            match seg {
                AoutSeg::Text => text_relocs.push((off, info)),
                AoutSeg::Data => data_relocs.push((off, info)),
                AoutSeg::Bss => return Err(Error::new(ErrorKind::Unsupported)),
            }
        }
        let a_text = u32_bounded(text_len);
        let a_data = u32_bounded(data_len);
        let a_bss = u32_bounded(bss_size);
        let a_syms = u32_bounded(u64_from_len(syms.len()) * 12);
        let text_reloc_size = u32_bounded(u64_from_len(text_relocs.len()) * 8);
        let data_reloc_size = u32_bounded(u64_from_len(data_relocs.len()) * 8);
        let total = 32u64
            + u64_from_len(text_bytes.len())
            + u64_from_len(data_bytes.len())
            + u64::from(text_reloc_size)
            + u64::from(data_reloc_size)
            + u64::from(a_syms)
            + u64::from(strtab_len);
        let mut out = reserve_object(total, limit)?;
        out.extend_from_slice(&u32::from(AOUT_OMAGIC).to_le_bytes());
        out.extend_from_slice(&a_text.to_le_bytes());
        out.extend_from_slice(&a_data.to_le_bytes());
        out.extend_from_slice(&a_bss.to_le_bytes());
        out.extend_from_slice(&a_syms.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&text_reloc_size.to_le_bytes());
        out.extend_from_slice(&data_reloc_size.to_le_bytes());
        out.extend_from_slice(&text_bytes);
        out.extend_from_slice(&data_bytes);
        for &(addr, info) in &text_relocs {
            out.extend_from_slice(&addr.to_le_bytes());
            out.extend_from_slice(&info.to_le_bytes());
        }
        for &(addr, info) in &data_relocs {
            out.extend_from_slice(&addr.to_le_bytes());
            out.extend_from_slice(&info.to_le_bytes());
        }
        for sym in &syms {
            out.extend_from_slice(&sym.strx.to_le_bytes());
            out.push(sym.n_type);
            out.push(0);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&u32_bounded(sym.n_value).to_le_bytes());
        }
        out.extend_from_slice(&strtab_len.to_le_bytes());
        out.extend_from_slice(&strtab_body);
        Ok(out)
    }
}

// ===========================================================================
// 4. WebAssembly Relocatable Object Writer (linking v2 + reloc.*)
// ===========================================================================

const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];
const WASM_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
const WASM_SEC_CUSTOM: u8 = 0;
const WASM_SEC_TYPE: u8 = 1;
const WASM_SEC_FUNCTION: u8 = 3;
const WASM_SEC_CODE: u8 = 10;
const WASM_SEC_DATA: u8 = 11;

const WASM_LINKING_VERSION: u32 = 2;
const WASM_SEGMENT_INFO: u8 = 5;
const WASM_SYMBOL_TABLE: u8 = 8;

const WASM_SYMTAB_FUNCTION: u8 = 0;
const WASM_SYMTAB_DATA: u8 = 1;
const WASM_SYM_BINDING_WEAK: u32 = 0x01;
const WASM_SYM_BINDING_LOCAL: u32 = 0x02;
const WASM_SYM_UNDEFINED: u32 = 0x10;

const R_WASM_FUNCTION_INDEX_LEB: u8 = 0;
const R_WASM_MEMORY_ADDR_SLEB: u8 = 2;
const R_WASM_MEMORY_ADDR_I32: u8 = 4;
const R_WASM_MEMORY_ADDR_I64: u8 = 13;

fn push_uleb128(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_sleb128(out: &mut Vec<u8>, mut value: i64) {
    loop {
        let byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn push_wasm_string(out: &mut Vec<u8>, text: &str) {
    push_uleb128(out, u32_len_bounded(text.len()));
    out.extend_from_slice(text.as_bytes());
}

fn push_wasm_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb128(out, u32_len_bounded(payload.len()));
    out.extend_from_slice(payload);
}

fn push_wasm_custom_section(out: &mut Vec<u8>, name: &str, body: &[u8]) {
    let mut payload = Vec::new();
    push_wasm_string(&mut payload, name);
    payload.extend_from_slice(body);
    push_wasm_section(out, WASM_SEC_CUSTOM, &payload);
}

fn wasm_reloc_type(kind: RelocKind) -> Result<(u8, bool)> {
    match kind {
        RelocKind::PltRelative => Ok((R_WASM_FUNCTION_INDEX_LEB, false)),
        RelocKind::Relative32 | RelocKind::Relative64 | RelocKind::GotRelative => {
            Ok((R_WASM_MEMORY_ADDR_SLEB, true))
        }
        RelocKind::Absolute32 => Ok((R_WASM_MEMORY_ADDR_I32, true)),
        RelocKind::Absolute64 => Ok((R_WASM_MEMORY_ADDR_I64, true)),
        RelocKind::Other(raw) => {
            let code = u8::try_from(raw).map_err(|_| Error::new(ErrorKind::FieldOverflow))?;
            let has_addend = matches!(code, 2..=5 | 11..=16);
            Ok((code, has_addend))
        }
    }
}

/// Writes `module` (already laid out as `layout`) to a WebAssembly relocatable `.o` file.
///
/// Supports [`Architecture::Wasm32`] and [`Architecture::Wasm64`], emitting code, data, custom
/// sections, the `linking` version 2 metadata section, and `reloc.CODE` / `reloc.DATA` custom
/// sections when fixups are present.
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] if the target spec is missing or not `Wasm32`/`Wasm64`,
/// or [`ErrorKind::FieldOverflow`] / [`ErrorKind::DanglingReference`] / [`ErrorKind::Interner`]
/// / [`ErrorKind::OutputTooLarge`] on encoding failures.
#[expect(
    clippy::too_many_lines,
    reason = "Wasm relocatable emission tracks standard section indices, linking v2 metadata, and reloc.* sections together"
)]
pub fn write_wasm(module: &AsmModule, layout: &Layout) -> Result<Vec<u8>> {
    let Some(spec) = module.target().spec else {
        return Err(Error::new(ErrorKind::Unsupported));
    };
    let is_wasm64 = match spec.arch {
        Architecture::Wasm32 => false,
        Architecture::Wasm64 => true,
        _ => return Err(Error::new(ErrorKind::Unsupported)),
    };
    let sections = materialize_sections_for_container(module, layout, spec.arch, false)?;
    let fixups = merged_fixups_for_container(module, layout);

    let mut code_sections: Vec<&MaterializedSection> = Vec::new();
    let mut data_sections: Vec<&MaterializedSection> = Vec::new();
    let mut custom_sections: Vec<&MaterializedSection> = Vec::new();
    for sec in &sections {
        if sec.flags.execute {
            code_sections.push(sec);
        } else if sec.flags.read || sec.nobits {
            data_sections.push(sec);
        } else {
            custom_sections.push(sec);
        }
    }

    let mut out = Vec::new();
    out.extend_from_slice(&WASM_MAGIC);
    out.extend_from_slice(&WASM_VERSION);

    let mut emitted_section_count: u32 = 0;

    // Emit Type + Function + Code sections when code sections exist
    let mut code_sec_index: Option<u32> = None;
    let mut code_body_offsets: BTreeMap<AsmSectionId, u32> = BTreeMap::new();
    let mut code_func_ordinals: BTreeMap<AsmSectionId, u32> = BTreeMap::new();
    if !code_sections.is_empty() {
        push_wasm_section(&mut out, WASM_SEC_TYPE, &[0x01, 0x60, 0x00, 0x00]);
        emitted_section_count += 1;

        let mut func_payload = Vec::new();
        push_uleb128(&mut func_payload, u32_len_bounded(code_sections.len()));
        let func_target = func_payload.len() + code_sections.len();
        func_payload.resize(func_target, 0);
        push_wasm_section(&mut out, WASM_SEC_FUNCTION, &func_payload);
        emitted_section_count += 1;

        let mut code_payload = Vec::new();
        push_uleb128(&mut code_payload, u32_len_bounded(code_sections.len()));
        for (idx, sec) in code_sections.iter().enumerate() {
            code_func_ordinals.insert(sec.source, u32_len_bounded(idx));
            let mut body = Vec::new();
            body.push(0);
            body.extend_from_slice(&sec.content);
            if body.last().copied() != Some(0x0b) {
                body.push(0x0b);
            }
            push_uleb128(&mut code_payload, u32_len_bounded(body.len()));
            code_body_offsets.insert(sec.source, u32_len_bounded(code_payload.len() + 1));
            code_payload.extend_from_slice(&body);
        }
        code_sec_index = Some(emitted_section_count);
        push_wasm_section(&mut out, WASM_SEC_CODE, &code_payload);
        emitted_section_count += 1;
    }

    // Emit Data section when data sections exist
    let mut data_sec_index: Option<u32> = None;
    let mut data_seg_ordinals: BTreeMap<AsmSectionId, u32> = BTreeMap::new();
    let mut data_payload_offsets: BTreeMap<AsmSectionId, u32> = BTreeMap::new();
    if !data_sections.is_empty() {
        let mut data_payload = Vec::new();
        push_uleb128(&mut data_payload, u32_len_bounded(data_sections.len()));
        let mut mem_cursor = 0u64;
        for (idx, sec) in data_sections.iter().enumerate() {
            data_seg_ordinals.insert(sec.source, u32_len_bounded(idx));
            mem_cursor = align_up_bounded(mem_cursor, sec.addralign.max(1));
            data_payload.push(0);
            data_payload.push(if is_wasm64 { 0x42 } else { 0x41 });
            push_sleb128(
                &mut data_payload,
                i64::try_from(mem_cursor).unwrap_or(i64::MAX),
            );
            data_payload.push(0x0b);
            let seg_len = usize_bounded(sec.size);
            push_uleb128(&mut data_payload, u32_len_bounded(seg_len));
            data_payload_offsets.insert(sec.source, u32_len_bounded(data_payload.len()));
            ensure_budget(&mut data_payload, seg_len)?;
            if sec.nobits {
                let target = data_payload.len() + seg_len;
                data_payload.resize(target, 0);
            } else {
                data_payload.extend_from_slice(&sec.content);
            }
            mem_cursor = mem_cursor.saturating_add(sec.size);
        }
        data_sec_index = Some(emitted_section_count);
        push_wasm_section(&mut out, WASM_SEC_DATA, &data_payload);
        emitted_section_count += 1;
    }

    // Emit any non-alloc custom sections
    for sec in &custom_sections {
        push_wasm_custom_section(&mut out, &sec.name, &sec.content);
        emitted_section_count += 1;
    }
    let _ = emitted_section_count;

    // Build linking v2 custom section
    let mut linking_body = Vec::new();
    push_uleb128(&mut linking_body, WASM_LINKING_VERSION);

    if !data_sections.is_empty() {
        let mut seg_info = Vec::new();
        push_uleb128(&mut seg_info, u32_len_bounded(data_sections.len()));
        for sec in &data_sections {
            push_wasm_string(&mut seg_info, &sec.name);
            push_uleb128(&mut seg_info, sec.addralign.max(1).trailing_zeros());
            push_uleb128(&mut seg_info, 0);
        }
        linking_body.push(WASM_SEGMENT_INFO);
        push_uleb128(&mut linking_body, u32_len_bounded(seg_info.len()));
        linking_body.extend_from_slice(&seg_info);
    }

    let mut sym_by_id: BTreeMap<AsmSymbolId, u32> = BTreeMap::new();
    let mut sym_by_name: BTreeMap<stratum_arena::Symbol, u32> = BTreeMap::new();
    let mut symtab_sub = Vec::new();
    let sym_count = u32_len_bounded(module.symbol_count());
    if sym_count > 0 {
        push_uleb128(&mut symtab_sub, sym_count);
        for (idx, (id, sym)) in module.symbols().enumerate() {
            let sym_idx = u32_len_bounded(idx);
            sym_by_id.insert(id, sym_idx);
            sym_by_name.entry(sym.name).or_insert(sym_idx);
            let name = module.resolve(sym.name).unwrap_or("");
            let mut flags = 0u32;
            match sym.binding {
                SymbolBinding::Local => flags |= WASM_SYM_BINDING_LOCAL,
                SymbolBinding::Weak => flags |= WASM_SYM_BINDING_WEAK,
                SymbolBinding::Global | SymbolBinding::Unique => {}
            }
            if sym.flags.undefined {
                flags |= WASM_SYM_UNDEFINED;
            }
            let is_func = sym.kind == SymbolKind::Function
                || sym
                    .section
                    .is_some_and(|sec_id| code_func_ordinals.contains_key(&sec_id));
            if is_func {
                symtab_sub.push(WASM_SYMTAB_FUNCTION);
                push_uleb128(&mut symtab_sub, flags);
                let func_idx = sym
                    .section
                    .and_then(|sec_id| code_func_ordinals.get(&sec_id).copied())
                    .unwrap_or(0);
                push_uleb128(&mut symtab_sub, func_idx);
                push_wasm_string(&mut symtab_sub, name);
            } else {
                symtab_sub.push(WASM_SYMTAB_DATA);
                push_uleb128(&mut symtab_sub, flags);
                push_wasm_string(&mut symtab_sub, name);
                if !sym.flags.undefined {
                    let seg_idx = sym
                        .section
                        .and_then(|sec_id| data_seg_ordinals.get(&sec_id).copied())
                        .unwrap_or(0);
                    let off = u32_bounded(resolved_symbol_offset(layout, id, sym.offset));
                    let size = u32_bounded(sym.size);
                    push_uleb128(&mut symtab_sub, seg_idx);
                    push_uleb128(&mut symtab_sub, off);
                    push_uleb128(&mut symtab_sub, size);
                }
            }
        }
        linking_body.push(WASM_SYMBOL_TABLE);
        push_uleb128(&mut linking_body, u32_len_bounded(symtab_sub.len()));
        linking_body.extend_from_slice(&symtab_sub);
    }

    push_wasm_custom_section(&mut out, "linking", &linking_body);

    // Emit reloc.CODE and reloc.DATA when fixups exist
    let mut code_relocs: Vec<(u8, u32, u32, Option<i64>)> = Vec::new();
    let mut data_relocs: Vec<(u8, u32, u32, Option<i64>)> = Vec::new();
    for (fixup_id, fixup) in &fixups {
        let (rtype, has_addend) = wasm_reloc_type(fixup.kind)?;
        let sym_idx =
            lookup_fixup_symbol(module, &sym_by_id, &sym_by_name, *fixup_id, &fixup.target)?
                .unwrap_or(0);
        let local_off = u32_bounded(resolve_fixup_offset(layout, fixup)?);
        let addend = has_addend.then_some(fixup.addend);
        if let Some(&base) = code_body_offsets.get(&fixup.section) {
            code_relocs.push((rtype, base.saturating_add(local_off), sym_idx, addend));
        } else if let Some(&base) = data_payload_offsets.get(&fixup.section) {
            data_relocs.push((rtype, base.saturating_add(local_off), sym_idx, addend));
        } else {
            return Err(Error::new(ErrorKind::DanglingReference));
        }
    }

    if let Some(target_idx) = code_sec_index
        && !code_relocs.is_empty()
    {
        let body = encode_wasm_reloc_section(target_idx, &code_relocs);
        push_wasm_custom_section(&mut out, "reloc.CODE", &body);
    }
    if let Some(target_idx) = data_sec_index
        && !data_relocs.is_empty()
    {
        let body = encode_wasm_reloc_section(target_idx, &data_relocs);
        push_wasm_custom_section(&mut out, "reloc.DATA", &body);
    }

    Ok(out)
}

fn encode_wasm_reloc_section(
    target_section_index: u32,
    relocs: &[(u8, u32, u32, Option<i64>)],
) -> Vec<u8> {
    let mut body = Vec::new();
    push_uleb128(&mut body, target_section_index);
    push_uleb128(&mut body, u32_len_bounded(relocs.len()));
    for &(rtype, offset, index, addend) in relocs {
        body.push(rtype);
        push_uleb128(&mut body, offset);
        push_uleb128(&mut body, index);
        if let Some(addend) = addend {
            push_sleb128(&mut body, addend);
        }
    }
    body
}

// ===========================================================================
// 5. Format & Default-Container Dispatch
// ===========================================================================

/// Writes `module` (already laid out as `layout`) in the explicitly requested [`BinaryFormat`].
///
/// # Errors
///
/// Propagates any error from the selected container writer ([`write_elf`], [`write_macho`],
/// [`write_coff`], or [`write_wasm`]).
pub fn write_object(module: &AsmModule, layout: &Layout, format: BinaryFormat) -> Result<Vec<u8>> {
    match format {
        BinaryFormat::Elf => write_elf(module, layout),
        BinaryFormat::MachO => write_macho(module, layout),
        BinaryFormat::Pe => write_coff(module, layout),
        BinaryFormat::Wasm => write_wasm(module, layout),
    }
}

/// Writes `module` (already laid out as `layout`) using each architecture's default GNU `as`
/// object container.
///
/// Selects:
/// - `a.out` for [`Architecture::Pdp11`] and [`Architecture::Ns32k`],
/// - COFF for [`Architecture::Tic30`], [`Architecture::Tic4x`], [`Architecture::Tic54x`], and
///   [`Architecture::Z8k`],
/// - WebAssembly relocatable `.o` for [`Architecture::Wasm32`] and [`Architecture::Wasm64`],
/// - ELF for all other architectures.
///
/// # Errors
///
/// Returns [`ErrorKind::Unsupported`] if the target spec is missing or unsupported by its
/// default container, or propagates any emission error from the selected writer.
pub fn write_default_object(module: &AsmModule, layout: &Layout) -> Result<Vec<u8>> {
    let Some(spec) = module.target().spec else {
        return Err(Error::new(ErrorKind::Unsupported));
    };
    match spec.arch {
        Architecture::Pdp11 | Architecture::Ns32k => write_aout(module, layout),
        Architecture::Tic30 | Architecture::Tic4x | Architecture::Tic54x | Architecture::Z8k => {
            write_coff(module, layout)
        }
        Architecture::Wasm32 | Architecture::Wasm64 => write_wasm(module, layout),
        _ => write_elf(module, layout),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AOUT_OMAGIC, MH_MAGIC, MH_MAGIC_64, push_sleb128, push_uleb128, reserve_object, write_aout,
        write_coff, write_default_object, write_macho, write_object, write_wasm,
    };
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::writer::MAX_EMITTED_OBJECT_SIZE;
    use stratum_asm::{
        AsmItem, AsmModule, AsmSection, AsmSectionId, AsmSymbol, AsmTarget, Data, DataValue, Expr,
        Fixup, Instruction, IsaFamily,
    };
    use stratum_diagnostics::{FileId, Span};
    use stratum_gas_layout::{DefaultSizer, lay_out};
    use stratum_oir::{
        Architecture, BinaryFormat, Endianness, PtrWidth, RelocKind, SectionFlags, SectionKind,
        SymbolBinding, SymbolFlags, SymbolKind, TargetSpec,
    };

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    fn read_u16(bytes: &[u8], off: usize, be: bool) -> u16 {
        let arr: [u8; 2] = bytes.get(off..off + 2).unwrap().try_into().unwrap();
        if be {
            u16::from_be_bytes(arr)
        } else {
            u16::from_le_bytes(arr)
        }
    }

    fn read_u32(bytes: &[u8], off: usize, be: bool) -> u32 {
        let arr: [u8; 4] = bytes.get(off..off + 4).unwrap().try_into().unwrap();
        if be {
            u32::from_be_bytes(arr)
        } else {
            u32::from_le_bytes(arr)
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "test fixture constructs a realistic multi-section, multi-symbol module for container tests"
    )]
    fn rich_module(spec: TargetSpec) -> AsmModule {
        let mut module = AsmModule::new(AsmTarget::from_spec(spec));
        let text_name = module.intern(".text").unwrap();
        let data_name = module.intern(".data").unwrap();
        let bss_name = module.intern(".bss").unwrap();
        let ro_name = module.intern(".rodata").unwrap();

        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        let data = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                4,
                SectionFlags::data(),
            ))
            .unwrap();
        let bss = module
            .add_section(AsmSection::new(
                bss_name,
                SectionKind::Bss,
                4,
                SectionFlags::data(),
            ))
            .unwrap();
        let rodata = module
            .add_section(AsmSection::new(
                ro_name,
                SectionKind::Data,
                1,
                SectionFlags::read_only(),
            ))
            .unwrap();

        let text_item = module
            .add_item(
                text,
                AsmItem::Data(Data::bytes(vec![0x01, 0x02, 0x03, 0x04])),
                span(),
            )
            .unwrap();
        let data_item = module
            .add_item(data, AsmItem::Data(Data::bytes(vec![0u8; 8])), span())
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(12)],
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(rodata, AsmItem::Data(Data::bytes(vec![0xaa, 0xbb])), span())
            .unwrap();

        let fn_name = module.intern("main_entry_function").unwrap();
        let loc_name = module.intern("loc").unwrap();
        let weak_name = module.intern("weak_sym").unwrap();
        let ext_name = module.intern("external_target_symbol").unwrap();
        let abs_name = module.intern("abs_const").unwrap();
        let comm_name = module.intern("comm_buf").unwrap();

        let ext_id = module
            .add_symbol(AsmSymbol {
                name: ext_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        module
            .add_symbol(AsmSymbol {
                name: fn_name,
                section: Some(text),
                offset: 0,
                size: 4,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_symbol(AsmSymbol {
                name: loc_name,
                section: Some(data),
                offset: 0,
                size: 8,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_symbol(AsmSymbol {
                name: weak_name,
                section: Some(bss),
                offset: 0,
                size: 12,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Weak,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_symbol(AsmSymbol {
                name: abs_name,
                section: None,
                offset: 42,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_symbol(AsmSymbol {
                name: comm_name,
                section: None,
                offset: 8,
                size: 16,
                kind: SymbolKind::Common,
                binding: SymbolBinding::Global,
                flags: SymbolFlags {
                    common: true,
                    ..SymbolFlags::none()
                },
            })
            .unwrap();

        module
            .add_fixup_for_symbol(
                Fixup {
                    section: text,
                    item: text_item,
                    offset: 0,
                    width: 4,
                    target: Expr::Symbol(ext_name),
                    kind: RelocKind::Relative32,
                    addend: -4,
                },
                ext_id,
            )
            .unwrap();
        module
            .add_fixup(Fixup {
                section: data,
                item: data_item,
                offset: 0,
                width: 4,
                target: Expr::Symbol(fn_name),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        module
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers 32/64-bit LE/BE Mach-O headers, custom sections, padding, relocations, and error paths"
    )]
    fn macho_emits_32_and_64_le_and_be_objects() {
        for (spec, expected_magic, be) in [
            (TargetSpec::x86_64(), MH_MAGIC_64, false),
            (TargetSpec::aarch64(), MH_MAGIC_64, false),
            (TargetSpec::x86(), MH_MAGIC, false),
            (TargetSpec::arm(), MH_MAGIC, false),
            (TargetSpec::powerpc(), MH_MAGIC, true),
            (TargetSpec::powerpc64(), MH_MAGIC_64, true),
        ] {
            let mut module = rich_module(spec);
            let odd_name = module.intern(".odd").unwrap();
            let odd_sec = module
                .add_section(AsmSection::new(
                    odd_name,
                    SectionKind::Data,
                    1,
                    SectionFlags::read_only(),
                ))
                .unwrap();
            module
                .add_item(odd_sec, AsmItem::Data(Data::bytes(vec![0xfe])), span())
                .unwrap();
            let aligned_name = module.intern(".aligned8").unwrap();
            let aligned_sec = module
                .add_section(AsmSection::new(
                    aligned_name,
                    SectionKind::Data,
                    8,
                    SectionFlags::data(),
                ))
                .unwrap();
            module
                .add_item(
                    aligned_sec,
                    AsmItem::Data(Data::bytes(vec![1, 2, 3, 4, 5])),
                    span(),
                )
                .unwrap();
            for (name, kind, flags) in [
                ("__TEXT,__stubs", SectionKind::Text, SectionFlags::code()),
                ("__DATA,__zerof", SectionKind::Bss, SectionFlags::data()),
                ("__DATA,__custom", SectionKind::Data, SectionFlags::data()),
                (".my_exec", SectionKind::Text, SectionFlags::code()),
                (".my_bss", SectionKind::Bss, SectionFlags::data()),
                (".my_rw", SectionKind::Data, SectionFlags::data()),
                (".my_ro", SectionKind::Data, SectionFlags::read_only()),
            ] {
                let sym = module.intern(name).unwrap();
                let sec = module
                    .add_section(AsmSection::new(sym, kind, 1, flags))
                    .unwrap();
                if kind != SectionKind::Bss {
                    module
                        .add_item(sec, AsmItem::Data(Data::bytes(vec![0x11, 0x22])), span())
                        .unwrap();
                }
            }
            let text_id = module.sections().next().unwrap().0;
            let text_item = module.section(text_id).items.first().copied().unwrap();
            for (kind, width, target) in [
                (
                    RelocKind::PltRelative,
                    4,
                    Expr::SectionOffset {
                        section: text_id,
                        offset: 0,
                    },
                ),
                (RelocKind::GotRelative, 4, Expr::Integer(0)),
                (RelocKind::Absolute64, 8, Expr::Integer(0)),
                (RelocKind::Other(3), 1, Expr::Integer(0)),
                (RelocKind::Absolute32, 2, Expr::Integer(0)),
            ] {
                module
                    .add_fixup(Fixup {
                        section: text_id,
                        item: text_item,
                        offset: 0,
                        width,
                        target,
                        kind,
                        addend: 0,
                    })
                    .unwrap();
            }

            let layout = lay_out(&module, &DefaultSizer).unwrap();
            let bytes = write_macho(&module, &layout).unwrap();
            assert_eq!(read_u32(&bytes, 0, be), expected_magic);
            assert_eq!(read_u32(&bytes, 12, be), 1);
            assert_eq!(read_u32(&bytes, 16, be), 2);
        }

        // Empty module gets default __TEXT,__text section
        let empty = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let empty_macho = write_macho(&empty, &lay_out(&empty, &DefaultSizer).unwrap()).unwrap();
        assert_eq!(read_u32(&empty_macho, 0, false), MH_MAGIC_64);

        // Error paths: missing spec, unsupported arch, >255 sections overflow
        let no_spec = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        assert_eq!(
            write_macho(&no_spec, &lay_out(&no_spec, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );
        let riscv = AsmModule::new(AsmTarget::from_spec(TargetSpec::riscv64()));
        assert_eq!(
            write_macho(&riscv, &lay_out(&riscv, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );
        let mut too_many = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let sname = too_many.intern(".s").unwrap();
        for _ in 0..256 {
            too_many
                .add_section(AsmSection::new(
                    sname,
                    SectionKind::Data,
                    1,
                    SectionFlags::data(),
                ))
                .unwrap();
        }
        assert_eq!(
            write_macho(&too_many, &lay_out(&too_many, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::FieldOverflow
        );
    }

    #[test]
    fn ti_coff_counts_words_but_offsets_the_file_in_bytes() {
        for (spec, words) in [(TargetSpec::tic4x(), 1), (TargetSpec::tic54x(), 2)] {
            let mut module = AsmModule::new(AsmTarget::from_spec(spec));
            let name = module.intern(".text").unwrap();
            let text = module
                .add_section(AsmSection::new(
                    name,
                    SectionKind::Text,
                    4,
                    SectionFlags::code(),
                ))
                .unwrap();
            let item = module
                .add_item(
                    text,
                    AsmItem::Data(Data::bytes(vec![1, 2, 3, 4, 5, 6, 7])),
                    span(),
                )
                .unwrap();
            let name = module.intern("next").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name,
                    section: Some(text),
                    offset: 4,
                    size: 0,
                    binding: SymbolBinding::Global,
                    kind: SymbolKind::Function,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
            let mut fixup = Fixup {
                section: text,
                item,
                offset: 4,
                width: 2,
                target: Expr::Integer(0),
                kind: RelocKind::Other(7),
                addend: 0,
            };
            module.add_fixup(fixup.clone()).unwrap();
            let bytes = write_coff(&module, &lay_out(&module, &DefaultSizer).unwrap()).unwrap();
            let ptr = |at| usize::try_from(read_u32(&bytes, at, false)).unwrap();
            assert_eq!(read_u32(&bytes, 22 + 16, false), words * 2);
            assert_eq!(
                bytes.get(ptr(42)..ptr(42) + 8),
                Some([1, 2, 3, 4, 5, 6, 7, 0].as_slice())
            );
            assert_eq!(read_u32(&bytes, ptr(46), false), words);
            assert_eq!(read_u32(&bytes, ptr(8) + 8, false), words);
            fixup.offset = 1;
            module.add_fixup(fixup).unwrap();
            assert_eq!(
                write_coff(&module, &lay_out(&module, &DefaultSizer).unwrap())
                    .unwrap_err()
                    .kind,
                ErrorKind::Unsupported
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers PE/COFF, TI-COFF, Z8000 COFF, and COFF error paths in one test"
    )]
    fn coff_emits_pe_ti_and_z8k_objects() {
        for (spec, expected_magic, be, expected_target_id) in [
            (TargetSpec::x86(), 0x014c, false, None),
            (TargetSpec::x86_64(), 0x8664, false, None),
            (TargetSpec::arm(), 0x01c4, false, None),
            (TargetSpec::aarch64(), 0xaa64, false, None),
            (TargetSpec::tic30(), 0x0093, false, None),
            (TargetSpec::tic4x(), 0x00c2, false, Some(0x0093)),
            (TargetSpec::tic54x(), 0x00c2, false, Some(0x0098)),
            (TargetSpec::z8k(), 0x8000, true, None),
        ] {
            let mut module = rich_module(spec);
            let long_sec_name = module.intern(".long_custom_section").unwrap();
            let long_sec = module
                .add_section(AsmSection::new(
                    long_sec_name,
                    SectionKind::Data,
                    4,
                    SectionFlags::read_only(),
                ))
                .unwrap();
            module
                .add_item(
                    long_sec,
                    AsmItem::Data(Data::bytes(vec![1, 2, 3, 4])),
                    span(),
                )
                .unwrap();

            let data_id = module.sections().nth(1).unwrap().0;
            let data_item = module.section(data_id).items.first().copied().unwrap();
            if matches!(spec.arch, Architecture::X86_64 | Architecture::Aarch64) {
                module
                    .add_fixup(Fixup {
                        section: data_id,
                        item: data_item,
                        offset: 0,
                        width: 8,
                        target: Expr::Integer(0),
                        kind: RelocKind::Absolute64,
                        addend: 0,
                    })
                    .unwrap();
            }
            module
                .add_fixup(Fixup {
                    section: data_id,
                    item: data_item,
                    offset: 0,
                    width: 4,
                    target: Expr::Integer(0),
                    kind: RelocKind::Other(7),
                    addend: 0,
                })
                .unwrap();

            let layout = lay_out(&module, &DefaultSizer).unwrap();
            let bytes = write_coff(&module, &layout).unwrap();
            assert_eq!(read_u16(&bytes, 0, be), expected_magic);
            assert_eq!(read_u16(&bytes, 2, be), 5);
            if let Some(tid) = expected_target_id {
                assert_eq!(read_u16(&bytes, 20, be), tid);
            }
        }

        let empty = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let empty_coff = write_coff(&empty, &lay_out(&empty, &DefaultSizer).unwrap()).unwrap();
        assert_eq!(read_u16(&empty_coff, 0, false), 0x8664);
        assert_eq!(read_u32(&empty_coff, 8, false), 0);

        let no_spec = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        assert_eq!(
            write_coff(&no_spec, &lay_out(&no_spec, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );
        let riscv = AsmModule::new(AsmTarget::from_spec(TargetSpec::riscv64()));
        assert_eq!(
            write_coff(&riscv, &lay_out(&riscv, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );

        let mut bad_reloc = rich_module(TargetSpec::x86());
        let data_id = bad_reloc.sections().nth(1).unwrap().0;
        let data_item = bad_reloc.section(data_id).items.first().copied().unwrap();
        bad_reloc
            .add_fixup(Fixup {
                section: data_id,
                item: data_item,
                offset: 0,
                width: 8,
                target: Expr::Integer(0),
                kind: RelocKind::Absolute64,
                addend: 0,
            })
            .unwrap();
        assert_eq!(
            write_coff(&bad_reloc, &lay_out(&bad_reloc, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );

        let mut overflow_reloc = rich_module(TargetSpec::x86());
        let data_id = overflow_reloc.sections().nth(1).unwrap().0;
        let data_item = overflow_reloc
            .section(data_id)
            .items
            .first()
            .copied()
            .unwrap();
        overflow_reloc
            .add_fixup(Fixup {
                section: data_id,
                item: data_item,
                offset: 0,
                width: 4,
                target: Expr::Integer(0),
                kind: RelocKind::Other(0x1_0000),
                addend: 0,
            })
            .unwrap();
        assert_eq!(
            write_coff(
                &overflow_reloc,
                &lay_out(&overflow_reloc, &DefaultSizer).unwrap()
            )
            .unwrap_err()
            .kind,
            ErrorKind::FieldOverflow
        );

        // COFF >32767 sections overflow
        let mut many = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let sname = many.intern(".s").unwrap();
        for _ in 0..32_768 {
            many.add_section(AsmSection::new(
                sname,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        }
        assert_eq!(
            write_coff(&many, &lay_out(&many, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::FieldOverflow
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers PDP-11 16-bit and NS32K 32-bit a.out emission, padding, relocations, and overflow errors"
    )]
    fn aout_emits_pdp11_16bit_and_ns32k_32bit_objects() {
        let mut pdp = rich_module(TargetSpec::pdp11());
        let text_id = pdp.sections().next().unwrap().0;
        let data_id = pdp.sections().nth(1).unwrap().0;
        let bss_id = pdp.sections().nth(2).unwrap().0;
        pdp.add_item(text_id, AsmItem::Data(Data::bytes(vec![0x99])), span())
            .unwrap();
        pdp.add_item(data_id, AsmItem::Data(Data::bytes(vec![0x77])), span())
            .unwrap();
        pdp.add_item(
            bss_id,
            AsmItem::Data(Data {
                values: vec![DataValue::ZeroFill(1)],
            }),
            span(),
        )
        .unwrap();
        let data_item = pdp.section(data_id).items.first().copied().unwrap();
        pdp.add_fixup(Fixup {
            section: data_id,
            item: data_item,
            offset: 2,
            width: 2,
            target: Expr::Integer(0),
            kind: RelocKind::Absolute32,
            addend: 0,
        })
        .unwrap();
        let pdp_bytes = write_aout(&pdp, &lay_out(&pdp, &DefaultSizer).unwrap()).unwrap();
        assert_eq!(read_u16(&pdp_bytes, 0, false), AOUT_OMAGIC);
        assert_eq!(read_u16(&pdp_bytes, 2, false) % 2, 0);
        assert_eq!(read_u16(&pdp_bytes, 4, false) % 2, 0);
        assert_eq!(read_u16(&pdp_bytes, 6, false) % 2, 0);
        assert_eq!(read_u16(&pdp_bytes, 8, false), 6 * 8);

        // Even-sized PDP-11 object exercises the non-padding branches
        let pdp_even = AsmModule::new(AsmTarget::from_spec(TargetSpec::pdp11()));
        let pdp_even_bytes =
            write_aout(&pdp_even, &lay_out(&pdp_even, &DefaultSizer).unwrap()).unwrap();
        assert_eq!(read_u16(&pdp_even_bytes, 0, false), AOUT_OMAGIC);

        // NS32K 32-bit a.out
        let mut ns = rich_module(TargetSpec::ns32k());
        let ns_data_id = ns.sections().nth(1).unwrap().0;
        let ns_data_item = ns.section(ns_data_id).items.first().copied().unwrap();
        ns.add_fixup(Fixup {
            section: ns_data_id,
            item: ns_data_item,
            offset: 4,
            width: 4,
            target: Expr::Integer(0),
            kind: RelocKind::Absolute32,
            addend: 0,
        })
        .unwrap();
        let ns_bytes = write_aout(&ns, &lay_out(&ns, &DefaultSizer).unwrap()).unwrap();
        assert_eq!(read_u32(&ns_bytes, 0, false), u32::from(AOUT_OMAGIC));
        assert_eq!(read_u32(&ns_bytes, 16, false), 6 * 12);
        assert_eq!(read_u32(&ns_bytes, 24, false), 8);
        assert_eq!(read_u32(&ns_bytes, 28, false), 16);

        // Error paths: missing spec, unsupported arch, reloc in BSS, PDP-11 16-bit overflows
        let no_spec = AsmModule::new(AsmTarget::new(IsaFamily::Pdp11));
        assert_eq!(
            write_aout(&no_spec, &lay_out(&no_spec, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );
        let x86 = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        assert_eq!(
            write_aout(&x86, &lay_out(&x86, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );
        for spec in [TargetSpec::pdp11(), TargetSpec::ns32k()] {
            let mut bss_rel = rich_module(spec);
            let bss = bss_rel.sections().nth(2).unwrap().0;
            let bss_item = bss_rel.section(bss).items.first().copied().unwrap();
            bss_rel
                .add_fixup(Fixup {
                    section: bss,
                    item: bss_item,
                    offset: 0,
                    width: 2,
                    target: Expr::Integer(0),
                    kind: RelocKind::Absolute32,
                    addend: 0,
                })
                .unwrap();
            assert_eq!(
                write_aout(&bss_rel, &lay_out(&bss_rel, &DefaultSizer).unwrap())
                    .unwrap_err()
                    .kind,
                ErrorKind::Unsupported
            );
        }

        // PDP-11 overflows: out-of-bounds reloc slot, >4095 sym index, >65535 text/data/bss/syms/sym_val
        let mut pdp_oob = rich_module(TargetSpec::pdp11());
        let tid = pdp_oob.sections().next().unwrap().0;
        let titem = pdp_oob.section(tid).items.first().copied().unwrap();
        pdp_oob
            .add_fixup(Fixup {
                section: tid,
                item: titem,
                offset: 100,
                width: 2,
                target: Expr::Integer(0),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        assert_eq!(
            write_aout(&pdp_oob, &lay_out(&pdp_oob, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::FieldOverflow
        );

        let mut pdp_big_text = AsmModule::new(AsmTarget::from_spec(TargetSpec::pdp11()));
        let tname = pdp_big_text.intern(".text").unwrap();
        let tsec = pdp_big_text
            .add_section(AsmSection::new(
                tname,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        pdp_big_text
            .add_item(
                tsec,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(70_000)],
                }),
                span(),
            )
            .unwrap();
        assert_eq!(
            write_aout(
                &pdp_big_text,
                &lay_out(&pdp_big_text, &DefaultSizer).unwrap()
            )
            .unwrap_err()
            .kind,
            ErrorKind::FieldOverflow
        );

        let mut pdp_big_data = AsmModule::new(AsmTarget::from_spec(TargetSpec::pdp11()));
        let dname = pdp_big_data.intern(".data").unwrap();
        let dsec = pdp_big_data
            .add_section(AsmSection::new(
                dname,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        pdp_big_data
            .add_item(
                dsec,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(70_000)],
                }),
                span(),
            )
            .unwrap();
        assert_eq!(
            write_aout(
                &pdp_big_data,
                &lay_out(&pdp_big_data, &DefaultSizer).unwrap()
            )
            .unwrap_err()
            .kind,
            ErrorKind::FieldOverflow
        );

        let mut pdp_big_bss = AsmModule::new(AsmTarget::from_spec(TargetSpec::pdp11()));
        let bname = pdp_big_bss.intern(".bss").unwrap();
        let bsec = pdp_big_bss
            .add_section(AsmSection::new(
                bname,
                SectionKind::Bss,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        pdp_big_bss
            .add_item(
                bsec,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(70_000)],
                }),
                span(),
            )
            .unwrap();
        assert_eq!(
            write_aout(&pdp_big_bss, &lay_out(&pdp_big_bss, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::FieldOverflow
        );

        let mut pdp_big_symval = AsmModule::new(AsmTarget::from_spec(TargetSpec::pdp11()));
        let sname = pdp_big_symval.intern("huge").unwrap();
        pdp_big_symval
            .add_symbol(AsmSymbol {
                name: sname,
                section: None,
                offset: 70_000,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        assert_eq!(
            write_aout(
                &pdp_big_symval,
                &lay_out(&pdp_big_symval, &DefaultSizer).unwrap()
            )
            .unwrap_err()
            .kind,
            ErrorKind::FieldOverflow
        );

        let mut pdp_many_syms = AsmModule::new(AsmTarget::from_spec(TargetSpec::pdp11()));
        let sname = pdp_many_syms.intern("s").unwrap();
        for _ in 0..8200 {
            pdp_many_syms
                .add_symbol(AsmSymbol {
                    name: sname,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::Object,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
        }
        assert_eq!(
            write_aout(
                &pdp_many_syms,
                &lay_out(&pdp_many_syms, &DefaultSizer).unwrap()
            )
            .unwrap_err()
            .kind,
            ErrorKind::FieldOverflow
        );

        // PDP-11 reloc referencing symbol index >= 4096
        let mut pdp_rel_sym_ov = AsmModule::new(AsmTarget::from_spec(TargetSpec::pdp11()));
        let tname = pdp_rel_sym_ov.intern(".text").unwrap();
        let tsec = pdp_rel_sym_ov
            .add_section(AsmSection::new(
                tname,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let titem = pdp_rel_sym_ov
            .add_item(tsec, AsmItem::Data(Data::bytes(vec![0; 4])), span())
            .unwrap();
        let sname = pdp_rel_sym_ov.intern("s").unwrap();
        let mut last_sym = stratum_asm::AsmSymbolId::from_raw(0);
        for _ in 0..4100 {
            last_sym = pdp_rel_sym_ov
                .add_symbol(AsmSymbol {
                    name: sname,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::Object,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::none(),
                })
                .unwrap();
        }
        pdp_rel_sym_ov
            .add_fixup_for_symbol(
                Fixup {
                    section: tsec,
                    item: titem,
                    offset: 0,
                    width: 2,
                    target: Expr::Symbol(sname),
                    kind: RelocKind::Absolute32,
                    addend: 0,
                },
                last_sym,
            )
            .unwrap();
        assert_eq!(
            write_aout(
                &pdp_rel_sym_ov,
                &lay_out(&pdp_rel_sym_ov, &DefaultSizer).unwrap()
            )
            .unwrap_err()
            .kind,
            ErrorKind::FieldOverflow
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers Wasm32, Wasm64, linking v2, reloc sections, LEB128 edge values, and error paths"
    )]
    fn wasm_emits_wasm32_and_wasm64_relocatable_objects() {
        for spec in [TargetSpec::wasm32(), TargetSpec::wasm64()] {
            let mut module = rich_module(spec);
            let ext_data_name = module.intern("ext_data_sym").unwrap();
            module
                .add_symbol(AsmSymbol {
                    name: ext_data_name,
                    section: None,
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::Object,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::imported(),
                })
                .unwrap();
            let custom_name = module.intern(".debug_info").unwrap();
            let custom = module
                .add_section(AsmSection::new(
                    custom_name,
                    SectionKind::Other,
                    1,
                    SectionFlags::none(),
                ))
                .unwrap();
            module
                .add_item(custom, AsmItem::Data(Data::bytes(vec![0xde, 0xad])), span())
                .unwrap();
            let text2_name = module.intern(".text.fn2").unwrap();
            let text2 = module
                .add_section(AsmSection::new(
                    text2_name,
                    SectionKind::Text,
                    1,
                    SectionFlags::code(),
                ))
                .unwrap();
            let t2_item = module
                .add_item(text2, AsmItem::Data(Data::bytes(vec![0x01, 0x0b])), span())
                .unwrap();
            module
                .add_fixup(Fixup {
                    section: text2,
                    item: t2_item,
                    offset: 0,
                    width: 4,
                    target: Expr::Integer(0),
                    kind: RelocKind::PltRelative,
                    addend: 0,
                })
                .unwrap();
            let data_id = module.sections().nth(1).unwrap().0;
            let data_item = module.section(data_id).items.first().copied().unwrap();
            for (kind, width, addend) in [
                (RelocKind::Absolute64, 8, -128i64),
                (RelocKind::Absolute32, 4, 64),
                (RelocKind::Absolute32, 4, -65),
                (RelocKind::Other(3), 4, 0),
                (RelocKind::Other(12), 4, 0),
                (RelocKind::Other(6), 4, 0),
            ] {
                module
                    .add_fixup(Fixup {
                        section: data_id,
                        item: data_item,
                        offset: 0,
                        width,
                        target: Expr::Integer(0),
                        kind,
                        addend,
                    })
                    .unwrap();
            }

            let layout = lay_out(&module, &DefaultSizer).unwrap();
            let bytes = write_wasm(&module, &layout).unwrap();
            assert_eq!(
                bytes.get(0..8),
                Some(&[0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0][..])
            );
            assert!(bytes.windows(7).any(|w| w == b"linking"));
            assert!(bytes.windows(10).any(|w| w == b"reloc.CODE"));
            assert!(bytes.windows(10).any(|w| w == b"reloc.DATA"));
            assert!(bytes.windows(11).any(|w| w == b".debug_info"));
        }

        // Wasm module with code + data sections but NO relocations exercises empty-reloc branches
        let mut no_rel = AsmModule::new(AsmTarget::from_spec(TargetSpec::wasm32()));
        let tname = no_rel.intern(".text").unwrap();
        let dname = no_rel.intern(".data").unwrap();
        let bname = no_rel.intern(".bss").unwrap();
        let tsec = no_rel
            .add_section(AsmSection::new(
                tname,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let dsec = no_rel
            .add_section(AsmSection::new(
                dname,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let bsec = no_rel
            .add_section(AsmSection::new(
                bname,
                SectionKind::Bss,
                1,
                SectionFlags::none(),
            ))
            .unwrap();
        no_rel
            .add_item(tsec, AsmItem::Data(Data::bytes(vec![0x01])), span())
            .unwrap();
        no_rel
            .add_item(dsec, AsmItem::Data(Data::bytes(vec![0x02])), span())
            .unwrap();
        no_rel
            .add_item(
                bsec,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(4)],
                }),
                span(),
            )
            .unwrap();
        let no_rel_bytes = write_wasm(&no_rel, &lay_out(&no_rel, &DefaultSizer).unwrap()).unwrap();
        assert!(!no_rel_bytes.windows(10).any(|w| w == b"reloc.CODE"));
        assert!(!no_rel_bytes.windows(10).any(|w| w == b"reloc.DATA"));

        // Empty wasm module
        let empty = AsmModule::new(AsmTarget::from_spec(TargetSpec::wasm32()));
        let empty_wasm = write_wasm(&empty, &lay_out(&empty, &DefaultSizer).unwrap()).unwrap();
        assert_eq!(
            empty_wasm.get(0..8),
            Some(&[0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0][..])
        );

        // Multi-byte LEB128 helpers
        let mut leb = Vec::new();
        push_uleb128(&mut leb, 300);
        push_sleb128(&mut leb, 64);
        push_sleb128(&mut leb, -65);
        assert_eq!(leb, vec![0xac, 0x02, 0xc0, 0x00, 0xbf, 0x7f]);

        // Error paths
        let no_spec = AsmModule::new(AsmTarget::new(IsaFamily::Wasm));
        assert_eq!(
            write_wasm(&no_spec, &lay_out(&no_spec, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );
        let x86 = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        assert_eq!(
            write_wasm(&x86, &lay_out(&x86, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );
        let mut bad_reloc = rich_module(TargetSpec::wasm32());
        let data_id = bad_reloc.sections().nth(1).unwrap().0;
        let data_item = bad_reloc.section(data_id).items.first().copied().unwrap();
        bad_reloc
            .add_fixup(Fixup {
                section: data_id,
                item: data_item,
                offset: 0,
                width: 4,
                target: Expr::Integer(0),
                kind: RelocKind::Other(300),
                addend: 0,
            })
            .unwrap();
        assert_eq!(
            write_wasm(&bad_reloc, &lay_out(&bad_reloc, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::FieldOverflow
        );
        let mut custom_fix = AsmModule::new(AsmTarget::from_spec(TargetSpec::wasm32()));
        let cname = custom_fix.intern(".custom").unwrap();
        let csec = custom_fix
            .add_section(AsmSection::new(
                cname,
                SectionKind::Other,
                1,
                SectionFlags::none(),
            ))
            .unwrap();
        let citem = custom_fix
            .add_item(csec, AsmItem::Data(Data::bytes(vec![0; 4])), span())
            .unwrap();
        custom_fix
            .add_fixup(Fixup {
                section: csec,
                item: citem,
                offset: 0,
                width: 4,
                target: Expr::Integer(0),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        assert_eq!(
            write_wasm(&custom_fix, &lay_out(&custom_fix, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::DanglingReference
        );
    }

    #[test]
    fn write_object_and_write_default_object_dispatch_all_formats() {
        for (spec, format, expected_prefix) in [
            (
                TargetSpec::x86_64(),
                BinaryFormat::Elf,
                &[0x7f, b'E', b'L', b'F'][..],
            ),
            (
                TargetSpec::x86_64(),
                BinaryFormat::MachO,
                &[0xcf, 0xfa, 0xed, 0xfe][..],
            ),
            (TargetSpec::x86_64(), BinaryFormat::Pe, &[0x64, 0x86][..]),
            (
                TargetSpec::wasm32(),
                BinaryFormat::Wasm,
                &[0x00, 0x61, 0x73, 0x6d][..],
            ),
        ] {
            let module = AsmModule::new(AsmTarget::from_spec(spec));
            let layout = lay_out(&module, &DefaultSizer).unwrap();
            let bytes = write_object(&module, &layout, format).unwrap();
            assert_eq!(bytes.get(..expected_prefix.len()), Some(expected_prefix));
        }

        for (spec, expected_prefix) in [
            (TargetSpec::pdp11(), &[0x07, 0x01][..]),
            (TargetSpec::ns32k(), &[0x07, 0x01, 0x00, 0x00][..]),
            (TargetSpec::tic30(), &[0x93, 0x00][..]),
            (TargetSpec::tic4x(), &[0xc2, 0x00][..]),
            (TargetSpec::tic54x(), &[0xc2, 0x00][..]),
            (TargetSpec::z8k(), &[0x80, 0x00][..]),
            (TargetSpec::wasm32(), &[0x00, 0x61, 0x73, 0x6d][..]),
            (TargetSpec::wasm64(), &[0x00, 0x61, 0x73, 0x6d][..]),
            (TargetSpec::aarch64(), &[0x7f, b'E', b'L', b'F'][..]),
            (
                TargetSpec::new(Architecture::X86, Endianness::Little, PtrWidth::W32),
                &[0x7f, b'E', b'L', b'F'][..],
            ),
        ] {
            let module = AsmModule::new(AsmTarget::from_spec(spec));
            let layout = lay_out(&module, &DefaultSizer).unwrap();
            let bytes = write_default_object(&module, &layout).unwrap();
            assert_eq!(bytes.get(..expected_prefix.len()), Some(expected_prefix));
        }

        let no_spec = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        assert_eq!(
            write_default_object(&no_spec, &lay_out(&no_spec, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers budget checks, dangling symbols/sections/items, unsupported expressions, and unencoded instructions across all containers"
    )]
    fn container_error_paths_cover_unsupported_expr_and_dangling_fixups() {
        assert_eq!(
            reserve_object(MAX_EMITTED_OBJECT_SIZE + 1, MAX_EMITTED_OBJECT_SIZE)
                .unwrap_err()
                .kind,
            ErrorKind::OutputTooLarge
        );
        let tiny_x86 = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let tiny_x86_layout = lay_out(&tiny_x86, &DefaultSizer).unwrap();
        assert_eq!(
            super::write_macho_with_limit(&tiny_x86, &tiny_x86_layout, 1)
                .unwrap_err()
                .kind,
            ErrorKind::OutputTooLarge
        );
        assert_eq!(
            super::write_coff_with_limit(&tiny_x86, &tiny_x86_layout, 1)
                .unwrap_err()
                .kind,
            ErrorKind::OutputTooLarge
        );
        for spec in [TargetSpec::pdp11(), TargetSpec::ns32k()] {
            let tiny_aout = AsmModule::new(AsmTarget::from_spec(spec));
            let tiny_aout_layout = lay_out(&tiny_aout, &DefaultSizer).unwrap();
            assert_eq!(
                super::write_aout_with_limit(&tiny_aout, &tiny_aout_layout, 1)
                    .unwrap_err()
                    .kind,
                ErrorKind::OutputTooLarge
            );
        }

        let mut module = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let item = module
            .add_item(text, AsmItem::Data(Data::bytes(vec![0; 4])), span())
            .unwrap();
        module
            .add_fixup(Fixup {
                section: text,
                item,
                offset: 0,
                width: 4,
                target: Expr::Integer(99),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert_eq!(
            write_macho(&module, &layout).unwrap_err().kind,
            ErrorKind::Unsupported
        );

        // Dangling symbol by name, dangling SectionOffset target, dangling fixup_symbol id,
        // dangling fixup section, dangling fixup item, and dangling symbol section across containers
        let mut dangling = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let tname = dangling.intern(".text").unwrap();
        let tsec = dangling
            .add_section(AsmSection::new(
                tname,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let titem = dangling
            .add_item(tsec, AsmItem::Data(Data::bytes(vec![0; 4])), span())
            .unwrap();
        let m2 = dangling.intern("missing2").unwrap();
        let mut base_layout = lay_out(&dangling, &DefaultSizer).unwrap();
        base_layout.fixups.push(Fixup {
            section: tsec,
            item: titem,
            offset: 0,
            width: 4,
            target: Expr::Symbol(m2),
            kind: RelocKind::Absolute32,
            addend: 0,
        });
        assert_eq!(
            write_macho(&dangling, &base_layout).unwrap_err().kind,
            ErrorKind::DanglingReference
        );
        assert_eq!(
            write_coff(&dangling, &base_layout).unwrap_err().kind,
            ErrorKind::DanglingReference
        );

        let mut sec_off_dangling = lay_out(&dangling, &DefaultSizer).unwrap();
        sec_off_dangling.fixups.push(Fixup {
            section: tsec,
            item: titem,
            offset: 0,
            width: 4,
            target: Expr::SectionOffset {
                section: AsmSectionId::from_raw(99),
                offset: 0,
            },
            kind: RelocKind::Absolute32,
            addend: 0,
        });
        assert_eq!(
            write_macho(&dangling, &sec_off_dangling).unwrap_err().kind,
            ErrorKind::DanglingReference
        );

        let mut ds_layout = lay_out(&dangling, &DefaultSizer).unwrap();
        ds_layout.fixups.push(Fixup {
            section: AsmSectionId::from_raw(99),
            item: titem,
            offset: 0,
            width: 4,
            target: Expr::Integer(0),
            kind: RelocKind::Absolute32,
            addend: 0,
        });
        assert_eq!(
            write_macho(&dangling, &ds_layout).unwrap_err().kind,
            ErrorKind::DanglingReference
        );
        assert_eq!(
            write_coff(&dangling, &ds_layout).unwrap_err().kind,
            ErrorKind::DanglingReference
        );

        let mut bad_item_layout = lay_out(&dangling, &DefaultSizer).unwrap();
        bad_item_layout.fixups.push(Fixup {
            section: tsec,
            item: stratum_asm::AsmItemId::from_raw(99),
            offset: 0,
            width: 4,
            target: Expr::Integer(0),
            kind: RelocKind::Absolute32,
            addend: 0,
        });
        assert_eq!(
            write_macho(&dangling, &bad_item_layout).unwrap_err().kind,
            ErrorKind::DanglingReference
        );
        assert_eq!(
            write_coff(&dangling, &bad_item_layout).unwrap_err().kind,
            ErrorKind::DanglingReference
        );

        // Dangling fixup_symbol id tested via lookup_fixup_symbol with an empty index map
        let mut dangling_fid = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let tn = dangling_fid.intern(".text").unwrap();
        let ts = dangling_fid
            .add_section(AsmSection::new(
                tn,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let ti = dangling_fid
            .add_item(ts, AsmItem::Data(Data::bytes(vec![0; 4])), span())
            .unwrap();
        let sn = dangling_fid.intern("sym").unwrap();
        let sid = dangling_fid
            .add_symbol(AsmSymbol {
                name: sn,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::imported(),
            })
            .unwrap();
        let fid = dangling_fid
            .add_fixup_for_symbol(
                Fixup {
                    section: ts,
                    item: ti,
                    offset: 0,
                    width: 4,
                    target: Expr::Symbol(sn),
                    kind: RelocKind::Absolute32,
                    addend: 0,
                },
                sid,
            )
            .unwrap();
        assert_eq!(
            super::lookup_fixup_symbol(
                &dangling_fid,
                &alloc::collections::BTreeMap::new(),
                &alloc::collections::BTreeMap::new(),
                Some(fid),
                &Expr::Symbol(sn),
            )
            .unwrap_err()
            .kind,
            ErrorKind::DanglingReference
        );

        // Dangling symbol section across Mach-O, COFF, PDP-11 a.out, NS32K a.out
        for (spec, kind) in [
            (TargetSpec::x86_64(), 0u8),
            (TargetSpec::x86_64(), 1),
            (TargetSpec::pdp11(), 2),
            (TargetSpec::ns32k(), 2),
        ] {
            let mut dm = AsmModule::new(AsmTarget::from_spec(spec));
            let sname = dm.intern("orphan").unwrap();
            dm.add_symbol(AsmSymbol {
                name: sname,
                section: Some(AsmSectionId::from_raw(77)),
                offset: 0,
                size: 0,
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
            let dl = lay_out(&dm, &DefaultSizer).unwrap();
            let err = match kind {
                0 => write_macho(&dm, &dl).unwrap_err(),
                1 => write_coff(&dm, &dl).unwrap_err(),
                _ => write_aout(&dm, &dl).unwrap_err(),
            };
            assert_eq!(err.kind, ErrorKind::DanglingReference);
        }

        // a.out dangling fixup section / target / item on PDP-11 and NS32K
        for spec in [TargetSpec::pdp11(), TargetSpec::ns32k()] {
            let mut am = AsmModule::new(AsmTarget::from_spec(spec));
            let tn = am.intern(".text").unwrap();
            let ts = am
                .add_section(AsmSection::new(
                    tn,
                    SectionKind::Text,
                    1,
                    SectionFlags::code(),
                ))
                .unwrap();
            let ti = am
                .add_item(ts, AsmItem::Data(Data::bytes(vec![0; 4])), span())
                .unwrap();
            let mut bad_sec = lay_out(&am, &DefaultSizer).unwrap();
            bad_sec.fixups.push(Fixup {
                section: AsmSectionId::from_raw(99),
                item: ti,
                offset: 0,
                width: 2,
                target: Expr::Integer(0),
                kind: RelocKind::Absolute32,
                addend: 0,
            });
            assert_eq!(
                write_aout(&am, &bad_sec).unwrap_err().kind,
                ErrorKind::DanglingReference
            );
            let mut bad_item = lay_out(&am, &DefaultSizer).unwrap();
            bad_item.fixups.push(Fixup {
                section: ts,
                item: stratum_asm::AsmItemId::from_raw(99),
                offset: 0,
                width: 2,
                target: Expr::Integer(0),
                kind: RelocKind::Absolute32,
                addend: 0,
            });
            assert_eq!(
                write_aout(&am, &bad_item).unwrap_err().kind,
                ErrorKind::DanglingReference
            );
            let mut bad_target = lay_out(&am, &DefaultSizer).unwrap();
            bad_target.fixups.push(Fixup {
                section: ts,
                item: ti,
                offset: 0,
                width: 2,
                target: Expr::Integer(99),
                kind: RelocKind::Absolute32,
                addend: 0,
            });
            assert_eq!(
                write_aout(&am, &bad_target).unwrap_err().kind,
                ErrorKind::Unsupported
            );
        }

        // Wasm error propagation for dangling fixup target, dangling item, oversized bss, unencoded insn
        let mut wm = AsmModule::new(AsmTarget::from_spec(TargetSpec::wasm32()));
        let tn = wm.intern(".text").unwrap();
        let ts = wm
            .add_section(AsmSection::new(
                tn,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let ti = wm
            .add_item(ts, AsmItem::Data(Data::bytes(vec![0; 4])), span())
            .unwrap();
        let mut w_bad_sym = lay_out(&wm, &DefaultSizer).unwrap();
        w_bad_sym.fixups.push(Fixup {
            section: ts,
            item: ti,
            offset: 0,
            width: 4,
            target: Expr::Integer(99),
            kind: RelocKind::Absolute32,
            addend: 0,
        });
        assert_eq!(
            write_wasm(&wm, &w_bad_sym).unwrap_err().kind,
            ErrorKind::Unsupported
        );
        let mut w_bad_item = lay_out(&wm, &DefaultSizer).unwrap();
        w_bad_item.fixups.push(Fixup {
            section: ts,
            item: stratum_asm::AsmItemId::from_raw(99),
            offset: 0,
            width: 4,
            target: Expr::Integer(0),
            kind: RelocKind::Absolute32,
            addend: 0,
        });
        assert_eq!(
            write_wasm(&wm, &w_bad_item).unwrap_err().kind,
            ErrorKind::DanglingReference
        );

        let mut w_huge_bss = AsmModule::new(AsmTarget::from_spec(TargetSpec::wasm32()));
        let bn = w_huge_bss.intern(".bss").unwrap();
        let bs = w_huge_bss
            .add_section(AsmSection::new(
                bn,
                SectionKind::Bss,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        w_huge_bss
            .add_item(
                bs,
                AsmItem::Data(Data {
                    values: vec![DataValue::ZeroFill(MAX_EMITTED_OBJECT_SIZE + 1)],
                }),
                span(),
            )
            .unwrap();
        assert_eq!(
            write_wasm(&w_huge_bss, &lay_out(&w_huge_bss, &DefaultSizer).unwrap())
                .unwrap_err()
                .kind,
            ErrorKind::OutputTooLarge
        );

        // Unencoded instruction propagates error through container materialization (Mach-O, COFF, a.out, Wasm)
        for (spec, kind) in [
            (TargetSpec::x86_64(), 0u8),
            (TargetSpec::x86_64(), 1),
            (TargetSpec::pdp11(), 2),
            (TargetSpec::wasm32(), 3),
        ] {
            let mut unencoded = AsmModule::new(AsmTarget::from_spec(spec));
            let uname = unencoded.intern(".text").unwrap();
            let usec = unencoded
                .add_section(AsmSection::new(
                    uname,
                    SectionKind::Text,
                    1,
                    SectionFlags::code(),
                ))
                .unwrap();
            let mnem = unencoded.intern("nop").unwrap();
            unencoded
                .add_item(
                    usec,
                    AsmItem::Instruction(Instruction::new(0, mnem)),
                    span(),
                )
                .unwrap();
            let ulayout = lay_out(&unencoded, &DefaultSizer).unwrap();
            let err = match kind {
                0 => write_macho(&unencoded, &ulayout).unwrap_err(),
                1 => write_coff(&unencoded, &ulayout).unwrap_err(),
                2 => write_aout(&unencoded, &ulayout).unwrap_err(),
                _ => write_wasm(&unencoded, &ulayout).unwrap_err(),
            };
            assert_eq!(err.kind, ErrorKind::Unsupported);
        }
    }

    #[test]
    fn container_emission_prefers_layout_resolved_label_offsets() {
        let mut module = AsmModule::new(AsmTarget::from_spec(TargetSpec::x86_64()));
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        let sym_name = module.intern("after_pad").unwrap();
        let sym_id = module
            .add_symbol(AsmSymbol {
                name: sym_name,
                section: Some(text),
                offset: 0,
                size: 0,
                binding: SymbolBinding::Global,
                kind: SymbolKind::Function,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_item(
                text,
                AsmItem::Data(Data {
                    values: vec![DataValue::Bytes(vec![0x90, 0x90, 0x90, 0x90])],
                }),
                span(),
            )
            .unwrap();
        module
            .add_item(text, AsmItem::Label(sym_id), span())
            .unwrap();
        let layout = lay_out(&module, &DefaultSizer).unwrap();
        assert_eq!(super::resolved_symbol_offset(&layout, sym_id, 0), 4);
        let macho = write_macho(&module, &layout).unwrap();
        assert_ne!(macho, [] as [u8; 0]);
    }
}

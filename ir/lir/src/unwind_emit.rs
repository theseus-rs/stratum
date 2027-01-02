//! DWARF `.eh_frame` unwind table and LLVM Stack Map v3 (`.llvm_stackmaps`) generation and
//! parsing for relocatable object files and linked executables.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::model::{LirFuncId, LirFunction};
use crate::target::{LirTarget, PhysReg, RegClass};
use stratum_asm::IsaFamily;

/// DWARF `.eh_frame` pointer encoding: pointer-sized absolute address.
pub const DW_EH_PE_ABSPTR: u8 = 0x00;
/// DWARF `.eh_frame` pointer encoding: 2-byte unsigned absolute address (16-bit targets).
pub const DW_EH_PE_UDATA2: u8 = 0x02;
/// DWARF `.eh_frame` pointer encoding: 4-byte unsigned absolute address.
pub const DW_EH_PE_UDATA4: u8 = 0x03;
/// DWARF `.eh_frame` pointer encoding: 8-byte unsigned absolute address.
pub const DW_EH_PE_UDATA8: u8 = 0x04;
/// DWARF `.eh_frame` pointer encoding: PC-relative signed 32-bit offset (`DW_EH_PE_pcrel | DW_EH_PE_sdata4`).
pub const DW_EH_PE_PCREL_SDATA4: u8 = 0x1b;

/// LLVM Stack Map format version emitted in `.llvm_stackmaps`.
pub const STACKMAP_VERSION: u8 = 3;

/// Recorded call-site byte offset within an emitted function body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EmittedCallSite {
    /// Byte offset of the return address (immediately after the call instruction) from function start.
    pub(crate) offset: u64,
    /// Stable patchpoint/call-site identifier.
    pub(crate) patchpoint_id: u64,
}

/// Frame and call-site metadata collected for one emitted defined function.
#[derive(Debug, Clone)]
pub(crate) struct EmittedFrameInfo {
    /// Function identifier within the originating [`LirModule`](crate::LirModule).
    pub(crate) func_id: LirFuncId,
    /// Starting byte offset of the function within `.text`.
    pub(crate) text_offset: u64,
    /// Emitted machine-code byte length.
    pub(crate) code_size: u64,
    /// Finalized stack frame byte size.
    pub(crate) frame_size: u64,
    /// Callee-saved GPRs preserved in the function prologue.
    pub(crate) saved_gprs: Vec<PhysReg>,
    /// Finalized frame slots as `(fp_offset, size)` pairs.
    pub(crate) slots: Vec<(i32, u32)>,
    /// Call sites emitted inside this function.
    pub(crate) call_sites: Vec<EmittedCallSite>,
}

impl EmittedFrameInfo {
    /// Extracts frame layout metadata from a framed [`LirFunction`] and its emitted code metrics.
    pub(crate) fn from_func(
        func_id: LirFuncId,
        func: &LirFunction,
        text_offset: u64,
        code_size: u64,
        call_sites: Vec<EmittedCallSite>,
    ) -> Self {
        let slots = func
            .frame
            .slots
            .iter()
            .filter_map(|(_, s)| s.fp_offset.map(|off| (off, s.size)))
            .collect();
        let saved_gprs = func
            .frame
            .saved_regs
            .iter()
            .copied()
            .filter(|r| r.class == RegClass::Gpr)
            .collect();
        Self {
            func_id,
            text_offset,
            code_size,
            frame_size: u64::from(func.frame.total_size),
            saved_gprs,
            slots,
            call_sites,
        }
    }
}

/// Relocatable section payload accompanied by symbol relocations targeting function symbols.
#[derive(Debug, Clone)]
pub(crate) struct RelocatableMetaSection {
    /// Raw encoded section bytes.
    pub(crate) bytes: Vec<u8>,
    /// `(byte_offset, field_width_bytes, target_func)` relocations to attach to the section.
    pub(crate) relocs: Vec<(u64, u8, LirFuncId)>,
}

/// Decoded DWARF `.eh_frame` FDE entry returned by [`parse_eh_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EhFrameEntry {
    /// Decoded starting code address (or zero if unresolved in a relocatable object).
    pub pc_begin: u64,
    /// Covered code byte range.
    pub pc_range: u64,
    /// Byte distance back to the parent CIE.
    pub cie_pointer: u32,
    /// Pointer encoding declared by the parent CIE augmentation.
    pub fde_encoding: u8,
    /// Raw DWARF Call Frame Instructions for this FDE.
    pub cfi_ops: Vec<u8>,
}

/// One per-function stack size record decoded from an LLVM Stack Map v3 section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackMapFuncRecord {
    /// Function address (zero until relocated in relocatable objects).
    pub func_addr: u64,
    /// Stack frame size in bytes.
    pub stack_size: u64,
    /// Number of call-site records belonging to this function.
    pub record_count: u64,
}

/// One stack slot location entry in an LLVM Stack Map v3 record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackMapLocation {
    /// Location kind (`3` = indirect `[reg + offset]`).
    pub kind: u8,
    /// Slot byte size (clamped to `u16::MAX`).
    pub size: u16,
    /// DWARF register number for the base frame pointer register.
    pub dwarf_reg: u16,
    /// Signed byte offset from the base frame pointer register.
    pub offset: i32,
}

/// One call-site record decoded from an LLVM Stack Map v3 section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackMapCallRecord {
    /// Patchpoint / call-site identifier.
    pub patchpoint_id: u64,
    /// Byte offset of the call site relative to the owning function's entry point.
    pub instruction_offset: u32,
    /// Frame slot locations live at this call site.
    pub locations: Vec<StackMapLocation>,
}

/// Decoded LLVM Stack Map v3 table returned by [`parse_stackmap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackMapTable {
    /// Header version (always [`STACKMAP_VERSION`] = `3`).
    pub version: u8,
    /// Per-function stack frame size and record-count headers.
    pub functions: Vec<StackMapFuncRecord>,
    /// Flat sequence of call-site stackmap records across all functions.
    pub records: Vec<StackMapCallRecord>,
}

/// Target DWARF CFI register & alignment parameters.
#[derive(Debug, Clone, Copy)]
struct DwarfCfiRegs {
    code_align: u64,
    data_align: i64,
    sp_reg: u64,
    fp_reg: u64,
    ra_reg: u64,
    initial_cfa_off: u64,
    pushes_ra_on_call: bool,
}

const fn dwarf_cfi_regs(target: LirTarget) -> DwarfCfiRegs {
    let ptr = target.ptr_bytes() as i64;
    match target.isa_family() {
        IsaFamily::X86 => {
            if target.ptr_bytes() == 8 {
                DwarfCfiRegs {
                    code_align: 1,
                    data_align: -8,
                    sp_reg: 7,  // rsp
                    fp_reg: 6,  // rbp
                    ra_reg: 16, // rip
                    initial_cfa_off: 8,
                    pushes_ra_on_call: true,
                }
            } else {
                DwarfCfiRegs {
                    code_align: 1,
                    data_align: -4,
                    sp_reg: 4, // esp
                    fp_reg: 5, // ebp
                    ra_reg: 8, // eip
                    initial_cfa_off: 4,
                    pushes_ra_on_call: true,
                }
            }
        }
        IsaFamily::Aarch64 => DwarfCfiRegs {
            code_align: 4,
            data_align: -8,
            sp_reg: 31, // sp
            fp_reg: 29, // x29
            ra_reg: 30, // x30
            initial_cfa_off: 0,
            pushes_ra_on_call: false,
        },
        IsaFamily::Arm => DwarfCfiRegs {
            code_align: 4,
            data_align: -4,
            sp_reg: 13, // sp
            fp_reg: 11, // fp
            ra_reg: 14, // lr
            initial_cfa_off: 0,
            pushes_ra_on_call: false,
        },
        IsaFamily::Riscv => DwarfCfiRegs {
            code_align: 2,
            data_align: -ptr,
            sp_reg: 2, // sp
            fp_reg: 8, // s0/fp
            ra_reg: 1, // ra
            initial_cfa_off: 0,
            pushes_ra_on_call: false,
        },
        _ => DwarfCfiRegs {
            code_align: 1,
            data_align: if ptr > 1 { -ptr } else { -1 },
            sp_reg: 0,
            fp_reg: 1,
            ra_reg: 2,
            initial_cfa_off: 0,
            pushes_ra_on_call: false,
        },
    }
}

/// Maps a target [`PhysReg`] GPR index to its DWARF register number (best-effort canonical mapping).
const fn phys_gpr_to_dwarf(target: LirTarget, reg: PhysReg) -> u64 {
    let idx = reg.index as u64;
    match target.isa_family() {
        IsaFamily::X86 if target.ptr_bytes() == 8 => match reg.index {
            0 => 0,        // rax
            1 => 2,        // rcx
            2 => 1,        // rdx
            3 => 3,        // rbx
            4 => 7,        // rsp
            5 => 6,        // rbp
            6 => 4,        // rsi
            7 => 5,        // rdi
            r => r as u64, // r8..r15 -> 8..15
        },
        IsaFamily::X86 => match reg.index {
            0 => 0, // eax
            1 => 1, // ecx
            2 => 2, // edx
            3 => 3, // ebx
            4 => 4, // esp
            5 => 5, // ebp
            6 => 6, // esi
            7 => 7, // edi
            r => r as u64,
        },
        _ => idx,
    }
}

fn push_u16(out: &mut Vec<u8>, v: u16, be: bool) {
    if be {
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn push_u32(out: &mut Vec<u8>, v: u32, be: bool) {
    if be {
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn push_i32(out: &mut Vec<u8>, v: i32, be: bool) {
    if be {
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn push_u64(out: &mut Vec<u8>, v: u64, be: bool) {
    if be {
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn push_uleb128(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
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
        let mut byte = (value.cast_unsigned() & 0x7f) as u8;
        value >>= 7;
        let sign_bit = (byte & 0x40) != 0;
        let done = (value == 0 && !sign_bit) || (value == -1 && sign_bit);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

fn push_cfi_offset(ops: &mut Vec<u8>, reg: u64, factored_offset: u64) {
    if reg < 64 {
        #[expect(clippy::cast_possible_truncation, reason = "reg < 64 fits in u8")]
        ops.push(0x80 | (reg as u8)); // DW_CFA_offset
    } else {
        ops.push(0x05); // DW_CFA_offset_extended
        push_uleb128(ops, reg);
    }
    push_uleb128(ops, factored_offset);
}

fn build_cie_body(target: LirTarget, fde_encoding: u8) -> Vec<u8> {
    let regs = dwarf_cfi_regs(target);
    let be = target.is_big_endian();
    let mut body = Vec::new();
    // CIE_id = 0 marks a Common Information Entry in `.eh_frame`.
    push_u32(&mut body, 0, be);
    // Version = 1 (LSB `.eh_frame` standard).
    body.push(1);
    // Augmentation string "zR\0": augmentation length + FDE pointer encoding byte.
    body.extend_from_slice(b"zR\0");
    push_uleb128(&mut body, regs.code_align);
    push_sleb128(&mut body, regs.data_align);
    push_uleb128(&mut body, regs.ra_reg);
    // Augmentation data: length = 1, FDE pointer encoding.
    push_uleb128(&mut body, 1);
    body.push(fde_encoding);
    // Initial CFI instructions: DW_CFA_def_cfa(sp, initial_cfa_off)
    body.push(0x0c);
    push_uleb128(&mut body, regs.sp_reg);
    push_uleb128(&mut body, regs.initial_cfa_off);
    if regs.pushes_ra_on_call {
        // Return address was pushed at CFA - ptr_bytes (factored offset = 1).
        push_cfi_offset(&mut body, regs.ra_reg, 1);
    }
    body
}

fn build_fde_cfi_ops(target: LirTarget, frame: &EmittedFrameInfo) -> Vec<u8> {
    let regs = dwarf_cfi_regs(target);
    let ptr = u64::from(target.ptr_bytes()).max(1);
    let mut ops = Vec::new();
    // Describe frame establishment: CFA = fp + 2*ptr (or frame_size + initial_cfa_off).
    let cfa_off = frame
        .frame_size
        .max(regs.initial_cfa_off.saturating_add(ptr));
    // DW_CFA_def_cfa(fp_reg, cfa_off)
    ops.push(0x0c);
    push_uleb128(&mut ops, regs.fp_reg);
    push_uleb128(&mut ops, cfa_off);
    // FP saved at CFA - 2*ptr (factored = 2), RA saved at CFA - ptr (factored = 1).
    push_cfi_offset(&mut ops, regs.fp_reg, 2);
    if !regs.pushes_ra_on_call {
        push_cfi_offset(&mut ops, regs.ra_reg, 1);
    }
    for (idx, &gpr) in frame.saved_gprs.iter().enumerate() {
        let dreg = phys_gpr_to_dwarf(target, gpr);
        let factored = 3_u64.saturating_add(u64::try_from(idx).unwrap_or(0));
        push_cfi_offset(&mut ops, dreg, factored);
    }
    ops
}

fn push_eh_record(out: &mut Vec<u8>, body: &[u8], align: usize, be: bool) {
    let total_unpadded = 4 + body.len();
    let pad = (align - (total_unpadded % align)) % align;
    let payload_len = u32::try_from(body.len() + pad).unwrap_or(u32::MAX);
    push_u32(out, payload_len, be);
    out.extend_from_slice(body);
    // Pad with DW_CFA_nop (0x00).
    out.resize(out.len() + pad, 0);
}

fn relocatable_fde_encoding(target: LirTarget) -> (u8, u8) {
    match target.ptr_bytes() {
        8 => (DW_EH_PE_ABSPTR, 8),
        4 => (DW_EH_PE_ABSPTR, 4),
        2 => (DW_EH_PE_UDATA2, 2),
        w => (DW_EH_PE_ABSPTR, w),
    }
}

/// Builds a relocatable `.eh_frame` section with symbol relocations on every FDE `pc_begin`.
pub(crate) fn build_eh_frame_relocatable(
    target: LirTarget,
    frames: &[EmittedFrameInfo],
) -> RelocatableMetaSection {
    let be = target.is_big_endian();
    let ptr_align = usize::from(target.ptr_bytes()).max(4);
    let (fde_enc, field_w) = relocatable_fde_encoding(target);
    let mut bytes = Vec::new();
    let mut relocs = Vec::with_capacity(frames.len());

    let cie_body = build_cie_body(target, fde_enc);
    push_eh_record(&mut bytes, &cie_body, ptr_align, be);

    for frame in frames {
        let fde_start = bytes.len();
        // cie_pointer is offset from the CIE_pointer field (at fde_start + 4) back to CIE at 0.
        let cie_ptr = u32::try_from(fde_start + 4).unwrap_or(0);
        let mut body = Vec::new();
        push_u32(&mut body, cie_ptr, be);
        // pc_begin field lives at `fde_start + 8`, relocated to `frame.func_id`.
        let pc_begin_off = u64::try_from(fde_start + 8).unwrap_or(0);
        relocs.push((pc_begin_off, field_w, frame.func_id));
        body.resize(body.len() + usize::from(field_w), 0);
        // pc_range
        match field_w {
            8 => push_u64(&mut body, frame.code_size, be),
            2 => push_u16(
                &mut body,
                u16::try_from(frame.code_size).unwrap_or(u16::MAX),
                be,
            ),
            _ => push_u32(
                &mut body,
                u32::try_from(frame.code_size).unwrap_or(u32::MAX),
                be,
            ),
        }
        // Augmentation data length = 0.
        push_uleb128(&mut body, 0);
        body.extend_from_slice(&build_fde_cfi_ops(target, frame));
        push_eh_record(&mut bytes, &body, ptr_align, be);
    }

    // Zero terminator marks end of `.eh_frame`, padded to `ptr_align`.
    push_u32(&mut bytes, 0, be);
    while !bytes.len().is_multiple_of(ptr_align) {
        bytes.push(0);
    }
    RelocatableMetaSection { bytes, relocs }
}

/// Builds a linked, PIE-safe `.eh_frame` section using PC-relative `sdata4` FDE pointers.
pub(crate) fn build_eh_frame_linked(
    target: LirTarget,
    eh_frame_vaddr: u64,
    text_vaddr: u64,
    frames: &[EmittedFrameInfo],
) -> Vec<u8> {
    let be = target.is_big_endian();
    let ptr_align = usize::from(target.ptr_bytes()).max(4);
    let mut bytes = Vec::new();

    let cie_body = build_cie_body(target, DW_EH_PE_PCREL_SDATA4);
    push_eh_record(&mut bytes, &cie_body, ptr_align, be);

    for frame in frames {
        let fde_start = bytes.len();
        let cie_ptr = u32::try_from(fde_start + 4).unwrap_or(0);
        let mut body = Vec::new();
        push_u32(&mut body, cie_ptr, be);

        let pc_field_vaddr = eh_frame_vaddr.wrapping_add(u64::try_from(fde_start + 8).unwrap_or(0));
        let fn_vaddr = text_vaddr.wrapping_add(frame.text_offset);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_possible_wrap,
            reason = "PC-relative 32-bit FDE displacement wraps in two's complement"
        )]
        let rel = fn_vaddr.wrapping_sub(pc_field_vaddr) as i64 as i32;
        push_i32(&mut body, rel, be);
        push_u32(
            &mut body,
            u32::try_from(frame.code_size).unwrap_or(u32::MAX),
            be,
        );
        push_uleb128(&mut body, 0);
        body.extend_from_slice(&build_fde_cfi_ops(target, frame));
        push_eh_record(&mut bytes, &body, ptr_align, be);
    }

    push_u32(&mut bytes, 0, be);
    while !bytes.len().is_multiple_of(ptr_align) {
        bytes.push(0);
    }
    bytes
}

/// Builds a relocatable LLVM Stack Map v3 (`.llvm_stackmaps`) section.
pub(crate) fn build_stackmap_relocatable(
    target: LirTarget,
    frames: &[EmittedFrameInfo],
) -> RelocatableMetaSection {
    build_stackmap_inner(target, None, frames)
}

/// Builds a linked LLVM Stack Map v3 (`.llvm_stackmaps`) section with resolved function addresses.
pub(crate) fn build_stackmap_linked(
    target: LirTarget,
    text_vaddr: u64,
    frames: &[EmittedFrameInfo],
) -> Vec<u8> {
    build_stackmap_inner(target, Some(text_vaddr), frames).bytes
}

fn build_stackmap_inner(
    target: LirTarget,
    linked_text_vaddr: Option<u64>,
    frames: &[EmittedFrameInfo],
) -> RelocatableMetaSection {
    let be = target.is_big_endian();
    let ptr_w = target.ptr_bytes();
    let fp_dwarf = u16::try_from(dwarf_cfi_regs(target).fp_reg).unwrap_or(0);

    let total_records: usize = frames.iter().map(|f| f.call_sites.len()).sum();
    let mut bytes = Vec::new();
    let mut relocs = Vec::new();

    // Header (16 bytes): version(1), res(1), res(2), num_funcs(4), num_consts(4), num_records(4).
    bytes.push(STACKMAP_VERSION);
    bytes.push(0);
    push_u16(&mut bytes, 0, be);
    push_u32(
        &mut bytes,
        u32::try_from(frames.len()).unwrap_or(u32::MAX),
        be,
    );
    push_u32(&mut bytes, 0, be);
    push_u32(
        &mut bytes,
        u32::try_from(total_records).unwrap_or(u32::MAX),
        be,
    );

    // StkSizeRecord[num_functions] (24 bytes each).
    for frame in frames {
        let addr_off = u64::try_from(bytes.len()).unwrap_or(0);
        if let Some(base) = linked_text_vaddr {
            push_u64(&mut bytes, base.wrapping_add(frame.text_offset), be);
        } else {
            // Relocate the pointer-width low part of the 64-bit function address field.
            let rel_off = if be {
                addr_off + u64::from(8_u8.saturating_sub(ptr_w))
            } else {
                addr_off
            };
            relocs.push((rel_off, ptr_w, frame.func_id));
            push_u64(&mut bytes, 0, be);
        }
        push_u64(&mut bytes, frame.frame_size, be);
        push_u64(
            &mut bytes,
            u64::try_from(frame.call_sites.len()).unwrap_or(u64::MAX),
            be,
        );
    }

    // StkMapRecord[num_records], each padded to 8-byte alignment.
    for frame in frames {
        let num_locs = u16::try_from(frame.slots.len()).unwrap_or(u16::MAX);
        for cs in &frame.call_sites {
            push_u64(&mut bytes, cs.patchpoint_id, be);
            push_u32(&mut bytes, u32::try_from(cs.offset).unwrap_or(u32::MAX), be);
            push_u16(&mut bytes, 0, be); // reserved
            push_u16(&mut bytes, num_locs, be);
            for &(fp_off, slot_sz) in frame.slots.iter().take(usize::from(num_locs)) {
                bytes.push(3); // Kind = Indirect ([fp + offset])
                bytes.push(0); // reserved
                push_u16(&mut bytes, u16::try_from(slot_sz).unwrap_or(u16::MAX), be);
                push_u16(&mut bytes, fp_dwarf, be);
                push_u16(&mut bytes, 0, be); // reserved
                push_i32(&mut bytes, fp_off, be);
            }
            // Pad to 8-byte boundary before LiveOuts header.
            while !bytes.len().is_multiple_of(8) {
                bytes.push(0);
            }
            push_u16(&mut bytes, 0, be); // padding
            push_u16(&mut bytes, 0, be); // num_liveouts = 0
            while !bytes.len().is_multiple_of(8) {
                bytes.push(0);
            }
        }
    }

    RelocatableMetaSection { bytes, relocs }
}

/// Re-encodes a merged [`StackMapTable`] into canonical LLVM Stack Map v3 bytes.
pub(crate) fn encode_stackmap_table(table: &StackMapTable, big_endian: bool) -> Vec<u8> {
    let be = big_endian;
    let mut bytes = Vec::new();
    bytes.push(STACKMAP_VERSION);
    bytes.push(0);
    push_u16(&mut bytes, 0, be);
    push_u32(
        &mut bytes,
        u32::try_from(table.functions.len()).unwrap_or(u32::MAX),
        be,
    );
    push_u32(&mut bytes, 0, be);
    push_u32(
        &mut bytes,
        u32::try_from(table.records.len()).unwrap_or(u32::MAX),
        be,
    );
    for func in &table.functions {
        push_u64(&mut bytes, func.func_addr, be);
        push_u64(&mut bytes, func.stack_size, be);
        push_u64(&mut bytes, func.record_count, be);
    }
    for rec in &table.records {
        push_u64(&mut bytes, rec.patchpoint_id, be);
        push_u32(&mut bytes, rec.instruction_offset, be);
        push_u16(&mut bytes, 0, be);
        push_u16(
            &mut bytes,
            u16::try_from(rec.locations.len()).unwrap_or(u16::MAX),
            be,
        );
        for loc in &rec.locations {
            bytes.push(loc.kind);
            bytes.push(0);
            push_u16(&mut bytes, loc.size, be);
            push_u16(&mut bytes, loc.dwarf_reg, be);
            push_u16(&mut bytes, 0, be);
            push_i32(&mut bytes, loc.offset, be);
        }
        while !bytes.len().is_multiple_of(8) {
            bytes.push(0);
        }
        push_u16(&mut bytes, 0, be);
        push_u16(&mut bytes, 0, be);
        while !bytes.len().is_multiple_of(8) {
            bytes.push(0);
        }
    }
    bytes
}

fn read_u16(bytes: &[u8], pos: &mut usize, be: bool) -> Result<u16> {
    let end = pos
        .checked_add(2)
        .ok_or_else(|| Error::Codegen("metadata offset overflow".to_string()))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| Error::Codegen("unexpected EOF reading u16".to_string()))?;
    *pos = end;
    #[expect(clippy::indexing_slicing, reason = "slice length verified as 2")]
    let arr = [slice[0], slice[1]];
    Ok(if be {
        u16::from_be_bytes(arr)
    } else {
        u16::from_le_bytes(arr)
    })
}

fn read_u32(bytes: &[u8], pos: &mut usize, be: bool) -> Result<u32> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| Error::Codegen("metadata offset overflow".to_string()))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| Error::Codegen("unexpected EOF reading u32".to_string()))?;
    *pos = end;
    #[expect(clippy::indexing_slicing, reason = "slice length verified as 4")]
    let arr = [slice[0], slice[1], slice[2], slice[3]];
    Ok(if be {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    })
}

fn read_i32(bytes: &[u8], pos: &mut usize, be: bool) -> Result<i32> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| Error::Codegen("metadata offset overflow".to_string()))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| Error::Codegen("unexpected EOF reading i32".to_string()))?;
    *pos = end;
    #[expect(clippy::indexing_slicing, reason = "slice length verified as 4")]
    let arr = [slice[0], slice[1], slice[2], slice[3]];
    Ok(if be {
        i32::from_be_bytes(arr)
    } else {
        i32::from_le_bytes(arr)
    })
}

fn read_u64(bytes: &[u8], pos: &mut usize, be: bool) -> Result<u64> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| Error::Codegen("metadata offset overflow".to_string()))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| Error::Codegen("unexpected EOF reading u64".to_string()))?;
    *pos = end;
    #[expect(clippy::indexing_slicing, reason = "slice length verified as 8")]
    let arr = [
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ];
    Ok(if be {
        u64::from_be_bytes(arr)
    } else {
        u64::from_le_bytes(arr)
    })
}

fn read_uleb128(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0_u64;
    let mut shift = 0_u32;
    loop {
        let b = *bytes
            .get(*pos)
            .ok_or_else(|| Error::Codegen("unexpected EOF reading ULEB128".to_string()))?;
        *pos += 1;
        val |= u64::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err(Error::Codegen("ULEB128 overflow".to_string()));
        }
    }
}

fn read_sleb128(bytes: &[u8], pos: &mut usize) -> Result<i64> {
    let mut val = 0_i64;
    let mut shift = 0_u32;
    loop {
        let b = *bytes
            .get(*pos)
            .ok_or_else(|| Error::Codegen("unexpected EOF reading SLEB128".to_string()))?;
        *pos += 1;
        val |= i64::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 64 && (b & 0x40) != 0 {
                val |= (!0_i64).wrapping_shl(shift);
            }
            return Ok(val);
        }
        if shift >= 64 {
            return Err(Error::Codegen("SLEB128 overflow".to_string()));
        }
    }
}

/// Parses a DWARF `.eh_frame` section into its list of FDE entries.
///
/// # Errors
///
/// Returns [`Error::Codegen`] if the `.eh_frame` stream is truncated or malformed.
#[expect(
    clippy::too_many_lines,
    reason = "parses CIE augmentation headers and all FDE pointer encodings"
)]
pub fn parse_eh_frame(
    bytes: &[u8],
    eh_frame_vaddr: u64,
    ptr_bytes: u8,
    big_endian: bool,
) -> Result<Vec<EhFrameEntry>> {
    let mut pos = 0_usize;
    let mut cie_encodings: Vec<(usize, u8)> = Vec::new();
    let mut entries = Vec::new();

    while pos < bytes.len() {
        let rec_len = read_u32(bytes, &mut pos, big_endian)?;
        if rec_len == 0 {
            break;
        }
        let body_start = pos;
        let body_end = body_start
            .checked_add(usize::try_from(rec_len).unwrap_or(usize::MAX))
            .ok_or_else(|| Error::Codegen("eh_frame record overflow".to_string()))?;
        if body_end > bytes.len() {
            return Err(Error::Codegen("truncated eh_frame record".to_string()));
        }
        let id_field_off = pos;
        let cie_id = read_u32(bytes, &mut pos, big_endian)?;
        if cie_id == 0 {
            // CIE
            let _version = *bytes
                .get(pos)
                .ok_or_else(|| Error::Codegen("truncated CIE version".to_string()))?;
            pos += 1;
            let aug_start = pos;
            while pos < body_end && bytes.get(pos).copied() != Some(0) {
                pos += 1;
            }
            let aug = bytes.get(aug_start..pos).unwrap_or(&[]);
            if pos < body_end {
                pos += 1; // NUL
            }
            let _code_align = read_uleb128(bytes, &mut pos)?;
            let _data_align = read_sleb128(bytes, &mut pos)?;
            let _ra_reg = read_uleb128(bytes, &mut pos)?;
            let mut fde_enc = DW_EH_PE_ABSPTR;
            if aug.starts_with(b"z") {
                let _aug_len = read_uleb128(bytes, &mut pos)?;
                if aug.contains(&b'R') {
                    fde_enc = *bytes
                        .get(pos)
                        .ok_or_else(|| Error::Codegen("truncated CIE FDE encoding".to_string()))?;
                }
            }
            cie_encodings.push((body_start - 4, fde_enc));
        } else {
            // FDE
            let cie_off = id_field_off
                .checked_sub(usize::try_from(cie_id).unwrap_or(usize::MAX))
                .ok_or_else(|| Error::Codegen("invalid FDE CIE pointer".to_string()))?;
            let fde_enc = cie_encodings
                .iter()
                .find_map(|&(off, enc)| (off == cie_off).then_some(enc))
                .unwrap_or(DW_EH_PE_ABSPTR);

            let field_vaddr = eh_frame_vaddr.wrapping_add(u64::try_from(pos).unwrap_or(0));
            let (pc_begin, pc_range) = match fde_enc {
                DW_EH_PE_PCREL_SDATA4 => {
                    let rel = read_i32(bytes, &mut pos, big_endian)?;
                    #[expect(clippy::cast_sign_loss, reason = "PC-relative signed delta")]
                    let pc = field_vaddr.wrapping_add(i64::from(rel) as u64);
                    let range = u64::from(read_u32(bytes, &mut pos, big_endian)?);
                    (pc, range)
                }
                DW_EH_PE_UDATA2 => {
                    let pc = u64::from(read_u16(bytes, &mut pos, big_endian)?);
                    let range = u64::from(read_u16(bytes, &mut pos, big_endian)?);
                    (pc, range)
                }
                DW_EH_PE_UDATA4 => {
                    let pc = u64::from(read_u32(bytes, &mut pos, big_endian)?);
                    let range = u64::from(read_u32(bytes, &mut pos, big_endian)?);
                    (pc, range)
                }
                DW_EH_PE_UDATA8 => {
                    let pc = read_u64(bytes, &mut pos, big_endian)?;
                    let range = read_u64(bytes, &mut pos, big_endian)?;
                    (pc, range)
                }
                _ => match ptr_bytes {
                    8 => {
                        let pc = read_u64(bytes, &mut pos, big_endian)?;
                        let range = read_u64(bytes, &mut pos, big_endian)?;
                        (pc, range)
                    }
                    2 => {
                        let pc = u64::from(read_u16(bytes, &mut pos, big_endian)?);
                        let range = u64::from(read_u16(bytes, &mut pos, big_endian)?);
                        (pc, range)
                    }
                    _ => {
                        let pc = u64::from(read_u32(bytes, &mut pos, big_endian)?);
                        let range = u64::from(read_u32(bytes, &mut pos, big_endian)?);
                        (pc, range)
                    }
                },
            };
            let aug_len = usize::try_from(read_uleb128(bytes, &mut pos)?).unwrap_or(0);
            pos = pos.saturating_add(aug_len).min(body_end);
            let cfi_ops = bytes.get(pos..body_end).unwrap_or(&[]).to_vec();
            entries.push(EhFrameEntry {
                pc_begin,
                pc_range,
                cie_pointer: cie_id,
                fde_encoding: fde_enc,
                cfi_ops,
            });
        }
        pos = body_end;
    }

    Ok(entries)
}

/// Parses an LLVM Stack Map v3 (`.llvm_stackmaps`) section.
///
/// # Errors
///
/// Returns [`Error::Codegen`] if the header version is not `3` or the section is truncated.
pub fn parse_stackmap(bytes: &[u8], big_endian: bool) -> Result<StackMapTable> {
    let mut pos = 0_usize;
    let version = *bytes
        .get(pos)
        .ok_or_else(|| Error::Codegen("empty stackmap section".to_string()))?;
    if version != STACKMAP_VERSION {
        return Err(Error::Codegen(format!(
            "unsupported stackmap version {version} (expected {STACKMAP_VERSION})"
        )));
    }
    pos += 2; // version + reserved byte
    let _reserved = read_u16(bytes, &mut pos, big_endian)?;
    let num_funcs = usize::try_from(read_u32(bytes, &mut pos, big_endian)?).unwrap_or(0);
    let num_consts = usize::try_from(read_u32(bytes, &mut pos, big_endian)?).unwrap_or(0);
    let num_records = usize::try_from(read_u32(bytes, &mut pos, big_endian)?).unwrap_or(0);

    let mut functions = Vec::with_capacity(num_funcs);
    for _ in 0..num_funcs {
        let func_addr = read_u64(bytes, &mut pos, big_endian)?;
        let stack_size = read_u64(bytes, &mut pos, big_endian)?;
        let record_count = read_u64(bytes, &mut pos, big_endian)?;
        functions.push(StackMapFuncRecord {
            func_addr,
            stack_size,
            record_count,
        });
    }
    for _ in 0..num_consts {
        let _ = read_u64(bytes, &mut pos, big_endian)?;
    }

    let mut records = Vec::with_capacity(num_records);
    for _ in 0..num_records {
        let patchpoint_id = read_u64(bytes, &mut pos, big_endian)?;
        let instruction_offset = read_u32(bytes, &mut pos, big_endian)?;
        let _res = read_u16(bytes, &mut pos, big_endian)?;
        let num_locs = usize::from(read_u16(bytes, &mut pos, big_endian)?);
        let mut locations = Vec::with_capacity(num_locs);
        for _ in 0..num_locs {
            let kind = *bytes
                .get(pos)
                .ok_or_else(|| Error::Codegen("truncated stackmap location".to_string()))?;
            pos += 2; // kind + reserved
            let size = read_u16(bytes, &mut pos, big_endian)?;
            let dwarf_reg = read_u16(bytes, &mut pos, big_endian)?;
            let _res2 = read_u16(bytes, &mut pos, big_endian)?;
            let offset = read_i32(bytes, &mut pos, big_endian)?;
            locations.push(StackMapLocation {
                kind,
                size,
                dwarf_reg,
                offset,
            });
        }
        while !pos.is_multiple_of(8) {
            pos += 1;
        }
        let _pad = read_u16(bytes, &mut pos, big_endian)?;
        let num_liveouts = usize::from(read_u16(bytes, &mut pos, big_endian)?);
        pos = pos.saturating_add(num_liveouts.saturating_mul(4));
        while !pos.is_multiple_of(8) {
            pos += 1;
        }
        records.push(StackMapCallRecord {
            patchpoint_id,
            instruction_offset,
            locations,
        });
    }

    Ok(StackMapTable {
        version,
        functions,
        records,
    })
}

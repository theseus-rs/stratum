//! AArch64 (A64) instruction selection and machine-code emission from framed [`LirFunction`].

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::{Error, Result};
use crate::frame::{FrameSlotId, align_up_u32};
use crate::inst::{
    AddrMode, Allocation, CallArg, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred, IntUnOp,
    IntWidth, LirCallee, LirFloatKind, LirInstKind, LirSymbolRef, LirTerm, LirType, MemSize, VReg,
};
use crate::isel::common::emit_parallel_reg_moves;
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirBlockId, LirFunction, LirGlobalId, LirModule, LirSection};
use crate::target::{AbiLocation, LirTarget, PhysReg, RegClass};
use stratum_diagnostics::Span;
use stratum_mir::AtomicRmwOp;
use stratum_oir::RelocKind;
use stratum_utils::HashMap;

const IP0: u32 = 16;
const IP1: u32 = 17;
const FIP0: u32 = 16;
const FIP1: u32 = 17;
const FP: u32 = 29;
const LR: u32 = 30;
const SP: u32 = 31;
const ZR: u32 = 31;

/// ELF `R_AARCH64_ADR_PREL_PG_HI21` (275).
const R_AARCH64_ADR_PREL_PG_HI21: RelocKind = RelocKind::Other(275);
/// ELF `R_AARCH64_ADD_ABS_LO12_NC` (277).
const R_AARCH64_ADD_ABS_LO12_NC: RelocKind = RelocKind::Other(277);
/// ELF `R_AARCH64_JUMP26` (282).
const R_AARCH64_JUMP26: RelocKind = RelocKind::Other(282);
/// ELF `R_AARCH64_CALL26` (283).
const R_AARCH64_CALL26: RelocKind = RelocKind::Other(283);

#[derive(Debug, Clone, Copy)]
enum BranchPatchKind {
    UncondB,
    Cbnz { rt: u32 },
    BCond { cond: u32 },
}

#[derive(Debug, Clone, Copy)]
struct BranchPatch {
    inst_idx: usize,
    from_off: u64,
    target_bb: LirBlockId,
    kind: BranchPatchKind,
}

/// Lowers one framed AArch64 [`LirFunction`] into exact A64 machine instructions and fixups.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    let mut isel = A64Isel::new(module, func);
    isel.emit_all()?;
    Ok(isel.finish())
}

struct A64Isel<'a> {
    module: &'a LirModule,
    func: &'a LirFunction,
    code: CodeEmitter,
    alloc_size: u32,
    block_offs: HashMap<LirBlockId, u64>,
    patches: Vec<BranchPatch>,
}

impl<'a> A64Isel<'a> {
    fn new(module: &'a LirModule, func: &'a LirFunction) -> Self {
        let saved_bytes = u32::try_from(func.frame.saved_regs.len()).unwrap_or(0) * 8;
        let raw = func
            .frame
            .total_size
            .saturating_add(saved_bytes)
            .saturating_add(func.frame.outgoing_arg_size);
        let alloc_size = align_up_u32(raw, 16).unwrap_or(raw);
        Self {
            module,
            func,
            code: CodeEmitter::new(),
            alloc_size,
            block_offs: HashMap::default(),
            patches: Vec::new(),
        }
    }

    fn emit_w(&mut self, word: u32, span: Span) -> usize {
        self.code.push(word.to_le_bytes().to_vec(), span)
    }

    fn emit_w_fixup(&mut self, word: u32, span: Span, fixup: EmittedFixup) -> usize {
        self.code
            .push_with_fixup(word.to_le_bytes().to_vec(), span, fixup)
    }

    fn slot_fp_off(&self, slot: FrameSlotId) -> i32 {
        self.func.frame.slot(slot).fp_offset.unwrap_or(0)
    }

    fn saved_reg_fp_off(&self, idx: usize) -> i32 {
        let base = i32::try_from(self.func.frame.total_size).unwrap_or(0);
        -(base + (i32::try_from(idx).unwrap_or(0) + 1) * 8)
    }

    fn emit_all(&mut self) -> Result<()> {
        let span = self.func.span;
        // Prologue: stp x29, x30, [sp, #-16]!; mov x29, sp; sub sp, sp, #alloc_size
        self.emit_w(0xA9BF_7BFD, span);
        self.emit_w(0x9100_03FD, span);
        if self.alloc_size > 0 {
            self.emit_sub_sp_imm(self.alloc_size, span);
        }
        // Save callee-saved registers.
        let saved: Vec<PhysReg> = self.func.frame.saved_regs.clone();
        for (idx, reg) in saved.into_iter().enumerate() {
            let off = self.saved_reg_fp_off(idx);
            match reg.class {
                RegClass::Gpr => {
                    self.emit_store_gpr_fp(u32::from(reg.index), off, MemSize::B8, span);
                }
                RegClass::Fpr => {
                    self.emit_store_fpr_fp(u32::from(reg.index), off, MemSize::B8, span);
                }
            }
        }
        // Materialize incoming ABI register parameters in cycle-safe parallel-move order before
        // loading stack parameters so unread incoming argument registers are never clobbered.
        let params: Vec<CallArg> = self.func.params.clone();
        let reg_params: Vec<(VReg, AbiLocation)> = params.iter().map(|p| (p.vreg, p.loc)).collect();
        self.materialize_abi_reg_inputs(&reg_params, span);
        for p in params {
            if let AbiLocation::Stack(caller_off) = p.loc {
                let ty = self.func.vreg(p.vreg).ty;
                let fp_off = 16 + caller_off;
                match ty.reg_class() {
                    RegClass::Gpr => {
                        self.emit_load_gpr_fp(IP0, fp_off, ty.mem_size(), span);
                        self.store_vreg_from_phys(p.vreg, IP0, span);
                    }
                    RegClass::Fpr => {
                        self.emit_load_fpr_fp(FIP0, fp_off, ty.mem_size(), span);
                        self.store_vreg_from_phys(p.vreg, FIP0, span);
                    }
                }
            }
        }

        // Emit all basic blocks in deterministic order starting with entry.
        let mut order = Vec::with_capacity(self.func.blocks.len());
        for &entry in self.func.entry.as_slice() {
            order.push(entry);
        }
        for (bid, _) in &self.func.blocks {
            if Some(bid) != self.func.entry {
                order.push(bid);
            }
        }

        for bid in order {
            self.block_offs.insert(bid, self.code.byte_offset);
            let insts = self.func.block(bid).insts.clone();
            for iid in insts {
                let data = self.func.inst(iid).clone();
                self.emit_inst(&data.kind, data.span)?;
            }
            for term in self.func.block(bid).terminator.clone().as_slice() {
                self.emit_term(term, self.func.block(bid).span);
            }
        }

        // Patch intra-function branch targets.
        self.apply_patches()
    }

    fn apply_patches(&mut self) -> Result<()> {
        #[expect(
            clippy::indexing_slicing,
            reason = "verified block target ids are all emitted into block_offs and patch indices were pushed above"
        )]
        for patch in self.patches.clone() {
            let target_off = self.block_offs[&patch.target_bb];
            let bits = match patch.kind {
                BranchPatchKind::UncondB => 26,
                BranchPatchKind::Cbnz { .. } | BranchPatchKind::BCond { .. } => 19,
            };
            let word_delta =
                checked_branch_disp("AArch64", patch.from_off, target_off, 0, 2, bits)?
                    .cast_unsigned();
            let word = match patch.kind {
                BranchPatchKind::UncondB => 0x1400_0000 | (word_delta & 0x03ff_ffff),
                BranchPatchKind::Cbnz { rt } => 0x3500_0000 | ((word_delta & 0x7_ffff) << 5) | rt,
                BranchPatchKind::BCond { cond } => {
                    0x5400_0000 | ((word_delta & 0x7_ffff) << 5) | cond
                }
            };
            self.code.insts[patch.inst_idx].bytes = word.to_le_bytes().to_vec();
        }
        Ok(())
    }

    fn finish(self) -> EmittedFunc {
        self.code.finish()
    }

    fn emit_epilogue(&mut self, span: Span) {
        let saved: Vec<PhysReg> = self.func.frame.saved_regs.clone();
        for (idx, reg) in saved.into_iter().enumerate() {
            let off = self.saved_reg_fp_off(idx);
            match reg.class {
                RegClass::Gpr => {
                    self.emit_load_gpr_fp(u32::from(reg.index), off, MemSize::B8, span);
                }
                RegClass::Fpr => {
                    self.emit_load_fpr_fp(u32::from(reg.index), off, MemSize::B8, span);
                }
            }
        }
        // mov sp, x29; ldp x29, x30, [sp], #16
        self.emit_w(0x9100_03BF, span);
        self.emit_w(0xA8C1_7BFD, span);
    }

    fn emit_sub_sp_imm(&mut self, amount: u32, span: Span) {
        if amount <= 4095 {
            self.emit_w(0xD100_03FF | (amount << 10), span);
        } else {
            self.emit_mov_imm64(IP0, u64::from(amount), span);
            // sub sp, sp, x16, uxtx #0
            self.emit_w(0xCB20_63FF | (IP0 << 16), span);
        }
    }

    fn emit_mov_imm64(&mut self, rd: u32, val: u64, span: Span) {
        let lo = (val & 0xffff) as u32;
        self.emit_w(0xD280_0000 | (lo << 5) | rd, span);
        for hw in 1..4_u32 {
            let chunk = ((val >> (hw * 16)) & 0xffff) as u32;
            if chunk != 0 {
                self.emit_w(0xF280_0000 | (hw << 21) | (chunk << 5) | rd, span);
            }
        }
    }

    fn emit_mov_gpr(&mut self, rd: u32, rm: u32, span: Span) {
        if rd != rm {
            self.emit_w(0xAA00_03E0 | (rm << 16) | rd, span);
        }
    }

    fn emit_mov_fpr(&mut self, rd: u32, rn: u32, is64: bool, span: Span) {
        if rd != rn {
            let base = if is64 { 0x1E60_4000 } else { 0x1E20_4000 };
            self.emit_w(base | (rn << 5) | rd, span);
        }
    }

    fn emit_mov_gpr_to_fpr(&mut self, fpr: u32, gpr: u32, is64: bool, span: Span) {
        let base = if is64 { 0x9E67_0000 } else { 0x1E27_0000 };
        self.emit_w(base | (gpr << 5) | fpr, span);
    }

    fn emit_mov_fpr_to_gpr(&mut self, gpr: u32, fpr: u32, is64: bool, span: Span) {
        let base = if is64 { 0x9E66_0000 } else { 0x1E26_0000 };
        self.emit_w(base | (fpr << 5) | gpr, span);
    }

    fn load_vreg_as_gpr(&mut self, v: VReg, gpr_scratch: u32, span: Span) -> u32 {
        let vdata = self.func.vreg(v);
        match vdata.class {
            RegClass::Gpr => self.load_vreg(v, gpr_scratch, span),
            RegClass::Fpr => {
                let f = self.load_vreg(v, FIP0, span);
                self.emit_mov_fpr_to_gpr(gpr_scratch, f, vdata.ty == LirType::F64, span);
                gpr_scratch
            }
        }
    }

    fn store_vreg_from_gpr(&mut self, v: VReg, gpr_src: u32, span: Span) {
        let vdata = self.func.vreg(v);
        match vdata.class {
            RegClass::Gpr => self.store_vreg_from_phys(v, gpr_src, span),
            RegClass::Fpr => {
                let d = self.dst_reg(v, FIP0);
                self.emit_mov_gpr_to_fpr(d, gpr_src, vdata.ty == LirType::F64, span);
                self.commit_dst(v, d, span);
            }
        }
    }

    fn emit_add_imm_signed(&mut self, rd: u32, rn: u32, off: i64, span: Span) {
        if off == 0 {
            if rd != rn {
                self.emit_w(0x9100_0000 | (rn << 5) | rd, span); // add rd, rn, #0
            }
        } else if (0..=4095).contains(&off) {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked in 0..=4095"
            )]
            let imm = off as u32;
            self.emit_w(0x9100_0000 | (imm << 10) | (rn << 5) | rd, span);
        } else if (-4095..0).contains(&off) {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked in -4095..0"
            )]
            let imm = (-off) as u32;
            self.emit_w(0xD100_0000 | (imm << 10) | (rn << 5) | rd, span);
        } else if rd != rn {
            // Materialize `off` directly into `rd` so the other scratch register is never clobbered.
            // ADD (extended register, UXTX) honors both X0..X30 and Rn=SP uniformly.
            #[expect(clippy::cast_sign_loss, reason = "two's-complement bit pattern")]
            self.emit_mov_imm64(rd, off as u64, span);
            self.emit_w(0x8B20_6000 | (rd << 16) | (rn << 5) | rd, span);
        } else {
            let tmp = if rd == IP1 { IP0 } else { IP1 };
            #[expect(clippy::cast_sign_loss, reason = "two's-complement bit pattern")]
            self.emit_mov_imm64(tmp, off as u64, span);
            self.emit_w(0x8B20_6000 | (tmp << 16) | (rn << 5) | rd, span);
        }
    }

    fn emit_load_gpr_mem(&mut self, rt: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let base_op = match size {
            MemSize::B1 => 0x3840_0000_u32,
            MemSize::B2 => 0x7840_0000_u32,
            MemSize::B4 => 0xB840_0000_u32,
            MemSize::B8 => 0xF840_0000_u32,
        };
        if (-256..=255).contains(&off) {
            #[expect(clippy::cast_sign_loss, reason = "signed 9-bit two's-complement mask")]
            let imm9 = (off as u32) & 0x1ff;
            self.emit_w(base_op | (imm9 << 12) | (base << 5) | rt, span);
        } else {
            // Use `rt` itself as address register whenever `rt != base` so no other scratch is touched.
            let addr_r = if rt == base { IP1 } else { rt };
            self.emit_add_imm_signed(addr_r, base, i64::from(off), span);
            self.emit_w(base_op | (addr_r << 5) | rt, span);
        }
    }

    fn emit_store_gpr_mem(&mut self, rt: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let base_op = match size {
            MemSize::B1 => 0x3800_0000_u32,
            MemSize::B2 => 0x7800_0000_u32,
            MemSize::B4 => 0xB800_0000_u32,
            MemSize::B8 => 0xF800_0000_u32,
        };
        if (-256..=255).contains(&off) {
            #[expect(clippy::cast_sign_loss, reason = "signed 9-bit two's-complement mask")]
            let imm9 = (off as u32) & 0x1ff;
            self.emit_w(base_op | (imm9 << 12) | (base << 5) | rt, span);
        } else {
            self.emit_add_imm_signed(IP1, base, i64::from(off), span);
            self.emit_w(base_op | (IP1 << 5) | rt, span);
        }
    }

    fn emit_load_fpr_mem(&mut self, rt: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let base_op = if size == MemSize::B4 {
            0xBC40_0000_u32
        } else {
            0xFC40_0000_u32
        };
        if (-256..=255).contains(&off) {
            #[expect(clippy::cast_sign_loss, reason = "signed 9-bit two's-complement mask")]
            let imm9 = (off as u32) & 0x1ff;
            self.emit_w(base_op | (imm9 << 12) | (base << 5) | rt, span);
        } else {
            // Prefer IP0 so IP1 remains untouched across epilogues and Store address setup.
            let addr_r = if base == IP0 { IP1 } else { IP0 };
            self.emit_add_imm_signed(addr_r, base, i64::from(off), span);
            self.emit_w(base_op | (addr_r << 5) | rt, span);
        }
    }

    fn emit_store_fpr_mem(&mut self, rt: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let base_op = if size == MemSize::B4 {
            0xBC00_0000_u32
        } else {
            0xFC00_0000_u32
        };
        if (-256..=255).contains(&off) {
            #[expect(clippy::cast_sign_loss, reason = "signed 9-bit two's-complement mask")]
            let imm9 = (off as u32) & 0x1ff;
            self.emit_w(base_op | (imm9 << 12) | (base << 5) | rt, span);
        } else {
            self.emit_add_imm_signed(IP0, base, i64::from(off), span);
            self.emit_w(base_op | (IP0 << 5) | rt, span);
        }
    }

    fn emit_load_gpr_fp(&mut self, rt: u32, off: i32, size: MemSize, span: Span) {
        self.emit_load_gpr_mem(rt, FP, off, size, span);
    }

    fn emit_store_gpr_fp(&mut self, rt: u32, off: i32, size: MemSize, span: Span) {
        self.emit_store_gpr_mem(rt, FP, off, size, span);
    }

    fn emit_load_fpr_fp(&mut self, rt: u32, off: i32, size: MemSize, span: Span) {
        self.emit_load_fpr_mem(rt, FP, off, size, span);
    }

    fn emit_store_fpr_fp(&mut self, rt: u32, off: i32, size: MemSize, span: Span) {
        self.emit_store_fpr_mem(rt, FP, off, size, span);
    }

    fn load_vreg(&mut self, v: VReg, scratch: u32, span: Span) -> u32 {
        let vdata = self.func.vreg(v);
        let mut out = scratch;
        for &alloc in vdata.assigned.as_slice() {
            match alloc {
                Allocation::Reg(p) => out = u32::from(p.index),
                Allocation::Stack(slot) => {
                    let off = self.slot_fp_off(slot);
                    match vdata.class {
                        RegClass::Gpr => {
                            self.emit_load_gpr_fp(scratch, off, vdata.ty.mem_size(), span);
                        }
                        RegClass::Fpr => {
                            self.emit_load_fpr_fp(scratch, off, vdata.ty.mem_size(), span);
                        }
                    }
                }
            }
        }
        out
    }

    fn dst_reg(&self, v: VReg, scratch: u32) -> u32 {
        if let Some(Allocation::Reg(p)) = self.func.vreg(v).assigned {
            u32::from(p.index)
        } else {
            scratch
        }
    }

    fn store_vreg_from_phys(&mut self, v: VReg, src: u32, span: Span) {
        let vdata = self.func.vreg(v);
        for &alloc in vdata.assigned.as_slice() {
            match alloc {
                Allocation::Reg(p) => {
                    let dst = u32::from(p.index);
                    match vdata.class {
                        RegClass::Gpr => self.emit_mov_gpr(dst, src, span),
                        RegClass::Fpr => {
                            self.emit_mov_fpr(dst, src, vdata.ty == LirType::F64, span);
                        }
                    }
                }
                Allocation::Stack(slot) => {
                    let off = self.slot_fp_off(slot);
                    match vdata.class {
                        RegClass::Gpr => {
                            self.emit_store_gpr_fp(src, off, vdata.ty.mem_size(), span);
                        }
                        RegClass::Fpr => {
                            self.emit_store_fpr_fp(src, off, vdata.ty.mem_size(), span);
                        }
                    }
                }
            }
        }
    }

    fn commit_dst(&mut self, v: VReg, reg_used: u32, span: Span) {
        if let Some(Allocation::Stack(slot)) = self.func.vreg(v).assigned {
            let off = self.slot_fp_off(slot);
            let vdata = self.func.vreg(v);
            match vdata.class {
                RegClass::Gpr => self.emit_store_gpr_fp(reg_used, off, vdata.ty.mem_size(), span),
                RegClass::Fpr => self.emit_store_fpr_fp(reg_used, off, vdata.ty.mem_size(), span),
            }
        }
    }

    fn emit_sym_addr(&mut self, rd: u32, target: LirSymbolRef, addend: i64, span: Span) {
        let split_addend = matches!(
            self.module.target(),
            LirTarget::Aarch64Darwin | LirTarget::Aarch64Windows
        ) && addend != 0;
        let reloc_addend = if split_addend { 0 } else { addend };
        // adrp rd, sym; add rd, rd, :lo12:sym
        self.emit_w_fixup(
            0x9000_0000 | rd,
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: R_AARCH64_ADR_PREL_PG_HI21,
                addend: reloc_addend,
                pc_relative: Some(true),
            },
        );
        self.emit_w_fixup(
            0x9100_0000 | (rd << 5) | rd,
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: R_AARCH64_ADD_ABS_LO12_NC,
                addend: reloc_addend,
                pc_relative: Some(false),
            },
        );
        if split_addend {
            self.emit_add_imm_signed(rd, rd, addend, span);
        }
    }

    fn emit_global_addr(&mut self, rd: u32, global: LirGlobalId, addend: i64, span: Span) {
        let is_tls = matches!(
            self.module.global(global).section,
            LirSection::TData | LirSection::TBss
        );
        if is_tls
            && matches!(
                self.module.target(),
                LirTarget::Aarch64Linux | LirTarget::Aarch64BeLinux
            )
        {
            // AArch64 ELF Local-Exec TLS (Variant I):
            //   mrs rd, tpidr_el0
            //   add rd, rd, #:tprel_hi12:sym (R_AARCH64_TLSLE_ADD_TPREL_HI12 = 549)
            //   add rd, rd, #:tprel_lo12_nc:sym (R_AARCH64_TLSLE_ADD_TPREL_LO12_NC = 551)
            self.emit_w(0xD53B_D040 | rd, span);
            self.emit_w_fixup(
                0x9140_0000 | (rd << 5) | rd,
                span,
                EmittedFixup {
                    offset: 0,
                    width: 4,
                    target: LirSymbolRef::Global(global),
                    kind: RelocKind::Other(549),
                    addend,
                    pc_relative: Some(false),
                },
            );
            self.emit_w_fixup(
                0x9100_0000 | (rd << 5) | rd,
                span,
                EmittedFixup {
                    offset: 0,
                    width: 4,
                    target: LirSymbolRef::Global(global),
                    kind: RelocKind::Other(551),
                    addend,
                    pc_relative: Some(false),
                },
            );
        } else {
            self.emit_sym_addr(rd, LirSymbolRef::Global(global), addend, span);
        }
    }

    fn resolve_addr_to_base_off(&mut self, addr: AddrMode, scratch: u32, span: Span) -> (u32, i32) {
        match addr {
            AddrMode::BaseOffset { base, offset } => {
                let b = self.load_vreg(base, scratch, span);
                (b, offset)
            }
            AddrMode::FrameOffset { slot, offset } => (FP, self.slot_fp_off(slot) + offset),
            AddrMode::GlobalOffset { global, offset } => {
                self.emit_global_addr(scratch, global, i64::from(offset), span);
                (scratch, 0)
            }
        }
    }

    fn emit_mask_width(&mut self, rd: u32, rn: u32, width: IntWidth, span: Span) {
        match width {
            IntWidth::I8 => {
                let _ = self.emit_w(0x5300_1C00 | (rn << 5) | rd, span); // uxtb wd, wn
            }
            IntWidth::I16 => {
                let _ = self.emit_w(0x5300_3C00 | (rn << 5) | rd, span); // uxth wd, wn
            }
            IntWidth::I32 | IntWidth::I64 => self.emit_mov_gpr(rd, rn, span),
        }
    }

    fn emit_sext_width(&mut self, rd: u32, rn: u32, width: IntWidth, span: Span) {
        let base = if width == IntWidth::I8 {
            0x1300_1C00 // sxtb wd, wn
        } else {
            0x1300_3C00 // sxth wd, wn
        };
        let _ = self.emit_w(base | (rn << 5) | rd, span);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR instructions to A64 machine words"
    )]
    fn emit_inst(&mut self, kind: &LirInstKind, span: Span) -> Result<()> {
        match kind {
            LirInstKind::ConstInt { dst, value } => {
                let w = self
                    .func
                    .vreg(*dst)
                    .ty
                    .as_int_width()
                    .unwrap_or(IntWidth::I64);
                let d = self.dst_reg(*dst, IP0);
                self.emit_mov_imm64(d, w.trunc(*value), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::ConstFloat32 { dst, bits } => {
                self.emit_mov_imm64(IP0, u64::from(*bits), span);
                let d = self.dst_reg(*dst, FIP0);
                self.emit_w(0x1E27_0000 | (IP0 << 5) | d, span); // fmov sd, w16
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::ConstFloat64 { dst, bits } => {
                self.emit_mov_imm64(IP0, *bits, span);
                let d = self.dst_reg(*dst, FIP0);
                self.emit_w(0x9E67_0000 | (IP0 << 5) | d, span); // fmov dd, x16
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FrameAddr { dst, slot } => {
                let d = self.dst_reg(*dst, IP0);
                let off = i64::from(self.slot_fp_off(*slot));
                self.emit_add_imm_signed(d, FP, off, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::GlobalAddr { dst, global } => {
                let d = self.dst_reg(*dst, IP0);
                self.emit_global_addr(d, *global, 0, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FuncAddr { dst, func } => {
                let d = self.dst_reg(*dst, IP0);
                self.emit_sym_addr(d, LirSymbolRef::Func(*func), 0, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Move { dst, src } => {
                let scratch = if self.func.vreg(*src).class == RegClass::Gpr {
                    IP0
                } else {
                    FIP0
                };
                let s = self.load_vreg(*src, scratch, span);
                self.store_vreg_from_phys(*dst, s, span);
            }
            LirInstKind::ParallelCopy(_) => {
                return Err(Error::Codegen(
                    "unlowered parallel_copy in AArch64 isel".to_string(),
                ));
            }
            LirInstKind::IntBin {
                op,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, IP0, span);
                let r = self.load_vreg(*rhs, IP1, span);
                let d = self.dst_reg(*dst, IP0);
                let sf = if *width == IntWidth::I64 {
                    1_u32 << 31
                } else {
                    0
                };
                match op {
                    IntBinOp::Add => self.emit_w(sf | 0x0B00_0000 | (r << 16) | (l << 5) | d, span),
                    IntBinOp::Sub => self.emit_w(sf | 0x4B00_0000 | (r << 16) | (l << 5) | d, span),
                    IntBinOp::Mul => self.emit_w(sf | 0x1B00_7C00 | (r << 16) | (l << 5) | d, span),
                    IntBinOp::And => self.emit_w(sf | 0x0A00_0000 | (r << 16) | (l << 5) | d, span),
                    IntBinOp::Or => self.emit_w(sf | 0x2A00_0000 | (r << 16) | (l << 5) | d, span),
                    IntBinOp::Xor => self.emit_w(sf | 0x4A00_0000 | (r << 16) | (l << 5) | d, span),
                    IntBinOp::Shl => {
                        let rr = self.mask_shift_rhs(r, *width, span);
                        self.emit_w(sf | 0x1AC0_2000 | (rr << 16) | (l << 5) | d, span)
                    }
                    IntBinOp::LShr => {
                        let ll = if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            self.emit_mask_width(IP0, l, *width, span);
                            IP0
                        } else {
                            l
                        };
                        let rr = self.mask_shift_rhs(r, *width, span);
                        self.emit_w(sf | 0x1AC0_2400 | (rr << 16) | (ll << 5) | d, span)
                    }
                    IntBinOp::AShr => {
                        let ll = if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            self.emit_sext_width(IP0, l, *width, span);
                            IP0
                        } else {
                            l
                        };
                        let rr = self.mask_shift_rhs(r, *width, span);
                        self.emit_w(sf | 0x1AC0_2800 | (rr << 16) | (ll << 5) | d, span)
                    }
                    IntBinOp::SDiv | IntBinOp::UDiv => {
                        let signed = *op == IntBinOp::SDiv;
                        let (ll, rr) = self.prep_div_ops(l, r, *width, signed, span);
                        let div_op = if signed { 0x1AC0_0C00 } else { 0x1AC0_0800 };
                        self.emit_w(sf | div_op | (rr << 16) | (ll << 5) | d, span)
                    }
                    IntBinOp::SRem | IntBinOp::URem => {
                        let signed = *op == IntBinOp::SRem;
                        let (ll, rr) = self.prep_div_ops(l, r, *width, signed, span);
                        let div_op = if signed { 0x1AC0_0C00 } else { 0x1AC0_0800 };
                        if d != ll && d != rr {
                            let _ = self.emit_w(sf | div_op | (rr << 16) | (ll << 5) | d, span);
                            self.emit_w(
                                sf | 0x1B00_8000 | (rr << 16) | (ll << 10) | (d << 5) | d,
                                span,
                            )
                        } else if IP0 != ll {
                            let _ = self.emit_w(sf | div_op | (rr << 16) | (ll << 5) | IP0, span);
                            self.emit_w(
                                sf | 0x1B00_8000 | (rr << 16) | (ll << 10) | (IP0 << 5) | d,
                                span,
                            )
                        } else if IP1 != rr {
                            let _ = self.emit_w(sf | div_op | (rr << 16) | (ll << 5) | IP1, span);
                            self.emit_w(
                                sf | 0x1B00_8000 | (rr << 16) | (ll << 10) | (IP1 << 5) | d,
                                span,
                            )
                        } else {
                            // Both scratches hold ll/rr and d aliases one of them: borrow x0 cleanly.
                            let _ = self.emit_w(0xF81F_0FE0, span); // str x0, [sp, #-16]!
                            let _ = self.emit_w(sf | div_op | (rr << 16) | (ll << 5), span); // div x0, ll, rr
                            let _ =
                                self.emit_w(sf | 0x1B00_8000 | (rr << 16) | (ll << 10) | d, span); // msub d, x0, rr, ll
                            self.emit_w(0xF841_07E0, span) // ldr x0, [sp], #16
                        }
                    }
                };
                if matches!(width, IntWidth::I8 | IntWidth::I16) {
                    self.emit_mask_width(d, d, *width, span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntUnary {
                op,
                width,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, IP0, span);
                let d = self.dst_reg(*dst, IP0);
                let sf = if *width == IntWidth::I64 {
                    1_u32 << 31
                } else {
                    0
                };
                match op {
                    IntUnOp::Neg => {
                        let _ = self.emit_w(sf | 0x4B00_03E0 | (s << 16) | d, span);
                    }
                    IntUnOp::Not => {
                        let _ = self.emit_w(sf | 0x2A20_03E0 | (s << 16) | d, span);
                    }
                    IntUnOp::Clz => {
                        if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            let adj = 32 - u32::from(width.bits());
                            self.emit_mask_width(IP0, s, *width, span);
                            let _ = self.emit_w(0x5AC0_1000 | (IP0 << 5) | d, span);
                            let _ = self.emit_w(0x5100_0000 | (adj << 10) | (d << 5) | d, span);
                        } else {
                            let _ = self.emit_w(sf | 0x5AC0_1000 | (s << 5) | d, span);
                        }
                    }
                    IntUnOp::Ctz => {
                        // rbit + clz (for I8/I16, OR in bit at width so trailing zeros cap at width)
                        if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            self.emit_mov_imm64(IP1, 1_u64 << width.bits(), span);
                            let _ = self.emit_w(0x2A00_0000 | (IP1 << 16) | (s << 5) | IP0, span);
                            let _ = self.emit_w(0x5AC0_0000 | (IP0 << 5) | d, span);
                            let _ = self.emit_w(0x5AC0_1000 | (d << 5) | d, span);
                        } else {
                            let _ = self.emit_w(sf | 0x5AC0_0000 | (s << 5) | d, span);
                            let _ = self.emit_w(sf | 0x5AC0_1000 | (d << 5) | d, span);
                        }
                    }
                    IntUnOp::Popcnt => {
                        // Scalar-to-SIMD CNT + ADDV: fmov d16, x_src; cnt v16.8b, v16.8b; addv b16, v16.8b; umov wd, v16.b[0]
                        self.emit_mask_width(IP0, s, *width, span);
                        if *width == IntWidth::I32 {
                            let _ = self.emit_w(0x2A00_03E0 | (IP0 << 16) | IP0, span); // zero upper 32
                        }
                        let _ = self.emit_w(0x9E67_0000 | (IP0 << 5) | FIP0, span); // fmov d16, x16
                        let _ = self.emit_w(0x0E20_5800 | (FIP0 << 5) | FIP0, span); // cnt v16.8b, v16.8b
                        let _ = self.emit_w(0x0E31_B800 | (FIP0 << 5) | FIP0, span); // addv b16, v16.8b
                        let _ = self.emit_w(0x0E01_3C00 | (FIP0 << 5) | d, span); // umov wd, v16.b[0]
                    }
                    IntUnOp::Bswap => match width {
                        IntWidth::I8 => self.emit_mov_gpr(d, s, span),
                        IntWidth::I16 => {
                            let _ = self.emit_w(0x5AC0_0400 | (s << 5) | d, span); // rev16 wd, wn
                        }
                        IntWidth::I32 => {
                            let _ = self.emit_w(0x5AC0_0800 | (s << 5) | d, span); // rev wd, wn
                        }
                        IntWidth::I64 => {
                            let _ = self.emit_w(0xDAC0_0C00 | (s << 5) | d, span); // rev xd, xn
                        }
                    },
                    IntUnOp::BitReverse => {
                        let _ = self.emit_w(sf | 0x5AC0_0000 | (s << 5) | d, span);
                        if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            let sh = 32 - u32::from(width.bits());
                            let _ = self.emit_w(0x5300_7C00 | (sh << 16) | (d << 5) | d, span); // lsr wd, wd, #sh
                        }
                    }
                }
                if matches!(width, IntWidth::I8 | IntWidth::I16) {
                    self.emit_mask_width(d, d, *width, span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatBin {
                op,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, FIP0, span);
                let r = self.load_vreg(*rhs, FIP1, span);
                let d = self.dst_reg(*dst, FIP0);
                let ft = u32::from(*fk == LirFloatKind::F64) << 22;
                let base = match op {
                    FloatBinOp::FAdd => 0x1E20_2800_u32,
                    FloatBinOp::FSub => 0x1E20_3800_u32,
                    FloatBinOp::FMul => 0x1E20_0800_u32,
                    FloatBinOp::FDiv => 0x1E20_1800_u32,
                    FloatBinOp::FMin => 0x1E20_7800_u32,
                    FloatBinOp::FMax => 0x1E20_6800_u32,
                };
                self.emit_w(base | ft | (r << 16) | (l << 5) | d, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatUnary {
                op,
                kind: fk,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, FIP0, span);
                let d = self.dst_reg(*dst, FIP0);
                let ft = u32::from(*fk == LirFloatKind::F64) << 22;
                let base = match op {
                    FloatUnOp::FNeg => 0x1E21_4000_u32,
                    FloatUnOp::FAbs => 0x1E20_C000_u32,
                    FloatUnOp::FSqrt => 0x1E21_C000_u32,
                };
                self.emit_w(base | ft | (s << 5) | d, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntCmp {
                pred,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, IP0, span);
                let r = self.load_vreg(*rhs, IP1, span);
                let d = self.dst_reg(*dst, IP0);
                let sf = if *width == IntWidth::I64 {
                    1_u32 << 31
                } else {
                    0
                };
                let signed = matches!(
                    pred,
                    IntPred::SLt | IntPred::SLe | IntPred::SGt | IntPred::SGe
                );
                let (ll, rr) = self.prep_div_ops(l, r, *width, signed, span);
                // subs zr, ll, rr
                self.emit_w(sf | 0x6B00_001F | (rr << 16) | (ll << 5), span);
                let cond = a64_int_cond(*pred);
                // cset wd, cond -> csinc wd, wzr, wzr, invert(cond)
                self.emit_w(0x1A9F_07E0 | ((cond ^ 1) << 12) | d, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatCmp {
                pred,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, FIP0, span);
                let r = self.load_vreg(*rhs, FIP1, span);
                let d = self.dst_reg(*dst, IP0);
                let ft = u32::from(*fk == LirFloatKind::F64) << 22;
                // fcmp l, r
                self.emit_w(0x1E20_2000 | ft | (r << 16) | (l << 5), span);
                match pred {
                    FloatPred::ONe => {
                        // ordered AND != : (mi | gt) = lt or gt
                        self.emit_w(0x1A9F_07E0 | (0x05 << 12) | IP0, span); // cset w16, mi
                        self.emit_w(0x1A9F_07E0 | (0x0D << 12) | IP1, span); // cset w17, gt
                        self.emit_w(0x2A00_0000 | (IP1 << 16) | (IP0 << 5) | d, span);
                    }
                    FloatPred::UEq => {
                        // eq | vs
                        self.emit_w(0x1A9F_07E0 | (0x01 << 12) | IP0, span); // cset w16, eq
                        self.emit_w(0x1A9F_07E0 | (0x07 << 12) | IP1, span); // cset w17, vs
                        self.emit_w(0x2A00_0000 | (IP1 << 16) | (IP0 << 5) | d, span);
                    }
                    _ => {
                        let cond = a64_float_cond(*pred);
                        self.emit_w(0x1A9F_07E0 | ((cond ^ 1) << 12) | d, span);
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Select {
                dst,
                cond,
                then_val,
                else_val,
            } => {
                let c = self.load_vreg(*cond, IP0, span);
                // tst wc, #0xff -> ands wzr, wc, #0xff (immr=0, imms=7)
                self.emit_w(0x7200_1C1F | (c << 5), span);
                match self.func.vreg(*dst).class {
                    RegClass::Gpr => {
                        let tv = self.load_vreg(*then_val, IP0, span);
                        let ev = self.load_vreg(*else_val, IP1, span);
                        let d = self.dst_reg(*dst, IP0);
                        // csel xd, tv, ev, ne (cond=1)
                        self.emit_w(0x9A80_1000 | (ev << 16) | (tv << 5) | d, span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let tv = self.load_vreg(*then_val, FIP0, span);
                        let ev = self.load_vreg(*else_val, FIP1, span);
                        let d = self.dst_reg(*dst, FIP0);
                        let ft = u32::from(self.func.vreg(*dst).ty == LirType::F64) << 22;
                        // fcsel d, tv, ev, ne (cond=1)
                        self.emit_w(0x1E20_1C00 | ft | (ev << 16) | (tv << 5) | d, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::IntExtend {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, IP0, span);
                let d = self.dst_reg(*dst, IP0);
                let is64 = *to == IntWidth::I64;
                if *signed {
                    let word = match (is64, from) {
                        (true, IntWidth::I8) => 0x9340_1C00 | (s << 5) | d,
                        (true, IntWidth::I16) => 0x9340_3C00 | (s << 5) | d,
                        (true, IntWidth::I32 | IntWidth::I64) => 0x9340_7C00 | (s << 5) | d,
                        (false, IntWidth::I8) => 0x1300_1C00 | (s << 5) | d,
                        (false, IntWidth::I16 | IntWidth::I32 | IntWidth::I64) => {
                            0x1300_3C00 | (s << 5) | d
                        }
                    };
                    self.emit_w(word, span);
                    if *to == IntWidth::I16 {
                        // Mask 32-bit sign-extended result to 16 bits (`uxth w_d, w_d`).
                        self.emit_w(0x5300_3C00 | (d << 5) | d, span);
                    }
                } else {
                    match from {
                        IntWidth::I8 => self.emit_w(0x5300_1C00 | (s << 5) | d, span),
                        IntWidth::I16 => self.emit_w(0x5300_3C00 | (s << 5) | d, span),
                        IntWidth::I32 | IntWidth::I64 => {
                            self.emit_w(0x2A00_03E0 | (s << 16) | d, span)
                        }
                    };
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntTrunc { to, dst, src, .. } => {
                let s = self.load_vreg(*src, IP0, span);
                let d = self.dst_reg(*dst, IP0);
                match to {
                    IntWidth::I8 => {
                        self.emit_w(0x5300_1C00 | (s << 5) | d, span);
                    }
                    IntWidth::I16 => {
                        self.emit_w(0x5300_3C00 | (s << 5) | d, span);
                    }
                    IntWidth::I32 | IntWidth::I64 => {
                        self.emit_w(0x2A00_03E0 | (s << 16) | d, span);
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatCast { from, to, dst, src } => {
                let s = self.load_vreg(*src, FIP0, span);
                let d = self.dst_reg(*dst, FIP0);
                let word = match (from, to) {
                    (LirFloatKind::F32, LirFloatKind::F64) => 0x1E22_C000 | (s << 5) | d,
                    _ => 0x1E62_4000 | (s << 5) | d,
                };
                self.emit_w(word, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntToFloat {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, IP0, span);
                let d = self.dst_reg(*dst, FIP0);
                let adj = match (from, signed) {
                    (IntWidth::I8 | IntWidth::I16, true) => {
                        self.emit_sext_width(IP0, s, *from, span);
                        IP0
                    }
                    (IntWidth::I8 | IntWidth::I16, false) => {
                        self.emit_mask_width(IP0, s, *from, span);
                        IP0
                    }
                    _ => s,
                };
                let sf = if *from == IntWidth::I64 {
                    1_u32 << 31
                } else {
                    0
                };
                let ft = u32::from(*to == LirFloatKind::F64) << 22;
                let base = if *signed { 0x1E22_0000 } else { 0x1E23_0000 };
                self.emit_w(sf | base | ft | (adj << 5) | d, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatToInt {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, FIP0, span);
                let d = self.dst_reg(*dst, IP0);
                let sf = if *to == IntWidth::I64 { 1_u32 << 31 } else { 0 };
                let ft = u32::from(*from == LirFloatKind::F64) << 22;
                let base = if *signed { 0x1E38_0000 } else { 0x1E39_0000 };
                self.emit_w(sf | base | ft | (s << 5) | d, span);
                if matches!(to, IntWidth::I8 | IntWidth::I16) {
                    self.emit_mask_width(d, d, *to, span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::BitCast { dst, src } => {
                let st = self.func.vreg(*src).ty;
                let dt = self.func.vreg(*dst).ty;
                match (st.reg_class(), dt.reg_class()) {
                    (RegClass::Gpr, RegClass::Gpr) => {
                        let s = self.load_vreg(*src, IP0, span);
                        self.store_vreg_from_phys(*dst, s, span);
                    }
                    (RegClass::Fpr, RegClass::Fpr) => {
                        let s = self.load_vreg(*src, FIP0, span);
                        self.store_vreg_from_phys(*dst, s, span);
                    }
                    (RegClass::Gpr, RegClass::Fpr) => {
                        let s = self.load_vreg(*src, IP0, span);
                        let d = self.dst_reg(*dst, FIP0);
                        self.emit_mov_gpr_to_fpr(d, s, dt == LirType::F64, span);
                        self.commit_dst(*dst, d, span);
                    }
                    (RegClass::Fpr, RegClass::Gpr) => {
                        let s = self.load_vreg(*src, FIP0, span);
                        let d = self.dst_reg(*dst, IP0);
                        self.emit_mov_fpr_to_gpr(d, s, st == LirType::F64, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::PtrAdd { dst, base, offset } => {
                let b = self.load_vreg(*base, IP0, span);
                let o = self.load_vreg(*offset, IP1, span);
                let d = self.dst_reg(*dst, IP0);
                self.emit_w(0x8B00_0000 | (o << 16) | (b << 5) | d, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::PtrAddImm { dst, base, offset } => {
                let b = self.load_vreg(*base, IP0, span);
                let d = self.dst_reg(*dst, IP0);
                self.emit_add_imm_signed(d, b, *offset, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Load {
                dst, addr, size, ..
            } => {
                let (base, off) = self.resolve_addr_to_base_off(*addr, IP0, span);
                match self.func.vreg(*dst).class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, IP0);
                        self.emit_load_gpr_mem(d, base, off, *size, span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let d = self.dst_reg(*dst, FIP0);
                        self.emit_load_fpr_mem(d, base, off, *size, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::Store {
                addr, val, size, ..
            } => {
                // Pre-fold any large offset into IP1 while IP0 is still free so loading a
                // spilled `val` into IP0/FIP0 never collides with address computation.
                let (mut base, mut off) = self.resolve_addr_to_base_off(*addr, IP1, span);
                if !(-256..=255).contains(&off) {
                    self.emit_add_imm_signed(IP1, base, i64::from(off), span);
                    base = IP1;
                    off = 0;
                }
                match self.func.vreg(*val).class {
                    RegClass::Gpr => {
                        let v = self.load_vreg(*val, IP0, span);
                        self.emit_store_gpr_mem(v, base, off, *size, span);
                    }
                    RegClass::Fpr => {
                        let v = self.load_vreg(*val, FIP0, span);
                        self.emit_store_fpr_mem(v, base, off, *size, span);
                    }
                }
            }
            LirInstKind::MemCopy { dst, src, len, .. } => {
                self.emit_memcopy_loop(*dst, *src, *len, false, span);
            }
            LirInstKind::MemMove { dst, src, len, .. } => {
                self.emit_memcopy_loop(*dst, *src, *len, true, span);
            }
            LirInstKind::MemSet { dst, byte, len, .. } => {
                self.emit_memset_loop(*dst, *byte, *len, span);
            }
            LirInstKind::DynAlloca { dst, bytes, align } => {
                let n = self.load_vreg(*bytes, IP0, span);
                let align_mask = !u64::from((*align).max(16) - 1);
                // x16 = (sp - n) & align_mask; sp = x16
                self.emit_w(0xCB20_63E0 | (n << 16) | IP0, span); // sub x16, sp, n, uxtx #0
                self.emit_mov_imm64(IP1, align_mask, span);
                self.emit_w(0x8A00_0000 | (IP1 << 16) | (IP0 << 5) | IP0, span); // and x16, x16, x17
                self.emit_w(0x9100_001F | (IP0 << 5), span); // mov sp, x16
                let d = self.dst_reg(*dst, IP0);
                self.emit_mov_gpr(d, IP0, span);
                self.commit_dst(*dst, d, span);
                // Keep aligned outgoing call-argument space below the dynamic allocation.
                let outgoing = align_up_u32(self.func.frame.outgoing_arg_size, 16)
                    .unwrap_or(self.func.frame.outgoing_arg_size);
                if outgoing > 0 {
                    self.emit_sub_sp_imm(outgoing, span);
                }
            }
            LirInstKind::StackSave { dst } => {
                let d = self.dst_reg(*dst, IP0);
                self.emit_w(0x9100_03E0 | d, span); // add xd, sp, #0
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::StackRestore { ptr } => {
                let p = self.load_vreg(*ptr, IP0, span);
                self.emit_w(0x9100_001F | (p << 5), span); // add sp, p, #0
            }
            LirInstKind::AtomicLoad { dst, ptr, size, .. } => {
                let p = self.load_vreg(*ptr, IP0, span);
                let op = match size {
                    MemSize::B1 => 0x08DF_FC00_u32, // ldarb
                    MemSize::B2 => 0x48DF_FC00_u32, // ldarh
                    MemSize::B4 => 0x88DF_FC00_u32, // ldar w
                    MemSize::B8 => 0xC8DF_FC00_u32, // ldar x
                };
                self.emit_w(op | (p << 5) | IP0, span);
                self.store_vreg_from_gpr(*dst, IP0, span);
            }
            LirInstKind::AtomicStore { ptr, val, size, .. } => {
                let p = self.load_vreg(*ptr, IP1, span);
                self.emit_mov_gpr(IP1, p, span);
                let v = self.load_vreg_as_gpr(*val, IP0, span);
                let op = match size {
                    MemSize::B1 => 0x089F_FC00_u32, // stlrb
                    MemSize::B2 => 0x489F_FC00_u32, // stlrh
                    MemSize::B4 => 0x889F_FC00_u32, // stlr w
                    MemSize::B8 => 0xC89F_FC00_u32, // stlr x
                };
                self.emit_w(op | (IP1 << 5) | v, span);
            }
            LirInstKind::AtomicRmw {
                op,
                dst,
                ptr,
                val,
                size,
                ..
            } => {
                // Real hardware LL/SC (`ldaxr`/`stlxr`) loop with full operand staging so
                // destination/operand register aliasing can never corrupt live inputs.
                let t_st: u32 = 12;
                let t_tmp: u32 = 13;
                let t_old: u32 = 14;
                let t_new: u32 = 15;
                self.emit_w(0xA9BF_37EC, span); // stp x12, x13, [sp, #-16]!
                self.emit_w(0xA9BF_3FEE, span); // stp x14, x15, [sp, #-16]!
                let p = self.load_vreg(*ptr, IP1, span);
                self.emit_mov_gpr(IP1, p, span);
                let v = self.load_vreg(*val, IP0, span);
                self.emit_mov_gpr(IP0, v, span);
                let sz_bits: u32 = match size {
                    MemSize::B1 => 0 << 30,
                    MemSize::B2 => 1 << 30,
                    MemSize::B4 => 2 << 30,
                    MemSize::B8 => 3 << 30,
                };
                let sf = if *size == MemSize::B8 { 1_u32 << 31 } else { 0 };
                let loop_off = self.code.byte_offset;
                self.emit_w(sz_bits | 0x085F_FC00 | (IP1 << 5) | t_old, span); // ldaxr* t_old, [IP1]
                match op {
                    AtomicRmwOp::Xchg => self.emit_mov_gpr(t_new, IP0, span),
                    AtomicRmwOp::Add => {
                        self.emit_w(sf | 0x0B00_0000 | (IP0 << 16) | (t_old << 5) | t_new, span);
                    }
                    AtomicRmwOp::Sub => {
                        self.emit_w(sf | 0x4B00_0000 | (IP0 << 16) | (t_old << 5) | t_new, span);
                    }
                    AtomicRmwOp::And => {
                        self.emit_w(sf | 0x0A00_0000 | (IP0 << 16) | (t_old << 5) | t_new, span);
                    }
                    AtomicRmwOp::Or => {
                        self.emit_w(sf | 0x2A00_0000 | (IP0 << 16) | (t_old << 5) | t_new, span);
                    }
                    AtomicRmwOp::Xor => {
                        self.emit_w(sf | 0x4A00_0000 | (IP0 << 16) | (t_old << 5) | t_new, span);
                    }
                    AtomicRmwOp::Nand => {
                        self.emit_w(sf | 0x0A00_0000 | (IP0 << 16) | (t_old << 5) | t_new, span);
                        self.emit_w(sf | 0x2A20_03E0 | (t_new << 16) | t_new, span);
                    }
                    AtomicRmwOp::SMax
                    | AtomicRmwOp::SMin
                    | AtomicRmwOp::UMax
                    | AtomicRmwOp::UMin => {
                        let signed = matches!(op, AtomicRmwOp::SMax | AtomicRmwOp::SMin);
                        let (cmp_old, cmp_val) = match (signed, size) {
                            (true, MemSize::B1) => {
                                self.emit_w(0x1300_1C00 | (t_old << 5) | t_tmp, span); // sxtb
                                self.emit_w(0x1300_1C00 | (IP0 << 5) | t_new, span);
                                (t_tmp, t_new)
                            }
                            (true, MemSize::B2) => {
                                self.emit_w(0x1300_3C00 | (t_old << 5) | t_tmp, span); // sxth
                                self.emit_w(0x1300_3C00 | (IP0 << 5) | t_new, span);
                                (t_tmp, t_new)
                            }
                            (false, MemSize::B1) => {
                                self.emit_w(0x1200_1C00 | (IP0 << 5) | t_new, span); // and #0xff
                                (t_old, t_new)
                            }
                            (false, MemSize::B2) => {
                                self.emit_w(0x1200_3C00 | (IP0 << 5) | t_new, span); // and #0xffff
                                (t_old, t_new)
                            }
                            _ => (t_old, IP0),
                        };
                        let cond = match op {
                            AtomicRmwOp::SMax => 12, // gt
                            AtomicRmwOp::SMin => 11, // lt
                            AtomicRmwOp::UMax => 8,  // hi
                            _ => 3,                  // lo
                        };
                        self.emit_w(sf | 0x6B00_001F | (cmp_val << 16) | (cmp_old << 5), span);
                        self.emit_w(
                            sf | 0x1A80_0000 | (IP0 << 16) | (cond << 12) | (t_old << 5) | t_new,
                            span,
                        );
                    }
                }
                self.emit_w(
                    sz_bits | 0x0800_FC00 | (t_st << 16) | (IP1 << 5) | t_new,
                    span,
                ); // stlxr* w12, t_new, [IP1]
                let cbnz_off = self.code.byte_offset;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "small negative local LL/SC retry offset"
                )]
                let back_words = (loop_off.wrapping_sub(cbnz_off) >> 2) as u32;
                self.emit_w(0x3500_0000 | ((back_words & 0x7_ffff) << 5) | t_st, span);
                self.emit_mov_gpr(IP0, t_old, span);
                self.emit_w(0xA8C1_3FEE, span); // ldp x14, x15, [sp], #16
                self.emit_w(0xA8C1_37EC, span); // ldp x12, x13, [sp], #16
                self.store_vreg_from_phys(*dst, IP0, span);
            }
            LirInstKind::AtomicCmpXchg {
                old_dst,
                ok_dst,
                ptr,
                expected,
                desired,
                size,
                ..
            } => {
                // Real hardware LL/SC CAS loop staging all 3 inputs before writing any output.
                let t_st: u32 = 12;
                let t_des: u32 = 13;
                let t_old: u32 = 14;
                let t_ok: u32 = 15;
                self.emit_w(0xA9BF_37EC, span); // stp x12, x13, [sp, #-16]!
                self.emit_w(0xA9BF_3FEE, span); // stp x14, x15, [sp, #-16]!
                let p = self.load_vreg(*ptr, IP1, span);
                self.emit_mov_gpr(IP1, p, span);
                // When operands are FPRs, load `desired` into `t_des` before `expected` into `IP0`
                // because large-offset `emit_load_fpr_fp` uses `IP0` as its address scratch.
                // When operands are GPRs, `expected` may live in `t_des`, so stage `expected` first.
                match self.func.vreg(*expected).class {
                    RegClass::Gpr => {
                        let exp_v = self.load_vreg(*expected, IP0, span);
                        self.emit_mov_gpr(IP0, exp_v, span);
                        let des_v = self.load_vreg(*desired, t_des, span);
                        self.emit_mov_gpr(t_des, des_v, span);
                    }
                    RegClass::Fpr => {
                        let _ = self.load_vreg_as_gpr(*desired, t_des, span);
                        let _ = self.load_vreg_as_gpr(*expected, IP0, span);
                    }
                }
                let sz_bits: u32 = match size {
                    MemSize::B1 => 0 << 30,
                    MemSize::B2 => 1 << 30,
                    MemSize::B4 => 2 << 30,
                    MemSize::B8 => 3 << 30,
                };
                let sf = if *size == MemSize::B8 { 1_u32 << 31 } else { 0 };
                match size {
                    MemSize::B1 => {
                        self.emit_w(0x1200_1C00 | (IP0 << 5) | IP0, span); // and w16, w16, #0xff
                    }
                    MemSize::B2 => {
                        self.emit_w(0x1200_3C00 | (IP0 << 5) | IP0, span); // and w16, w16, #0xffff
                    }
                    MemSize::B4 | MemSize::B8 => {}
                }
                let loop_off = self.code.byte_offset;
                self.emit_w(sz_bits | 0x085F_FC00 | (IP1 << 5) | t_old, span); // ldaxr*
                self.emit_w(sf | 0x6B00_001F | (IP0 << 16) | (t_old << 5), span); // cmp old, exp
                let bne_off = self.code.byte_offset;
                let bne_idx = self.emit_w(0x5400_0001, span); // b.ne fail
                self.emit_w(
                    sz_bits | 0x0800_FC00 | (t_st << 16) | (IP1 << 5) | t_des,
                    span,
                ); // stlxr*
                let cbnz_off = self.code.byte_offset;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "small negative local LL/SC retry offset"
                )]
                let back_words = (loop_off.wrapping_sub(cbnz_off) >> 2) as u32;
                self.emit_w(0x3500_0000 | ((back_words & 0x7_ffff) << 5) | t_st, span);
                self.emit_w(0xD280_0020 | t_ok, span); // mov t_ok, #1
                let b_done_off = self.code.byte_offset;
                let b_done_idx = self.emit_w(0x1400_0000, span); // b done
                let fail_off = self.code.byte_offset;
                self.emit_w(0xD503_3F5F, span); // clrex
                self.emit_w(0xD280_0000 | t_ok, span); // mov t_ok, #0
                let done_off = self.code.byte_offset;
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::indexing_slicing,
                    reason = "small local CAS branch offsets and indices were just emitted"
                )]
                {
                    let fail_w = (fail_off.wrapping_sub(bne_off) >> 2) as u32;
                    self.code.insts[bne_idx].bytes = (0x5400_0001 | ((fail_w & 0x7_ffff) << 5))
                        .to_le_bytes()
                        .to_vec();
                    let done_w = (done_off.wrapping_sub(b_done_off) >> 2) as u32;
                    self.code.insts[b_done_idx].bytes = (0x1400_0000 | (done_w & 0x03ff_ffff))
                        .to_le_bytes()
                        .to_vec();
                }
                self.emit_mov_gpr(IP0, t_old, span);
                self.emit_mov_gpr(IP1, t_ok, span);
                self.emit_w(0xA8C1_3FEE, span); // ldp x14, x15, [sp], #16
                self.emit_w(0xA8C1_37EC, span); // ldp x12, x13, [sp], #16
                self.emit_w(0xF81F_0FE0 | IP1, span); // str x17, [sp, #-16]!
                self.store_vreg_from_gpr(*old_dst, IP0, span);
                self.emit_w(0xF841_07E0 | IP0, span); // ldr x16, [sp], #16
                self.store_vreg_from_phys(*ok_dst, IP0, span);
            }
            LirInstKind::Fence { .. } => {
                self.emit_w(0xD503_3BBF, span);
            }
            LirInstKind::Call {
                callee, args, rets, ..
            } => {
                match callee {
                    LirCallee::Direct(fid) => {
                        self.emit_call_args(args, span);
                        self.emit_w_fixup(
                            0x9400_0000,
                            span,
                            EmittedFixup {
                                offset: 0,
                                width: 4,
                                target: LirSymbolRef::Func(*fid),
                                kind: R_AARCH64_CALL26,
                                addend: 0,
                                pc_relative: Some(true),
                            },
                        );
                    }
                    LirCallee::Indirect(ptr_v) => {
                        // Stage stack args first, capture callee pointer in IP1 before reg args overwrite x0..x7.
                        self.emit_call_stack_args(args, span);
                        let p = self.load_vreg(*ptr_v, IP1, span);
                        self.emit_mov_gpr(IP1, p, span);
                        self.emit_call_reg_args(args, span);
                        self.emit_w(0xD63F_0000 | (IP1 << 5), span); // blr x17
                    }
                }
                self.code.record_call_site();
                let ret_items: Vec<(VReg, AbiLocation)> =
                    rets.iter().map(|r| (r.vreg, r.loc)).collect();
                self.materialize_abi_reg_inputs(&ret_items, span);
            }
            LirInstKind::Spill { slot, src } => {
                let off = self.slot_fp_off(*slot);
                let vdata = self.func.vreg(*src);
                match vdata.class {
                    RegClass::Gpr => {
                        let s = self.load_vreg(*src, IP0, span);
                        self.emit_store_gpr_fp(s, off, vdata.ty.mem_size(), span);
                    }
                    RegClass::Fpr => {
                        let s = self.load_vreg(*src, FIP0, span);
                        self.emit_store_fpr_fp(s, off, vdata.ty.mem_size(), span);
                    }
                }
            }
            LirInstKind::Reload { dst, slot } => {
                let off = self.slot_fp_off(*slot);
                let vdata = self.func.vreg(*dst);
                match vdata.class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, IP0);
                        self.emit_load_gpr_fp(d, off, vdata.ty.mem_size(), span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let d = self.dst_reg(*dst, FIP0);
                        self.emit_load_fpr_fp(d, off, vdata.ty.mem_size(), span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
        }
        Ok(())
    }

    fn emit_call_args(&mut self, args: &[CallArg], span: Span) {
        self.emit_call_stack_args(args, span);
        self.emit_call_reg_args(args, span);
    }

    fn emit_call_stack_args(&mut self, args: &[CallArg], span: Span) {
        // Stack arguments first (stored relative to SP using exact argument memory size).
        for arg in args {
            if let AbiLocation::Stack(off) = arg.loc {
                let vdata = self.func.vreg(arg.vreg);
                let sz = vdata.ty.mem_size();
                match vdata.class {
                    RegClass::Gpr => {
                        let s = self.load_vreg(arg.vreg, IP0, span);
                        self.emit_store_gpr_mem(s, SP, off, sz, span);
                    }
                    RegClass::Fpr => {
                        let s = self.load_vreg(arg.vreg, FIP0, span);
                        self.emit_store_fpr_mem(s, SP, off, sz, span);
                    }
                }
            }
        }
    }

    fn materialize_abi_reg_inputs(&mut self, items: &[(VReg, AbiLocation)], span: Span) {
        for class in [RegClass::Gpr, RegClass::Fpr] {
            let scratch = if class == RegClass::Gpr { IP0 } else { FIP0 };
            let mut reg_moves: Vec<(u32, u32)> = Vec::new();
            for &(vreg, loc) in items {
                if let AbiLocation::Reg(src_phys) = loc
                    && src_phys.class == class
                {
                    let src = u32::from(src_phys.index);
                    let vdata = self.func.vreg(vreg);
                    for &alloc in vdata.assigned.as_slice() {
                        match alloc {
                            Allocation::Reg(dst_phys) => {
                                reg_moves.push((u32::from(dst_phys.index), src));
                            }
                            Allocation::Stack(slot) => {
                                let off = self.slot_fp_off(slot);
                                if class == RegClass::Gpr {
                                    self.emit_store_gpr_fp(src, off, vdata.ty.mem_size(), span);
                                } else {
                                    self.emit_store_fpr_fp(src, off, vdata.ty.mem_size(), span);
                                }
                            }
                        }
                    }
                }
            }
            emit_parallel_reg_moves(reg_moves, scratch, |d, s| {
                if class == RegClass::Gpr {
                    self.emit_mov_gpr(d, s, span);
                } else {
                    self.emit_mov_fpr(d, s, true, span);
                }
            });
        }
    }

    fn materialize_abi_reg_outputs(&mut self, items: &[(VReg, AbiLocation)], span: Span) {
        // Resolve register moves in DAG order using IP0/FIP0 to break cycles (preserving IP1).
        for class in [RegClass::Gpr, RegClass::Fpr] {
            let scratch = if class == RegClass::Gpr { IP0 } else { FIP0 };
            let mut reg_moves: Vec<(u32, u32)> = Vec::new();
            let mut stack_loads: Vec<(u32, FrameSlotId, MemSize)> = Vec::new();
            for &(vreg, loc) in items {
                if let AbiLocation::Reg(dst_phys) = loc
                    && dst_phys.class == class
                {
                    let dst = u32::from(dst_phys.index);
                    for &alloc in self.func.vreg(vreg).assigned.as_slice() {
                        match alloc {
                            Allocation::Reg(src_phys) => {
                                reg_moves.push((dst, u32::from(src_phys.index)));
                            }
                            Allocation::Stack(slot) => {
                                stack_loads.push((dst, slot, self.func.vreg(vreg).ty.mem_size()));
                            }
                        }
                    }
                }
            }
            emit_parallel_reg_moves(reg_moves, scratch, |d, s| {
                if class == RegClass::Gpr {
                    self.emit_mov_gpr(d, s, span);
                } else {
                    self.emit_mov_fpr(d, s, true, span);
                }
            });
            for (dst, slot, sz) in stack_loads {
                let off = self.slot_fp_off(slot);
                if class == RegClass::Gpr {
                    self.emit_load_gpr_fp(dst, off, sz, span);
                } else {
                    self.emit_load_fpr_fp(dst, off, sz, span);
                }
            }
        }
    }

    fn emit_call_reg_args(&mut self, args: &[CallArg], span: Span) {
        let items: Vec<(VReg, AbiLocation)> = args.iter().map(|a| (a.vreg, a.loc)).collect();
        self.materialize_abi_reg_outputs(&items, span);
    }

    fn emit_memcopy_loop(
        &mut self,
        dst: VReg,
        src: VReg,
        len: VReg,
        allow_overlap: bool,
        span: Span,
    ) {
        // Reserve 48 bytes on SP: [0..16]=saved x0,x1; [16..32]=saved x2,x3; [32..48]=staged dst,src.
        // Staging dst/src before modifying x0/x1/x2 avoids aliasing when operands live in x0..x2.
        self.emit_w(0xD100_C3FF, span); // sub sp, sp, #48
        self.emit_w(0xA900_07E0, span); // stp x0, x1, [sp, #0]
        self.emit_w(0xA901_0FE2, span); // stp x2, x3, [sp, #16]
        let d = self.load_vreg(dst, IP0, span);
        self.emit_store_gpr_mem(d, SP, 32, MemSize::B8, span);
        let s = self.load_vreg(src, IP0, span);
        self.emit_store_gpr_mem(s, SP, 40, MemSize::B8, span);
        let l = self.load_vreg(len, IP0, span);
        self.emit_mov_gpr(2, l, span);
        self.emit_w(0xA942_07E0, span); // ldp x0, x1, [sp, #32]

        if allow_overlap {
            // If dst > src, copy backwards; else forwards.
            self.emit_w(0xEB01_001F, span); // cmp x0, x1
            // Backward loop (5 words): cbz x2, done; sub x2, x2, #1; ldrb w3, [x1, x2]; strb w3, [x0, x2]; b -4
            self.emit_w(0x5400_00C9, span); // b.ls +6 words (to fwd)
            self.emit_w(0xB400_0142, span); // cbz x2, +10 words (done)
            self.emit_w(0xD100_0442, span); // sub x2, x2, #1
            self.emit_w(0x3862_6823, span); // ldrb w3, [x1, x2]
            self.emit_w(0x3822_6803, span); // strb w3, [x0, x2]
            self.emit_w(0x17FF_FFFC, span); // b -4 words
        }
        // Forward loop (5 words): cbz x2, +5; ldrb w3, [x1], #1; strb w3, [x0], #1; sub x2, x2, #1; b -4
        self.emit_w(0xB400_00A2, span); // cbz x2, +5 words (done)
        self.emit_w(0x3840_1423, span); // ldrb w3, [x1], #1
        self.emit_w(0x3800_1403, span); // strb w3, [x0], #1
        self.emit_w(0xD100_0442, span); // sub x2, x2, #1
        self.emit_w(0x17FF_FFFC, span); // b -4 words

        self.emit_w(0xA941_0FE2, span); // ldp x2, x3, [sp, #16]
        self.emit_w(0xA940_07E0, span); // ldp x0, x1, [sp, #0]
        self.emit_w(0x9100_C3FF, span); // add sp, sp, #48
    }

    fn emit_memset_loop(&mut self, dst: VReg, byte: VReg, len: VReg, span: Span) {
        self.emit_w(0xD100_C3FF, span); // sub sp, sp, #48
        self.emit_w(0xA900_07E0, span); // stp x0, x1, [sp, #0]
        self.emit_w(0xA901_0FE2, span); // stp x2, x3, [sp, #16]
        let d = self.load_vreg(dst, IP0, span);
        self.emit_store_gpr_mem(d, SP, 32, MemSize::B8, span);
        let b = self.load_vreg(byte, IP0, span);
        self.emit_store_gpr_mem(b, SP, 40, MemSize::B8, span);
        let l = self.load_vreg(len, IP0, span);
        self.emit_mov_gpr(2, l, span);
        self.emit_w(0xA942_07E0, span); // ldp x0, x1, [sp, #32]

        self.emit_w(0xB400_0082, span); // cbz x2, +4 words (done)
        self.emit_w(0x3800_1401, span); // strb w1, [x0], #1
        self.emit_w(0xD100_0442, span); // sub x2, x2, #1
        self.emit_w(0x17FF_FFFD, span); // b -3 words

        self.emit_w(0xA941_0FE2, span); // ldp x2, x3, [sp, #16]
        self.emit_w(0xA940_07E0, span); // ldp x0, x1, [sp, #0]
        self.emit_w(0x9100_C3FF, span); // add sp, sp, #48
    }

    fn mask_shift_rhs(&mut self, r: u32, width: IntWidth, span: Span) -> u32 {
        match width {
            IntWidth::I8 => {
                // `and w17, w_r, #7` (logical immediate: sf=0, opc=00, N=0, immr=0, imms=2).
                // Reads `r` before writing `IP1`, so spilled `rhs` (`r == IP1`) is preserved.
                self.emit_w(0x1200_0800 | (r << 5) | IP1, span);
                IP1
            }
            IntWidth::I16 => {
                // `and w17, w_r, #15` (logical immediate: sf=0, opc=00, N=0, immr=0, imms=3).
                // Reads `r` before writing `IP1`, so spilled `rhs` (`r == IP1`) is preserved.
                self.emit_w(0x1200_0C00 | (r << 5) | IP1, span);
                IP1
            }
            IntWidth::I32 | IntWidth::I64 => r,
        }
    }

    fn prep_div_ops(
        &mut self,
        l: u32,
        r: u32,
        width: IntWidth,
        signed: bool,
        span: Span,
    ) -> (u32, u32) {
        if matches!(width, IntWidth::I8 | IntWidth::I16) {
            if signed {
                self.emit_sext_width(IP0, l, width, span);
                self.emit_sext_width(IP1, r, width, span);
            } else {
                self.emit_mask_width(IP0, l, width, span);
                self.emit_mask_width(IP1, r, width, span);
            }
            (IP0, IP1)
        } else {
            (l, r)
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR terminators to A64 branches/returns/tailcalls"
    )]
    fn emit_term(&mut self, term: &LirTerm, span: Span) {
        match term {
            LirTerm::Jump(target) => {
                let from_off = self.code.byte_offset;
                let idx = self.emit_w(0x1400_0000, span);
                self.patches.push(BranchPatch {
                    inst_idx: idx,
                    from_off,
                    target_bb: *target,
                    kind: BranchPatchKind::UncondB,
                });
            }
            LirTerm::CondBranch {
                cond,
                then_bb,
                else_bb,
            } => {
                let c = self.load_vreg(*cond, IP0, span);
                // uxtb w16, wc so upper bits don't affect cbnz
                self.emit_w(0x5300_1C00 | (c << 5) | IP0, span);
                let from1 = self.code.byte_offset;
                let idx1 = self.emit_w(0x3500_0000 | IP0, span);
                self.patches.push(BranchPatch {
                    inst_idx: idx1,
                    from_off: from1,
                    target_bb: *then_bb,
                    kind: BranchPatchKind::Cbnz { rt: IP0 },
                });
                let from2 = self.code.byte_offset;
                let idx2 = self.emit_w(0x1400_0000, span);
                self.patches.push(BranchPatch {
                    inst_idx: idx2,
                    from_off: from2,
                    target_bb: *else_bb,
                    kind: BranchPatchKind::UncondB,
                });
            }
            LirTerm::SwitchTable {
                scrutinee,
                default_bb,
                cases,
            } => {
                let s = self.load_vreg(*scrutinee, IP0, span);
                let width = self
                    .func
                    .vreg(*scrutinee)
                    .ty
                    .as_int_width()
                    .unwrap_or(IntWidth::I64);
                self.emit_mask_width(IP0, s, width, span);
                let sf = if width == IntWidth::I64 {
                    1_u32 << 31
                } else {
                    0
                };
                for &(key, bb) in cases {
                    #[expect(clippy::cast_sign_loss, reason = "switch key bit pattern")]
                    self.emit_mov_imm64(IP1, width.trunc(key as u64), span);
                    self.emit_w(sf | 0x6B00_001F | (IP1 << 16) | (IP0 << 5), span); // cmp IP0, IP1
                    let from = self.code.byte_offset;
                    let idx = self.emit_w(0x5400_0000, span); // b.eq
                    self.patches.push(BranchPatch {
                        inst_idx: idx,
                        from_off: from,
                        target_bb: bb,
                        kind: BranchPatchKind::BCond { cond: 0 },
                    });
                }
                let from = self.code.byte_offset;
                let idx = self.emit_w(0x1400_0000, span);
                self.patches.push(BranchPatch {
                    inst_idx: idx,
                    from_off: from,
                    target_bb: *default_bb,
                    kind: BranchPatchKind::UncondB,
                });
            }
            LirTerm::Return(rets) => {
                let items: Vec<(VReg, AbiLocation)> =
                    rets.iter().map(|r| (r.vreg, r.loc)).collect();
                self.materialize_abi_reg_outputs(&items, span);
                self.emit_epilogue(span);
                self.emit_w(0xD65F_03C0, span); // ret
            }
            LirTerm::TailCall { callee, args } => {
                let has_stack_args = args.iter().any(|a| a.loc.stack_opt().is_some());
                if has_stack_args {
                    // Outgoing stack arguments live in the current frame, so lower as a normal
                    // call followed by epilogue + return (preserving x0/d0 return value).
                    self.emit_call_stack_args(args, span);
                    match callee {
                        LirCallee::Direct(fid) => {
                            self.emit_call_reg_args(args, span);
                            self.emit_w_fixup(
                                0x9400_0000, // bl target
                                span,
                                EmittedFixup {
                                    offset: 0,
                                    width: 4,
                                    target: LirSymbolRef::Func(*fid),
                                    kind: R_AARCH64_CALL26,
                                    addend: 0,
                                    pc_relative: Some(true),
                                },
                            );
                        }
                        LirCallee::Indirect(ptr_v) => {
                            let p = self.load_vreg(*ptr_v, IP1, span);
                            self.emit_mov_gpr(IP1, p, span);
                            self.emit_call_reg_args(args, span);
                            self.emit_w(0xD63F_0000 | (IP1 << 5), span); // blr x17
                        }
                    }
                    self.emit_epilogue(span);
                    self.emit_w(0xD65F_03C0, span); // ret
                } else {
                    match callee {
                        LirCallee::Direct(fid) => {
                            self.emit_call_reg_args(args, span);
                            self.emit_epilogue(span);
                            self.emit_w_fixup(
                                0x1400_0000, // b target
                                span,
                                EmittedFixup {
                                    offset: 0,
                                    width: 4,
                                    target: LirSymbolRef::Func(*fid),
                                    kind: R_AARCH64_JUMP26,
                                    addend: 0,
                                    pc_relative: Some(true),
                                },
                            );
                        }
                        LirCallee::Indirect(ptr_v) => {
                            // IP1 is guaranteed untouched by both emit_call_reg_args and emit_epilogue.
                            let p = self.load_vreg(*ptr_v, IP1, span);
                            self.emit_mov_gpr(IP1, p, span);
                            self.emit_call_reg_args(args, span);
                            self.emit_epilogue(span);
                            self.emit_w(0xD61F_0000 | (IP1 << 5), span); // br x17
                        }
                    }
                }
            }
            LirTerm::Trap(code) => {
                let imm16 = (*code & 0xffff) << 5;
                self.emit_w(0xD420_0000 | imm16, span); // brk #imm16
            }
            LirTerm::Unreachable => {
                self.emit_w(0xD420_0000, span); // brk #0
            }
        }
        let _ = (LR, ZR);
    }
}

const fn a64_int_cond(pred: IntPred) -> u32 {
    match pred {
        IntPred::Eq => 0,   // eq
        IntPred::Ne => 1,   // ne
        IntPred::UGe => 2,  // cs/hs
        IntPred::ULt => 3,  // cc/lo
        IntPred::UGt => 8,  // hi
        IntPred::ULe => 9,  // ls
        IntPred::SGe => 10, // ge
        IntPred::SLt => 11, // lt
        IntPred::SGt => 12, // gt
        IntPred::SLe => 13, // le
    }
}

const fn a64_float_cond(pred: FloatPred) -> u32 {
    match pred {
        FloatPred::UNe => 1,  // ne (unordered or !=)
        FloatPred::OLt => 4,  // mi
        FloatPred::UGe => 5,  // pl
        FloatPred::Uno => 6,  // vs
        FloatPred::Ord => 7,  // vc
        FloatPred::UGt => 8,  // hi
        FloatPred::OLe => 9,  // ls
        FloatPred::OGe => 10, // ge
        FloatPred::ULt => 11, // lt
        FloatPred::OGt => 12, // gt
        FloatPred::ULe => 13, // le
        FloatPred::OEq | FloatPred::ONe | FloatPred::UEq => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;
    use stratum_mir::Linkage;

    #[test]
    fn rejects_unlowered_parallel_copy() {
        let mut m = LirModule::new(LirTarget::Aarch64Linux);
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let nm = m.intern("f").unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp))
            .unwrap();
        let f = m.func_mut(fid);
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(bb, LirInstKind::ParallelCopy(vec![]), sp)
            .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        assert!(emit_function(&m, m.func(fid)).is_err());
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "unit test verifies AArch64 spilled i8/i16 shift mask encoding"
    )]
    fn mask_shift_rhs_preserves_spilled_shift_count_for_i8_and_i16() {
        use crate::frame::{FrameSlot, FrameSlotRole};
        use crate::model::LirStage;
        use crate::target::RegRole;

        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::Aarch64Linux);
        m.set_stage(LirStage::Framed);
        let nm = m.intern("spilled_shifts").expect("intern");
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp))
            .expect("add_func");
        let f = m.func_mut(fid);
        let rhs_slot = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                fp_offset: None,
                role: FrameSlotRole::Spill,
                span: sp,
            })
            .expect("slot");
        f.frame.finalize(16).expect("finalize");

        let lhs8 = f.add_vreg(LirType::I8, RegRole::General).expect("vreg");
        let rhs8 = f.add_vreg(LirType::I8, RegRole::General).expect("vreg");
        let lhs16 = f.add_vreg(LirType::I16, RegRole::General).expect("vreg");
        let rhs16 = f.add_vreg(LirType::I16, RegRole::General).expect("vreg");
        f.vreg_mut(lhs8).assigned = Some(Allocation::Reg(PhysReg::gpr(0)));
        f.vreg_mut(rhs8).assigned = Some(Allocation::Stack(rhs_slot));
        f.vreg_mut(lhs16).assigned = Some(Allocation::Reg(PhysReg::gpr(1)));
        f.vreg_mut(rhs16).assigned = Some(Allocation::Stack(rhs_slot));

        let bb = f.add_block(None, sp).expect("bb");
        f.entry = Some(bb);
        for op in [IntBinOp::Shl, IntBinOp::LShr, IntBinOp::AShr] {
            f.append_inst(
                bb,
                LirInstKind::IntBin {
                    op,
                    width: IntWidth::I8,
                    dst: lhs8,
                    lhs: lhs8,
                    rhs: rhs8,
                },
                sp,
            )
            .expect("inst");
            f.append_inst(
                bb,
                LirInstKind::IntBin {
                    op,
                    width: IntWidth::I16,
                    dst: lhs16,
                    lhs: lhs16,
                    rhs: rhs16,
                },
                sp,
            )
            .expect("inst");
        }
        f.set_terminator(bb, LirTerm::Return(vec![]));

        let em = emit_function(&m, m.func(fid)).expect("emit");
        let words: Vec<u32> = em
            .insts
            .iter()
            .map(|inst| {
                let b: [u8; 4] = inst.bytes.as_slice().try_into().expect("4-byte A64 word");
                u32::from_le_bytes(b)
            })
            .collect();
        let and_ip1_7 = 0x1200_0800 | (IP1 << 5) | IP1;
        let and_ip1_15 = 0x1200_0C00 | (IP1 << 5) | IP1;
        let movz_ip1_7 = 0xD280_0000 | (7 << 5) | IP1;
        let movz_ip1_15 = 0xD280_0000 | (15 << 5) | IP1;
        assert_eq!(
            words.iter().filter(|&&w| w == and_ip1_7).count(),
            3,
            "expected `and w17, w17, #7` for all three i8 shifts with spilled rhs"
        );
        assert_eq!(
            words.iter().filter(|&&w| w == and_ip1_15).count(),
            3,
            "expected `and w17, w17, #15` for all three i16 shifts with spilled rhs"
        );
        assert!(
            !words.contains(&movz_ip1_7),
            "must not clobber IP1 with movz #7 before masking spilled shift rhs"
        );
        assert!(
            !words.contains(&movz_ip1_15),
            "must not clobber IP1 with movz #15 before masking spilled shift rhs"
        );
    }

    #[test]
    fn apply_patches_rejects_out_of_range_and_misaligned_branches() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::Aarch64Linux);
        let nm = m.intern("oob").unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp))
            .unwrap();
        let bb = m.func_mut(fid).add_block(None, sp).unwrap();
        m.func_mut(fid).entry = Some(bb);

        for (kind, bad_target) in [
            (BranchPatchKind::UncondB, 0x0800_0000_u64),
            (BranchPatchKind::Cbnz { rt: IP0 }, 0x0010_0000_u64),
            (BranchPatchKind::BCond { cond: 0 }, 0x0010_0000_u64),
            (BranchPatchKind::UncondB, 2_u64),
        ] {
            let mut isel = A64Isel::new(&m, m.func(fid));
            let idx = isel.emit_w(0x1400_0000, sp);
            isel.block_offs.insert(bb, bad_target);
            isel.patches.push(BranchPatch {
                inst_idx: idx,
                from_off: 0,
                target_bb: bb,
                kind,
            });
            assert!(matches!(isel.apply_patches(), Err(Error::Codegen(_))));
        }
    }
}

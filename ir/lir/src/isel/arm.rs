//! 32-bit ARM (`ARMv7` A32 + `VFPv3`) instruction selection and machine-code emission from framed
//! [`LirFunction`].

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::{Error, Result};
use crate::frame::{FrameSlotId, align_up_u32};
use crate::inst::{
    AddrMode, Allocation, CallArg, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred, IntUnOp,
    IntWidth, LirCallee, LirFloatKind, LirInstKind, LirSymbolRef, LirTerm, LirType, MemSize, VReg,
};
use crate::isel::common::word::checked_branch_disp;
use crate::isel::common::{emit_parallel_reg_moves, validate_native_widths};
use crate::model::{LirBlockId, LirFunction, LirGlobalId, LirModule, LirSection};
use crate::target::{AbiLocation, LirTarget, PhysReg, RegClass};
use stratum_diagnostics::Span;
use stratum_mir::AtomicRmwOp;
use stratum_oir::RelocKind;
use stratum_utils::HashMap;

const R9: u32 = 9;
const R10: u32 = 10;
const FP: u32 = 11;
const IP: u32 = 12;
const SP: u32 = 13;
const D14: u32 = 14;
const D15: u32 = 15;

#[derive(Debug, Clone, Copy)]
struct ArmPatch {
    inst_idx: usize,
    from_off: u64,
    target_bb: LirBlockId,
    cond: u32,
}

/// Lowers one framed 32-bit ARM [`LirFunction`] into A32 + `VFPv3` machine instructions.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    let mut isel = Arm32Isel::new(module, func);
    isel.emit_all()?;
    Ok(isel.finish())
}

struct Arm32Isel<'a> {
    module: &'a LirModule,
    target: LirTarget,
    big_endian: bool,
    func: &'a LirFunction,
    code: CodeEmitter,
    alloc_size: u32,
    block_offs: HashMap<LirBlockId, u64>,
    patches: Vec<ArmPatch>,
}

impl<'a> Arm32Isel<'a> {
    fn new(module: &'a LirModule, func: &'a LirFunction) -> Self {
        let saved_bytes = u32::try_from(func.frame.saved_regs.len()).unwrap_or(0) * 8;
        let raw = func
            .frame
            .total_size
            .saturating_add(saved_bytes)
            .saturating_add(func.frame.outgoing_arg_size);
        let alloc_size = align_up_u32(raw, 8).unwrap_or(raw);
        let target = module.target();
        Self {
            module,
            target,
            big_endian: target.is_big_endian(),
            func,
            code: CodeEmitter::new(),
            alloc_size,
            block_offs: HashMap::default(),
            patches: Vec::new(),
        }
    }

    fn emit_w(&mut self, word: u32, span: Span) -> usize {
        let bytes = if self.big_endian {
            word.to_be_bytes().to_vec()
        } else {
            word.to_le_bytes().to_vec()
        };
        self.code.push(bytes, span)
    }

    fn emit_w_fixup(&mut self, word: u32, span: Span, fixup: EmittedFixup) -> usize {
        let bytes = if self.big_endian {
            word.to_be_bytes().to_vec()
        } else {
            word.to_le_bytes().to_vec()
        };
        self.code.push_with_fixup(bytes, span, fixup)
    }

    fn slot_fp_off(&self, slot: FrameSlotId) -> i32 {
        self.func.frame.slot(slot).fp_offset.unwrap_or(0)
    }

    fn saved_reg_fp_off(&self, idx: usize) -> i32 {
        let base = i32::try_from(self.func.frame.total_size).unwrap_or(0);
        -(base + (i32::try_from(idx).unwrap_or(0) + 1) * 8)
    }

    fn emit_all(&mut self) -> Result<()> {
        validate_native_widths(self.func, 32, 64)?;
        let span = self.func.span;
        // push {fp, lr}; mov fp, sp
        self.emit_w(0xE92D_4800, span);
        self.emit_w(0xE1A0_B00D, span);
        if self.alloc_size > 0 {
            self.emit_add_imm(SP, SP, -i64::from(self.alloc_size), span);
        }

        let saved: Vec<PhysReg> = self.func.frame.saved_regs.clone();
        for (idx, reg) in saved.into_iter().enumerate() {
            let off = self.saved_reg_fp_off(idx);
            match reg.class {
                RegClass::Gpr => {
                    self.emit_store_gpr(u32::from(reg.index), FP, off, MemSize::B4, span);
                }
                RegClass::Fpr => {
                    self.emit_store_fpr(u32::from(reg.index), FP, off, MemSize::B8, span);
                }
            }
        }

        let params: Vec<CallArg> = self.func.params.clone();
        let reg_params: Vec<(VReg, AbiLocation)> = params.iter().map(|p| (p.vreg, p.loc)).collect();
        self.materialize_abi_reg_inputs(&reg_params, span);
        for p in params {
            if let AbiLocation::Stack(caller_off) = p.loc {
                let ty = self.func.vreg(p.vreg).ty;
                let off = 8 + caller_off;
                let sz = ty.mem_size_for(self.target);
                match ty.reg_class() {
                    RegClass::Gpr => {
                        self.emit_load_gpr(R9, FP, off, sz, span);
                        self.store_vreg_from_phys(p.vreg, R9, span);
                    }
                    RegClass::Fpr => {
                        self.emit_load_fpr(D14, FP, off, sz, span);
                        self.store_vreg_from_phys(p.vreg, D14, span);
                    }
                }
            }
        }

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

        self.apply_patches()
    }

    fn apply_patches(&mut self) -> Result<()> {
        #[expect(
            clippy::indexing_slicing,
            reason = "verified block target ids are all recorded in block_offs"
        )]
        for patch in self.patches.clone() {
            let target_off = self.block_offs[&patch.target_bb];
            // A32 PC = inst_addr + 8
            let imm24 = checked_branch_disp("ARM", patch.from_off, target_off, 8, 2, 24)?
                .cast_unsigned()
                & 0x00ff_ffff;
            let word = (patch.cond << 28) | 0x0A00_0000 | imm24;
            self.code.insts[patch.inst_idx].bytes = if self.big_endian {
                word.to_be_bytes().to_vec()
            } else {
                word.to_le_bytes().to_vec()
            };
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
                    self.emit_load_gpr(u32::from(reg.index), FP, off, MemSize::B4, span);
                }
                RegClass::Fpr => {
                    self.emit_load_fpr(u32::from(reg.index), FP, off, MemSize::B8, span);
                }
            }
        }
        // mov sp, fp; pop {fp, lr}
        self.emit_w(0xE1A0_D00B, span);
        self.emit_w(0xE8BD_4800, span);
    }

    fn emit_mov_imm32(&mut self, rd: u32, val: u32, span: Span) {
        let lo = val & 0xffff;
        let hi = (val >> 16) & 0xffff;
        // movw rd, #lo
        self.emit_w(
            0xE300_0000 | ((lo & 0xf000) << 4) | (rd << 12) | (lo & 0x0fff),
            span,
        );
        if hi != 0 {
            // movt rd, #hi
            self.emit_w(
                0xE340_0000 | ((hi & 0xf000) << 4) | (rd << 12) | (hi & 0x0fff),
                span,
            );
        }
    }

    fn emit_mov_gpr(&mut self, rd: u32, rm: u32, span: Span) {
        if rd != rm {
            self.emit_w(0xE1A0_0000 | (rd << 12) | rm, span);
        }
    }

    fn emit_mov_fpr(&mut self, rd: u32, rm: u32, is64: bool, span: Span) {
        if rd != rm {
            let sz = if is64 { 0x0000_0100 } else { 0 };
            self.emit_w(0xEEB0_0A40 | sz | (rd << 12) | rm, span);
        }
    }

    fn emit_mov_gpr_to_fpr(&mut self, fpr: u32, gpr: u32, span: Span) {
        self.emit_w(0xEE00_0A10 | (fpr << 16) | (gpr << 12), span);
    }

    fn emit_mov_fpr_to_gpr(&mut self, gpr: u32, fpr: u32, span: Span) {
        self.emit_w(0xEE10_0A10 | (fpr << 16) | (gpr << 12), span);
    }

    fn load_vreg_as_gpr(&mut self, v: VReg, gpr_scratch: u32, span: Span) -> u32 {
        match self.func.vreg(v).class {
            RegClass::Gpr => self.load_vreg(v, gpr_scratch, span),
            RegClass::Fpr => {
                let f = self.load_vreg(v, D14, span);
                self.emit_mov_fpr_to_gpr(gpr_scratch, f, span);
                gpr_scratch
            }
        }
    }

    fn store_vreg_from_gpr(&mut self, v: VReg, gpr_src: u32, span: Span) {
        match self.func.vreg(v).class {
            RegClass::Gpr => self.store_vreg_from_phys(v, gpr_src, span),
            RegClass::Fpr => {
                let d = self.dst_reg(v, D14);
                self.emit_mov_gpr_to_fpr(d, gpr_src, span);
                self.commit_dst(v, d, span);
            }
        }
    }

    fn emit_add_imm(&mut self, rd: u32, rn: u32, imm: i64, span: Span) {
        if imm == 0 {
            self.emit_mov_gpr(rd, rn, span);
        } else if (0..=255).contains(&imm) {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked 0..=255"
            )]
            self.emit_w(0xE280_0000 | (rn << 16) | (rd << 12) | (imm as u32), span);
        } else if (-255..0).contains(&imm) {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked -255..0"
            )]
            self.emit_w(
                0xE240_0000 | (rn << 16) | (rd << 12) | ((-imm) as u32),
                span,
            );
        } else if rd != rn {
            // Materialize `imm` directly into `rd` so the other scratch register is untouched.
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "32-bit offset"
            )]
            self.emit_mov_imm32(rd, imm as u32, span);
            self.emit_w(0xE080_0000 | (rn << 16) | (rd << 12) | rd, span);
        } else {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "32-bit offset"
            )]
            self.emit_mov_imm32(IP, imm as u32, span);
            self.emit_w(0xE080_0000 | (rn << 16) | (rd << 12) | IP, span);
        }
    }

    fn emit_load_gpr(&mut self, rt: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let (addr_r, eff_off) = if (-255..=255).contains(&off) {
            (base, off)
        } else {
            let addr_r = if rt == base { IP } else { rt };
            self.emit_add_imm(addr_r, base, i64::from(off), span);
            (addr_r, 0)
        };
        let u = u32::from(eff_off >= 0);
        let mag = eff_off.unsigned_abs();
        match size {
            MemSize::B1 => {
                self.emit_w(
                    0xE550_0000 | (u << 23) | (addr_r << 16) | (rt << 12) | (mag & 0xfff),
                    span,
                );
            }
            MemSize::B2 => {
                self.emit_w(
                    0xE150_00B0
                        | (u << 23)
                        | (addr_r << 16)
                        | (rt << 12)
                        | ((mag & 0xf0) << 4)
                        | (mag & 0x0f),
                    span,
                );
            }
            MemSize::B4 | MemSize::B8 => {
                self.emit_w(
                    0xE510_0000 | (u << 23) | (addr_r << 16) | (rt << 12) | (mag & 0xfff),
                    span,
                );
            }
        }
    }

    fn emit_store_gpr(&mut self, rt: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let (addr_r, eff_off) = if (-255..=255).contains(&off) {
            (base, off)
        } else {
            self.emit_add_imm(IP, base, i64::from(off), span);
            (IP, 0)
        };
        let u = u32::from(eff_off >= 0);
        let mag = eff_off.unsigned_abs();
        match size {
            MemSize::B1 => {
                self.emit_w(
                    0xE540_0000 | (u << 23) | (addr_r << 16) | (rt << 12) | (mag & 0xfff),
                    span,
                );
            }
            MemSize::B2 => {
                self.emit_w(
                    0xE140_00B0
                        | (u << 23)
                        | (addr_r << 16)
                        | (rt << 12)
                        | ((mag & 0xf0) << 4)
                        | (mag & 0x0f),
                    span,
                );
            }
            MemSize::B4 | MemSize::B8 => {
                self.emit_w(
                    0xE500_0000 | (u << 23) | (addr_r << 16) | (rt << 12) | (mag & 0xfff),
                    span,
                );
            }
        }
    }

    fn emit_load_fpr(&mut self, dd: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let (addr_r, eff_off) = if (-255..=255).contains(&off) && off.trailing_zeros() >= 2 {
            (base, off)
        } else {
            self.emit_add_imm(R9, base, i64::from(off), span);
            (R9, 0)
        };
        let u = u32::from(eff_off >= 0);
        let imm8 = (eff_off.unsigned_abs() >> 2) & 0xff;
        let sz = if size == MemSize::B4 { 0 } else { 0x100 };
        self.emit_w(
            0xED10_0A00 | sz | (u << 23) | (addr_r << 16) | (dd << 12) | imm8,
            span,
        );
    }

    fn emit_store_fpr(&mut self, dd: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let (addr_r, eff_off) = if (-255..=255).contains(&off) && off.trailing_zeros() >= 2 {
            (base, off)
        } else {
            self.emit_add_imm(R9, base, i64::from(off), span);
            (R9, 0)
        };
        let u = u32::from(eff_off >= 0);
        let imm8 = (eff_off.unsigned_abs() >> 2) & 0xff;
        let sz = if size == MemSize::B4 { 0 } else { 0x100 };
        self.emit_w(
            0xED00_0A00 | sz | (u << 23) | (addr_r << 16) | (dd << 12) | imm8,
            span,
        );
    }

    fn load_vreg(&mut self, v: VReg, scratch: u32, span: Span) -> u32 {
        let vdata = self.func.vreg(v);
        let mut out = scratch;
        for &alloc in vdata.assigned.as_slice() {
            match alloc {
                Allocation::Reg(p) => out = u32::from(p.index),
                Allocation::Stack(slot) => {
                    let off = self.slot_fp_off(slot);
                    let sz = vdata.ty.mem_size_for(self.target);
                    match vdata.class {
                        RegClass::Gpr => self.emit_load_gpr(scratch, FP, off, sz, span),
                        RegClass::Fpr => self.emit_load_fpr(scratch, FP, off, sz, span),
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
                Allocation::Reg(p) => match vdata.class {
                    RegClass::Gpr => self.emit_mov_gpr(u32::from(p.index), src, span),
                    RegClass::Fpr => {
                        self.emit_mov_fpr(u32::from(p.index), src, vdata.ty == LirType::F64, span);
                    }
                },
                Allocation::Stack(slot) => {
                    let off = self.slot_fp_off(slot);
                    let sz = vdata.ty.mem_size_for(self.target);
                    match vdata.class {
                        RegClass::Gpr => self.emit_store_gpr(src, FP, off, sz, span),
                        RegClass::Fpr => self.emit_store_fpr(src, FP, off, sz, span),
                    }
                }
            }
        }
    }

    fn commit_dst(&mut self, v: VReg, reg_used: u32, span: Span) {
        if let Some(Allocation::Stack(slot)) = self.func.vreg(v).assigned {
            let off = self.slot_fp_off(slot);
            let vdata = self.func.vreg(v);
            let sz = vdata.ty.mem_size_for(self.target);
            match vdata.class {
                RegClass::Gpr => self.emit_store_gpr(reg_used, FP, off, sz, span),
                RegClass::Fpr => self.emit_store_fpr(reg_used, FP, off, sz, span),
            }
        }
    }

    fn emit_sym_addr(&mut self, rd: u32, target: LirSymbolRef, span: Span) {
        // movw rd, #:lower16:sym  (R_ARM_MOVW_ABS_NC = 43)
        // movt rd, #:upper16:sym  (R_ARM_MOVT_ABS = 44)
        let _ = self.emit_w_fixup(
            0xE300_0000 | (rd << 12),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(43),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        let _ = self.emit_w_fixup(
            0xE340_0000 | (rd << 12),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(44),
                addend: 0,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_global_addr(&mut self, rd: u32, global: LirGlobalId, span: Span) {
        let is_tls = matches!(
            self.module.global(global).section,
            LirSection::TData | LirSection::TBss
        );
        if is_tls {
            // ARMv7 ELF Local-Exec TLS:
            //   mrc p15, 0, ip, c13, c0, 3   (0xEE1D_CF70)
            //   ldr rd, [pc, #0]             (loads following .word at +8 from this instruction)
            //   b +0                         (skips the 4-byte .word literal)
            //   .word sym(tpoff)             (R_ARM_TLS_LE32 = 108)
            //   add rd, rd, ip
            self.emit_w(0xEE1D_CF70, span);
            self.emit_w(0xE59F_0000 | (rd << 12), span);
            self.emit_w(0xEA00_0000, span);
            let word = if self.big_endian {
                0_u32.to_be_bytes().to_vec()
            } else {
                0_u32.to_le_bytes().to_vec()
            };
            self.code.push_data_with_fixup(
                word,
                span,
                EmittedFixup {
                    offset: 0,
                    width: 4,
                    target: LirSymbolRef::Global(global),
                    kind: RelocKind::Other(108), // R_ARM_TLS_LE32
                    addend: 0,
                    pc_relative: Some(false),
                },
            );
            self.emit_w(0xE080_0000 | (rd << 16) | (rd << 12) | IP, span);
        } else {
            self.emit_sym_addr(rd, LirSymbolRef::Global(global), span);
        }
    }

    fn emit_addr(&mut self, addr: AddrMode, scratch: u32, span: Span) -> (u32, i32) {
        match addr {
            AddrMode::BaseOffset { base, offset } => (self.load_vreg(base, scratch, span), offset),
            AddrMode::FrameOffset { slot, offset } => (FP, self.slot_fp_off(slot) + offset),
            AddrMode::GlobalOffset { global, offset } => {
                self.emit_global_addr(scratch, global, span);
                (scratch, offset)
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR instructions to ARMv7 A32 + VFPv3 instructions"
    )]
    fn emit_inst(&mut self, kind: &LirInstKind, span: Span) -> Result<()> {
        match kind {
            LirInstKind::ConstInt { dst, value } => {
                let w = self
                    .func
                    .vreg(*dst)
                    .ty
                    .as_int_width()
                    .unwrap_or(IntWidth::I32);
                let d = self.dst_reg(*dst, R9);
                #[expect(clippy::cast_possible_truncation, reason = "32-bit ARM register")]
                self.emit_mov_imm32(d, w.trunc(*value) as u32, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::ConstFloat32 { dst, bits } => {
                self.emit_mov_imm32(R9, *bits, span);
                let d = self.dst_reg(*dst, D14);
                // vmov s(2*d), r9
                self.emit_w(0xEE00_0A10 | (d << 16) | (R9 << 12), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::ConstFloat64 { dst, bits } => {
                self.emit_mov_imm32(R9, (*bits & 0xffff_ffff) as u32, span);
                self.emit_mov_imm32(R10, (*bits >> 32) as u32, span);
                let d = self.dst_reg(*dst, D14);
                // vmov d, r9, r10
                self.emit_w(0xEC40_0B10 | (R10 << 16) | (R9 << 12) | d, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FrameAddr { dst, slot } => {
                let d = self.dst_reg(*dst, R9);
                self.emit_add_imm(d, FP, i64::from(self.slot_fp_off(*slot)), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::GlobalAddr { dst, global } => {
                let d = self.dst_reg(*dst, R9);
                self.emit_global_addr(d, *global, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FuncAddr { dst, func } => {
                let d = self.dst_reg(*dst, R9);
                self.emit_sym_addr(d, LirSymbolRef::Func(*func), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Move { dst, src } => {
                let sc = if self.func.vreg(*src).class == RegClass::Gpr {
                    R9
                } else {
                    D14
                };
                let s = self.load_vreg(*src, sc, span);
                self.store_vreg_from_phys(*dst, s, span);
            }
            LirInstKind::ParallelCopy(_) => {
                return Err(Error::Codegen(
                    "unlowered parallel_copy in arm32 isel".to_string(),
                ));
            }
            LirInstKind::IntBin {
                op,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, R9, span);
                let r = self.load_vreg(*rhs, R10, span);
                let d = self.dst_reg(*dst, R9);
                match op {
                    IntBinOp::Add => {
                        self.emit_w(0xE080_0000 | (l << 16) | (d << 12) | r, span);
                    }
                    IntBinOp::Sub => {
                        self.emit_w(0xE040_0000 | (l << 16) | (d << 12) | r, span);
                    }
                    IntBinOp::And => {
                        self.emit_w(0xE000_0000 | (l << 16) | (d << 12) | r, span);
                    }
                    IntBinOp::Or => {
                        self.emit_w(0xE180_0000 | (l << 16) | (d << 12) | r, span);
                    }
                    IntBinOp::Xor => {
                        self.emit_w(0xE020_0000 | (l << 16) | (d << 12) | r, span);
                    }
                    IntBinOp::Mul => {
                        self.emit_w(0xE000_0090 | (d << 16) | (r << 8) | l, span);
                    }
                    IntBinOp::Shl | IntBinOp::LShr | IntBinOp::AShr => {
                        let shift_mask = u32::from(width.bits().min(32) - 1);
                        // Mask shift count into IP (ARM register shifts use r[7:0], not mod width).
                        self.emit_w(0xE200_0000 | (r << 16) | (IP << 12) | shift_mask, span);
                        let eff_l = match (op, width) {
                            (IntBinOp::LShr, IntWidth::I8 | IntWidth::I16) => {
                                self.emit_extend_width(R9, l, *width, false, span);
                                R9
                            }
                            (IntBinOp::AShr, IntWidth::I8 | IntWidth::I16) => {
                                self.emit_extend_width(R9, l, *width, true, span);
                                R9
                            }
                            _ => l,
                        };
                        let sh_op = match op {
                            IntBinOp::Shl => 0xE1A0_0010,
                            IntBinOp::LShr => 0xE1A0_0030,
                            _ => 0xE1A0_0050,
                        };
                        self.emit_w(sh_op | (d << 12) | (IP << 8) | eff_l, span);
                    }
                    IntBinOp::SDiv | IntBinOp::UDiv | IntBinOp::SRem | IntBinOp::URem => {
                        let signed = matches!(op, IntBinOp::SDiv | IntBinOp::SRem);
                        let (eff_l, eff_r) = if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            self.emit_extend_width(R9, l, *width, signed, span);
                            self.emit_extend_width(R10, r, *width, signed, span);
                            (R9, R10)
                        } else {
                            (l, r)
                        };
                        let div_op = if signed { 0xE710_F010 } else { 0xE730_F010 };
                        if matches!(op, IntBinOp::SRem | IntBinOp::URem) {
                            self.emit_w(div_op | (IP << 16) | (eff_r << 8) | eff_l, span);
                            // mls d, ip, eff_r, eff_l
                            self.emit_w(
                                0xE060_0090 | (d << 16) | (eff_l << 12) | (eff_r << 8) | IP,
                                span,
                            );
                        } else {
                            self.emit_w(div_op | (d << 16) | (eff_r << 8) | eff_l, span);
                        }
                    }
                }
                if *width == IntWidth::I8 {
                    self.emit_w(0xE200_00FF | (d << 16) | (d << 12), span);
                } else if *width == IntWidth::I16 {
                    self.emit_w(0xE6FF_0070 | (d << 12) | d, span); // uxth
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntUnary {
                op,
                width,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, R9, span);
                let d = self.dst_reg(*dst, R9);
                match op {
                    IntUnOp::Neg => {
                        self.emit_w(0xE260_0000 | (s << 16) | (d << 12), span); // rsb d, s, #0
                    }
                    IntUnOp::Not => {
                        self.emit_w(0xE1E0_0000 | (d << 12) | s, span); // mvn
                    }
                    IntUnOp::Clz => {
                        let inp = match width {
                            IntWidth::I8 => {
                                self.emit_w(0xE200_00FF | (s << 16) | (R10 << 12), span);
                                R10
                            }
                            IntWidth::I16 => {
                                self.emit_w(0xE6FF_0070 | (R10 << 12) | s, span);
                                R10
                            }
                            _ => s,
                        };
                        self.emit_w(0xE16F_0F10 | (d << 12) | inp, span); // clz
                        if *width == IntWidth::I8 {
                            self.emit_w(0xE240_0018 | (d << 16) | (d << 12), span); // sub d, d, #24
                        } else if *width == IntWidth::I16 {
                            self.emit_w(0xE240_0010 | (d << 16) | (d << 12), span); // sub d, d, #16
                        }
                    }
                    IntUnOp::Ctz => {
                        let inp = match width {
                            IntWidth::I8 => {
                                self.emit_w(0xE200_00FF | (s << 16) | (R10 << 12), span);
                                self.emit_w(0xE380_0C01 | (R10 << 16) | (R10 << 12), span); // orr #0x100
                                R10
                            }
                            IntWidth::I16 => {
                                self.emit_w(0xE6FF_0070 | (R10 << 12) | s, span);
                                self.emit_w(0xE380_0801 | (R10 << 16) | (R10 << 12), span); // orr #0x10000
                                R10
                            }
                            _ => s,
                        };
                        self.emit_w(0xE6FF_0F30 | (IP << 12) | inp, span); // rbit ip, inp
                        self.emit_w(0xE16F_0F10 | (d << 12) | IP, span); // clz d, ip
                    }
                    IntUnOp::Popcnt => {
                        // Exact bit-count loop over R10 accumulating into R9 (using IP as temp).
                        match width {
                            IntWidth::I8 => {
                                self.emit_w(0xE200_00FF | (s << 16) | (R10 << 12), span);
                            }
                            IntWidth::I16 => {
                                self.emit_w(0xE6FF_0070 | (R10 << 12) | s, span);
                            }
                            _ => self.emit_mov_gpr(R10, s, span),
                        }
                        self.emit_w(0xE3A0_0000 | (R9 << 12), span); // mov r9, #0
                        self.emit_w(0xE350_0000 | (R10 << 16), span); // cmp r10, #0
                        self.emit_w(0x0A00_0003, span); // beq +5 (done)
                        self.emit_w(0xE200_0001 | (R10 << 16) | (IP << 12), span); // and ip, r10, #1
                        self.emit_w(0xE080_0000 | (R9 << 16) | (R9 << 12) | IP, span); // add r9, r9, ip
                        self.emit_w(0xE1B0_00A0 | (R10 << 12) | R10, span); // lsrs r10, r10, #1
                        self.emit_w(0x1AFF_FFFB, span); // bne loop
                        self.emit_mov_gpr(d, R9, span);
                    }
                    IntUnOp::Bswap => match width {
                        IntWidth::I8 => {
                            self.emit_w(0xE200_00FF | (s << 16) | (d << 12), span);
                        }
                        IntWidth::I16 => {
                            self.emit_w(0xE6BF_0FB0 | (d << 12) | s, span); // rev16
                            self.emit_w(0xE6FF_0070 | (d << 12) | d, span); // uxth
                        }
                        _ => {
                            self.emit_w(0xE6BF_0F30 | (d << 12) | s, span); // rev
                        }
                    },
                    IntUnOp::BitReverse => {
                        self.emit_w(0xE6FF_0F30 | (d << 12) | s, span); // rbit
                        if *width == IntWidth::I8 {
                            self.emit_w(0xE1A0_0C20 | (d << 12) | d, span); // lsr d, d, #24
                        } else if *width == IntWidth::I16 {
                            self.emit_w(0xE1A0_0820 | (d << 12) | d, span); // lsr d, d, #16
                        }
                    }
                }
                if *width == IntWidth::I8 {
                    self.emit_w(0xE200_00FF | (d << 16) | (d << 12), span);
                } else if *width == IntWidth::I16 {
                    self.emit_w(0xE6FF_0070 | (d << 12) | d, span);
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
                let l = self.load_vreg(*lhs, D14, span);
                let r = self.load_vreg(*rhs, D15, span);
                let d = self.dst_reg(*dst, D14);
                let is64 = *fk == LirFloatKind::F64;
                let sz = if is64 { 0x100 } else { 0 };
                match op {
                    FloatBinOp::FAdd | FloatBinOp::FSub | FloatBinOp::FMul | FloatBinOp::FDiv => {
                        let base = match op {
                            FloatBinOp::FAdd => 0xEE30_0A00,
                            FloatBinOp::FSub => 0xEE30_0A40,
                            FloatBinOp::FMul => 0xEE20_0A00,
                            _ => 0xEE80_0A00,
                        };
                        self.emit_w(base | sz | (l << 16) | (d << 12) | r, span);
                    }
                    FloatBinOp::FMin | FloatBinOp::FMax => {
                        // Baseline ARMv7 VFPv3 `minNum`/`maxNum` (avoids ARMv8-A `VMINNM`/`VMAXNM`).
                        // Stage operands in `D14`/`D15` so `d` aliasing `l` or `r` cannot clobber inputs.
                        let is_max = *op == FloatBinOp::FMax;
                        self.emit_mov_fpr(D14, l, is64, span);
                        self.emit_mov_fpr(D15, r, is64, span);
                        // 1. Compare a (D14) vs b (D15) and copy VFP NZCV flags to APSR.
                        self.emit_w(0xEEB4_0A40 | sz | (D14 << 12) | D15, span); // vcmp a, b
                        self.emit_w(0xEEF1_FA10, span); // vmrs APSR_nzcv, fpscr
                        // 2. Ordered pick: FMin copies b on GT (a > b); FMax copies b on MI (a < b).
                        let ord_cond = if is_max { 0x4_u32 } else { 0xC_u32 };
                        self.emit_w(
                            (ord_cond << 28) | 0x0EB0_0A40 | sz | (D14 << 12) | D15,
                            span,
                        );
                        // 3. Equal (EQ, including -0.0 == +0.0): combine sign-bearing 32-bit lane
                        //    (`s(2*f+1)` for F64, `s(2*f)` for F32) via OR (FMin: -0.0 wins) or
                        //    AND (FMax: +0.0 wins) without modifying APSR flags.
                        let n_bit = if is64 { 0x80 } else { 0 };
                        self.emit_w(0x0E10_0A10 | n_bit | (D14 << 16) | (R9 << 12), span); // vmoveq r9, s_a
                        self.emit_w(0x0E10_0A10 | n_bit | (D15 << 16) | (R10 << 12), span); // vmoveq r10, s_b
                        let bitop = if is_max { 0x0000_0000 } else { 0x0180_0000 }; // andeq / orreq
                        self.emit_w(bitop | (R9 << 16) | (R9 << 12) | R10, span);
                        self.emit_w(0x0E00_0A10 | n_bit | (D14 << 16) | (R9 << 12), span); // vmoveq s_a, r9
                        // 4. Unordered (VS): check if a itself is NaN (`vcmpvs a, a`); if so, pick b.
                        self.emit_w(0x6EB4_0A40 | sz | (D14 << 12) | D14, span); // vcmpvs a, a
                        self.emit_w(0x6EF1_FA10, span); // vmrsvs APSR_nzcv, fpscr
                        self.emit_w(0x6EB0_0A40 | sz | (D14 << 12) | D15, span); // vmovvs a, b
                        self.emit_mov_fpr(d, D14, is64, span);
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatUnary {
                op,
                kind: fk,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, D14, span);
                let d = self.dst_reg(*dst, D14);
                let sz = if *fk == LirFloatKind::F64 { 0x100 } else { 0 };
                let base = match op {
                    FloatUnOp::FNeg => 0xEEB1_0A40,
                    FloatUnOp::FAbs => 0xEEB0_0AC0,
                    FloatUnOp::FSqrt => 0xEEB1_0AC0,
                };
                self.emit_w(base | sz | (d << 12) | s, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntCmp {
                pred,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, R9, span);
                let r = self.load_vreg(*rhs, R10, span);
                let d = self.dst_reg(*dst, R9);
                let signed = matches!(
                    pred,
                    IntPred::SLt | IntPred::SLe | IntPred::SGt | IntPred::SGe
                );
                let (cmp_l, cmp_r) = if matches!(width, IntWidth::I8 | IntWidth::I16) {
                    self.emit_extend_width(R9, l, *width, signed, span);
                    self.emit_extend_width(R10, r, *width, signed, span);
                    (R9, R10)
                } else {
                    (l, r)
                };
                self.emit_w(0xE150_0000 | (cmp_l << 16) | cmp_r, span); // cmp cmp_l, cmp_r
                self.emit_w(0xE3A0_0000 | (d << 12), span); // mov d, #0
                let cond = match pred {
                    IntPred::Eq => 0x0,
                    IntPred::Ne => 0x1,
                    IntPred::SLt => 0xB,
                    IntPred::SLe => 0xD,
                    IntPred::SGt => 0xC,
                    IntPred::SGe => 0xA,
                    IntPred::ULt => 0x3,
                    IntPred::ULe => 0x9,
                    IntPred::UGt => 0x8,
                    IntPred::UGe => 0x2,
                };
                self.emit_w((cond << 28) | 0x03A0_0001 | (d << 12), span); // mov<cc> d, #1
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatCmp {
                pred,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, D14, span);
                let r = self.load_vreg(*rhs, D15, span);
                let d = self.dst_reg(*dst, R9);
                let sz = if *fk == LirFloatKind::F64 { 0x100 } else { 0 };
                self.emit_w(0xEEB4_0A40 | sz | (l << 12) | r, span); // vcmp
                self.emit_w(0xEEF1_FA10, span); // vmrs APSR_nzcv, fpscr
                self.emit_w(0xE3A0_0000 | (d << 12), span); // mov d, #0
                // Exact IEEE-754 VFP NZCV flags: Eq=(0,1,1,0), Lt=(1,0,0,0), Gt=(0,0,1,0), NaN=(0,0,1,1).
                match pred {
                    FloatPred::UEq => {
                        self.emit_w(0x03A0_0001 | (d << 12), span); // moveq d, #1
                        self.emit_w(0x63A0_0001 | (d << 12), span); // movvs d, #1
                    }
                    FloatPred::ONe => {
                        self.emit_w(0x43A0_0001 | (d << 12), span); // movmi d, #1
                        self.emit_w(0xC3A0_0001 | (d << 12), span); // movgt d, #1
                    }
                    _ => {
                        let cond = match pred {
                            FloatPred::OEq => 0x0, // EQ
                            FloatPred::UNe => 0x1, // NE
                            FloatPred::OLt => 0x4, // MI
                            FloatPred::OLe => 0x9, // LS
                            FloatPred::OGt => 0xC, // GT
                            FloatPred::OGe => 0xA, // GE
                            FloatPred::ULt => 0xB, // LT
                            FloatPred::ULe => 0xD, // LE
                            FloatPred::UGt => 0x8, // HI
                            FloatPred::UGe => 0x2, // CS/HS
                            FloatPred::Ord => 0x7, // VC
                            _ => 0x6,              // VS (Uno)
                        };
                        self.emit_w((cond << 28) | 0x03A0_0001 | (d << 12), span);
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
                let c = self.load_vreg(*cond, R9, span);
                self.emit_w(0xE310_00FF | (c << 16), span); // tst c, #0xff
                if self.func.vreg(*dst).class == RegClass::Gpr {
                    let t = self.load_vreg(*then_val, R9, span);
                    let e = self.load_vreg(*else_val, R10, span);
                    let d = self.dst_reg(*dst, R9);
                    if d == t {
                        self.emit_w(0x01A0_0000 | (d << 12) | e, span); // moveq d, e
                    } else {
                        self.emit_mov_gpr(d, e, span);
                        self.emit_w(0x11A0_0000 | (d << 12) | t, span); // movne d, t
                    }
                    self.commit_dst(*dst, d, span);
                } else {
                    let t = self.load_vreg(*then_val, D14, span);
                    let e = self.load_vreg(*else_val, D15, span);
                    let d = self.dst_reg(*dst, D14);
                    let sz = if self.func.vreg(*dst).ty == LirType::F64 {
                        0x100
                    } else {
                        0
                    };
                    if d == t {
                        self.emit_w(0x0EB0_0A40 | sz | (d << 12) | e, span); // vmoveq d, e
                    } else {
                        self.emit_mov_fpr(d, e, sz != 0, span);
                        self.emit_w(0x1EB0_0A40 | sz | (d << 12) | t, span); // vmovne d, t
                    }
                    self.commit_dst(*dst, d, span);
                }
            }
            LirInstKind::IntExtend {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, R9, span);
                let d = self.dst_reg(*dst, R9);
                match (signed, from) {
                    (false, IntWidth::I8) => {
                        self.emit_w(0xE6EF_0070 | (d << 12) | s, span);
                    }
                    (true, IntWidth::I8) => {
                        self.emit_w(0xE6AF_0070 | (d << 12) | s, span);
                        if *to == IntWidth::I16 {
                            // Mask 32-bit sign-extended result to 16 bits (`uxth d, d`).
                            self.emit_w(0xE6FF_0070 | (d << 12) | d, span);
                        }
                    }
                    (false, IntWidth::I16) => {
                        self.emit_w(0xE6FF_0070 | (d << 12) | s, span);
                    }
                    _ => {
                        self.emit_w(0xE6BF_0070 | (d << 12) | s, span);
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntTrunc { to, dst, src, .. } => {
                let s = self.load_vreg(*src, R9, span);
                let d = self.dst_reg(*dst, R9);
                match to {
                    IntWidth::I8 => {
                        self.emit_w(0xE200_00FF | (s << 16) | (d << 12), span);
                    }
                    _ => {
                        self.emit_w(0xE6FF_0070 | (d << 12) | s, span);
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatCast { from, dst, src, .. } => {
                let s = self.load_vreg(*src, D14, span);
                let d = self.dst_reg(*dst, D14);
                let opc = if *from == LirFloatKind::F32 {
                    0xEEB7_0AC0 // vcvt.f64.f32
                } else {
                    0xEEB7_0BC0 // vcvt.f32.f64
                };
                self.emit_w(opc | (d << 12) | s, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntToFloat {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, R9, span);
                let adj = match (signed, from) {
                    (false, IntWidth::I8) => {
                        self.emit_w(0xE6EF_0070 | (R9 << 12) | s, span);
                        R9
                    }
                    (true, IntWidth::I8) => {
                        self.emit_w(0xE6AF_0070 | (R9 << 12) | s, span);
                        R9
                    }
                    (false, IntWidth::I16) => {
                        self.emit_w(0xE6FF_0070 | (R9 << 12) | s, span);
                        R9
                    }
                    (true, IntWidth::I16) => {
                        self.emit_w(0xE6BF_0070 | (R9 << 12) | s, span);
                        R9
                    }
                    _ => s,
                };
                let d = self.dst_reg(*dst, D14);
                self.emit_w(0xEE00_0A10 | (d << 16) | (adj << 12), span);
                let sz = if *to == LirFloatKind::F64 { 0x100 } else { 0 };
                let sgn = if *signed { 0x80 } else { 0 };
                self.emit_w(0xEEB8_0A40 | sz | sgn | (d << 12) | d, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatToInt {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, D14, span);
                let d = self.dst_reg(*dst, R9);
                let sz = if *from == LirFloatKind::F64 { 0x100 } else { 0 };
                let opc = if *signed { 0xEEBD_0AC0 } else { 0xEEBC_0AC0 };
                self.emit_w(opc | sz | (D15 << 12) | s, span);
                self.emit_w(0xEE10_0A10 | (D15 << 16) | (d << 12), span);
                if *to == IntWidth::I8 {
                    self.emit_w(0xE200_00FF | (d << 16) | (d << 12), span);
                } else if *to == IntWidth::I16 {
                    self.emit_w(0xE6FF_0070 | (d << 12) | d, span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::BitCast { dst, src } => {
                let sc = self.func.vreg(*src).class;
                let dc = self.func.vreg(*dst).class;
                match (sc, dc) {
                    (RegClass::Gpr, RegClass::Gpr) => {
                        let s = self.load_vreg(*src, R9, span);
                        self.store_vreg_from_phys(*dst, s, span);
                    }
                    (RegClass::Gpr, RegClass::Fpr) => {
                        let s = self.load_vreg(*src, R9, span);
                        let d = self.dst_reg(*dst, D14);
                        self.emit_mov_gpr_to_fpr(d, s, span);
                        self.commit_dst(*dst, d, span);
                    }
                    (RegClass::Fpr, RegClass::Gpr) => {
                        let s = self.load_vreg(*src, D14, span);
                        let d = self.dst_reg(*dst, R9);
                        self.emit_mov_fpr_to_gpr(d, s, span);
                        self.commit_dst(*dst, d, span);
                    }
                    (RegClass::Fpr, RegClass::Fpr) => {
                        let s = self.load_vreg(*src, D14, span);
                        self.store_vreg_from_phys(*dst, s, span);
                    }
                }
            }
            LirInstKind::PtrAdd { dst, base, offset } => {
                let b = self.load_vreg(*base, R9, span);
                let o = self.load_vreg(*offset, R10, span);
                let d = self.dst_reg(*dst, R9);
                self.emit_w(0xE080_0000 | (b << 16) | (d << 12) | o, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::PtrAddImm { dst, base, offset } => {
                let b = self.load_vreg(*base, R9, span);
                let d = self.dst_reg(*dst, R9);
                self.emit_add_imm(d, b, *offset, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Load {
                dst, addr, size, ..
            } => {
                let (base, off) = self.emit_addr(*addr, R10, span);
                match self.func.vreg(*dst).class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, R9);
                        self.emit_load_gpr(d, base, off, *size, span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let d = self.dst_reg(*dst, D14);
                        self.emit_load_fpr(d, base, off, *size, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::Store {
                addr, val, size, ..
            } => {
                // Pre-fold any out-of-range offset into R10 while R9 is free.
                let (mut base, mut off) = self.emit_addr(*addr, R10, span);
                let val_class = self.func.vreg(*val).class;
                let in_range = (-255..=255).contains(&off)
                    && (val_class == RegClass::Gpr || off.trailing_zeros() >= 2);
                if !in_range {
                    self.emit_add_imm(R10, base, i64::from(off), span);
                    base = R10;
                    off = 0;
                }
                match val_class {
                    RegClass::Gpr => {
                        let v = self.load_vreg(*val, R9, span);
                        self.emit_store_gpr(v, base, off, *size, span);
                    }
                    RegClass::Fpr => {
                        let v = self.load_vreg(*val, D14, span);
                        self.emit_store_fpr(v, base, off, *size, span);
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
                // Save r4..r7 (8-byte stack aligned), stage inputs into scratches before mutating.
                self.emit_w(0xE92D_00F0, span); // push {r4, r5, r6, r7}
                let d = self.load_vreg(*dst, R9, span);
                self.emit_mov_gpr(R9, d, span);
                let b = self.load_vreg(*byte, R10, span);
                self.emit_mov_gpr(R10, b, span);
                let n = self.load_vreg(*len, IP, span);
                self.emit_mov_gpr(IP, n, span);
                self.emit_mov_gpr(4, R9, span); // r4 = dst
                self.emit_mov_gpr(5, R10, span); // r5 = byte
                self.emit_mov_gpr(6, IP, span); // r6 = len
                self.emit_w(0xE356_0000, span); // cmp r6, #0
                self.emit_w(0x0A00_0002, span); // beq done (+4 insns)
                self.emit_w(0xE4C4_5001, span); // strb r5, [r4], #1
                self.emit_w(0xE256_6001, span); // subs r6, r6, #1
                self.emit_w(0x1AFF_FFFC, span); // bne loop
                self.emit_w(0xE8BD_00F0, span); // pop {r4, r5, r6, r7}
            }
            LirInstKind::DynAlloca { dst, bytes, align } => {
                let n = self.load_vreg(*bytes, R9, span);
                let align_mask = !((*align).max(8) - 1);
                self.emit_w(0xE04D_D000 | n, span); // sub sp, sp, n
                self.emit_mov_imm32(IP, align_mask, span);
                self.emit_w(0xE00D_D000 | IP, span); // and sp, sp, ip
                let d = self.dst_reg(*dst, R9);
                self.emit_mov_gpr(d, SP, span);
                self.commit_dst(*dst, d, span);
                // Keep 8-byte-aligned outgoing call-argument space below the dynamic allocation.
                let outgoing = align_up_u32(self.func.frame.outgoing_arg_size, 8)
                    .unwrap_or(self.func.frame.outgoing_arg_size);
                if outgoing > 0 {
                    self.emit_add_imm(SP, SP, -i64::from(outgoing), span);
                }
            }
            LirInstKind::StackSave { dst } => {
                let d = self.dst_reg(*dst, R9);
                self.emit_mov_gpr(d, SP, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::StackRestore { ptr } => {
                let p = self.load_vreg(*ptr, R9, span);
                self.emit_mov_gpr(SP, p, span);
            }
            LirInstKind::AtomicLoad { dst, ptr, size, .. } => {
                let p = self.load_vreg(*ptr, R10, span);
                self.emit_load_gpr(R9, p, 0, *size, span);
                self.emit_w(0xF57F_F05F, span); // dmb sy
                self.store_vreg_from_gpr(*dst, R9, span);
            }
            LirInstKind::AtomicStore { ptr, val, size, .. } => {
                let p = self.load_vreg(*ptr, R10, span);
                self.emit_mov_gpr(R10, p, span);
                let v = self.load_vreg_as_gpr(*val, R9, span);
                self.emit_w(0xF57F_F05F, span);
                self.emit_store_gpr(v, R10, 0, *size, span);
                self.emit_w(0xF57F_F05F, span);
            }
            LirInstKind::AtomicRmw {
                op,
                dst,
                ptr,
                val,
                size,
                ..
            } => {
                // Real ARMv7 LL/SC (`ldrex*`/`strex*`) loop staging all operands safely.
                self.emit_w(0xE92D_00F0, span); // push {r4, r5, r6, r7}
                let p = self.load_vreg(*ptr, R10, span);
                self.emit_mov_gpr(R10, p, span);
                let v = self.load_vreg(*val, IP, span);
                self.emit_mov_gpr(IP, v, span);
                let (ldrex_op, strex_op) = match size {
                    MemSize::B1 => (0xE1D0_0F9F_u32, 0xE1C0_0F90_u32), // ldrexb / strexb
                    MemSize::B2 => (0xE1F0_0F9F_u32, 0xE1E0_0F90_u32), // ldrexh / strexh
                    MemSize::B4 | MemSize::B8 => (0xE190_0F9F_u32, 0xE180_0F90_u32), // ldrex / strex
                };
                self.emit_w(0xF57F_F05F, span); // dmb sy
                let loop_off = self.code.byte_offset;
                self.emit_w(ldrex_op | (R10 << 16) | (4 << 12), span); // ldrex* r4, [r10] (old)
                match op {
                    AtomicRmwOp::Xchg => self.emit_mov_gpr(5, IP, span),
                    AtomicRmwOp::Add => {
                        self.emit_w(0xE080_0000 | (4 << 16) | (5 << 12) | IP, span);
                    }
                    AtomicRmwOp::Sub => {
                        self.emit_w(0xE040_0000 | (4 << 16) | (5 << 12) | IP, span);
                    }
                    AtomicRmwOp::And => {
                        self.emit_w(0xE000_0000 | (4 << 16) | (5 << 12) | IP, span);
                    }
                    AtomicRmwOp::Or => {
                        self.emit_w(0xE180_0000 | (4 << 16) | (5 << 12) | IP, span);
                    }
                    AtomicRmwOp::Xor => {
                        self.emit_w(0xE020_0000 | (4 << 16) | (5 << 12) | IP, span);
                    }
                    AtomicRmwOp::Nand => {
                        self.emit_w(0xE000_0000 | (4 << 16) | (5 << 12) | IP, span);
                        self.emit_w(0xE1E0_0000 | (5 << 12) | 5, span); // mvn r5, r5
                    }
                    AtomicRmwOp::SMax
                    | AtomicRmwOp::SMin
                    | AtomicRmwOp::UMax
                    | AtomicRmwOp::UMin => {
                        let signed = matches!(op, AtomicRmwOp::SMax | AtomicRmwOp::SMin);
                        let (co, cv) = match (signed, size) {
                            (true, MemSize::B1) => {
                                self.emit_w(0xE6AF_6074, span); // sxtb r6, r4
                                self.emit_w(0xE6AF_707C, span); // sxtb r7, ip
                                (6, 7)
                            }
                            (true, MemSize::B2) => {
                                self.emit_w(0xE6BF_6074, span); // sxth r6, r4
                                self.emit_w(0xE6BF_707C, span); // sxth r7, ip
                                (6, 7)
                            }
                            (false, MemSize::B1) => {
                                self.emit_w(0xE6EF_707C, span); // uxtb r7, ip
                                (4, 7)
                            }
                            (false, MemSize::B2) => {
                                self.emit_w(0xE6FF_707C, span); // uxth r7, ip
                                (4, 7)
                            }
                            _ => (4, IP),
                        };
                        self.emit_mov_gpr(5, 4, span); // r5 = old
                        self.emit_w(0xE150_0000 | (co << 16) | cv, span); // cmp old, val
                        let cond = match op {
                            AtomicRmwOp::SMax => 0xB, // movlt (old <s val => val)
                            AtomicRmwOp::SMin => 0xC, // movgt (old >s val => val)
                            AtomicRmwOp::UMax => 0x3, // movlo (old <u val => val)
                            _ => 0x8,                 // movhi (old >u val => val)
                        };
                        self.emit_w((cond << 28) | 0x01A0_5000 | IP, span); // mov<cc> r5, ip
                    }
                }
                self.emit_w(strex_op | (R10 << 16) | (6 << 12) | 5, span); // strex* r6, r5, [r10]
                self.emit_w(0xE356_0000, span); // cmp r6, #0
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "small negative ARM LL/SC retry displacement"
                )]
                let back_words =
                    (loop_off.wrapping_sub(self.code.byte_offset + 8) >> 2) as u32 & 0x00ff_ffff;
                self.emit_w(0x1A00_0000 | back_words, span); // bne loop
                self.emit_w(0xF57F_F05F, span); // dmb sy
                self.emit_mov_gpr(R9, 4, span);
                self.emit_w(0xE8BD_00F0, span); // pop {r4, r5, r6, r7}
                self.store_vreg_from_phys(*dst, R9, span);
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
                // Real ARMv7 LL/SC CAS loop staging all 3 inputs before writing any output.
                self.emit_w(0xE92D_00F0, span); // push {r4, r5, r6, r7}
                let p = self.load_vreg(*ptr, R10, span);
                self.emit_mov_gpr(R10, p, span);
                let exp = self.load_vreg_as_gpr(*expected, IP, span);
                self.emit_mov_gpr(IP, exp, span);
                let des = self.load_vreg_as_gpr(*desired, R9, span);
                self.emit_mov_gpr(R9, des, span);
                match size {
                    MemSize::B1 => {
                        self.emit_w(0xE20C_C0FF, span); // and ip, ip, #0xff
                    }
                    MemSize::B2 => {
                        self.emit_w(0xE6FF_C07C, span); // uxth ip, ip
                    }
                    MemSize::B4 | MemSize::B8 => {}
                }
                let (ldrex_op, strex_op) = match size {
                    MemSize::B1 => (0xE1D0_0F9F_u32, 0xE1C0_0F90_u32),
                    MemSize::B2 => (0xE1F0_0F9F_u32, 0xE1E0_0F90_u32),
                    MemSize::B4 | MemSize::B8 => (0xE190_0F9F_u32, 0xE180_0F90_u32),
                };
                self.emit_w(0xF57F_F05F, span); // dmb sy
                let loop_off = self.code.byte_offset;
                self.emit_w(ldrex_op | (R10 << 16) | (4 << 12), span); // ldrex* r4, [r10] (old)
                self.emit_w(0xE154_000C, span); // cmp r4, ip
                self.emit_w(0x1A00_0004, span); // bne fail (+6 words: skips strex,cmp,bne,mov,b)
                self.emit_w(strex_op | (R10 << 16) | (6 << 12) | R9, span); // strex* r6, r9, [r10]
                self.emit_w(0xE356_0000, span); // cmp r6, #0
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "small negative ARM CAS retry displacement"
                )]
                let back_words =
                    (loop_off.wrapping_sub(self.code.byte_offset + 8) >> 2) as u32 & 0x00ff_ffff;
                self.emit_w(0x1A00_0000 | back_words, span); // bne loop
                self.emit_w(0xE3A0_5001, span); // mov r5, #1 (ok)
                self.emit_w(0xEA00_0001, span); // b done (skips clrex, mov r5, #0)
                self.emit_w(0xF57F_F01F, span); // clrex
                self.emit_w(0xE3A0_5000, span); // mov r5, #0 (fail)
                self.emit_w(0xF57F_F05F, span); // dmb sy
                self.emit_mov_gpr(R9, 4, span); // old -> R9
                self.emit_mov_gpr(R10, 5, span); // ok -> R10
                self.emit_w(0xE8BD_00F0, span); // pop {r4, r5, r6, r7}
                // Preserve ok (R10) on stack across storing old_dst (keeps 8-byte SP alignment).
                self.emit_w(0xE92D_0600, span); // push {r9, r10}
                self.store_vreg_from_gpr(*old_dst, R9, span);
                self.emit_w(0xE8BD_0600, span); // pop {r9, r10}
                self.store_vreg_from_phys(*ok_dst, R10, span);
            }
            LirInstKind::Fence { .. } => {
                self.emit_w(0xF57F_F05F, span); // dmb sy
            }
            LirInstKind::Call {
                callee, args, rets, ..
            } => {
                self.emit_call_stack_args(args, span);
                match callee {
                    LirCallee::Direct(fid) => {
                        self.emit_call_reg_args(args, span);
                        let _ = self.emit_w_fixup(
                            0xEBFF_FFFE,
                            span,
                            EmittedFixup {
                                offset: 0,
                                width: 4,
                                target: LirSymbolRef::Func(*fid),
                                kind: RelocKind::Other(28), // R_ARM_CALL
                                addend: 0,
                                pc_relative: Some(true),
                            },
                        );
                    }
                    LirCallee::Indirect(p) => {
                        // Stage target into IP BEFORE register-arg moves so r0..r3 never clobber it.
                        let r = self.load_vreg(*p, IP, span);
                        self.emit_mov_gpr(IP, r, span);
                        self.emit_call_reg_args(args, span);
                        self.emit_w(0xE12F_FF3C, span); // blx ip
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
                let sz = vdata.ty.mem_size_for(self.target);
                match vdata.class {
                    RegClass::Gpr => {
                        let s = self.load_vreg(*src, R9, span);
                        self.emit_store_gpr(s, FP, off, sz, span);
                    }
                    RegClass::Fpr => {
                        let s = self.load_vreg(*src, D14, span);
                        self.emit_store_fpr(s, FP, off, sz, span);
                    }
                }
            }
            LirInstKind::Reload { dst, slot } => {
                let off = self.slot_fp_off(*slot);
                let vdata = self.func.vreg(*dst);
                let sz = vdata.ty.mem_size_for(self.target);
                match vdata.class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, R9);
                        self.emit_load_gpr(d, FP, off, sz, span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let d = self.dst_reg(*dst, D14);
                        self.emit_load_fpr(d, FP, off, sz, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
        }
        Ok(())
    }

    fn emit_memcopy_loop(
        &mut self,
        dst: VReg,
        src: VReg,
        len: VReg,
        allow_overlap: bool,
        span: Span,
    ) {
        self.emit_w(0xE92D_00F0, span); // push {r4, r5, r6, r7}
        let d = self.load_vreg(dst, R9, span);
        self.emit_mov_gpr(R9, d, span);
        let s = self.load_vreg(src, R10, span);
        self.emit_mov_gpr(R10, s, span);
        let n = self.load_vreg(len, IP, span);
        self.emit_mov_gpr(IP, n, span);
        self.emit_mov_gpr(4, R9, span); // r4 = dst
        self.emit_mov_gpr(5, R10, span); // r5 = src
        self.emit_mov_gpr(6, IP, span); // r6 = len
        self.emit_w(0xE356_0000, span); // cmp r6, #0
        if allow_overlap {
            self.emit_w(0x0A00_000C, span); // beq done (skips 12 insns -> pop)
            self.emit_w(0xE154_0005, span); // cmp r4, r5 (dst vs src)
            self.emit_w(0x9A00_0006, span); // bls fwd (skips 6 insns -> fwd loop)
            // Backward copy (dst > src): advance pointers by len and copy from end.
            self.emit_w(0xE084_4006, span); // add r4, r4, r6
            self.emit_w(0xE085_5006, span); // add r5, r5, r6
            self.emit_w(0xE575_7001, span); // ldrb r7, [r5, #-1]!
            self.emit_w(0xE564_7001, span); // strb r7, [r4, #-1]!
            self.emit_w(0xE256_6001, span); // subs r6, r6, #1
            self.emit_w(0x1AFF_FFFB, span); // bne bwd
            self.emit_w(0xEA00_0003, span); // b done (skips 4 insns -> pop)
        } else {
            self.emit_w(0x0A00_0003, span); // beq done (skips 4 insns -> pop)
        }
        // Forward copy loop:
        self.emit_w(0xE4D5_7001, span); // ldrb r7, [r5], #1
        self.emit_w(0xE4C4_7001, span); // strb r7, [r4], #1
        self.emit_w(0xE256_6001, span); // subs r6, r6, #1
        self.emit_w(0x1AFF_FFFB, span); // bne fwd
        self.emit_w(0xE8BD_00F0, span); // pop {r4, r5, r6, r7}
    }

    fn emit_call_stack_args(&mut self, args: &[CallArg], span: Span) {
        for arg in args {
            if let AbiLocation::Stack(off) = arg.loc {
                let vdata = self.func.vreg(arg.vreg);
                let sz = vdata.ty.mem_size_for(self.target);
                match vdata.class {
                    RegClass::Gpr => {
                        let s = self.load_vreg(arg.vreg, R9, span);
                        self.emit_store_gpr(s, SP, off, sz, span);
                    }
                    RegClass::Fpr => {
                        let s = self.load_vreg(arg.vreg, D14, span);
                        self.emit_store_fpr(s, SP, off, sz, span);
                    }
                }
            }
        }
    }

    fn emit_extend_width(&mut self, rd: u32, rm: u32, width: IntWidth, signed: bool, span: Span) {
        let opc = match (signed, width) {
            (true, IntWidth::I8) => 0xE6AF_0070,  // sxtb
            (true, _) => 0xE6BF_0070,             // sxth
            (false, IntWidth::I8) => 0xE6EF_0070, // uxtb
            (false, _) => 0xE6FF_0070,            // uxth
        };
        self.emit_w(opc | (rd << 12) | rm, span);
    }

    fn materialize_abi_reg_inputs(&mut self, items: &[(VReg, AbiLocation)], span: Span) {
        for class in [RegClass::Gpr, RegClass::Fpr] {
            let scratch = if class == RegClass::Gpr { R9 } else { D14 };
            let mut reg_moves: Vec<(u32, u32)> = Vec::new();
            for &(vreg, loc) in items {
                if let AbiLocation::Reg(src_phys) = loc
                    && src_phys.class == class
                {
                    let src = u32::from(src_phys.index);
                    let vdata = self.func.vreg(vreg);
                    let sz = vdata.ty.mem_size_for(self.target);
                    for &alloc in vdata.assigned.as_slice() {
                        match alloc {
                            Allocation::Reg(dst_phys) => {
                                reg_moves.push((u32::from(dst_phys.index), src));
                            }
                            Allocation::Stack(slot) => {
                                let off = self.slot_fp_off(slot);
                                if class == RegClass::Gpr {
                                    self.emit_store_gpr(src, FP, off, sz, span);
                                } else {
                                    self.emit_store_fpr(src, FP, off, sz, span);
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
        // Resolve register moves in parallel-move DAG order using R9/D14 to break cycles,
        // leaving IP untouched for indirect call / tail-call targets.
        for class in [RegClass::Gpr, RegClass::Fpr] {
            let scratch = if class == RegClass::Gpr { R9 } else { D14 };
            let mut reg_moves: Vec<(u32, u32)> = Vec::new();
            let mut stack_loads: Vec<(u32, FrameSlotId, MemSize)> = Vec::new();
            for &(vreg, loc) in items {
                if let AbiLocation::Reg(dst_phys) = loc
                    && dst_phys.class == class
                {
                    let dst = u32::from(dst_phys.index);
                    let vdata = self.func.vreg(vreg);
                    for &alloc in vdata.assigned.as_slice() {
                        match alloc {
                            Allocation::Reg(src_phys) => {
                                reg_moves.push((dst, u32::from(src_phys.index)));
                            }
                            Allocation::Stack(slot) => {
                                stack_loads.push((dst, slot, vdata.ty.mem_size_for(self.target)));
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
                    self.emit_load_gpr(dst, FP, off, sz, span);
                } else {
                    self.emit_load_fpr(dst, FP, off, sz, span);
                }
            }
        }
    }

    fn emit_call_reg_args(&mut self, args: &[CallArg], span: Span) {
        let items: Vec<(VReg, AbiLocation)> = args.iter().map(|a| (a.vreg, a.loc)).collect();
        self.materialize_abi_reg_outputs(&items, span);
    }

    fn emit_branch(&mut self, cond: u32, target_bb: LirBlockId, span: Span) {
        let from_off = self.code.byte_offset;
        let idx = self.emit_w((cond << 28) | 0x0A00_0000, span);
        self.patches.push(ArmPatch {
            inst_idx: idx,
            from_off,
            target_bb,
            cond,
        });
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR block terminators including narrow switches and tail calls"
    )]
    fn emit_term(&mut self, term: &LirTerm, span: Span) {
        match term {
            LirTerm::Jump(bb) => self.emit_branch(0xE, *bb, span),
            LirTerm::CondBranch {
                cond,
                then_bb,
                else_bb,
            } => {
                let c = self.load_vreg(*cond, R9, span);
                self.emit_w(0xE310_00FF | (c << 16), span); // tst c, #0xff
                self.emit_branch(0x1, *then_bb, span); // bne
                self.emit_branch(0xE, *else_bb, span);
            }
            LirTerm::SwitchTable {
                scrutinee,
                default_bb,
                cases,
            } => {
                let mut s = self.load_vreg(*scrutinee, R9, span);
                let width = self
                    .func
                    .vreg(*scrutinee)
                    .ty
                    .as_int_width()
                    .unwrap_or(IntWidth::I32);
                if matches!(width, IntWidth::I8 | IntWidth::I16) {
                    self.emit_extend_width(R9, s, width, false, span);
                    s = R9;
                }
                for &(key, bb) in cases {
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "32-bit switch key"
                    )]
                    let k = width.trunc(key as u64) as u32;
                    self.emit_mov_imm32(R10, k, span);
                    self.emit_w(0xE150_0000 | (s << 16) | R10, span);
                    self.emit_branch(0x0, bb, span); // beq
                }
                self.emit_branch(0xE, *default_bb, span);
            }
            LirTerm::Return(rets) => {
                let items: Vec<(VReg, AbiLocation)> =
                    rets.iter().map(|r| (r.vreg, r.loc)).collect();
                self.materialize_abi_reg_outputs(&items, span);
                self.emit_epilogue(span);
                self.emit_w(0xE12F_FF1E, span); // bx lr
            }
            LirTerm::TailCall { callee, args } => {
                let has_stack_args = args.iter().any(|a| a.loc.stack_opt().is_some());
                if has_stack_args {
                    self.emit_call_stack_args(args, span);
                    match callee {
                        LirCallee::Direct(fid) => {
                            self.emit_call_reg_args(args, span);
                            let _ = self.emit_w_fixup(
                                0xEBFF_FFFE,
                                span,
                                EmittedFixup {
                                    offset: 0,
                                    width: 4,
                                    target: LirSymbolRef::Func(*fid),
                                    kind: RelocKind::Other(28), // R_ARM_CALL
                                    addend: 0,
                                    pc_relative: Some(true),
                                },
                            );
                        }
                        LirCallee::Indirect(p) => {
                            let r = self.load_vreg(*p, IP, span);
                            self.emit_mov_gpr(IP, r, span);
                            self.emit_call_reg_args(args, span);
                            self.emit_w(0xE12F_FF3C, span); // blx ip
                        }
                    }
                    self.emit_epilogue(span);
                    self.emit_w(0xE12F_FF1E, span); // bx lr
                } else {
                    match callee {
                        LirCallee::Direct(fid) => {
                            self.emit_call_reg_args(args, span);
                            self.emit_epilogue(span);
                            let _ = self.emit_w_fixup(
                                0xEAFF_FFFE,
                                span,
                                EmittedFixup {
                                    offset: 0,
                                    width: 4,
                                    target: LirSymbolRef::Func(*fid),
                                    kind: RelocKind::Other(29), // R_ARM_JUMP24
                                    addend: 0,
                                    pc_relative: Some(true),
                                },
                            );
                        }
                        LirCallee::Indirect(p) => {
                            // IP is guaranteed untouched by both emit_call_reg_args and emit_epilogue.
                            let r = self.load_vreg(*p, IP, span);
                            self.emit_mov_gpr(IP, r, span);
                            self.emit_call_reg_args(args, span);
                            self.emit_epilogue(span);
                            self.emit_w(0xE12F_FF1C, span); // bx ip
                        }
                    }
                }
            }
            LirTerm::Trap(_) | LirTerm::Unreachable => {
                self.emit_w(0xE7F0_00F0, span); // udf #0
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_diagnostics::FileId;
    use stratum_mir::Linkage;

    #[test]
    fn apply_patches_rejects_out_of_range_and_misaligned_branches() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::ArmLinux);
        let nm = m.intern("oob").unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp))
            .unwrap();
        let bb = m.func_mut(fid).add_block(None, sp).unwrap();
        m.func_mut(fid).entry = Some(bb);

        for bad_target in [0x0200_0008_u64, 10_u64] {
            let mut isel = Arm32Isel::new(&m, m.func(fid));
            let idx = isel.emit_w(0xEA00_0000, sp);
            isel.block_offs.insert(bb, bad_target);
            isel.patches.push(ArmPatch {
                inst_idx: idx,
                from_off: 0,
                target_bb: bb,
                cond: 0xE,
            });
            assert!(matches!(isel.apply_patches(), Err(Error::Codegen(_))));
        }
    }
}

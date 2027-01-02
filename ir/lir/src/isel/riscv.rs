//! RISC-V (RV64IMAFD / LP64D and RV32IMAFD / ILP32D) instruction selection and machine-code
//! emission from framed [`LirFunction`].

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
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

const ZERO: u32 = 0;
const RA: u32 = 1;
const SP: u32 = 2;
const FP: u32 = 8; // s0/fp
const T5: u32 = 30;
const T6: u32 = 31;
const FT10: u32 = 30;
const FT11: u32 = 31;

/// ELF `R_RISCV_JAL` (17).
const R_RISCV_JAL: RelocKind = RelocKind::Other(17);
/// ELF `R_RISCV_PCREL_HI20` (23).
const R_RISCV_PCREL_HI20: RelocKind = RelocKind::Other(23);
/// ELF `R_RISCV_PCREL_LO12_I` (24).
const R_RISCV_PCREL_LO12_I: RelocKind = RelocKind::Other(24);

#[derive(Debug, Clone, Copy)]
struct RvPatch {
    inst_idx: usize,
    from_off: u64,
    target_bb: LirBlockId,
}

/// Lowers one framed RISC-V 64 [`LirFunction`] into exact RV64IMAFD machine instructions.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    let mut isel = Rv64Isel::new(module, func);
    isel.emit_all()?;
    Ok(isel.finish())
}

struct Rv64Isel<'a> {
    module: &'a LirModule,
    target: LirTarget,
    is_rv32: bool,
    func: &'a LirFunction,
    code: CodeEmitter,
    alloc_size: u32,
    block_offs: HashMap<LirBlockId, u64>,
    patches: Vec<RvPatch>,
}

impl<'a> Rv64Isel<'a> {
    fn new(module: &'a LirModule, func: &'a LirFunction) -> Self {
        let saved_bytes = u32::try_from(func.frame.saved_regs.len()).unwrap_or(0) * 8;
        // Reserve 16 bytes at top of frame for saved ra (-8) and s0 (-16).
        let raw = 16_u32
            .saturating_add(func.frame.total_size)
            .saturating_add(saved_bytes)
            .saturating_add(func.frame.outgoing_arg_size);
        let alloc_size = align_up_u32(raw, 16).unwrap_or(raw);
        let target = module.target();
        Self {
            module,
            target,
            is_rv32: target == LirTarget::Riscv32Linux,
            func,
            code: CodeEmitter::new(),
            alloc_size,
            block_offs: HashMap::default(),
            patches: Vec::new(),
        }
    }

    const fn word_mem_size(&self) -> MemSize {
        if self.is_rv32 {
            MemSize::B4
        } else {
            MemSize::B8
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
        self.func.frame.slot(slot).fp_offset.unwrap_or(0) - 16
    }

    fn saved_reg_fp_off(&self, idx: usize) -> i32 {
        let base = i32::try_from(self.func.frame.total_size).unwrap_or(0) + 16;
        -(base + (i32::try_from(idx).unwrap_or(0) + 1) * 8)
    }

    fn emit_all(&mut self) -> Result<()> {
        if self.is_rv32 {
            validate_native_widths(self.func, 32, 64)?;
        }
        let span = self.func.span;
        // Prologue: sp -= alloc_size; sd ra, (alloc_size - 8)(sp); sd s0, (alloc_size - 16)(sp); s0 = sp + alloc_size
        let frame_i64 = i64::from(self.alloc_size);
        self.emit_add_imm(SP, SP, -frame_i64, span);
        let frame_i32 = i32::try_from(self.alloc_size).unwrap_or(16);
        let w_sz = self.word_mem_size();
        self.emit_store_gpr(RA, SP, frame_i32 - 8, w_sz, span);
        self.emit_store_gpr(FP, SP, frame_i32 - 16, w_sz, span);
        self.emit_add_imm(FP, SP, frame_i64, span);

        let saved: Vec<PhysReg> = self.func.frame.saved_regs.clone();
        for (idx, reg) in saved.into_iter().enumerate() {
            let off = self.saved_reg_fp_off(idx);
            match reg.class {
                RegClass::Gpr => {
                    self.emit_store_gpr(u32::from(reg.index), FP, off, w_sz, span);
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
                match ty.reg_class() {
                    RegClass::Gpr => {
                        self.emit_load_gpr(T5, FP, caller_off, ty.mem_size_for(self.target), span);
                        self.store_vreg_from_phys(p.vreg, T5, span);
                    }
                    RegClass::Fpr => {
                        self.emit_load_fpr(
                            FT10,
                            FP,
                            caller_off,
                            ty.mem_size_for(self.target),
                            span,
                        );
                        self.store_vreg_from_phys(p.vreg, FT10, span);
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
            reason = "verified block target ids are all emitted into block_offs and patch indices were pushed above"
        )]
        for patch in self.patches.clone() {
            let target_off = self.block_offs[&patch.target_bb];
            // RISC-V J-type `jal` encodes a 21-bit signed even byte offset (-1_048_576..=1_048_574).
            let hw = checked_branch_disp("RISC-V", patch.from_off, target_off, 0, 1, 20)?;
            let word = rv_j(0x6F, ZERO, (hw << 1).cast_unsigned());
            self.code.insts[patch.inst_idx].bytes = word.to_le_bytes().to_vec();
        }
        Ok(())
    }

    fn finish(self) -> EmittedFunc {
        self.code.finish()
    }

    fn emit_epilogue(&mut self, span: Span) {
        let w_sz = self.word_mem_size();
        let saved: Vec<PhysReg> = self.func.frame.saved_regs.clone();
        for (idx, reg) in saved.into_iter().enumerate() {
            let off = self.saved_reg_fp_off(idx);
            match reg.class {
                RegClass::Gpr => {
                    self.emit_load_gpr(u32::from(reg.index), FP, off, w_sz, span);
                }
                RegClass::Fpr => {
                    self.emit_load_fpr(u32::from(reg.index), FP, off, MemSize::B8, span);
                }
            }
        }
        // mv t5, s0; ld/lw ra, -8(t5); ld/lw s0, -16(t5); mv sp, t5
        self.emit_mov_gpr(T5, FP, span);
        self.emit_load_gpr(RA, T5, -8, w_sz, span);
        self.emit_load_gpr(FP, T5, -16, w_sz, span);
        self.emit_mov_gpr(SP, T5, span);
    }

    fn emit_mov_gpr(&mut self, rd: u32, rs: u32, span: Span) {
        if rd != rs {
            self.emit_w(rv_i(0x13, rd, 0, rs, 0), span); // addi rd, rs, 0
        }
    }

    fn emit_mov_fpr(&mut self, rd: u32, rs: u32, is64: bool, span: Span) {
        if rd != rs {
            // fsgnj.s/d rd, rs, rs
            let funct7 = if is64 { 0x11 } else { 0x10 };
            self.emit_w(rv_r(0x53, rd, 0, rs, rs, funct7), span);
        }
    }

    fn emit_mov_gpr_to_fpr(&mut self, fpr: u32, gpr: u32, is64: bool, span: Span) {
        let funct7 = if is64 { 0x79 } else { 0x78 }; // fmv.d.x / fmv.w.x
        self.emit_w(rv_r(0x53, fpr, 0, gpr, 0, funct7), span);
    }

    fn emit_mov_fpr_to_gpr(&mut self, gpr: u32, fpr: u32, is64: bool, span: Span) {
        let funct7 = if is64 { 0x71 } else { 0x70 }; // fmv.x.d / fmv.x.w
        self.emit_w(rv_r(0x53, gpr, 0, fpr, 0, funct7), span);
    }

    fn load_vreg_as_gpr(&mut self, v: VReg, gpr_scratch: u32, span: Span) -> u32 {
        let vdata = self.func.vreg(v);
        match vdata.class {
            RegClass::Gpr => self.load_vreg(v, gpr_scratch, span),
            RegClass::Fpr => {
                let f = self.load_vreg(v, FT10, span);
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
                let d = self.dst_reg(v, FT10);
                self.emit_mov_gpr_to_fpr(d, gpr_src, vdata.ty == LirType::F64, span);
                self.commit_dst(v, d, span);
            }
        }
    }

    fn emit_mov_imm64(&mut self, rd: u32, val: u64, span: Span) {
        #[expect(
            clippy::cast_possible_wrap,
            clippy::cast_possible_truncation,
            reason = "checks signed 12-bit / 32-bit range and truncates on RV32"
        )]
        let sval = if self.is_rv32 {
            i64::from(val as i32)
        } else {
            val as i64
        };
        if (-2048..=2047).contains(&sval) {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "12-bit signed imm"
            )]
            self.emit_w(rv_i(0x13, rd, 0, ZERO, sval as u32), span);
        } else if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&sval) {
            #[expect(clippy::cast_possible_truncation, reason = "checked within i32")]
            let v32 = sval as i32;
            let lo = v32 & 0xfff;
            let lo_signed = if lo >= 0x800 { lo - 0x1000 } else { lo };
            let hi = v32.wrapping_sub(lo_signed);
            #[expect(clippy::cast_sign_loss, reason = "lui upper 20 bits")]
            self.emit_w(rv_u(0x37, rd, hi as u32), span);
            if lo_signed != 0 {
                let op = if self.is_rv32 { 0x13 } else { 0x1B }; // addi / addiw
                #[expect(clippy::cast_sign_loss, reason = "addi low 12 bits")]
                self.emit_w(rv_i(op, rd, 0, rd, lo_signed as u32), span);
            }
        } else {
            let chunks: [u32; 6] = [
                ((val >> 53) & 0x7ff) as u32,
                ((val >> 42) & 0x7ff) as u32,
                ((val >> 31) & 0x7ff) as u32,
                ((val >> 20) & 0x7ff) as u32,
                ((val >> 9) & 0x7ff) as u32,
                (val & 0x1ff) as u32,
            ];
            let shifts: [u32; 5] = [11, 11, 11, 11, 9];
            self.emit_w(rv_i(0x13, rd, 0, ZERO, chunks[0]), span);
            #[expect(
                clippy::indexing_slicing,
                reason = "`shifts` has 5 elements and `chunks` has 6"
            )]
            for (idx, &sh) in shifts.iter().enumerate() {
                self.emit_w(rv_i(0x13, rd, 1, rd, sh), span);
                let c = chunks[idx + 1];
                if c != 0 {
                    self.emit_w(rv_i(0x13, rd, 6, rd, c), span); // ori
                }
            }
        }
    }

    fn emit_add_imm(&mut self, rd: u32, rs: u32, imm: i64, span: Span) {
        if imm == 0 {
            self.emit_mov_gpr(rd, rs, span);
        } else if (-2048..=2047).contains(&imm) {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked 12-bit signed"
            )]
            self.emit_w(rv_i(0x13, rd, 0, rs, imm as u32), span);
        } else if rd != rs {
            // Materialize `imm` directly into `rd` so the other scratch register is untouched.
            #[expect(clippy::cast_sign_loss, reason = "two's-complement bit pattern")]
            self.emit_mov_imm64(rd, imm as u64, span);
            self.emit_w(rv_r(0x33, rd, 0, rs, rd, 0), span);
        } else {
            let tmp = if rd == T6 { T5 } else { T6 };
            #[expect(clippy::cast_sign_loss, reason = "two's-complement bit pattern")]
            self.emit_mov_imm64(tmp, imm as u64, span);
            self.emit_w(rv_r(0x33, rd, 0, rs, tmp, 0), span);
        }
    }

    fn emit_load_gpr(&mut self, rd: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let funct3 = match size {
            MemSize::B1 => 4, // lbu
            MemSize::B2 => 5, // lhu
            MemSize::B4 => {
                if self.is_rv32 {
                    2 // lw
                } else {
                    6 // lwu
                }
            }
            MemSize::B8 => {
                if self.is_rv32 {
                    2 // lw
                } else {
                    3 // ld
                }
            }
        };
        if (-2048..=2047).contains(&off) {
            #[expect(clippy::cast_sign_loss, reason = "12-bit signed offset")]
            self.emit_w(rv_i(0x03, rd, funct3, base, off as u32), span);
        } else {
            let addr_r = if rd == base { T6 } else { rd };
            self.emit_add_imm(addr_r, base, i64::from(off), span);
            self.emit_w(rv_i(0x03, rd, funct3, addr_r, 0), span);
        }
    }

    fn emit_store_gpr(&mut self, rs2: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let funct3 = match size {
            MemSize::B1 => 0, // sb
            MemSize::B2 => 1, // sh
            MemSize::B4 => 2, // sw
            MemSize::B8 => {
                if self.is_rv32 {
                    2 // sw
                } else {
                    3 // sd
                }
            }
        };
        if (-2048..=2047).contains(&off) {
            #[expect(clippy::cast_sign_loss, reason = "12-bit signed offset")]
            self.emit_w(rv_s(0x23, funct3, base, rs2, off as u32), span);
        } else {
            self.emit_add_imm(T6, base, i64::from(off), span);
            self.emit_w(rv_s(0x23, funct3, T6, rs2, 0), span);
        }
    }

    fn emit_load_fpr(&mut self, rd: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let funct3 = if size == MemSize::B4 { 2 } else { 3 }; // flw / fld
        if (-2048..=2047).contains(&off) {
            #[expect(clippy::cast_sign_loss, reason = "12-bit signed offset")]
            self.emit_w(rv_i(0x07, rd, funct3, base, off as u32), span);
        } else {
            // Prefer T5 so T6 remains untouched across epilogues and Store address setup.
            let addr_r = if base == T5 { T6 } else { T5 };
            self.emit_add_imm(addr_r, base, i64::from(off), span);
            self.emit_w(rv_i(0x07, rd, funct3, addr_r, 0), span);
        }
    }

    fn emit_store_fpr(&mut self, rs2: u32, base: u32, off: i32, size: MemSize, span: Span) {
        let funct3 = if size == MemSize::B4 { 2 } else { 3 }; // fsw / fsd
        if (-2048..=2047).contains(&off) {
            #[expect(clippy::cast_sign_loss, reason = "12-bit signed offset")]
            self.emit_w(rv_s(0x27, funct3, base, rs2, off as u32), span);
        } else {
            self.emit_add_imm(T5, base, i64::from(off), span);
            self.emit_w(rv_s(0x27, funct3, T5, rs2, 0), span);
        }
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
                            self.emit_load_gpr(scratch, FP, off, vdata.ty.mem_size(), span);
                        }
                        RegClass::Fpr => {
                            self.emit_load_fpr(scratch, FP, off, vdata.ty.mem_size(), span);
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
                            self.emit_store_gpr(src, FP, off, vdata.ty.mem_size(), span);
                        }
                        RegClass::Fpr => {
                            self.emit_store_fpr(src, FP, off, vdata.ty.mem_size(), span);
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
                RegClass::Gpr => self.emit_store_gpr(reg_used, FP, off, vdata.ty.mem_size(), span),
                RegClass::Fpr => self.emit_store_fpr(reg_used, FP, off, vdata.ty.mem_size(), span),
            }
        }
    }

    fn emit_sym_addr(&mut self, rd: u32, target: LirSymbolRef, addend: i64, span: Span) {
        let lbl = self.code.alloc_local_label();
        self.code.push_with_label_and_fixup(
            rv_u(0x17, rd, 0).to_le_bytes().to_vec(), // auipc rd, 0
            span,
            lbl,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: R_RISCV_PCREL_HI20,
                addend,
                pc_relative: Some(true),
            },
        );
        self.code.push_with_local_fixup(
            rv_i(0x13, rd, 0, rd, 0).to_le_bytes().to_vec(), // addi rd, rd, 0
            span,
            LocalLabelFixup {
                offset: 0,
                width: 4,
                label_id: lbl,
                kind: R_RISCV_PCREL_LO12_I,
                addend: 0,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_global_addr(&mut self, rd: u32, global: LirGlobalId, addend: i64, span: Span) {
        let is_tls = matches!(
            self.module.global(global).section,
            LirSection::TData | LirSection::TBss
        );
        if is_tls {
            // RISC-V ELF Local-Exec TLS:
            //   lui  rd, %tprel_hi(sym)         (R_RISCV_TPREL_HI20 = 27)
            //   add  rd, rd, tp                 (R_RISCV_TPREL_ADD = 30, tp = x4)
            //   addi rd, rd, %tprel_lo(sym)     (R_RISCV_TPREL_LO12_I = 28)
            self.emit_w_fixup(
                rv_u(0x37, rd, 0),
                span,
                EmittedFixup {
                    offset: 0,
                    width: 4,
                    target: LirSymbolRef::Global(global),
                    kind: RelocKind::Other(27),
                    addend,
                    pc_relative: Some(false),
                },
            );
            self.emit_w_fixup(
                rv_r(0x33, rd, 0, rd, 4, 0),
                span,
                EmittedFixup {
                    offset: 0,
                    width: 4,
                    target: LirSymbolRef::Global(global),
                    kind: RelocKind::Other(30),
                    addend,
                    pc_relative: Some(false),
                },
            );
            self.emit_w_fixup(
                rv_i(0x13, rd, 0, rd, 0),
                span,
                EmittedFixup {
                    offset: 0,
                    width: 4,
                    target: LirSymbolRef::Global(global),
                    kind: RelocKind::Other(28),
                    addend,
                    pc_relative: Some(false),
                },
            );
        } else {
            self.emit_sym_addr(rd, LirSymbolRef::Global(global), addend, span);
        }
    }

    fn resolve_addr(&mut self, addr: AddrMode, scratch: u32, span: Span) -> (u32, i32) {
        match addr {
            AddrMode::BaseOffset { base, offset } => (self.load_vreg(base, scratch, span), offset),
            AddrMode::FrameOffset { slot, offset } => (FP, self.slot_fp_off(slot) + offset),
            AddrMode::GlobalOffset { global, offset } => {
                self.emit_global_addr(scratch, global, i64::from(offset), span);
                (scratch, 0)
            }
        }
    }

    fn emit_zext_width(&mut self, rd: u32, rs: u32, width: IntWidth, span: Span) {
        if self.is_rv32 {
            match width {
                IntWidth::I8 => {
                    self.emit_w(rv_i(0x13, rd, 7, rs, 0xff), span); // andi rd, rs, 0xff
                }
                IntWidth::I16 => {
                    self.emit_w(rv_i(0x13, rd, 1, rs, 16), span); // slli rd, rs, 16
                    self.emit_w(rv_i(0x13, rd, 5, rd, 16), span); // srli rd, rd, 16
                }
                IntWidth::I32 | IntWidth::I64 => self.emit_mov_gpr(rd, rs, span),
            }
        } else {
            match width {
                IntWidth::I8 => {
                    self.emit_w(rv_i(0x13, rd, 7, rs, 0xff), span); // andi rd, rs, 0xff
                }
                IntWidth::I16 => {
                    self.emit_w(rv_i(0x13, rd, 1, rs, 48), span); // slli rd, rs, 48
                    self.emit_w(rv_i(0x13, rd, 5, rd, 48), span); // srli rd, rd, 48
                }
                IntWidth::I32 => {
                    self.emit_w(rv_i(0x13, rd, 1, rs, 32), span);
                    self.emit_w(rv_i(0x13, rd, 5, rd, 32), span);
                }
                IntWidth::I64 => self.emit_mov_gpr(rd, rs, span),
            }
        }
    }

    fn emit_sext_width(&mut self, rd: u32, rs: u32, width: IntWidth, span: Span) {
        match (self.is_rv32, width) {
            (true, IntWidth::I8) => {
                self.emit_w(rv_i(0x13, rd, 1, rs, 24), span);
                self.emit_w(rv_i(0x13, rd, 5, rd, 0x400 | 0x18), span); // srai 24
            }
            (true, IntWidth::I16) => {
                self.emit_w(rv_i(0x13, rd, 1, rs, 16), span);
                self.emit_w(rv_i(0x13, rd, 5, rd, 0x400 | 0x10), span); // srai 16
            }
            (false, IntWidth::I8) => {
                self.emit_w(rv_i(0x13, rd, 1, rs, 56), span);
                self.emit_w(rv_i(0x13, rd, 5, rd, 0x400 | 0x38), span); // srai 56
            }
            (false, IntWidth::I16) => {
                self.emit_w(rv_i(0x13, rd, 1, rs, 48), span);
                self.emit_w(rv_i(0x13, rd, 5, rd, 0x400 | 0x30), span); // srai 48
            }
            (false, IntWidth::I32) => {
                self.emit_w(rv_i(0x1B, rd, 0, rs, 0), span); // addiw rd, rs, 0
            }
            (true, IntWidth::I32 | IntWidth::I64) | (false, IntWidth::I64) => {
                self.emit_mov_gpr(rd, rs, span);
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR instructions to RV32IMAFD/RV64IMAFD machine words"
    )]
    fn emit_inst(&mut self, kind: &LirInstKind, span: Span) -> Result<()> {
        match kind {
            LirInstKind::ConstInt { dst, value } => {
                let w = self
                    .func
                    .vreg(*dst)
                    .ty
                    .as_int_width_for(self.target)
                    .unwrap_or(IntWidth::I64);
                let d = self.dst_reg(*dst, T5);
                self.emit_mov_imm64(d, w.trunc(*value), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::ConstFloat32 { dst, bits } => {
                self.emit_mov_imm64(T5, u64::from(*bits), span);
                let d = self.dst_reg(*dst, FT10);
                // fmv.w.x fd, t5
                self.emit_w(rv_r(0x53, d, 0, T5, 0, 0x78), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::ConstFloat64 { dst, bits } => {
                let d = self.dst_reg(*dst, FT10);
                if self.is_rv32 {
                    // RV32D has no fmv.d.x; stage the 64-bit constant through an aligned stack slot.
                    self.emit_add_imm(SP, SP, -16, span);
                    self.emit_mov_imm64(T5, *bits & 0xffff_ffff, span);
                    self.emit_store_gpr(T5, SP, 0, MemSize::B4, span);
                    self.emit_mov_imm64(T5, *bits >> 32, span);
                    self.emit_store_gpr(T5, SP, 4, MemSize::B4, span);
                    self.emit_load_fpr(d, SP, 0, MemSize::B8, span);
                    self.emit_add_imm(SP, SP, 16, span);
                } else {
                    self.emit_mov_imm64(T5, *bits, span);
                    // fmv.d.x fd, t5
                    self.emit_w(rv_r(0x53, d, 0, T5, 0, 0x79), span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FrameAddr { dst, slot } => {
                let d = self.dst_reg(*dst, T5);
                self.emit_add_imm(d, FP, i64::from(self.slot_fp_off(*slot)), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::GlobalAddr { dst, global } => {
                let d = self.dst_reg(*dst, T5);
                self.emit_global_addr(d, *global, 0, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FuncAddr { dst, func } => {
                let d = self.dst_reg(*dst, T5);
                self.emit_sym_addr(d, LirSymbolRef::Func(*func), 0, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Move { dst, src } => {
                let scratch = if self.func.vreg(*src).class == RegClass::Gpr {
                    T5
                } else {
                    FT10
                };
                let s = self.load_vreg(*src, scratch, span);
                self.store_vreg_from_phys(*dst, s, span);
            }
            LirInstKind::ParallelCopy(_) => {
                return Err(Error::Codegen(
                    "unlowered parallel_copy in riscv64 isel".to_string(),
                ));
            }
            LirInstKind::IntBin {
                op,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, T5, span);
                let r = self.load_vreg(*rhs, T6, span);
                let d = self.dst_reg(*dst, T5);
                let is32 = *width == IntWidth::I32;
                let op_word = if is32 && !self.is_rv32 { 0x3B } else { 0x33 };
                match op {
                    IntBinOp::Add => self.emit_w(rv_r(op_word, d, 0, l, r, 0x00), span),
                    IntBinOp::Sub => self.emit_w(rv_r(op_word, d, 0, l, r, 0x20), span),
                    IntBinOp::Mul => self.emit_w(rv_r(op_word, d, 0, l, r, 0x01), span),
                    IntBinOp::And => self.emit_w(rv_r(0x33, d, 7, l, r, 0x00), span),
                    IntBinOp::Or => self.emit_w(rv_r(0x33, d, 6, l, r, 0x00), span),
                    IntBinOp::Xor => self.emit_w(rv_r(0x33, d, 4, l, r, 0x00), span),
                    IntBinOp::Shl => {
                        let rr = self.mask_shift_rhs(r, *width, span);
                        self.emit_w(rv_r(op_word, d, 1, l, rr, 0x00), span)
                    }
                    IntBinOp::LShr => {
                        let ll = if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            self.emit_zext_width(T5, l, *width, span);
                            T5
                        } else {
                            l
                        };
                        let rr = self.mask_shift_rhs(r, *width, span);
                        self.emit_w(rv_r(op_word, d, 5, ll, rr, 0x00), span)
                    }
                    IntBinOp::AShr => {
                        let ll = if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            self.emit_sext_width(T5, l, *width, span);
                            T5
                        } else {
                            l
                        };
                        let rr = self.mask_shift_rhs(r, *width, span);
                        self.emit_w(rv_r(op_word, d, 5, ll, rr, 0x20), span)
                    }
                    IntBinOp::SDiv | IntBinOp::UDiv | IntBinOp::SRem | IntBinOp::URem => {
                        let signed = matches!(op, IntBinOp::SDiv | IntBinOp::SRem);
                        let (ll, rr) = if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            if signed {
                                self.emit_sext_width(T5, l, *width, span);
                                self.emit_sext_width(T6, r, *width, span);
                            } else {
                                self.emit_zext_width(T5, l, *width, span);
                                self.emit_zext_width(T6, r, *width, span);
                            }
                            (T5, T6)
                        } else {
                            (l, r)
                        };
                        let funct3 = match op {
                            IntBinOp::SDiv => 4,
                            IntBinOp::UDiv => 5,
                            IntBinOp::SRem => 6,
                            _ => 7,
                        };
                        self.emit_w(rv_r(op_word, d, funct3, ll, rr, 0x01), span)
                    }
                };
                if matches!(width, IntWidth::I8 | IntWidth::I16) {
                    self.emit_zext_width(d, d, *width, span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntUnary {
                op,
                width,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, T5, span);
                let op_word = if !self.is_rv32 && *width == IntWidth::I32 {
                    0x3B
                } else {
                    0x33
                };
                match op {
                    IntUnOp::Neg => {
                        let d = self.dst_reg(*dst, T5);
                        self.emit_w(rv_r(op_word, d, 0, ZERO, s, 0x20), span);
                        if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            self.emit_zext_width(d, d, *width, span);
                        }
                        self.commit_dst(*dst, d, span);
                    }
                    IntUnOp::Not => {
                        let d = self.dst_reg(*dst, T5);
                        self.emit_w(rv_i(0x13, d, 4, s, 0xfff), span); // xori rd, rs, -1
                        if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            self.emit_zext_width(d, d, *width, span);
                        }
                        self.commit_dst(*dst, d, span);
                    }
                    IntUnOp::Clz
                    | IntUnOp::Ctz
                    | IntUnOp::Popcnt
                    | IntUnOp::Bswap
                    | IntUnOp::BitReverse => {
                        // Portable baseline RV32I/RV64I bit-manipulation loops (no Zbb/Zbkb required).
                        let wbits = u32::from(width.bits());
                        let w_sz = self.word_mem_size();
                        self.emit_zext_width(T5, s, *width, span);
                        self.emit_add_imm(SP, SP, -16, span);
                        self.emit_store_gpr(5, SP, 0, w_sz, span); // save t0 (x5)
                        self.emit_store_gpr(6, SP, 8, w_sz, span); // save t1 (x6)
                        match op {
                            IntUnOp::Clz => {
                                // t0 = wbits; while T5 != 0 { T5 >>= 1; t0 -= 1 }
                                self.emit_w(rv_i(0x13, 5, 0, ZERO, wbits), span);
                                self.emit_w(rv_b(0x63, 0, T5, ZERO, 16), span); // beq T5, x0, +16
                                self.emit_w(rv_i(0x13, T5, 5, T5, 1), span); // srli T5, T5, 1
                                self.emit_w(rv_i(0x13, 5, 0, 5, 0xfff), span); // addi t0, t0, -1
                                self.emit_w(rv_j(0x6F, ZERO, 0_u32.wrapping_sub(12)), span);
                            }
                            IntUnOp::Ctz => {
                                // t0 = wbits; if T5 != 0 { t0 = 0; while (T5 & 1) == 0 { T5 >>= 1; t0 += 1 } }
                                self.emit_w(rv_i(0x13, 5, 0, ZERO, wbits), span);
                                self.emit_w(rv_b(0x63, 0, T5, ZERO, 28), span); // beq T5, x0, done (+28 -> +32)
                                self.emit_w(rv_i(0x13, 5, 0, ZERO, 0), span); // t0 = 0
                                self.emit_w(rv_i(0x13, 6, 7, T5, 1), span); // andi t1, T5, 1
                                self.emit_w(rv_b(0x63, 1, 6, ZERO, 16), span); // bne t1, x0, done
                                self.emit_w(rv_i(0x13, T5, 5, T5, 1), span); // srli T5, T5, 1
                                self.emit_w(rv_i(0x13, 5, 0, 5, 1), span); // addi t0, t0, 1
                                self.emit_w(rv_j(0x6F, ZERO, 0_u32.wrapping_sub(16)), span);
                            }
                            IntUnOp::Popcnt => {
                                // t0 = 0; while T5 != 0 { t0 += T5 & 1; T5 >>= 1 }
                                self.emit_w(rv_i(0x13, 5, 0, ZERO, 0), span);
                                self.emit_w(rv_b(0x63, 0, T5, ZERO, 20), span); // beq T5, x0, done
                                self.emit_w(rv_i(0x13, 6, 7, T5, 1), span);
                                self.emit_w(rv_r(0x33, 5, 0, 5, 6, 0), span);
                                self.emit_w(rv_i(0x13, T5, 5, T5, 1), span);
                                self.emit_w(rv_j(0x6F, ZERO, 0_u32.wrapping_sub(16)), span);
                            }
                            IntUnOp::Bswap => {
                                // t0 = 0; t1 = wbits / 8; while t1 != 0 { t0 = (t0 << 8) | (T5 & 0xff); T5 >>= 8; t1 -= 1 }
                                self.emit_w(rv_i(0x13, 5, 0, ZERO, 0), span);
                                self.emit_w(rv_i(0x13, 6, 0, ZERO, wbits / 8), span);
                                self.emit_w(rv_b(0x63, 0, 6, ZERO, 28), span); // beq t1, x0, done
                                self.emit_w(rv_i(0x13, 5, 1, 5, 8), span);
                                self.emit_w(rv_i(0x13, T6, 7, T5, 0xff), span);
                                self.emit_w(rv_r(0x33, 5, 6, 5, T6, 0), span);
                                self.emit_w(rv_i(0x13, T5, 5, T5, 8), span);
                                self.emit_w(rv_i(0x13, 6, 0, 6, 0xfff), span);
                                self.emit_w(rv_j(0x6F, ZERO, 0_u32.wrapping_sub(24)), span);
                            }
                            _ => {
                                // BitReverse: t0 = 0; t1 = wbits; while t1 != 0 { t0 = (t0 << 1) | (T5 & 1); T5 >>= 1; t1 -= 1 }
                                self.emit_w(rv_i(0x13, 5, 0, ZERO, 0), span);
                                self.emit_w(rv_i(0x13, 6, 0, ZERO, wbits), span);
                                self.emit_w(rv_b(0x63, 0, 6, ZERO, 28), span); // beq t1, x0, done
                                self.emit_w(rv_i(0x13, 5, 1, 5, 1), span);
                                self.emit_w(rv_i(0x13, T6, 7, T5, 1), span);
                                self.emit_w(rv_r(0x33, 5, 6, 5, T6, 0), span);
                                self.emit_w(rv_i(0x13, T5, 5, T5, 1), span);
                                self.emit_w(rv_i(0x13, 6, 0, 6, 0xfff), span);
                                self.emit_w(rv_j(0x6F, ZERO, 0_u32.wrapping_sub(24)), span);
                            }
                        }
                        self.emit_mov_gpr(T5, 5, span);
                        self.emit_load_gpr(5, SP, 0, w_sz, span);
                        self.emit_load_gpr(6, SP, 8, w_sz, span);
                        self.emit_add_imm(SP, SP, 16, span);
                        self.store_vreg_from_phys(*dst, T5, span);
                    }
                }
            }
            LirInstKind::FloatBin {
                op,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, FT10, span);
                let r = self.load_vreg(*rhs, FT11, span);
                let d = self.dst_reg(*dst, FT10);
                let fmt = u32::from(*fk == LirFloatKind::F64);
                let (funct7, funct3) = match op {
                    FloatBinOp::FAdd => (fmt, 7), // rm=dyn
                    FloatBinOp::FSub => (0x04 | fmt, 7),
                    FloatBinOp::FMul => (0x08 | fmt, 7),
                    FloatBinOp::FDiv => (0x0C | fmt, 7),
                    FloatBinOp::FMin => (0x14 | fmt, 0),
                    FloatBinOp::FMax => (0x14 | fmt, 1),
                };
                self.emit_w(rv_r(0x53, d, funct3, l, r, funct7), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatUnary {
                op,
                kind: fk,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, FT10, span);
                let d = self.dst_reg(*dst, FT10);
                let fmt = u32::from(*fk == LirFloatKind::F64);
                match op {
                    FloatUnOp::FNeg => self.emit_w(rv_r(0x53, d, 1, s, s, 0x10 | fmt), span),
                    FloatUnOp::FAbs => self.emit_w(rv_r(0x53, d, 2, s, s, 0x10 | fmt), span),
                    FloatUnOp::FSqrt => self.emit_w(rv_r(0x53, d, 7, s, 0, 0x2C | fmt), span),
                };
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntCmp {
                pred,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, T5, span);
                let r = self.load_vreg(*rhs, T6, span);
                let d = self.dst_reg(*dst, T5);
                let signed = matches!(
                    pred,
                    IntPred::SLt | IntPred::SLe | IntPred::SGt | IntPred::SGe
                );
                let (ll, rr) = if *width == IntWidth::I64 {
                    (l, r)
                } else {
                    if signed {
                        self.emit_sext_width(T5, l, *width, span);
                        self.emit_sext_width(T6, r, *width, span);
                    } else {
                        self.emit_zext_width(T5, l, *width, span);
                        self.emit_zext_width(T6, r, *width, span);
                    }
                    (T5, T6)
                };
                match pred {
                    IntPred::Eq => {
                        self.emit_w(rv_r(0x33, d, 4, ll, rr, 0), span); // xor
                        self.emit_w(rv_i(0x13, d, 3, d, 1), span); // sltiu d, d, 1
                    }
                    IntPred::Ne => {
                        self.emit_w(rv_r(0x33, d, 4, ll, rr, 0), span);
                        self.emit_w(rv_r(0x33, d, 3, ZERO, d, 0), span); // sltu d, x0, d
                    }
                    IntPred::SLt => {
                        self.emit_w(rv_r(0x33, d, 2, ll, rr, 0), span); // slt
                    }
                    IntPred::SGt => {
                        self.emit_w(rv_r(0x33, d, 2, rr, ll, 0), span);
                    }
                    IntPred::SLe => {
                        self.emit_w(rv_r(0x33, d, 2, rr, ll, 0), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span); // xori d, d, 1
                    }
                    IntPred::SGe => {
                        self.emit_w(rv_r(0x33, d, 2, ll, rr, 0), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span);
                    }
                    IntPred::ULt => {
                        self.emit_w(rv_r(0x33, d, 3, ll, rr, 0), span); // sltu
                    }
                    IntPred::UGt => {
                        self.emit_w(rv_r(0x33, d, 3, rr, ll, 0), span);
                    }
                    IntPred::ULe => {
                        self.emit_w(rv_r(0x33, d, 3, rr, ll, 0), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span);
                    }
                    IntPred::UGe => {
                        self.emit_w(rv_r(0x33, d, 3, ll, rr, 0), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span);
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatCmp {
                pred,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, FT10, span);
                let r = self.load_vreg(*rhs, FT11, span);
                let d = self.dst_reg(*dst, T5);
                let funct7 = 0x50 | u32::from(*fk == LirFloatKind::F64);
                // feq: funct3=2, flt: funct3=1, fle: funct3=0
                match pred {
                    FloatPred::OEq => {
                        self.emit_w(rv_r(0x53, d, 2, l, r, funct7), span);
                    }
                    FloatPred::OLt => {
                        self.emit_w(rv_r(0x53, d, 1, l, r, funct7), span);
                    }
                    FloatPred::OLe => {
                        self.emit_w(rv_r(0x53, d, 0, l, r, funct7), span);
                    }
                    FloatPred::OGt => {
                        self.emit_w(rv_r(0x53, d, 1, r, l, funct7), span);
                    }
                    FloatPred::OGe => {
                        self.emit_w(rv_r(0x53, d, 0, r, l, funct7), span);
                    }
                    FloatPred::ONe => {
                        self.emit_w(rv_r(0x53, T5, 1, l, r, funct7), span);
                        self.emit_w(rv_r(0x53, T6, 1, r, l, funct7), span);
                        self.emit_w(rv_r(0x33, d, 6, T5, T6, 0), span);
                    }
                    FloatPred::UNe => {
                        self.emit_w(rv_r(0x53, d, 2, l, r, funct7), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span);
                    }
                    FloatPred::UGe => {
                        self.emit_w(rv_r(0x53, d, 1, l, r, funct7), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span);
                    }
                    FloatPred::UGt => {
                        self.emit_w(rv_r(0x53, d, 0, l, r, funct7), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span);
                    }
                    FloatPred::ULe => {
                        self.emit_w(rv_r(0x53, d, 1, r, l, funct7), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span);
                    }
                    FloatPred::ULt => {
                        self.emit_w(rv_r(0x53, d, 0, r, l, funct7), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span);
                    }
                    FloatPred::Ord => {
                        self.emit_w(rv_r(0x53, T5, 2, l, l, funct7), span);
                        self.emit_w(rv_r(0x53, T6, 2, r, r, funct7), span);
                        self.emit_w(rv_r(0x33, d, 7, T5, T6, 0), span);
                    }
                    FloatPred::Uno => {
                        self.emit_w(rv_r(0x53, T5, 2, l, l, funct7), span);
                        self.emit_w(rv_r(0x53, T6, 2, r, r, funct7), span);
                        self.emit_w(rv_r(0x33, d, 7, T5, T6, 0), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span);
                    }
                    FloatPred::UEq => {
                        // !(l < r || r < l)
                        self.emit_w(rv_r(0x53, T5, 1, l, r, funct7), span);
                        self.emit_w(rv_r(0x53, T6, 1, r, l, funct7), span);
                        self.emit_w(rv_r(0x33, d, 6, T5, T6, 0), span);
                        self.emit_w(rv_i(0x13, d, 4, d, 1), span);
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
                let c = self.load_vreg(*cond, T5, span);
                self.emit_w(rv_i(0x13, T5, 7, c, 0xff), span);
                match self.func.vreg(*dst).class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, T5);
                        let beq_idx = self.emit_w(rv_b(0x63, 0, T5, ZERO, 0), span);
                        let beq_off = self.code.byte_offset - 4;
                        let tv_r = self.load_vreg(*then_val, T6, span);
                        self.emit_mov_gpr(d, tv_r, span);
                        let j_idx = self.emit_w(rv_j(0x6F, ZERO, 0), span);
                        let j_off = self.code.byte_offset - 4;
                        let else_off = self.code.byte_offset;
                        let ev_r = self.load_vreg(*else_val, T6, span);
                        self.emit_mov_gpr(d, ev_r, span);
                        let end_off = self.code.byte_offset;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "small local branch/jump and indices were just emitted"
                        )]
                        {
                            self.code.insts[beq_idx].bytes =
                                rv_b(0x63, 0, T5, ZERO, (else_off - beq_off) as u32)
                                    .to_le_bytes()
                                    .to_vec();
                            self.code.insts[j_idx].bytes =
                                rv_j(0x6F, ZERO, (end_off - j_off) as u32)
                                    .to_le_bytes()
                                    .to_vec();
                        }
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let is64 = self.func.vreg(*dst).ty == LirType::F64;
                        let d = self.dst_reg(*dst, FT10);
                        let beq_idx = self.emit_w(rv_b(0x63, 0, T5, ZERO, 0), span);
                        let beq_off = self.code.byte_offset - 4;
                        let tv_r = self.load_vreg(*then_val, FT11, span);
                        self.emit_mov_fpr(d, tv_r, is64, span);
                        let j_idx = self.emit_w(rv_j(0x6F, ZERO, 0), span);
                        let j_off = self.code.byte_offset - 4;
                        let else_off = self.code.byte_offset;
                        let ev_r = self.load_vreg(*else_val, FT11, span);
                        self.emit_mov_fpr(d, ev_r, is64, span);
                        let end_off = self.code.byte_offset;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "small local branch/jump and indices were just emitted"
                        )]
                        {
                            self.code.insts[beq_idx].bytes =
                                rv_b(0x63, 0, T5, ZERO, (else_off - beq_off) as u32)
                                    .to_le_bytes()
                                    .to_vec();
                            self.code.insts[j_idx].bytes =
                                rv_j(0x6F, ZERO, (end_off - j_off) as u32)
                                    .to_le_bytes()
                                    .to_vec();
                        }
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
                let s = self.load_vreg(*src, T5, span);
                let d = self.dst_reg(*dst, T5);
                if *signed {
                    self.emit_sext_width(d, s, *from, span);
                    if *to == IntWidth::I16 {
                        self.emit_zext_width(d, d, IntWidth::I16, span);
                    }
                } else {
                    self.emit_zext_width(d, s, *from, span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntTrunc { to, dst, src, .. } => {
                let s = self.load_vreg(*src, T5, span);
                let d = self.dst_reg(*dst, T5);
                self.emit_zext_width(d, s, *to, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatCast { from, dst, src, .. } => {
                let s = self.load_vreg(*src, FT10, span);
                let d = self.dst_reg(*dst, FT10);
                if *from == LirFloatKind::F32 {
                    // fcvt.d.s
                    self.emit_w(rv_r(0x53, d, 7, s, 0, 0x21), span);
                } else {
                    // fcvt.s.d
                    self.emit_w(rv_r(0x53, d, 7, s, 1, 0x20), span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntToFloat {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, T5, span);
                let d = self.dst_reg(*dst, FT10);
                let adj = if matches!(from, IntWidth::I8 | IntWidth::I16) {
                    if *signed {
                        self.emit_sext_width(T5, s, *from, span);
                    } else {
                        self.emit_zext_width(T5, s, *from, span);
                    }
                    T5
                } else {
                    s
                };
                let funct7 = 0x68 | u32::from(*to == LirFloatKind::F64);
                let rs2 = match (*from == IntWidth::I64, signed) {
                    (true, true) => 2,   // .l (RV64 only)
                    (true, false) => 3,  // .lu (RV64 only)
                    (false, true) => 0,  // .w
                    (false, false) => 1, // .wu
                };
                self.emit_w(rv_r(0x53, d, 7, adj, rs2, funct7), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatToInt {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, FT10, span);
                let d = self.dst_reg(*dst, T5);
                let funct7 = 0x60 | u32::from(*from == LirFloatKind::F64);
                let rs2 = match (*to == IntWidth::I64, signed) {
                    (true, true) => 2,
                    (true, false) => 3,
                    (false, true) => 0,
                    (false, false) => 1,
                };
                // rm=1 (RTZ)
                self.emit_w(rv_r(0x53, d, 1, s, rs2, funct7), span);
                if matches!(to, IntWidth::I8 | IntWidth::I16) {
                    self.emit_zext_width(d, d, *to, span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::BitCast { dst, src } => {
                let st = self.func.vreg(*src).ty;
                let dt = self.func.vreg(*dst).ty;
                match (st.reg_class(), dt.reg_class()) {
                    (RegClass::Gpr, RegClass::Gpr) => {
                        let s = self.load_vreg(*src, T5, span);
                        self.store_vreg_from_phys(*dst, s, span);
                    }
                    (RegClass::Fpr, RegClass::Fpr) => {
                        let s = self.load_vreg(*src, FT10, span);
                        self.store_vreg_from_phys(*dst, s, span);
                    }
                    (RegClass::Gpr, RegClass::Fpr) => {
                        let s = self.load_vreg(*src, T5, span);
                        let d = self.dst_reg(*dst, FT10);
                        self.emit_mov_gpr_to_fpr(d, s, dt == LirType::F64, span);
                        self.commit_dst(*dst, d, span);
                    }
                    (RegClass::Fpr, RegClass::Gpr) => {
                        let s = self.load_vreg(*src, FT10, span);
                        let d = self.dst_reg(*dst, T5);
                        self.emit_mov_fpr_to_gpr(d, s, st == LirType::F64, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::PtrAdd { dst, base, offset } => {
                let b = self.load_vreg(*base, T5, span);
                let o = self.load_vreg(*offset, T6, span);
                let d = self.dst_reg(*dst, T5);
                self.emit_w(rv_r(0x33, d, 0, b, o, 0), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::PtrAddImm { dst, base, offset } => {
                let b = self.load_vreg(*base, T5, span);
                let d = self.dst_reg(*dst, T5);
                self.emit_add_imm(d, b, *offset, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Load {
                dst, addr, size, ..
            } => {
                let (base, off) = self.resolve_addr(*addr, T5, span);
                match self.func.vreg(*dst).class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, T5);
                        self.emit_load_gpr(d, base, off, *size, span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let d = self.dst_reg(*dst, FT10);
                        self.emit_load_fpr(d, base, off, *size, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::Store {
                addr, val, size, ..
            } => {
                // Pre-fold any large offset into T6 while T5 is free so loading a spilled `val`
                // into T5/FT10 never collides with address computation.
                let (mut base, mut off) = self.resolve_addr(*addr, T6, span);
                if !(-2048..=2047).contains(&off) {
                    self.emit_add_imm(T6, base, i64::from(off), span);
                    base = T6;
                    off = 0;
                }
                match self.func.vreg(*val).class {
                    RegClass::Gpr => {
                        let v = self.load_vreg(*val, T5, span);
                        self.emit_store_gpr(v, base, off, *size, span);
                    }
                    RegClass::Fpr => {
                        let v = self.load_vreg(*val, FT10, span);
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
                self.emit_add_imm(SP, SP, -48, span);
                for (i, r) in [10_u32, 11, 12].into_iter().enumerate() {
                    self.emit_store_gpr(
                        r,
                        SP,
                        i32::try_from(i).unwrap_or(0) * 8,
                        MemSize::B8,
                        span,
                    );
                }
                let d = self.load_vreg(*dst, T5, span);
                self.emit_store_gpr(d, SP, 24, MemSize::B8, span);
                let b = self.load_vreg(*byte, T5, span);
                self.emit_store_gpr(b, SP, 32, MemSize::B8, span);
                let l = self.load_vreg(*len, T5, span);
                self.emit_mov_gpr(12, l, span);
                self.emit_load_gpr(10, SP, 24, MemSize::B8, span);
                self.emit_load_gpr(11, SP, 32, MemSize::B8, span);
                self.emit_w(rv_b(0x63, 0, 12, ZERO, 20), span);
                self.emit_w(rv_s(0x23, 0, 10, 11, 0), span);
                self.emit_w(rv_i(0x13, 10, 0, 10, 1), span);
                self.emit_w(rv_i(0x13, 12, 0, 12, 0xfff), span);
                self.emit_w(rv_j(0x6F, ZERO, 0_u32.wrapping_sub(16)), span);
                for (i, r) in [10_u32, 11, 12].into_iter().enumerate() {
                    self.emit_load_gpr(r, SP, i32::try_from(i).unwrap_or(0) * 8, MemSize::B8, span);
                }
                self.emit_add_imm(SP, SP, 48, span);
            }
            LirInstKind::DynAlloca { dst, bytes, align } => {
                let n = self.load_vreg(*bytes, T5, span);
                let align_mask = !u64::from((*align).max(16) - 1);
                self.emit_w(rv_r(0x33, SP, 0, SP, n, 0x20), span); // sub sp, sp, n
                self.emit_mov_imm64(T6, align_mask, span);
                self.emit_w(rv_r(0x33, SP, 7, SP, T6, 0), span); // and sp, sp, t6
                let d = self.dst_reg(*dst, T5);
                self.emit_mov_gpr(d, SP, span);
                self.commit_dst(*dst, d, span);
                // Keep aligned outgoing call-argument space below the dynamic allocation.
                let outgoing = align_up_u32(self.func.frame.outgoing_arg_size, 16)
                    .unwrap_or(self.func.frame.outgoing_arg_size);
                if outgoing > 0 {
                    self.emit_add_imm(SP, SP, -i64::from(outgoing), span);
                }
            }
            LirInstKind::StackSave { dst } => {
                let d = self.dst_reg(*dst, T5);
                self.emit_mov_gpr(d, SP, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::StackRestore { ptr } => {
                let p = self.load_vreg(*ptr, T5, span);
                self.emit_mov_gpr(SP, p, span);
            }
            LirInstKind::AtomicLoad { dst, ptr, size, .. } => {
                self.emit_w(0x0330_000F, span); // fence rw, rw
                let p = self.load_vreg(*ptr, T5, span);
                self.emit_load_gpr(T5, p, 0, *size, span);
                self.store_vreg_from_gpr(*dst, T5, span);
                self.emit_w(0x0330_000F, span);
            }
            LirInstKind::AtomicStore { ptr, val, size, .. } => {
                self.emit_w(0x0330_000F, span);
                let p = self.load_vreg(*ptr, T6, span);
                self.emit_mov_gpr(T6, p, span);
                let v = self.load_vreg_as_gpr(*val, T5, span);
                self.emit_store_gpr(v, T6, 0, *size, span);
                self.emit_w(0x0330_000F, span);
            }
            LirInstKind::AtomicRmw {
                op,
                dst,
                ptr,
                val,
                size,
                ..
            } => {
                // Real hardware RV32A/RV64A LR/SC loop with full operand staging so aliasing
                // between dst, ptr, and val can never corrupt live operands.
                let w_sz = self.word_mem_size();
                let r_a: u32 = 5; // t0: aligned ptr (or temp)
                let r_sh: u32 = 6; // t1: sub-word bit shift
                let r_msk: u32 = 7; // t2: sub-word field mask
                let r_old: u32 = 28; // t3: old value
                let r_new: u32 = 29; // t4: new value / raw word
                self.emit_add_imm(SP, SP, -48, span);
                for (i, r) in [r_a, r_sh, r_msk, r_old, r_new].into_iter().enumerate() {
                    self.emit_store_gpr(r, SP, i32::try_from(i).unwrap_or(0) * 8, w_sz, span);
                }
                let p = self.load_vreg(*ptr, T6, span);
                self.emit_mov_gpr(T6, p, span);
                let v = self.load_vreg(*val, T5, span);
                self.emit_mov_gpr(T5, v, span);
                let subword = matches!(size, MemSize::B1 | MemSize::B2);
                let narrow_w = match size {
                    MemSize::B1 => Some(IntWidth::I8),
                    MemSize::B2 => Some(IntWidth::I16),
                    MemSize::B4 if !self.is_rv32 => Some(IntWidth::I32),
                    _ => None,
                };
                let lr_f3: u32 = if *size == MemSize::B8 {
                    3 // lr.d / sc.d
                } else {
                    2 // lr.w / sc.w
                };
                if subword {
                    // Aligned word address -> r_a, bit shift -> r_sh, word field mask -> r_msk.
                    self.emit_w(rv_i(0x13, r_a, 7, T6, 0xffc), span); // andi r_a, T6, -4
                    self.emit_w(rv_i(0x13, r_sh, 7, T6, 3), span); // andi r_sh, T6, 3
                    self.emit_w(rv_i(0x13, r_sh, 1, r_sh, 3), span); // slli r_sh, r_sh, 3
                    let raw_mask = if *size == MemSize::B1 { 0xff } else { 0xffff };
                    self.emit_mov_imm64(r_msk, raw_mask, span);
                    self.emit_w(rv_r(0x33, r_msk, 1, r_msk, r_sh, 0), span); // sll r_msk, mask, r_sh
                } else {
                    self.emit_mov_gpr(r_a, T6, span);
                }
                if let Some(nw) = narrow_w {
                    if matches!(op, AtomicRmwOp::SMax | AtomicRmwOp::SMin) {
                        self.emit_sext_width(T5, T5, nw, span);
                    } else {
                        self.emit_zext_width(T5, T5, nw, span);
                    }
                }
                let loop_off = self.code.byte_offset;
                self.emit_w(rv_r(0x2F, r_old, lr_f3, r_a, 0, 0x0B), span); // lr.{w,d}.aqrl r_old, (r_a)
                if subword {
                    // Preserve loaded word in T6, extract sub-word into r_old.
                    self.emit_mov_gpr(T6, r_old, span);
                    self.emit_w(rv_r(0x33, r_old, 5, r_old, r_sh, 0), span); // srl r_old, r_old, r_sh
                }
                if let Some(nw) = narrow_w {
                    if matches!(op, AtomicRmwOp::SMax | AtomicRmwOp::SMin) {
                        self.emit_sext_width(r_old, r_old, nw, span);
                    } else {
                        self.emit_zext_width(r_old, r_old, nw, span);
                    }
                }
                match op {
                    AtomicRmwOp::Xchg => self.emit_mov_gpr(r_new, T5, span),
                    AtomicRmwOp::Add => {
                        self.emit_w(rv_r(0x33, r_new, 0, r_old, T5, 0), span);
                    }
                    AtomicRmwOp::Sub => {
                        self.emit_w(rv_r(0x33, r_new, 0, r_old, T5, 0x20), span);
                    }
                    AtomicRmwOp::And => {
                        self.emit_w(rv_r(0x33, r_new, 7, r_old, T5, 0), span);
                    }
                    AtomicRmwOp::Or => {
                        self.emit_w(rv_r(0x33, r_new, 6, r_old, T5, 0), span);
                    }
                    AtomicRmwOp::Xor => {
                        self.emit_w(rv_r(0x33, r_new, 4, r_old, T5, 0), span);
                    }
                    AtomicRmwOp::Nand => {
                        self.emit_w(rv_r(0x33, r_new, 7, r_old, T5, 0), span);
                        self.emit_w(rv_i(0x13, r_new, 4, r_new, 0xfff), span);
                    }
                    AtomicRmwOp::SMax
                    | AtomicRmwOp::SMin
                    | AtomicRmwOp::UMax
                    | AtomicRmwOp::UMin => {
                        let funct3 = match op {
                            AtomicRmwOp::SMax => 5, // bge
                            AtomicRmwOp::SMin => 4, // blt
                            AtomicRmwOp::UMax => 7, // bgeu
                            _ => 6,                 // bltu
                        };
                        self.emit_mov_gpr(r_new, r_old, span);
                        self.emit_w(rv_b(0x63, funct3, r_old, T5, 8), span);
                        self.emit_mov_gpr(r_new, T5, span);
                    }
                }
                if subword {
                    // Splice `r_new` into the loaded aligned word `T6`.
                    self.emit_w(rv_r(0x33, r_new, 1, r_new, r_sh, 0), span); // sll r_new, r_new, r_sh
                    self.emit_w(rv_r(0x33, r_new, 7, r_new, r_msk, 0), span); // and r_new, r_new, r_msk
                    self.emit_w(rv_i(0x13, T6, 4, T6, 0xfff), span); // ~word
                    self.emit_w(rv_r(0x33, T6, 6, T6, r_msk, 0), span); // ~word | mask
                    self.emit_w(rv_i(0x13, T6, 4, T6, 0xfff), span); // word & ~mask
                    self.emit_w(rv_r(0x33, r_new, 6, T6, r_new, 0), span); // (word & ~mask) | field
                }
                // sc.{w,d}.aqrl T6, r_new, (r_a)
                self.emit_w(rv_r(0x2F, T6, lr_f3, r_a, r_new, 0x0F), span);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "small negative local LR/SC retry offset"
                )]
                let back = loop_off.wrapping_sub(self.code.byte_offset) as u32;
                self.emit_w(rv_b(0x63, 1, T6, ZERO, back), span); // bne T6, x0, loop
                self.emit_mov_gpr(T5, r_old, span);
                if let Some(nw) = narrow_w {
                    self.emit_zext_width(T5, T5, nw, span);
                }
                for (i, r) in [r_a, r_sh, r_msk, r_old, r_new].into_iter().enumerate() {
                    self.emit_load_gpr(r, SP, i32::try_from(i).unwrap_or(0) * 8, w_sz, span);
                }
                self.emit_add_imm(SP, SP, 48, span);
                self.store_vreg_from_phys(*dst, T5, span);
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
                // Real hardware RV32A/RV64A LR/SC CAS loop with full operand staging.
                let w_sz = self.word_mem_size();
                let r_a: u32 = 5; // t0: aligned ptr
                let r_des: u32 = 6; // t1: desired value
                let r_old: u32 = 7; // t2: old value
                let r_ok: u32 = 28; // t3: ok flag
                let r_sh: u32 = 29; // t4: bit shift (for sub-word)
                self.emit_add_imm(SP, SP, -48, span);
                for (i, r) in [r_a, r_des, r_old, r_ok, r_sh].into_iter().enumerate() {
                    self.emit_store_gpr(r, SP, i32::try_from(i).unwrap_or(0) * 8, w_sz, span);
                }
                let p = self.load_vreg(*ptr, T6, span);
                self.emit_mov_gpr(T6, p, span);
                // When operands are FPRs, load `desired` into `r_des` before `expected` into `T5`
                // because large-offset `emit_load_fpr` uses `T5` as its address scratch.
                // When operands are GPRs, `expected` may live in `r_des`, so stage `expected` first.
                match self.func.vreg(*expected).class {
                    RegClass::Gpr => {
                        let exp_v = self.load_vreg(*expected, T5, span);
                        self.emit_mov_gpr(T5, exp_v, span);
                        let des_v = self.load_vreg(*desired, r_des, span);
                        self.emit_mov_gpr(r_des, des_v, span);
                    }
                    RegClass::Fpr => {
                        let _ = self.load_vreg_as_gpr(*desired, r_des, span);
                        let _ = self.load_vreg_as_gpr(*expected, T5, span);
                    }
                }
                let subword = matches!(size, MemSize::B1 | MemSize::B2);
                let narrow_w = match size {
                    MemSize::B1 => Some(IntWidth::I8),
                    MemSize::B2 => Some(IntWidth::I16),
                    MemSize::B4 if !self.is_rv32 => Some(IntWidth::I32),
                    _ => None,
                };
                let lr_f3: u32 = if *size == MemSize::B8 { 3 } else { 2 };
                if let Some(nw) = narrow_w {
                    self.emit_zext_width(T5, T5, nw, span);
                }
                if subword {
                    let sub_w = if *size == MemSize::B1 {
                        IntWidth::I8
                    } else {
                        IntWidth::I16
                    };
                    self.emit_zext_width(r_des, r_des, sub_w, span);
                    self.emit_w(rv_i(0x13, r_a, 7, T6, 0xffc), span);
                    self.emit_w(rv_i(0x13, r_sh, 7, T6, 3), span);
                    self.emit_w(rv_i(0x13, r_sh, 1, r_sh, 3), span);
                } else {
                    self.emit_mov_gpr(r_a, T6, span);
                }
                let loop_off = self.code.byte_offset;
                self.emit_w(rv_r(0x2F, r_old, lr_f3, r_a, 0, 0x0B), span); // lr.{w,d}.aqrl
                if subword {
                    self.emit_mov_gpr(T6, r_old, span);
                    self.emit_w(rv_r(0x33, r_old, 5, r_old, r_sh, 0), span);
                }
                if let Some(nw) = narrow_w {
                    self.emit_zext_width(r_old, r_old, nw, span);
                }
                let bne_off = self.code.byte_offset;
                let bne_idx = self.emit_w(rv_b(0x63, 1, r_old, T5, 0), span); // bne r_old, T5, fail
                let sc_src = if subword {
                    let raw_mask = if *size == MemSize::B1 { 0xff } else { 0xffff };
                    self.emit_mov_imm64(r_ok, raw_mask, span);
                    self.emit_w(rv_r(0x33, r_ok, 1, r_ok, r_sh, 0), span); // mask << sh
                    self.emit_w(rv_i(0x13, T6, 4, T6, 0xfff), span);
                    self.emit_w(rv_r(0x33, T6, 6, T6, r_ok, 0), span);
                    self.emit_w(rv_i(0x13, T6, 4, T6, 0xfff), span); // word & ~mask
                    self.emit_w(rv_r(0x33, r_ok, 1, r_des, r_sh, 0), span); // des << sh
                    self.emit_w(rv_r(0x33, T6, 6, T6, r_ok, 0), span); // spliced word
                    T6
                } else {
                    r_des
                };
                self.emit_w(rv_r(0x2F, r_ok, lr_f3, r_a, sc_src, 0x0F), span); // sc.{w,d}.aqrl
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "small negative local CAS retry offset"
                )]
                let back = loop_off.wrapping_sub(self.code.byte_offset) as u32;
                self.emit_w(rv_b(0x63, 1, r_ok, ZERO, back), span); // bne r_ok, x0, loop
                self.emit_w(rv_i(0x13, r_ok, 0, ZERO, 1), span); // ok = 1
                let j_done_off = self.code.byte_offset;
                let j_done_idx = self.emit_w(rv_j(0x6F, ZERO, 0), span);
                let fail_off = self.code.byte_offset;
                self.emit_w(rv_i(0x13, r_ok, 0, ZERO, 0), span); // ok = 0
                let done_off = self.code.byte_offset;
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::indexing_slicing,
                    reason = "small local CAS branch offsets and indices were just emitted"
                )]
                {
                    self.code.insts[bne_idx].bytes =
                        rv_b(0x63, 1, r_old, T5, (fail_off - bne_off) as u32)
                            .to_le_bytes()
                            .to_vec();
                    self.code.insts[j_done_idx].bytes =
                        rv_j(0x6F, ZERO, (done_off - j_done_off) as u32)
                            .to_le_bytes()
                            .to_vec();
                }
                self.emit_mov_gpr(T5, r_old, span);
                self.emit_mov_gpr(T6, r_ok, span);
                for (i, r) in [r_a, r_des, r_old, r_ok, r_sh].into_iter().enumerate() {
                    self.emit_load_gpr(r, SP, i32::try_from(i).unwrap_or(0) * 8, w_sz, span);
                }
                self.emit_add_imm(SP, SP, 48, span);
                // Save `ok` (T6) on stack across storing `old_dst` (which may use T5/T6 if |off| > 2047).
                self.emit_add_imm(SP, SP, -16, span);
                self.emit_store_gpr(T6, SP, 0, w_sz, span);
                self.store_vreg_from_gpr(*old_dst, T5, span);
                self.emit_load_gpr(T5, SP, 0, w_sz, span);
                self.emit_add_imm(SP, SP, 16, span);
                self.store_vreg_from_phys(*ok_dst, T5, span);
            }
            LirInstKind::Fence { .. } => {
                self.emit_w(0x0330_000F, span); // fence rw, rw
            }
            LirInstKind::Call {
                callee, args, rets, ..
            } => {
                match callee {
                    LirCallee::Direct(fid) => {
                        self.emit_call_args(args, span);
                        self.emit_w_fixup(
                            rv_j(0x6F, RA, 0), // jal ra, target
                            span,
                            EmittedFixup {
                                offset: 0,
                                width: 4,
                                target: LirSymbolRef::Func(*fid),
                                kind: R_RISCV_JAL,
                                addend: 0,
                                pc_relative: Some(true),
                            },
                        );
                    }
                    LirCallee::Indirect(ptr_v) => {
                        self.emit_call_stack_args(args, span);
                        let p = self.load_vreg(*ptr_v, T6, span);
                        self.emit_mov_gpr(T6, p, span);
                        self.emit_call_reg_args(args, span);
                        self.emit_w(rv_i(0x67, RA, 0, T6, 0), span); // jalr ra, t6, 0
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
                        let s = self.load_vreg(*src, T5, span);
                        self.emit_store_gpr(s, FP, off, vdata.ty.mem_size(), span);
                    }
                    RegClass::Fpr => {
                        let s = self.load_vreg(*src, FT10, span);
                        self.emit_store_fpr(s, FP, off, vdata.ty.mem_size(), span);
                    }
                }
            }
            LirInstKind::Reload { dst, slot } => {
                let off = self.slot_fp_off(*slot);
                let vdata = self.func.vreg(*dst);
                match vdata.class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, T5);
                        self.emit_load_gpr(d, FP, off, vdata.ty.mem_size(), span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let d = self.dst_reg(*dst, FT10);
                        self.emit_load_fpr(d, FP, off, vdata.ty.mem_size(), span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
        }
        Ok(())
    }

    fn mask_shift_rhs(&mut self, r: u32, width: IntWidth, span: Span) -> u32 {
        match width {
            IntWidth::I8 | IntWidth::I16 => {
                let mask = u32::from(width.bits() - 1);
                self.emit_w(rv_i(0x13, T6, 7, r, mask), span); // andi t6, r, mask
                T6
            }
            IntWidth::I32 | IntWidth::I64 => r,
        }
    }

    fn emit_call_args(&mut self, args: &[CallArg], span: Span) {
        self.emit_call_stack_args(args, span);
        self.emit_call_reg_args(args, span);
    }

    fn emit_call_stack_args(&mut self, args: &[CallArg], span: Span) {
        for arg in args {
            if let AbiLocation::Stack(off) = arg.loc {
                let vdata = self.func.vreg(arg.vreg);
                let sz = vdata.ty.mem_size_for(self.target);
                match vdata.class {
                    RegClass::Gpr => {
                        let s = self.load_vreg(arg.vreg, T5, span);
                        self.emit_store_gpr(s, SP, off, sz, span);
                    }
                    RegClass::Fpr => {
                        let s = self.load_vreg(arg.vreg, FT10, span);
                        self.emit_store_fpr(s, SP, off, sz, span);
                    }
                }
            }
        }
    }

    fn materialize_abi_reg_inputs(&mut self, items: &[(VReg, AbiLocation)], span: Span) {
        for class in [RegClass::Gpr, RegClass::Fpr] {
            let scratch = if class == RegClass::Gpr { T5 } else { FT10 };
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
                                    self.emit_store_gpr(src, FP, off, vdata.ty.mem_size(), span);
                                } else {
                                    self.emit_store_fpr(src, FP, off, vdata.ty.mem_size(), span);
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
        for class in [RegClass::Gpr, RegClass::Fpr] {
            let scratch = if class == RegClass::Gpr { T5 } else { FT10 };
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

    fn emit_memcopy_loop(
        &mut self,
        dst: VReg,
        src: VReg,
        len: VReg,
        allow_overlap: bool,
        span: Span,
    ) {
        self.emit_add_imm(SP, SP, -48, span);
        for (i, r) in [10_u32, 11, 12, 13].into_iter().enumerate() {
            self.emit_store_gpr(r, SP, i32::try_from(i).unwrap_or(0) * 8, MemSize::B8, span);
        }
        let d = self.load_vreg(dst, T5, span);
        self.emit_store_gpr(d, SP, 32, MemSize::B8, span);
        let s = self.load_vreg(src, T5, span);
        self.emit_store_gpr(s, SP, 40, MemSize::B8, span);
        let l = self.load_vreg(len, T5, span);
        self.emit_mov_gpr(12, l, span);
        self.emit_load_gpr(10, SP, 32, MemSize::B8, span);
        self.emit_load_gpr(11, SP, 40, MemSize::B8, span);
        if allow_overlap {
            // bgeu a1, a0, +32 (if src >= dst, jump to forward loop)
            self.emit_w(rv_b(0x63, 7, 11, 10, 32), span);
            // Backward loop (7 words):
            self.emit_w(rv_b(0x63, 0, 12, ZERO, 56), span);
            self.emit_w(rv_i(0x13, 12, 0, 12, 0xfff), span);
            self.emit_w(rv_r(0x33, T5, 0, 11, 12, 0), span);
            self.emit_w(rv_i(0x03, 13, 4, T5, 0), span);
            self.emit_w(rv_r(0x33, T6, 0, 10, 12, 0), span);
            self.emit_w(rv_s(0x23, 0, T6, 13, 0), span);
            self.emit_w(rv_j(0x6F, ZERO, 0_u32.wrapping_sub(24)), span);
        }
        // Forward loop (7 words):
        self.emit_w(rv_b(0x63, 0, 12, ZERO, 28), span);
        self.emit_w(rv_i(0x03, 13, 4, 11, 0), span);
        self.emit_w(rv_s(0x23, 0, 10, 13, 0), span);
        self.emit_w(rv_i(0x13, 10, 0, 10, 1), span);
        self.emit_w(rv_i(0x13, 11, 0, 11, 1), span);
        self.emit_w(rv_i(0x13, 12, 0, 12, 0xfff), span);
        self.emit_w(rv_j(0x6F, ZERO, 0_u32.wrapping_sub(24)), span);
        for (i, r) in [10_u32, 11, 12, 13].into_iter().enumerate() {
            self.emit_load_gpr(r, SP, i32::try_from(i).unwrap_or(0) * 8, MemSize::B8, span);
        }
        self.emit_add_imm(SP, SP, 48, span);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR terminators to RISC-V branches/returns/tailcalls"
    )]
    fn emit_term(&mut self, term: &LirTerm, span: Span) {
        match term {
            LirTerm::Jump(target) => {
                let from_off = self.code.byte_offset;
                let idx = self.emit_w(rv_j(0x6F, ZERO, 0), span);
                self.patches.push(RvPatch {
                    inst_idx: idx,
                    from_off,
                    target_bb: *target,
                });
            }
            LirTerm::CondBranch {
                cond,
                then_bb,
                else_bb,
            } => {
                let c = self.load_vreg(*cond, T5, span);
                self.emit_w(rv_i(0x13, T5, 7, c, 0xff), span);
                // Relax B-type (±4 KiB) over J-type (±1 MiB): `beq t5, zero, +8; jal zero, then_bb`.
                self.emit_w(rv_b(0x63, 0, T5, ZERO, 8), span);
                let from1 = self.code.byte_offset;
                let idx1 = self.emit_w(rv_j(0x6F, ZERO, 0), span);
                self.patches.push(RvPatch {
                    inst_idx: idx1,
                    from_off: from1,
                    target_bb: *then_bb,
                });
                let from2 = self.code.byte_offset;
                let idx2 = self.emit_w(rv_j(0x6F, ZERO, 0), span);
                self.patches.push(RvPatch {
                    inst_idx: idx2,
                    from_off: from2,
                    target_bb: *else_bb,
                });
            }
            LirTerm::SwitchTable {
                scrutinee,
                default_bb,
                cases,
            } => {
                let s = self.load_vreg(*scrutinee, T5, span);
                let width = self
                    .func
                    .vreg(*scrutinee)
                    .ty
                    .as_int_width()
                    .unwrap_or(IntWidth::I64);
                self.emit_zext_width(T5, s, width, span);
                for &(key, bb) in cases {
                    #[expect(clippy::cast_sign_loss, reason = "switch key bit pattern")]
                    self.emit_mov_imm64(T6, width.trunc(key as u64), span);
                    // Relax B-type (±4 KiB) over J-type (±1 MiB): `bne t5, t6, +8; jal zero, bb`.
                    self.emit_w(rv_b(0x63, 1, T5, T6, 8), span);
                    let from = self.code.byte_offset;
                    let idx = self.emit_w(rv_j(0x6F, ZERO, 0), span);
                    self.patches.push(RvPatch {
                        inst_idx: idx,
                        from_off: from,
                        target_bb: bb,
                    });
                }
                let from = self.code.byte_offset;
                let idx = self.emit_w(rv_j(0x6F, ZERO, 0), span);
                self.patches.push(RvPatch {
                    inst_idx: idx,
                    from_off: from,
                    target_bb: *default_bb,
                });
            }
            LirTerm::Return(rets) => {
                let items: Vec<(VReg, AbiLocation)> =
                    rets.iter().map(|r| (r.vreg, r.loc)).collect();
                self.materialize_abi_reg_outputs(&items, span);
                self.emit_epilogue(span);
                self.emit_w(rv_i(0x67, ZERO, 0, RA, 0), span); // ret (jalr x0, ra, 0)
            }
            LirTerm::TailCall { callee, args } => {
                let has_stack_args = args.iter().any(|a| a.loc.stack_opt().is_some());
                if has_stack_args {
                    self.emit_call_stack_args(args, span);
                    match callee {
                        LirCallee::Direct(fid) => {
                            self.emit_call_reg_args(args, span);
                            self.emit_w_fixup(
                                rv_j(0x6F, RA, 0),
                                span,
                                EmittedFixup {
                                    offset: 0,
                                    width: 4,
                                    target: LirSymbolRef::Func(*fid),
                                    kind: R_RISCV_JAL,
                                    addend: 0,
                                    pc_relative: Some(true),
                                },
                            );
                        }
                        LirCallee::Indirect(ptr_v) => {
                            let p = self.load_vreg(*ptr_v, T6, span);
                            self.emit_mov_gpr(T6, p, span);
                            self.emit_call_reg_args(args, span);
                            self.emit_w(rv_i(0x67, RA, 0, T6, 0), span);
                        }
                    }
                    self.emit_epilogue(span);
                    self.emit_w(rv_i(0x67, ZERO, 0, RA, 0), span);
                } else {
                    match callee {
                        LirCallee::Direct(fid) => {
                            self.emit_call_reg_args(args, span);
                            self.emit_epilogue(span);
                            self.emit_w_fixup(
                                rv_j(0x6F, ZERO, 0),
                                span,
                                EmittedFixup {
                                    offset: 0,
                                    width: 4,
                                    target: LirSymbolRef::Func(*fid),
                                    kind: R_RISCV_JAL,
                                    addend: 0,
                                    pc_relative: Some(true),
                                },
                            );
                        }
                        LirCallee::Indirect(ptr_v) => {
                            // T6 is guaranteed untouched by both emit_call_reg_args and emit_epilogue.
                            let p = self.load_vreg(*ptr_v, T6, span);
                            self.emit_mov_gpr(T6, p, span);
                            self.emit_call_reg_args(args, span);
                            self.emit_epilogue(span);
                            self.emit_w(rv_i(0x67, ZERO, 0, T6, 0), span);
                        }
                    }
                }
            }
            LirTerm::Trap(_) | LirTerm::Unreachable => {
                self.emit_w(0x0010_0073, span); // ebreak
            }
        }
    }
}

const fn rv_r(opcode: u32, rd: u32, funct3: u32, rs1: u32, rs2: u32, funct7: u32) -> u32 {
    (funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

const fn rv_i(opcode: u32, rd: u32, funct3: u32, rs1: u32, imm: u32) -> u32 {
    ((imm & 0xfff) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

const fn rv_s(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: u32) -> u32 {
    (((imm >> 5) & 0x7f) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (funct3 << 12)
        | ((imm & 0x1f) << 7)
        | opcode
}

const fn rv_b(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: u32) -> u32 {
    (((imm >> 12) & 1) << 31)
        | (((imm >> 5) & 0x3f) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (funct3 << 12)
        | (((imm >> 1) & 0xf) << 8)
        | (((imm >> 11) & 1) << 7)
        | opcode
}

const fn rv_u(opcode: u32, rd: u32, imm: u32) -> u32 {
    (imm & 0xffff_f000) | (rd << 7) | opcode
}

const fn rv_j(opcode: u32, rd: u32, imm: u32) -> u32 {
    (((imm >> 20) & 1) << 31)
        | (((imm >> 1) & 0x3ff) << 21)
        | (((imm >> 11) & 1) << 20)
        | (((imm >> 12) & 0xff) << 12)
        | (rd << 7)
        | opcode
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;
    use stratum_mir::Linkage;

    #[test]
    fn rejects_unlowered_parallel_copy() {
        let mut m = LirModule::new(LirTarget::Riscv64Linux);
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

    fn decode_rv_j_disp(word: u32) -> i32 {
        let imm20 = ((word >> 31) & 1) << 20
            | ((word >> 12) & 0xff) << 12
            | ((word >> 20) & 1) << 11
            | ((word >> 21) & 0x3ff) << 1;
        ((imm20 << 11).cast_signed()) >> 11
    }

    #[test]
    fn relaxed_cond_branch_and_switch_span_over_4kib() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::Riscv64Linux);
        let nm = m.intern("far_br").unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp))
            .unwrap();
        let f = m.func_mut(fid);
        let cond = f
            .add_vreg(LirType::I8, crate::target::RegRole::General)
            .unwrap();
        f.vreg_mut(cond).assigned = Some(Allocation::Reg(PhysReg::gpr(10)));
        let scrut = f
            .add_vreg(LirType::I32, crate::target::RegRole::General)
            .unwrap();
        f.vreg_mut(scrut).assigned = Some(Allocation::Reg(PhysReg::gpr(11)));
        let pad_v = f
            .add_vreg(LirType::I32, crate::target::RegRole::General)
            .unwrap();
        f.vreg_mut(pad_v).assigned = Some(Allocation::Reg(PhysReg::gpr(12)));
        let entry = f.add_block(None, sp).unwrap();
        let pad_bb = f.add_block(None, sp).unwrap();
        let target_bb = f.add_block(None, sp).unwrap();
        f.entry = Some(entry);
        f.set_terminator(
            entry,
            LirTerm::CondBranch {
                cond,
                then_bb: target_bb,
                else_bb: pad_bb,
            },
        );
        // Emit >1200 instructions (>4800 bytes > 4 KiB B-type range) before target_bb.
        for _ in 0..1200 {
            f.append_inst(
                pad_bb,
                LirInstKind::ConstInt {
                    dst: pad_v,
                    value: 0,
                },
                sp,
            )
            .unwrap();
        }
        f.set_terminator(
            pad_bb,
            LirTerm::SwitchTable {
                scrutinee: scrut,
                default_bb: entry,
                cases: vec![(1, target_bb), (2, entry)],
            },
        );
        f.set_terminator(target_bb, LirTerm::Return(vec![]));

        let ef = emit_function(&m, m.func(fid)).unwrap();
        let words: Vec<u32> = ef
            .insts
            .iter()
            .map(|i| u32::from_le_bytes(i.bytes.as_slice().try_into().unwrap()))
            .collect();
        // Verify at least one forward `jal zero, +disp` with disp > 4096 and one backward `jal zero, -disp` with disp < -4096.
        let mut saw_forward = false;
        let mut saw_backward = false;
        for &w in &words {
            if (w & 0xfff) == 0x06f {
                let d = decode_rv_j_disp(w);
                if d > 4096 {
                    saw_forward = true;
                }
                if d < -4096 {
                    saw_backward = true;
                }
            }
        }
        assert!(saw_forward, "expected relaxed forward jal > +4 KiB");
        assert!(saw_backward, "expected relaxed backward jal < -4 KiB");
    }

    #[test]
    fn apply_patches_rejects_out_of_range_and_misaligned_jal() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::Riscv64Linux);
        let nm = m.intern("oob").unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp))
            .unwrap();
        let bb = m.func_mut(fid).add_block(None, sp).unwrap();
        m.func_mut(fid).entry = Some(bb);

        for bad_target in [1_048_576_u64, 3_u64] {
            let mut isel = Rv64Isel::new(&m, m.func(fid));
            let idx = isel.emit_w(rv_j(0x6F, ZERO, 0), sp);
            isel.block_offs.insert(bb, bad_target);
            isel.patches.push(RvPatch {
                inst_idx: idx,
                from_off: 0,
                target_bb: bb,
            });
            assert!(matches!(isel.apply_patches(), Err(Error::Codegen(_))));
        }
    }
}

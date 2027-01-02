//! Shared Motorola 8-bit hardware instruction emitter for M6800, M6805, and M6809.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
use crate::error::{Error, Result};
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::accum::{ACCUM_FP, ACCUM_SP};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_abs_branch_addr;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(in crate::isel) fn emit_function(
    module: &LirModule,
    func: &LirFunction,
    kind: MotoKind,
    base_addr: u64,
) -> Result<EmittedFunc> {
    emit_generic_function(module, func, Moto8Emitter { kind, base_addr })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::isel) enum MotoKind {
    M6800,
    M6805,
    M6809,
}

struct Moto8Emitter {
    kind: MotoKind,
    base_addr: u64,
}

const MOTO_PTR_HI: u8 = 0x30;
const MOTO_PTR_LO: u8 = 0x31;
const MOTO_TMP_HI: u8 = 0x32;
const MOTO_TMP_LO: u8 = 0x33;
const MOTO_CNT: u8 = 0x34;
const MOTO_VAL_HI: u8 = 0x35;
const MOTO_VAL_LO: u8 = 0x36;

impl Moto8Emitter {
    const fn hi(r: u8) -> u8 {
        0x20 + r * 2
    }

    const fn lo(r: u8) -> u8 {
        0x21 + r * 2
    }

    const fn imm_prefix(&self) -> u8 {
        match self.kind {
            MotoKind::M6800 | MotoKind::M6809 => 0x80,
            MotoKind::M6805 => 0xa0,
        }
    }

    const fn dir_prefix(&self) -> u8 {
        match self.kind {
            MotoKind::M6800 | MotoKind::M6809 => 0x90,
            MotoKind::M6805 => 0xb0,
        }
    }

    fn emit(code: &mut CodeEmitter, bytes: &[u8], span: Span) -> usize {
        code.push(bytes.to_vec(), span)
    }

    fn lda_imm(&self, code: &mut CodeEmitter, v: u8, span: Span) {
        Self::emit(code, &[self.imm_prefix() | 0x06, v], span);
    }

    fn lda_dir(&self, code: &mut CodeEmitter, zp: u8, span: Span) {
        Self::emit(code, &[self.dir_prefix() | 0x06, zp], span);
    }

    fn sta_dir(&self, code: &mut CodeEmitter, zp: u8, span: Span) {
        Self::emit(code, &[self.dir_prefix() | 0x07, zp], span);
    }

    fn alu_dir(&self, code: &mut CodeEmitter, sub: u8, zp: u8, span: Span) {
        Self::emit(code, &[self.dir_prefix() | sub, zp], span);
    }

    fn alu_imm(&self, code: &mut CodeEmitter, sub: u8, imm: u8, span: Span) {
        Self::emit(code, &[self.imm_prefix() | sub, imm], span);
    }

    /// Computes 16-bit BE `(MOTO_PTR_HI:MOTO_PTR_LO) = reg(base) + offset`.
    fn compute_ptr(&self, code: &mut CodeEmitter, base: u8, offset: i32, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit offset"
        )]
        let [hi, lo] = (offset as u16).to_be_bytes();
        self.lda_dir(code, Self::lo(base), span);
        self.alu_imm(code, 0x0b, lo, span); // ADD #lo
        self.sta_dir(code, MOTO_PTR_LO, span);
        self.lda_dir(code, Self::hi(base), span);
        Self::emit(code, &[0x24, 0x01], span); // BCC +1 (skip INCA 0x4c)
        Self::emit(code, &[0x4c], span); // INCA
        self.alu_imm(code, 0x0b, hi, span); // ADD #hi
        self.sta_dir(code, MOTO_PTR_HI, span);
    }

    /// Loads byte at `[MOTO_PTR + disp]` (`disp` = 0 or 1) into accumulator A.
    fn load_byte_from_ptr(&self, code: &mut CodeEmitter, disp: u8, span: Span) {
        match self.kind {
            MotoKind::M6800 => {
                Self::emit(code, &[0xfe, 0x00, MOTO_PTR_HI], span); // LDX ext 0x0030
                Self::emit(code, &[0xa6, disp], span); // LDA disp,X
            }
            MotoKind::M6805 | MotoKind::M6809 => {
                // Build 4-byte extended load trampoline at 0x0010: LDA ext16 [ptr+disp]; RTS.
                let (lda_ext, rts, jsr) = if self.kind == MotoKind::M6805 {
                    (0xc6, 0x81, 0xcd)
                } else {
                    (0xb6, 0x39, 0xbd)
                };
                self.lda_imm(code, lda_ext, span);
                self.sta_dir(code, 0x10, span);
                self.lda_dir(code, MOTO_PTR_LO, span);
                if disp != 0 {
                    self.alu_imm(code, 0x0b, disp, span);
                }
                self.sta_dir(code, 0x12, span);
                self.lda_dir(code, MOTO_PTR_HI, span);
                if disp != 0 {
                    Self::emit(code, &[0x24, 0x01], span);
                    Self::emit(code, &[0x4c], span);
                }
                self.sta_dir(code, 0x11, span);
                self.lda_imm(code, rts, span);
                self.sta_dir(code, 0x13, span);
                Self::emit(code, &[jsr, 0x00, 0x10], span); // JSR 0x0010 -> A = [EA+disp]
            }
        }
    }

    /// Stores byte from `val_zp` into `[MOTO_PTR + disp]`.
    fn store_byte_to_ptr(&self, code: &mut CodeEmitter, val_zp: u8, disp: u8, span: Span) {
        match self.kind {
            MotoKind::M6800 => {
                Self::emit(code, &[0xfe, 0x00, MOTO_PTR_HI], span); // LDX ext 0x0030
                self.lda_dir(code, val_zp, span);
                Self::emit(code, &[0xa7, disp], span); // STA disp,X
            }
            MotoKind::M6805 | MotoKind::M6809 => {
                // Build 4-byte extended store trampoline at 0x0014: STA ext16 [ptr+disp]; RTS.
                let (sta_ext, rts, jsr) = if self.kind == MotoKind::M6805 {
                    (0xc7, 0x81, 0xcd)
                } else {
                    (0xb7, 0x39, 0xbd)
                };
                self.lda_imm(code, sta_ext, span);
                self.sta_dir(code, 0x14, span);
                self.lda_dir(code, MOTO_PTR_LO, span);
                if disp != 0 {
                    self.alu_imm(code, 0x0b, disp, span);
                }
                self.sta_dir(code, 0x16, span);
                self.lda_dir(code, MOTO_PTR_HI, span);
                if disp != 0 {
                    Self::emit(code, &[0x24, 0x01], span);
                    Self::emit(code, &[0x4c], span);
                }
                self.sta_dir(code, 0x15, span);
                self.lda_imm(code, rts, span);
                self.sta_dir(code, 0x17, span);
                self.lda_dir(code, val_zp, span);
                Self::emit(code, &[jsr, 0x00, 0x14], span); // JSR 0x0014
            }
        }
    }

    fn emit_16bit_add_sub(
        &self,
        code: &mut CodeEmitter,
        is_sub: bool,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        let (alu_sub, adj_op) = if is_sub { (0x00, 0x4a) } else { (0x0b, 0x4c) }; // SUB+DECA / ADD+INCA
        self.lda_dir(code, Self::lo(lhs), span);
        self.alu_dir(code, alu_sub, Self::lo(rhs), span);
        self.sta_dir(code, MOTO_TMP_LO, span);
        self.lda_dir(code, Self::hi(lhs), span);
        Self::emit(code, &[0x24, 0x01], span); // BCC +1
        Self::emit(code, &[adj_op], span);
        self.alu_dir(code, alu_sub, Self::hi(rhs), span);
        self.sta_dir(code, Self::hi(dst), span);
        self.lda_dir(code, MOTO_TMP_LO, span);
        self.sta_dir(code, Self::lo(dst), span);
    }
}

impl TargetEmitter for Moto8Emitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        2
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // Save old FP at [SP - 2] (using our data stack so M6805 needs no PSHA!), set FP = SP, SP -= alloc_size.
        self.compute_ptr(code, ACCUM_SP, -2, span);
        self.lda_dir(code, Self::hi(ACCUM_FP), span);
        self.sta_dir(code, MOTO_VAL_HI, span);
        self.lda_dir(code, Self::lo(ACCUM_FP), span);
        self.sta_dir(code, MOTO_VAL_LO, span);
        self.store_byte_to_ptr(code, MOTO_VAL_HI, 0, span);
        self.store_byte_to_ptr(code, MOTO_VAL_LO, 1, span);

        self.lda_dir(code, Self::hi(ACCUM_SP), span);
        self.sta_dir(code, Self::hi(ACCUM_FP), span);
        self.lda_dir(code, Self::lo(ACCUM_SP), span);
        self.sta_dir(code, Self::lo(ACCUM_FP), span);

        #[expect(clippy::cast_possible_truncation, reason = "16-bit frame size")]
        let [hi, lo] = (alloc_size as u16).to_be_bytes();
        self.lda_dir(code, Self::lo(ACCUM_SP), span);
        self.alu_imm(code, 0x00, lo, span);
        self.sta_dir(code, Self::lo(ACCUM_SP), span);
        self.lda_dir(code, Self::hi(ACCUM_SP), span);
        Self::emit(code, &[0x24, 0x01], span);
        Self::emit(code, &[0x4a], span); // DECA
        self.alu_imm(code, 0x00, hi, span);
        self.sta_dir(code, Self::hi(ACCUM_SP), span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.lda_dir(code, Self::hi(ACCUM_FP), span);
        self.sta_dir(code, Self::hi(ACCUM_SP), span);
        self.lda_dir(code, Self::lo(ACCUM_FP), span);
        self.sta_dir(code, Self::lo(ACCUM_SP), span);
        self.compute_ptr(code, ACCUM_FP, -2, span);
        self.load_byte_from_ptr(code, 0, span);
        self.sta_dir(code, MOTO_TMP_HI, span);
        self.load_byte_from_ptr(code, 1, span);
        self.sta_dir(code, Self::lo(ACCUM_FP), span);
        self.lda_dir(code, MOTO_TMP_HI, span);
        self.sta_dir(code, Self::hi(ACCUM_FP), span);
        let rts = match self.kind {
            MotoKind::M6800 | MotoKind::M6809 => 0x39,
            MotoKind::M6805 => 0x81,
        };
        Self::emit(code, &[rts], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        let nop = match self.kind {
            MotoKind::M6800 => 0x01,
            MotoKind::M6805 => 0x9d,
            MotoKind::M6809 => 0x12,
        };
        Self::emit(code, &[nop], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        let halt = match self.kind {
            MotoKind::M6800 => 0x3e,
            MotoKind::M6805 => 0x8e,
            MotoKind::M6809 => 0x3f,
        };
        Self::emit(code, &[halt], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit big-endian immediate"
        )]
        let [hi, lo] = (imm as u16).to_be_bytes();
        self.lda_imm(code, hi, span);
        self.sta_dir(code, Self::hi(dst), span);
        self.lda_imm(code, lo, span);
        self.sta_dir(code, Self::lo(dst), span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        self.lda_dir(code, Self::hi(src), span);
        self.sta_dir(code, Self::hi(dst), span);
        self.lda_dir(code, Self::lo(src), span);
        self.sta_dir(code, Self::lo(dst), span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        code.push_with_fixup(
            vec![self.imm_prefix() | 0x06, 0],
            span,
            EmittedFixup {
                offset: 1,
                width: 1,
                target,
                kind: RelocKind::Other(21), // hi8
                addend,
                pc_relative: Some(false),
            },
        );
        self.sta_dir(code, Self::hi(dst), span);
        code.push_with_fixup(
            vec![self.imm_prefix() | 0x06, 0],
            span,
            EmittedFixup {
                offset: 1,
                width: 1,
                target,
                kind: RelocKind::Other(20), // lo8
                addend,
                pc_relative: Some(false),
            },
        );
        self.sta_dir(code, Self::lo(dst), span);
    }

    fn emit_load(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) {
        self.compute_ptr(code, base, offset, span);
        self.load_byte_from_ptr(code, 0, span);
        if matches!(size, MemSize::B1) {
            self.sta_dir(code, Self::lo(dst), span);
            self.lda_imm(code, 0, span);
        } else {
            self.sta_dir(code, MOTO_TMP_HI, span);
            self.load_byte_from_ptr(code, 1, span);
            self.sta_dir(code, Self::lo(dst), span);
            self.lda_dir(code, MOTO_TMP_HI, span);
        }
        self.sta_dir(code, Self::hi(dst), span);
    }

    fn emit_store(
        &mut self,
        code: &mut CodeEmitter,
        src: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) {
        self.lda_dir(code, Self::hi(src), span);
        self.sta_dir(code, MOTO_VAL_HI, span);
        self.lda_dir(code, Self::lo(src), span);
        self.sta_dir(code, MOTO_VAL_LO, span);
        self.compute_ptr(code, base, offset, span);
        if matches!(size, MemSize::B1) {
            self.store_byte_to_ptr(code, MOTO_VAL_LO, 0, span);
        } else {
            self.store_byte_to_ptr(code, MOTO_VAL_HI, 0, span);
            self.store_byte_to_ptr(code, MOTO_VAL_LO, 1, span);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "16-bit software ALU sequences for M6800/M6805/M6809"
    )]
    fn emit_alu(
        &mut self,
        code: &mut CodeEmitter,
        op: CoreAluOp,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        match op {
            CoreAluOp::Add => self.emit_16bit_add_sub(code, false, dst, lhs, rhs, span),
            CoreAluOp::Sub => self.emit_16bit_add_sub(code, true, dst, lhs, rhs, span),
            CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let sub = match op {
                    CoreAluOp::And => 0x04,
                    CoreAluOp::Or => 0x0a,
                    _ => 0x08,
                };
                self.lda_dir(code, Self::lo(lhs), span);
                self.alu_dir(code, sub, Self::lo(rhs), span);
                self.sta_dir(code, MOTO_TMP_LO, span);
                self.lda_dir(code, Self::hi(lhs), span);
                self.alu_dir(code, sub, Self::hi(rhs), span);
                self.sta_dir(code, Self::hi(dst), span);
                self.lda_dir(code, MOTO_TMP_LO, span);
                self.sta_dir(code, Self::lo(dst), span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                self.lda_dir(code, Self::hi(lhs), span);
                self.sta_dir(code, MOTO_TMP_HI, span);
                self.lda_dir(code, Self::lo(lhs), span);
                self.sta_dir(code, MOTO_TMP_LO, span);
                self.lda_dir(code, Self::lo(rhs), span);
                self.alu_imm(code, 0x04, 0x0f, span); // AND #15
                self.sta_dir(code, MOTO_CNT, span);
                let loop_off = code.byte_offset;
                self.lda_dir(code, MOTO_CNT, span);
                let beq_idx = Self::emit(code, &[0x27, 0x00], span); // BEQ done
                let beq_after = code.byte_offset;
                match op {
                    CoreAluOp::Shl => {
                        self.lda_dir(code, MOTO_TMP_HI, span);
                        Self::emit(code, &[0x48], span); // ASLA
                        self.sta_dir(code, MOTO_TMP_HI, span);
                        self.lda_dir(code, MOTO_TMP_LO, span);
                        Self::emit(code, &[0x48], span); // ASLA (bit7 -> C)
                        self.sta_dir(code, MOTO_TMP_LO, span);
                        Self::emit(code, &[0x24, 0x06], span); // BCC +6 (skip LDA+ORA+STA = 6 bytes)
                        self.lda_dir(code, MOTO_TMP_HI, span);
                        self.alu_imm(code, 0x0a, 0x01, span);
                        self.sta_dir(code, MOTO_TMP_HI, span);
                    }
                    CoreAluOp::LShr => {
                        self.lda_dir(code, MOTO_TMP_LO, span);
                        Self::emit(code, &[0x44], span); // LSRA
                        self.sta_dir(code, MOTO_TMP_LO, span);
                        self.lda_dir(code, MOTO_TMP_HI, span);
                        Self::emit(code, &[0x44], span); // LSRA (bit0 -> C)
                        self.sta_dir(code, MOTO_TMP_HI, span);
                        Self::emit(code, &[0x24, 0x06], span); // BCC +6
                        self.lda_dir(code, MOTO_TMP_LO, span);
                        self.alu_imm(code, 0x0a, 0x80, span);
                        self.sta_dir(code, MOTO_TMP_LO, span);
                    }
                    _ => {
                        self.lda_dir(code, MOTO_TMP_LO, span);
                        Self::emit(code, &[0x44], span); // LSRA
                        self.sta_dir(code, MOTO_TMP_LO, span);
                        self.lda_dir(code, MOTO_TMP_HI, span);
                        self.sta_dir(code, MOTO_VAL_HI, span); // save old sign
                        Self::emit(code, &[0x44], span); // LSRA (bit0 -> C)
                        self.sta_dir(code, MOTO_TMP_HI, span);
                        Self::emit(code, &[0x24, 0x06], span); // BCC +6
                        self.lda_dir(code, MOTO_TMP_LO, span);
                        self.alu_imm(code, 0x0a, 0x80, span);
                        self.sta_dir(code, MOTO_TMP_LO, span);
                        self.lda_dir(code, MOTO_VAL_HI, span);
                        self.alu_imm(code, 0x04, 0x80, span);
                        Self::emit(code, &[0x27, 0x06], span); // BEQ +6
                        self.lda_dir(code, MOTO_TMP_HI, span);
                        self.alu_imm(code, 0x0a, 0x80, span);
                        self.sta_dir(code, MOTO_TMP_HI, span);
                    }
                }
                self.lda_dir(code, MOTO_CNT, span);
                Self::emit(code, &[0x4a], span); // DECA
                self.sta_dir(code, MOTO_CNT, span);
                let bra_after = code.byte_offset + 2;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short backward loop"
                )]
                let back = (loop_off as i64 - bra_after as i64) as i8;
                Self::emit(code, &[0x20, back.cast_unsigned()], span); // BRA loop
                let done_off = code.byte_offset;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short forward skip"
                )]
                let fwd = (done_off as i64 - beq_after as i64) as i8;
                #[expect(clippy::indexing_slicing, reason = "BEQ is 2 bytes")]
                {
                    code.insts[beq_idx].bytes[1] = fwd.cast_unsigned();
                }
                self.lda_dir(code, MOTO_TMP_HI, span);
                self.sta_dir(code, Self::hi(dst), span);
                self.lda_dir(code, MOTO_TMP_LO, span);
                self.sta_dir(code, Self::lo(dst), span);
            }
        }
    }

    fn emit_mul_div(
        &mut self,
        _code: &mut CodeEmitter,
        _op: MulDivOp,
        _dst: u8,
        _lhs: u8,
        _rhs: u8,
        _span: Span,
    ) -> bool {
        false
    }

    fn emit_cmp(
        &mut self,
        code: &mut CodeEmitter,
        pred: CmpKind,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        match pred {
            CmpKind::Eq => {
                self.lda_dir(code, Self::lo(lhs), span);
                self.alu_dir(code, 0x08, Self::lo(rhs), span); // EOR
                self.sta_dir(code, MOTO_TMP_LO, span);
                self.lda_dir(code, Self::hi(lhs), span);
                self.alu_dir(code, 0x08, Self::hi(rhs), span);
                self.alu_dir(code, 0x0a, MOTO_TMP_LO, span); // ORA
                Self::emit(code, &[0x26, 0x04], span); // BNE +4 (skip LDA #1 + BRA +2)
                self.lda_imm(code, 1, span);
                Self::emit(code, &[0x20, 0x02], span); // BRA +2 (skip LDA #0)
                self.lda_imm(code, 0, span);
                self.sta_dir(code, Self::lo(dst), span);
                self.lda_imm(code, 0, span);
                self.sta_dir(code, Self::hi(dst), span);
            }
            CmpKind::Ult | CmpKind::Slt => {
                self.lda_dir(code, Self::hi(lhs), span);
                if pred == CmpKind::Slt {
                    self.alu_imm(code, 0x08, 0x80, span);
                }
                self.sta_dir(code, MOTO_TMP_HI, span);
                self.lda_dir(code, Self::hi(rhs), span);
                if pred == CmpKind::Slt {
                    self.alu_imm(code, 0x08, 0x80, span);
                }
                self.sta_dir(code, MOTO_VAL_HI, span);

                // Compare high bytes first: if hi_lhs < hi_rhs -> true (1), if hi_lhs > hi_rhs -> false (0), else compare low bytes.
                self.lda_dir(code, MOTO_TMP_HI, span);
                self.alu_dir(code, 0x01, MOTO_VAL_HI, span); // CMP hi_rhs (C=1 iff hi_lhs < hi_rhs)
                Self::emit(code, &[0x25, 0x0c], span); // BCS -> set_true (+12 bytes: BNE(2)+LDA(2)+CMP(2)+BCS(2)+LDA(2)+BRA(2))
                Self::emit(code, &[0x26, 0x06], span); // BNE -> set_false (+6 bytes: LDA(2)+CMP(2)+BCS(2))
                self.lda_dir(code, Self::lo(lhs), span);
                self.alu_dir(code, 0x01, Self::lo(rhs), span); // CMP lo_rhs
                Self::emit(code, &[0x25, 0x04], span); // BCS -> set_true (+4 bytes: LDA #0(2) + BRA(2))
                // set_false:
                self.lda_imm(code, 0, span);
                Self::emit(code, &[0x20, 0x02], span); // BRA +2 (over LDA #1)
                // set_true:
                self.lda_imm(code, 1, span);
                self.sta_dir(code, Self::lo(dst), span);
                self.lda_imm(code, 0, span);
                self.sta_dir(code, Self::hi(dst), span);
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let jmp = match self.kind {
            MotoKind::M6800 | MotoKind::M6809 => 0x7e,
            MotoKind::M6805 => 0xcc,
        };
        let idx = Self::emit(code, &[jmp, 0, 0], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        self.lda_dir(code, Self::lo(cond), span);
        self.alu_dir(code, 0x0a, Self::hi(cond), span); // ORA hi (Z=1 iff cond==0)
        Self::emit(code, &[0x27, 0x03], span); // BEQ +3 (skip 3-byte JMP)
        self.emit_jump(code, span)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "Motorola JMP ext16 is always 3 bytes"
    )]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit big-endian M680x code address"
        )]
        let addr =
            checked_abs_branch_addr("M680x", self.base_addr.saturating_add(target_offset), 0, 16)?
                as u16;
        bytes[1..3].copy_from_slice(&addr.to_be_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((1, 2, RelocKind::Other(1)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        let jsr = match self.kind {
            MotoKind::M6800 | MotoKind::M6809 => 0xbd,
            MotoKind::M6805 => 0xcd,
        };
        code.push_with_fixup(
            vec![jsr, 0, 0],
            span,
            EmittedFixup {
                offset: 1,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(1),
                addend: 0,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // M6805 has no general stack push or indexed jump instruction; reject cleanly.
        if self.kind == MotoKind::M6805 {
            return Err(Error::Unsupported(
                "M6805 does not support register-indirect function calls",
            ));
        }
        // M6800/M6809 RTS pops hi then lo. Push ret_lo, ret_hi, target_lo, target_hi, then RTS.
        let push_a: &[u8] = if self.kind == MotoKind::M6800 {
            &[0x36] // PSHA
        } else {
            &[0x34, 0x02] // PSHS A
        };
        let ret_lbl = code.alloc_local_label();
        let lo_idx = Self::emit(code, &[0x86, 0x00], span); // LDA #ret_lo
        code.add_local_fixup(
            lo_idx,
            LocalLabelFixup {
                offset: 1,
                width: 1,
                label_id: ret_lbl,
                kind: RelocKind::Other(20),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        Self::emit(code, push_a, span);
        let hi_idx = Self::emit(code, &[0x86, 0x00], span); // LDA #ret_hi
        code.add_local_fixup(
            hi_idx,
            LocalLabelFixup {
                offset: 1,
                width: 1,
                label_id: ret_lbl,
                kind: RelocKind::Other(21),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        Self::emit(code, push_a, span);
        self.lda_dir(code, Self::lo(target_reg), span);
        Self::emit(code, push_a, span);
        self.lda_dir(code, Self::hi(target_reg), span);
        Self::emit(code, push_a, span);
        Self::emit(code, &[0x39], span); // RTS -> jumps to target_reg
        let ret_off = code.byte_offset;
        let nop: &[u8] = if self.kind == MotoKind::M6800 {
            &[0x01]
        } else {
            &[0x12]
        };
        let ret_idx = Self::emit(code, nop, span);
        code.attach_local_label(ret_idx, ret_lbl);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit Motorola code address"
        )]
        let ret_addr = self.base_addr.wrapping_add(ret_off) as u16;
        let [rhi, rlo] = ret_addr.to_be_bytes();
        #[expect(clippy::indexing_slicing, reason = "LDA #imm8 is 2 bytes")]
        {
            code.insts[lo_idx].bytes[1] = rlo;
            code.insts[hi_idx].bytes[1] = rhi;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_16bit_overflow() {
        let mut em = Moto8Emitter {
            kind: MotoKind::M6809,
            base_addr: 0,
        };
        let mut buf = [0x7e, 0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0xffff, false).is_ok());
        assert_eq!(buf, [0x7e, 0xff, 0xff]);
        assert!(em.patch_branch(&mut buf, 0, 0x1_0000, false).is_err());
    }
}

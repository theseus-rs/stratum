//! WDC 65C816 (`wdc65816-unknown-elf`) hardware instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::accum::{ACCUM_FP, ACCUM_SP};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_abs_branch_addr;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(
    module: &LirModule,
    func: &LirFunction,
    base_addr: u64,
) -> Result<EmittedFunc> {
    emit_generic_function(module, func, Wdc65816Emitter { base_addr })
}

struct Wdc65816Emitter {
    base_addr: u64,
}

const W816_TMP0: u8 = 0x30;
const W816_TMP1: u8 = 0x32;
const W816_TMP2: u8 = 0x34;

impl Wdc65816Emitter {
    const fn dp(r: u8) -> u8 {
        0x20 + r * 2
    }

    fn emit(code: &mut CodeEmitter, bytes: &[u8], span: Span) -> usize {
        code.push(bytes.to_vec(), span)
    }

    fn emit_lda_imm16(code: &mut CodeEmitter, val: u16, span: Span) -> usize {
        let [lo, hi] = val.to_le_bytes();
        code.push(vec![0xa9, lo, hi], span)
    }

    /// Emits 16-bit rotate-left-through-carry `ROL W816_TMP0` using `LDA tmp0; ADC tmp0; STA tmp0`.
    fn emit_rol_tmp0(code: &mut CodeEmitter, span: Span) {
        Self::emit(code, &[0xa5, W816_TMP0], span);
        Self::emit(code, &[0x65, W816_TMP0], span);
        Self::emit(code, &[0x85, W816_TMP0], span);
    }
}

impl TargetEmitter for Wdc65816Emitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        0
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // Save 16-bit FP on hardware stack, FP = SP, SP -= alloc_size.
        Self::emit(code, &[0xa5, Self::dp(ACCUM_FP)], span);
        Self::emit(code, &[0x48], span); // PHA (16-bit)
        Self::emit(code, &[0xa5, Self::dp(ACCUM_SP)], span);
        Self::emit(code, &[0x85, Self::dp(ACCUM_FP)], span);
        #[expect(clippy::cast_possible_truncation, reason = "16-bit frame size")]
        let [lo, hi] = (alloc_size as u16).to_le_bytes();
        Self::emit(code, &[0x38], span); // SEC
        Self::emit(code, &[0xe9, lo, hi], span); // SBC #alloc_size
        Self::emit(code, &[0x85, Self::dp(ACCUM_SP)], span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit(code, &[0xa5, Self::dp(ACCUM_FP)], span);
        Self::emit(code, &[0x85, Self::dp(ACCUM_SP)], span);
        Self::emit(code, &[0x68], span); // PLA (16-bit)
        Self::emit(code, &[0x85, Self::dp(ACCUM_FP)], span);
        Self::emit(code, &[0x60], span); // RTS
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, &[0xea], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, &[0xdb], span); // STP -> halt
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "16-bit immediate")]
        Self::emit_lda_imm16(code, imm as u16, span);
        Self::emit(code, &[0x85, Self::dp(dst)], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit(code, &[0xa5, Self::dp(src)], span);
        Self::emit(code, &[0x85, Self::dp(dst)], span);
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
            vec![0xa9, 0, 0],
            span,
            EmittedFixup {
                offset: 1,
                width: 2,
                target,
                kind: RelocKind::Other(1),
                addend,
                pc_relative: Some(false),
            },
        );
        Self::emit(code, &[0x85, Self::dp(dst)], span);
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
        // Compute EA in A, transfer to D via TCD, load from DP $00, restore D = 0!
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit offset"
        )]
        let [lo, hi] = (offset as u16).to_le_bytes();
        Self::emit(code, &[0x18], span); // CLC
        Self::emit(code, &[0xa5, Self::dp(base)], span);
        Self::emit(code, &[0x69, lo, hi], span); // ADC #off
        Self::emit(code, &[0x5b], span); // TCD (D = EA)
        Self::emit(code, &[0xa5, 0x00], span); // LDA $00 (reads [EA])
        Self::emit(code, &[0xaa], span); // TAX (preserve loaded word in 16-bit X)
        Self::emit_lda_imm16(code, 0, span);
        Self::emit(code, &[0x5b], span); // TCD (restore D = 0)
        Self::emit(code, &[0x8a], span); // TXA
        if matches!(size, MemSize::B1) {
            Self::emit(code, &[0x29, 0xff, 0x00], span); // AND #0x00ff
        }
        Self::emit(code, &[0x85, Self::dp(dst)], span);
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
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit offset"
        )]
        let [lo, hi] = (offset as u16).to_le_bytes();
        Self::emit(code, &[0xa6, Self::dp(src)], span); // LDX src (save value in X)
        Self::emit(code, &[0x18], span);
        Self::emit(code, &[0xa5, Self::dp(base)], span);
        Self::emit(code, &[0x69, lo, hi], span);
        Self::emit(code, &[0x5b], span); // TCD (D = EA)
        if matches!(size, MemSize::B1) {
            Self::emit(code, &[0xe2, 0x20], span); // SEP #0x20 (8-bit A)
            Self::emit(code, &[0x8a], span); // TXA (low byte)
            Self::emit(code, &[0x85, 0x00], span); // STA $00 (writes 1 byte)
            Self::emit(code, &[0xc2, 0x20], span); // REP #0x20 (restore 16-bit A)
        } else {
            Self::emit(code, &[0x8a], span); // TXA
            Self::emit(code, &[0x85, 0x00], span); // STA $00 (writes 2 bytes)
        }
        Self::emit_lda_imm16(code, 0, span);
        Self::emit(code, &[0x5b], span); // TCD (restore D = 0)
    }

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
            CoreAluOp::Add => {
                Self::emit(code, &[0x18], span); // CLC
                Self::emit(code, &[0xa5, Self::dp(lhs)], span);
                Self::emit(code, &[0x65, Self::dp(rhs)], span);
                Self::emit(code, &[0x85, Self::dp(dst)], span);
            }
            CoreAluOp::Sub => {
                Self::emit(code, &[0x38], span); // SEC
                Self::emit(code, &[0xa5, Self::dp(lhs)], span);
                Self::emit(code, &[0xe5, Self::dp(rhs)], span);
                Self::emit(code, &[0x85, Self::dp(dst)], span);
            }
            CoreAluOp::And => {
                Self::emit(code, &[0xa5, Self::dp(lhs)], span);
                Self::emit(code, &[0x25, Self::dp(rhs)], span);
                Self::emit(code, &[0x85, Self::dp(dst)], span);
            }
            CoreAluOp::Or => {
                Self::emit(code, &[0xa5, Self::dp(lhs)], span);
                Self::emit(code, &[0x05, Self::dp(rhs)], span);
                Self::emit(code, &[0x85, Self::dp(dst)], span);
            }
            CoreAluOp::Xor => {
                Self::emit(code, &[0xa5, Self::dp(lhs)], span);
                Self::emit(code, &[0x45, Self::dp(rhs)], span);
                Self::emit(code, &[0x85, Self::dp(dst)], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                Self::emit(code, &[0xa5, Self::dp(lhs)], span);
                Self::emit(code, &[0x85, W816_TMP0], span);
                Self::emit(code, &[0xa5, Self::dp(rhs)], span);
                Self::emit(code, &[0x29, 0x0f, 0x00], span); // AND #15
                Self::emit(code, &[0x85, W816_TMP1], span); // outer count
                let outer_off = code.byte_offset;
                Self::emit(code, &[0xa5, W816_TMP1], span);
                let beq_done_idx = Self::emit(code, &[0xf0, 0x00], span);
                let beq_done_after = code.byte_offset;
                if op == CoreAluOp::Shl {
                    Self::emit(code, &[0x18], span); // CLC
                    Self::emit_rol_tmp0(code, span);
                } else {
                    // 16 left-rotates through C shifts right by 1 bit!
                    if op == CoreAluOp::LShr {
                        Self::emit(code, &[0x18], span); // C = 0
                    } else {
                        // Set C = bit15(tmp0): C = 1 iff tmp0 >= 0x8000 (CMP #0x8000)!
                        Self::emit(code, &[0xa5, W816_TMP0], span);
                        Self::emit(code, &[0xc9, 0x00, 0x80], span);
                    }
                    Self::emit(code, &[0xa2, 0x10, 0x00], span); // LDX #16
                    let inner_off = code.byte_offset;
                    Self::emit_rol_tmp0(code, span);
                    Self::emit(code, &[0xca], span); // DEX
                    let bne_after = code.byte_offset + 2;
                    #[expect(
                        clippy::cast_possible_wrap,
                        clippy::cast_possible_truncation,
                        reason = "short inner loop"
                    )]
                    let iback = (inner_off as i64 - bne_after as i64) as i8;
                    Self::emit(code, &[0xd0, iback.cast_unsigned()], span);
                }
                Self::emit(code, &[0xa5, W816_TMP1], span);
                Self::emit(code, &[0x3a], span); // DEC A
                Self::emit(code, &[0x85, W816_TMP1], span);
                let bra_after = code.byte_offset + 2;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short outer loop"
                )]
                let oback = (outer_off as i64 - bra_after as i64) as i8;
                Self::emit(code, &[0x80, oback.cast_unsigned()], span); // BRA outer
                let done_off = code.byte_offset;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short forward skip"
                )]
                let fwd = (done_off as i64 - beq_done_after as i64) as i8;
                #[expect(clippy::indexing_slicing, reason = "BEQ is 2 bytes")]
                {
                    code.insts[beq_done_idx].bytes[1] = fwd.cast_unsigned();
                }
                Self::emit(code, &[0xa5, W816_TMP0], span);
                Self::emit(code, &[0x85, Self::dp(dst)], span);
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
                Self::emit(code, &[0xa5, Self::dp(lhs)], span);
                Self::emit(code, &[0xc5, Self::dp(rhs)], span); // CMP rhs
                Self::emit(code, &[0xd0, 0x05], span); // BNE +5 (over LDA #1 (3) + BRA +3 (2))
                Self::emit_lda_imm16(code, 1, span);
                Self::emit(code, &[0x80, 0x03], span); // BRA +3 (over LDA #0 (3))
                Self::emit_lda_imm16(code, 0, span);
                Self::emit(code, &[0x85, Self::dp(dst)], span);
            }
            CmpKind::Ult | CmpKind::Slt => {
                Self::emit(code, &[0xa5, Self::dp(lhs)], span);
                if pred == CmpKind::Slt {
                    Self::emit(code, &[0x49, 0x00, 0x80], span);
                    Self::emit(code, &[0x85, W816_TMP0], span);
                    Self::emit(code, &[0xa5, Self::dp(rhs)], span);
                    Self::emit(code, &[0x49, 0x00, 0x80], span);
                    Self::emit(code, &[0x85, W816_TMP2], span);
                    Self::emit(code, &[0xa5, W816_TMP0], span);
                    Self::emit(code, &[0xc5, W816_TMP2], span);
                } else {
                    Self::emit(code, &[0xc5, Self::dp(rhs)], span);
                }
                // C = 0 iff lhs < rhs (BCS skips true branch).
                Self::emit(code, &[0xb0, 0x05], span); // BCS +5
                Self::emit_lda_imm16(code, 1, span);
                Self::emit(code, &[0x80, 0x03], span);
                Self::emit_lda_imm16(code, 0, span);
                Self::emit(code, &[0x85, Self::dp(dst)], span);
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit(code, &[0x4c, 0, 0], span); // JMP abs16
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::emit(code, &[0xa5, Self::dp(cond)], span); // LDA cond (sets Z)
        Self::emit(code, &[0xf0, 0x03], span); // BEQ +3 (skip JMP)
        self.emit_jump(code, span)
    }

    #[expect(clippy::indexing_slicing, reason = "JMP abs16 is always 3 bytes")]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit WDC 65816 code address"
        )]
        let addr = checked_abs_branch_addr(
            "WDC 65816",
            self.base_addr.saturating_add(target_offset),
            0,
            16,
        )? as u16;
        bytes[1..3].copy_from_slice(&addr.to_le_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((1, 2, RelocKind::Other(1)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            vec![0x20, 0, 0],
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
        // WDC65816 16-bit RTS pops `pc - 1` and adds 1. Push `ret_lbl - 1`, then push
        // `target_reg - 1`, then `RTS` to transfer control with `ret_lbl - 1` on stack.
        let ret_lbl = code.alloc_local_label();
        let ret_imm_idx = Self::emit(code, &[0xa9, 0, 0], span); // LDA #(ret_lbl - 1)
        code.add_local_fixup(
            ret_imm_idx,
            LocalLabelFixup {
                offset: 1,
                width: 2,
                label_id: ret_lbl,
                kind: RelocKind::Other(1),
                addend: -1,
                pc_relative: Some(false),
            },
        );
        Self::emit(code, &[0x48], span); // PHA
        Self::emit(code, &[0xa5, Self::dp(target_reg)], span); // LDA dp(target_reg)
        Self::emit(code, &[0x3a], span); // DEC A
        Self::emit(code, &[0x48], span); // PHA
        Self::emit(code, &[0x60], span); // RTS -> target_reg
        let ret_off = code.byte_offset;
        let ret_idx = Self::emit(code, &[0xea], span); // NOP (ret_lbl)
        code.attach_local_label(ret_idx, ret_lbl);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit WDC65816 code address"
        )]
        let ret_m1 = self.base_addr.wrapping_add(ret_off).wrapping_sub(1) as u16;
        #[expect(clippy::indexing_slicing, reason = "LDA #imm16 is 3 bytes")]
        code.insts[ret_imm_idx].bytes[1..3].copy_from_slice(&ret_m1.to_le_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_16bit_overflow() {
        let mut em = Wdc65816Emitter { base_addr: 0 };
        let mut buf = [0x4c, 0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0xffff, false).is_ok());
        assert_eq!(buf, [0x4c, 0xff, 0xff]);
        assert!(em.patch_branch(&mut buf, 0, 0x1_0000, false).is_err());
    }
}

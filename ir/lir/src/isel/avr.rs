//! Atmel AVR (`avr-unknown-elf`) 16-bit register-pair hardware instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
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
    emit_generic_function(module, func, AvrEmitter { base_addr })
}

struct AvrEmitter {
    base_addr: u64,
}

const AVR_SP_PAIR: u8 = 0; // r0:r1 software data stack pointer
const AVR_TMP_PAIR: u8 = 1; // r2:r3 unallocated internal scratch pair
const AVR_FP_PAIR: u8 = 14; // r28:r29 (Y) frame pointer

impl AvrEmitter {
    fn emit_w(code: &mut CodeEmitter, w: u16, span: Span) -> usize {
        code.push(w.to_le_bytes().to_vec(), span)
    }

    fn emit_w2(code: &mut CodeEmitter, w0: u16, w1: u16, span: Span) -> usize {
        let mut v = Vec::with_capacity(4);
        v.extend_from_slice(&w0.to_le_bytes());
        v.extend_from_slice(&w1.to_le_bytes());
        code.push(v, span)
    }

    fn op_rr(base: u16, d: u8, r: u8) -> u16 {
        base | ((u16::from(r) & 0x10) << 5) | (u16::from(d) << 4) | (u16::from(r) & 0x0f)
    }

    fn ldi(d_hi: u8, k: u8) -> u16 {
        0xe000 | ((u16::from(k) & 0xf0) << 4) | (u16::from(d_hi - 16) << 4) | (u16::from(k) & 0x0f)
    }

    fn push_r(r: u8) -> u16 {
        0x920f | (u16::from(r) << 4)
    }

    fn pop_r(r: u8) -> u16 {
        0x900f | (u16::from(r) << 4)
    }

    fn movw(dp: u8, sp: u8) -> u16 {
        0x0100 | (u16::from(dp) << 4) | u16::from(sp)
    }

    fn load_pair_imm(code: &mut CodeEmitter, pair: u8, val: u16, span: Span) {
        let [lo, hi] = val.to_le_bytes();
        if pair >= 8 {
            Self::emit_w(code, Self::ldi(pair * 2, lo), span);
            Self::emit_w(code, Self::ldi(pair * 2 + 1, hi), span);
        } else {
            Self::emit_w(code, Self::push_r(30), span);
            Self::emit_w(code, Self::push_r(31), span);
            Self::emit_w(code, Self::ldi(30, lo), span);
            Self::emit_w(code, Self::ldi(31, hi), span);
            Self::emit_w(code, Self::movw(pair, 15), span);
            Self::emit_w(code, Self::pop_r(31), span);
            Self::emit_w(code, Self::pop_r(30), span);
        }
    }

    /// Computes `Z (r30:r31) = pair(base) + offset` preserving all registers except Z.
    fn compute_z_addr(code: &mut CodeEmitter, base: u8, offset: i32, span: Span) {
        Self::emit_w(code, Self::movw(15, base), span);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit SRAM offset"
        )]
        let off = offset as u16;
        if off != 0 {
            let [lo, hi] = off.to_le_bytes();
            Self::emit_w(code, Self::push_r(16), span);
            Self::emit_w(code, Self::ldi(16, lo), span);
            Self::emit_w(code, Self::op_rr(0x0c00, 30, 16), span); // add r30, r16
            Self::emit_w(code, Self::ldi(16, hi), span);
            Self::emit_w(code, Self::op_rr(0x1c00, 31, 16), span); // adc r31, r16
            Self::emit_w(code, Self::pop_r(16), span);
        }
    }
}

impl TargetEmitter for AvrEmitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        0
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        Self::emit_w(code, Self::push_r(28), span);
        Self::emit_w(code, Self::push_r(29), span);
        Self::emit_w(code, Self::movw(AVR_FP_PAIR, AVR_SP_PAIR), span);
        #[expect(clippy::cast_possible_truncation, reason = "16-bit AVR frame size")]
        let [lo, hi] = (alloc_size as u16).to_le_bytes();
        Self::emit_w(code, Self::push_r(16), span);
        Self::emit_w(code, Self::ldi(16, lo), span);
        Self::emit_w(code, Self::op_rr(0x1800, 0, 16), span); // sub r0, r16
        Self::emit_w(code, Self::ldi(16, hi), span);
        Self::emit_w(code, Self::op_rr(0x0800, 1, 16), span); // sbc r1, r16
        Self::emit_w(code, Self::pop_r(16), span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit_w(code, Self::movw(AVR_SP_PAIR, AVR_FP_PAIR), span);
        Self::emit_w(code, Self::pop_r(29), span);
        Self::emit_w(code, Self::pop_r(28), span);
        Self::emit_w(code, 0x9508, span); // ret
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0x0000, span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0x9598, span); // break
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "16-bit AVR immediate")]
        Self::load_pair_imm(code, dst, imm as u16, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit_w(code, Self::movw(dst, src), span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Load 16-bit symbol address via Z (r30:r31) with HI/LO fixups, then movw dst, Z.
        Self::emit_w(code, Self::push_r(30), span);
        Self::emit_w(code, Self::push_r(31), span);
        code.push_with_fixup(
            Self::ldi(30, 0).to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 2,
                target,
                kind: RelocKind::Other(6), // R_AVR_LO8_LDI
                addend,
                pc_relative: Some(false),
            },
        );
        code.push_with_fixup(
            Self::ldi(31, 0).to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 2,
                target,
                kind: RelocKind::Other(7), // R_AVR_HI8_LDI
                addend,
                pc_relative: Some(false),
            },
        );
        Self::emit_w(code, Self::movw(dst, 15), span);
        Self::emit_w(code, Self::pop_r(31), span);
        Self::emit_w(code, Self::pop_r(30), span);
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
        Self::emit_w(code, Self::push_r(30), span);
        Self::emit_w(code, Self::push_r(31), span);
        Self::compute_z_addr(code, base, offset, span);
        // Load into AVR_TMP_PAIR (r2:r3), then pop Z, then movw dst, AVR_TMP_PAIR.
        Self::emit_w(code, 0x9001 | (2 << 4), span); // ld r2, Z+
        if matches!(size, MemSize::B1) {
            Self::emit_w(code, Self::op_rr(0x2400, 3, 3), span); // eor r3, r3
        } else {
            Self::emit_w(code, 0x8000 | (3 << 4), span); // ld r3, Z
        }
        Self::emit_w(code, Self::pop_r(31), span);
        Self::emit_w(code, Self::pop_r(30), span);
        Self::emit_w(code, Self::movw(dst, AVR_TMP_PAIR), span);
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
        Self::emit_w(code, Self::movw(AVR_TMP_PAIR, src), span);
        Self::emit_w(code, Self::push_r(30), span);
        Self::emit_w(code, Self::push_r(31), span);
        Self::compute_z_addr(code, base, offset, span);
        Self::emit_w(code, 0x9201 | (2 << 4), span); // st Z+, r2
        if !matches!(size, MemSize::B1) {
            Self::emit_w(code, 0x8200 | (3 << 4), span); // st Z, r3
        }
        Self::emit_w(code, Self::pop_r(31), span);
        Self::emit_w(code, Self::pop_r(30), span);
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
        // Copy lhs -> r16:r17, rhs -> r18:r19 (saving r16..r19), compute into r16:r17, stage via r2:r3.
        Self::emit_w(code, Self::movw(AVR_TMP_PAIR, lhs), span);
        Self::emit_w(code, Self::push_r(16), span);
        Self::emit_w(code, Self::push_r(17), span);
        Self::emit_w(code, Self::push_r(18), span);
        Self::emit_w(code, Self::push_r(19), span);
        Self::emit_w(code, Self::movw(9, rhs), span); // r18:r19 = rhs
        Self::emit_w(code, Self::movw(8, AVR_TMP_PAIR), span); // r16:r17 = lhs

        match op {
            CoreAluOp::Add => {
                Self::emit_w(code, Self::op_rr(0x0c00, 16, 18), span); // add r16, r18
                Self::emit_w(code, Self::op_rr(0x1c00, 17, 19), span); // adc r17, r19
            }
            CoreAluOp::Sub => {
                Self::emit_w(code, Self::op_rr(0x1800, 16, 18), span); // sub r16, r18
                Self::emit_w(code, Self::op_rr(0x0800, 17, 19), span); // sbc r17, r19
            }
            CoreAluOp::And => {
                Self::emit_w(code, Self::op_rr(0x2000, 16, 18), span);
                Self::emit_w(code, Self::op_rr(0x2000, 17, 19), span);
            }
            CoreAluOp::Or => {
                Self::emit_w(code, Self::op_rr(0x2800, 16, 18), span);
                Self::emit_w(code, Self::op_rr(0x2800, 17, 19), span);
            }
            CoreAluOp::Xor => {
                Self::emit_w(code, Self::op_rr(0x2400, 16, 18), span);
                Self::emit_w(code, Self::op_rr(0x2400, 17, 19), span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                Self::emit_w(code, 0x702f, span); // andi r18, 15
                // loop: cpi r18, 0; breq +4 words; <shift 2 words>; dec r18; rjmp -5 words
                Self::emit_w(code, 0x3020, span); // cpi r18, 0
                Self::emit_w(code, 0xf021, span); // breq +4 words
                match op {
                    CoreAluOp::Shl => {
                        Self::emit_w(code, Self::op_rr(0x0c00, 16, 16), span); // lsl r16
                        Self::emit_w(code, Self::op_rr(0x1c00, 17, 17), span); // rol r17
                    }
                    CoreAluOp::LShr => {
                        Self::emit_w(code, 0x9406 | (17 << 4), span); // lsr r17
                        Self::emit_w(code, 0x9407 | (16 << 4), span); // ror r16
                    }
                    _ => {
                        Self::emit_w(code, 0x9405 | (17 << 4), span); // asr r17
                        Self::emit_w(code, 0x9407 | (16 << 4), span); // ror r16
                    }
                }
                Self::emit_w(code, 0x940a | (18 << 4), span); // dec r18
                Self::emit_w(code, 0xcffa, span); // rjmp -6 words
            }
        }

        Self::emit_w(code, Self::movw(AVR_TMP_PAIR, 8), span);
        Self::emit_w(code, Self::pop_r(19), span);
        Self::emit_w(code, Self::pop_r(18), span);
        Self::emit_w(code, Self::pop_r(17), span);
        Self::emit_w(code, Self::pop_r(16), span);
        Self::emit_w(code, Self::movw(dst, AVR_TMP_PAIR), span);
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
        Self::emit_w(code, Self::movw(AVR_TMP_PAIR, lhs), span);
        Self::emit_w(code, Self::push_r(16), span);
        Self::emit_w(code, Self::push_r(17), span);
        Self::emit_w(code, Self::push_r(18), span);
        Self::emit_w(code, Self::push_r(19), span);
        Self::emit_w(code, Self::movw(9, rhs), span);
        Self::emit_w(code, Self::movw(8, AVR_TMP_PAIR), span);

        Self::emit_w(code, Self::op_rr(0x1400, 16, 18), span); // cp r16, r18
        Self::emit_w(code, Self::op_rr(0x0400, 17, 19), span); // cpc r17, r19
        Self::emit_w(code, Self::ldi(16, 1), span);
        Self::emit_w(code, Self::ldi(17, 0), span);
        let br_op: u16 = match pred {
            CmpKind::Eq => 0xf009,  // breq +1 word (Z=bit 1, k7=1 -> 0xf000 | (1<<3) | 1)
            CmpKind::Slt => 0xf00c, // brlt +1 word (S=bit 4, k7=1 -> 0xf000 | (1<<3) | 4)
            CmpKind::Ult => 0xf008, // brcs +1 word (C=bit 0, k7=1 -> 0xf000 | (1<<3) | 0)
        };
        Self::emit_w(code, br_op, span);
        Self::emit_w(code, Self::ldi(16, 0), span);

        Self::emit_w(code, Self::movw(AVR_TMP_PAIR, 8), span);
        Self::emit_w(code, Self::pop_r(19), span);
        Self::emit_w(code, Self::pop_r(18), span);
        Self::emit_w(code, Self::pop_r(17), span);
        Self::emit_w(code, Self::pop_r(16), span);
        Self::emit_w(code, Self::movw(dst, AVR_TMP_PAIR), span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit_w2(code, 0x940c, 0, span); // jmp word_addr
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::emit_w(code, Self::push_r(16), span);
        Self::emit_w(code, Self::op_rr(0x2c00, 16, cond * 2), span); // mov r16, lo
        Self::emit_w(code, Self::op_rr(0x2800, 16, cond * 2 + 1), span); // or r16, hi (sets Z)
        Self::emit_w(code, Self::pop_r(16), span); // pop preserves SREG
        Self::emit_w(code, 0xf011, span); // breq +2 words (skip 4-byte jmp)
        self.emit_jump(code, span)
    }

    #[expect(clippy::indexing_slicing, reason = "AVR 32-bit jmp is always 4 bytes")]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        // AVR Flash PC is word-addressed (2 bytes per word) within 128 KiB (16-bit word address).
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit AVR flash word address"
        )]
        let word_addr =
            checked_abs_branch_addr("AVR", self.base_addr.saturating_add(target_offset), 1, 16)?
                as u16;
        bytes[2..4].copy_from_slice(&word_addr.to_le_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 4, RelocKind::Other(18))) // R_AVR_CALL (full 4-byte JMP instruction)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        let mut bytes = Vec::with_capacity(4);
        bytes.extend_from_slice(&0x940e_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(18), // R_AVR_CALL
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
        // Push return word-PC (`ret_lbl / 2`) lo then hi onto the AVR stack, then push
        // `target_reg >> 1` (byte address -> word address) lo then hi and execute `RET`.
        // `RET` pops `target_word` into PC; callee's `RET` pops `ret_word` and lands at `ret_lbl`.
        let ret_lbl = code.alloc_local_label();
        let lo_idx = Self::emit_w(code, Self::ldi(30, 0), span);
        code.add_local_fixup(
            lo_idx,
            LocalLabelFixup {
                offset: 0,
                width: 2,
                label_id: ret_lbl,
                kind: RelocKind::Other(12), // R_AVR_LO8_LDI_PM
                addend: 0,
                pc_relative: Some(false),
            },
        );
        let hi_idx = Self::emit_w(code, Self::ldi(31, 0), span);
        code.add_local_fixup(
            hi_idx,
            LocalLabelFixup {
                offset: 0,
                width: 2,
                label_id: ret_lbl,
                kind: RelocKind::Other(13), // R_AVR_HI8_LDI_PM
                addend: 0,
                pc_relative: Some(false),
            },
        );
        Self::emit_w(code, Self::push_r(30), span);
        Self::emit_w(code, Self::push_r(31), span);
        Self::emit_w(code, Self::movw(15, target_reg), span); // r30:r31 = target byte addr
        Self::emit_w(code, 0x9406 | (31 << 4), span); // lsr r31
        Self::emit_w(code, 0x9407 | (30 << 4), span); // ror r30
        Self::emit_w(code, Self::push_r(30), span);
        Self::emit_w(code, Self::push_r(31), span);
        Self::emit_w(code, 0x9508, span); // ret -> jumps to target_word
        let ret_off = code.byte_offset;
        let ret_idx = Self::emit_w(code, 0x0000, span); // nop (ret_lbl)
        code.attach_local_label(ret_idx, ret_lbl);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit AVR flash word address"
        )]
        let ret_word =
            checked_abs_branch_addr("AVR", self.base_addr.saturating_add(ret_off), 1, 16)? as u16;
        let [rlo, rhi] = ret_word.to_le_bytes();
        #[expect(clippy::indexing_slicing, reason = "lo_idx/hi_idx came from emit_w")]
        {
            code.insts[lo_idx].bytes = Self::ldi(30, rlo).to_le_bytes().to_vec();
            code.insts[hi_idx].bytes = Self::ldi(31, rhi).to_le_bytes().to_vec();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_diagnostics::FileId;

    #[test]
    fn patch_branch_and_indirect_call_reject_overflow_and_odd_target() {
        let mut em = AvrEmitter { base_addr: 0 };
        let mut buf = [0x0c, 0x94, 0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0x1_fffe, false).is_ok());
        assert_eq!(buf, [0x0c, 0x94, 0xff, 0xff]);
        assert!(em.patch_branch(&mut buf, 0, 0x2_0000, false).is_err());
        assert!(em.patch_branch(&mut buf, 0, 0x101, false).is_err());

        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut hi_em = AvrEmitter {
            base_addr: 0x2_0000,
        };
        let mut code = CodeEmitter::new();
        assert!(hi_em.emit_call_indirect(&mut code, 2, sp).is_err());
    }
}

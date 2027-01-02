//! `LatticeMico32` (`lm32-unknown-elf`) 32-bit big-endian hardware instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::{checked_branch_disp, dec32, write32};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(module, func, Lm32Emitter)
}

struct Lm32Emitter;

const LM32_FP: u8 = 27;
const LM32_SP: u8 = 28;
const LM32_RA: u8 = 29;
const LM32_T0: u8 = 26;

impl Lm32Emitter {
    fn rrr(op: u32, rx: u8, ry: u8, rz: u8) -> u32 {
        (op << 26) | (u32::from(rx) << 21) | (u32::from(ry) << 16) | (u32::from(rz) << 11)
    }

    fn rri(op: u32, rx: u8, ry: u8, imm: u16) -> u32 {
        (op << 26) | (u32::from(rx) << 21) | (u32::from(ry) << 16) | u32::from(imm)
    }

    const fn imm26(op: u32, disp_words: i32) -> u32 {
        #[expect(clippy::cast_sign_loss, reason = "26-bit signed word displacement")]
        let bits = (disp_words as u32) & 0x03ff_ffff;
        (op << 26) | bits
    }

    fn emit_w(code: &mut CodeEmitter, word: u32, span: Span) -> usize {
        code.push(word.to_be_bytes().to_vec(), span)
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if let Ok(imm16) = i16::try_from(imm) {
            Self::emit_w(code, Self::rri(0x0d, src, dst, imm16.cast_unsigned()), span);
        } else {
            self.emit_mov_imm(code, LM32_T0, i64::from(imm).cast_unsigned(), span);
            Self::emit_w(code, Self::rrr(0x2d, src, LM32_T0, dst), span);
        }
    }

    fn prepare_addr(
        &mut self,
        code: &mut CodeEmitter,
        base: u8,
        offset: i32,
        span: Span,
    ) -> (u8, u16) {
        if let Ok(off16) = i16::try_from(offset) {
            (base, off16.cast_unsigned())
        } else {
            self.emit_mov_imm(code, LM32_T0, i64::from(offset).cast_unsigned(), span);
            Self::emit_w(code, Self::rrr(0x2d, base, LM32_T0, LM32_T0), span);
            (LM32_T0, 0)
        }
    }
}

impl TargetEmitter for Lm32Emitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = alloc_size.cast_signed();
        self.emit_add_imm(code, LM32_SP, LM32_SP, alloc.wrapping_neg(), span);
        self.emit_store(
            code,
            LM32_RA,
            LM32_SP,
            alloc.wrapping_sub(4),
            MemSize::B4,
            span,
        );
        self.emit_store(
            code,
            LM32_FP,
            LM32_SP,
            alloc.wrapping_sub(8),
            MemSize::B4,
            span,
        );
        self.emit_add_imm(code, LM32_FP, LM32_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit_w(
            code,
            Self::rri(0x0a, LM32_FP, LM32_RA, (-4_i16).cast_unsigned()),
            span,
        );
        Self::emit_w(
            code,
            Self::rri(0x0a, LM32_FP, LM32_T0, (-8_i16).cast_unsigned()),
            span,
        );
        Self::emit_w(code, Self::rrr(0x2d, LM32_FP, 0, LM32_SP), span);
        Self::emit_w(code, Self::rrr(0x2d, LM32_T0, 0, LM32_FP), span);
        Self::emit_w(code, Self::rrr(0x30, LM32_RA, 0, 0), span); // b ra
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, Self::rrr(0x2d, 0, 0, 0), span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0x2b << 26, span); // break
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit LM32 immediate")]
        let v = imm as u32;
        #[expect(clippy::cast_possible_truncation, reason = "16-bit immediate")]
        let lo = v as u16;
        let hi = (v >> 16) as u16;
        if hi == 0 {
            Self::emit_w(code, Self::rri(0x0e, 0, dst, lo), span); // ori dst, r0, lo
        } else {
            Self::emit_w(code, Self::rri(0x1e, 0, dst, hi), span); // orhi dst, r0, hi
            if lo != 0 {
                Self::emit_w(code, Self::rri(0x0e, dst, dst, lo), span);
            }
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit_w(code, Self::rrr(0x2d, src, 0, dst), span);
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
            Self::rri(0x1e, 0, dst, 0).to_be_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(4), // R_LM32_HI16
                addend,
                pc_relative: Some(false),
            },
        );
        code.push_with_fixup(
            Self::rri(0x0e, dst, dst, 0).to_be_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(5), // R_LM32_LO16
                addend,
                pc_relative: Some(false),
            },
        );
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
        let op = match size {
            MemSize::B1 => 0x10,               // lbu
            MemSize::B2 => 0x0b,               // lhu
            MemSize::B4 | MemSize::B8 => 0x0a, // lw
        };
        let (eff_base, off16) = self.prepare_addr(code, base, offset, span);
        Self::emit_w(code, Self::rri(op, eff_base, dst, off16), span);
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
        let op = match size {
            MemSize::B1 => 0x0c,               // sb
            MemSize::B2 => 0x03,               // sh
            MemSize::B4 | MemSize::B8 => 0x16, // sw
        };
        let (eff_base, off16) = self.prepare_addr(code, base, offset, span);
        Self::emit_w(code, Self::rri(op, eff_base, src, off16), span);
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
        let opc = match op {
            CoreAluOp::Add => 0x2d,
            CoreAluOp::Sub => 0x32,
            CoreAluOp::And => 0x28,
            CoreAluOp::Or => 0x2e,
            CoreAluOp::Xor => 0x26,
            CoreAluOp::Shl => 0x2f,
            CoreAluOp::LShr => 0x20,
            CoreAluOp::AShr => 0x25,
        };
        Self::emit_w(code, Self::rrr(opc, lhs, rhs, dst), span);
    }

    fn emit_mul_div(
        &mut self,
        code: &mut CodeEmitter,
        op: MulDivOp,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) -> bool {
        let opc = match op {
            MulDivOp::Mul => 0x22,
            MulDivOp::UDiv => 0x23,
            MulDivOp::SDiv => 0x27,
            MulDivOp::URem => 0x31,
            MulDivOp::SRem => 0x35,
        };
        Self::emit_w(code, Self::rrr(opc, lhs, rhs, dst), span);
        true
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
        let word = match pred {
            CmpKind::Eq => Self::rrr(0x39, lhs, rhs, dst),
            CmpKind::Slt => Self::rrr(0x3a, rhs, lhs, dst), // rhs >s lhs
            CmpKind::Ult => Self::rrr(0x3d, rhs, lhs, dst), // rhs >u lhs
        };
        Self::emit_w(code, word, span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit_w(code, Self::imm26(0x38, 0), span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `be cond, r0, +2` skips `bi target` when cond == 0 (extending range from ±128 KiB to ±128 MiB).
        Self::emit_w(code, Self::rri(0x11, cond, 0, 2), span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let words = checked_branch_disp("LM32", inst_offset, target_offset, 0, 2, 26)?;
        let word = dec32(bytes, true);
        let patched = (word & 0xfc00_0000) | (words.cast_unsigned() & 0x03ff_ffff);
        write32(bytes, patched, true);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            Self::imm26(0x3e, 0).to_be_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(7), // R_LM32_CALL
                addend: 0,
                pc_relative: Some(true),
            },
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        Self::emit_w(code, Self::rrr(0x36, target_reg, 0, 0), span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_diagnostics::FileId;

    #[test]
    fn branch_relaxes_over_bi_imm26_and_rejects_overflow() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Lm32Emitter;
        let mut code = CodeEmitter::new();
        let (idx, off) = em.emit_branch_nz(&mut code, 4, sp);
        #[expect(clippy::indexing_slicing, reason = "idx came from emit_jump")]
        {
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, off + 0x4_0000, true)
                    .is_ok()
            );
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, off + 0x0800_0000, true)
                    .is_err()
            );
        }
    }
}

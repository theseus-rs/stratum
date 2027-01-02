//! DLX (`dlx-unknown-elf`) 32-bit big-endian hardware instruction emitter.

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
    emit_generic_function(module, func, DlxEmitter)
}

struct DlxEmitter;

const DLX_SP: u8 = 29;
const DLX_FP: u8 = 30;
const DLX_RA: u8 = 31;
const DLX_T0: u8 = 28;
const DLX_T1: u8 = 13;
const DLX_T2: u8 = 14;

impl DlxEmitter {
    fn r_type(rs1: u8, rs2: u8, rd: u8, func: u32) -> u32 {
        (u32::from(rs1) << 21) | (u32::from(rs2) << 16) | (u32::from(rd) << 11) | func
    }

    fn i_type(op: u32, rs1: u8, rd: u8, imm: u16) -> u32 {
        (op << 26) | (u32::from(rs1) << 21) | (u32::from(rd) << 16) | u32::from(imm)
    }

    const fn j_type(op: u32, off: i32) -> u32 {
        #[expect(
            clippy::cast_sign_loss,
            reason = "26-bit two's-complement jump displacement"
        )]
        let bits = (off as u32) & 0x03ff_ffff;
        (op << 26) | bits
    }

    fn emit_w(code: &mut CodeEmitter, word: u32, span: Span) -> usize {
        code.push(word.to_be_bytes().to_vec(), span)
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if let Ok(imm16) = i16::try_from(imm) {
            Self::emit_w(
                code,
                Self::i_type(0x08, src, dst, imm16.cast_unsigned()),
                span,
            );
        } else {
            self.emit_mov_imm(code, DLX_T0, i64::from(imm).cast_unsigned(), span);
            Self::emit_w(code, Self::r_type(src, DLX_T0, dst, 0x20), span);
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
            self.emit_mov_imm(code, DLX_T0, i64::from(offset).cast_unsigned(), span);
            Self::emit_w(code, Self::r_type(base, DLX_T0, DLX_T0, 0x20), span);
            (DLX_T0, 0)
        }
    }
}

impl TargetEmitter for DlxEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = alloc_size.cast_signed();
        self.emit_add_imm(code, DLX_SP, DLX_SP, alloc.wrapping_neg(), span);
        self.emit_store(
            code,
            DLX_RA,
            DLX_SP,
            alloc.wrapping_sub(4),
            MemSize::B4,
            span,
        );
        self.emit_store(
            code,
            DLX_FP,
            DLX_SP,
            alloc.wrapping_sub(8),
            MemSize::B4,
            span,
        );
        self.emit_add_imm(code, DLX_FP, DLX_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit_w(
            code,
            Self::i_type(0x23, DLX_FP, DLX_RA, (-4_i16).cast_unsigned()),
            span,
        );
        Self::emit_w(
            code,
            Self::i_type(0x23, DLX_FP, DLX_T0, (-8_i16).cast_unsigned()),
            span,
        );
        Self::emit_w(code, Self::r_type(DLX_FP, 0, DLX_SP, 0x20), span);
        Self::emit_w(code, Self::r_type(DLX_T0, 0, DLX_FP, 0x20), span);
        Self::emit_w(code, Self::i_type(0x12, DLX_RA, 0, 0), span); // jr r31
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, Self::r_type(0, 0, 0, 0x20), span); // add r0, r0, r0
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, Self::j_type(0x11, 0), span); // trap 0
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit DLX immediate")]
        let v = imm as u32;
        #[expect(clippy::cast_possible_truncation, reason = "low/high 16-bit immediate")]
        let lo = v as u16;
        let hi = (v >> 16) as u16;
        if hi == 0 {
            Self::emit_w(code, Self::i_type(0x0d, 0, dst, lo), span); // ori dst, r0, lo
        } else {
            Self::emit_w(code, Self::i_type(0x0f, 0, dst, hi), span); // lhi dst, hi
            if lo != 0 {
                Self::emit_w(code, Self::i_type(0x0d, dst, dst, lo), span);
            }
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit_w(code, Self::r_type(src, 0, dst, 0x20), span);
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
            Self::i_type(0x0f, 0, dst, 0).to_be_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(1), // HI16
                addend,
                pc_relative: Some(false),
            },
        );
        code.push_with_fixup(
            Self::i_type(0x0d, dst, dst, 0).to_be_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(2), // LO16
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
            MemSize::B1 => 0x24,               // lbu
            MemSize::B2 => 0x25,               // lhu
            MemSize::B4 | MemSize::B8 => 0x23, // lw
        };
        let (eff_base, off16) = self.prepare_addr(code, base, offset, span);
        Self::emit_w(code, Self::i_type(op, eff_base, dst, off16), span);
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
            MemSize::B1 => 0x28,               // sb
            MemSize::B2 => 0x29,               // sh
            MemSize::B4 | MemSize::B8 => 0x2b, // sw
        };
        let (eff_base, off16) = self.prepare_addr(code, base, offset, span);
        Self::emit_w(code, Self::i_type(op, eff_base, src, off16), span);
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
        let func = match op {
            CoreAluOp::Add => 0x20,
            CoreAluOp::Sub => 0x22,
            CoreAluOp::And => 0x24,
            CoreAluOp::Or => 0x25,
            CoreAluOp::Xor => 0x26,
            CoreAluOp::Shl => 0x04,
            CoreAluOp::LShr => 0x06,
            CoreAluOp::AShr => 0x07,
        };
        Self::emit_w(code, Self::r_type(lhs, rhs, dst, func), span);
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
                Self::emit_w(code, Self::r_type(lhs, rhs, dst, 0x28), span);
            }
            CmpKind::Slt => {
                Self::emit_w(code, Self::r_type(lhs, rhs, dst, 0x2a), span);
            }
            CmpKind::Ult => {
                // Unsigned less-than via sign-bit flip + signed slt using unallocated T0/T1/T2.
                Self::emit_w(code, Self::i_type(0x0f, 0, DLX_T0, 0x8000), span);
                Self::emit_w(code, Self::r_type(lhs, DLX_T0, DLX_T1, 0x26), span);
                Self::emit_w(code, Self::r_type(rhs, DLX_T0, DLX_T2, 0x26), span);
                Self::emit_w(code, Self::r_type(DLX_T1, DLX_T2, dst, 0x2a), span);
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit_w(code, Self::j_type(0x02, 0), span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `beqz cond, +4` skips `j target` when cond == 0 (extending range from ±32 KiB to ±32 MiB).
        Self::emit_w(code, Self::i_type(0x04, cond, 0, 4), span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let words = checked_branch_disp("DLX", inst_offset, target_offset, 4, 2, 24)?;
        let word = dec32(bytes, true);
        let patched = (word & 0xfc00_0000) | ((words.cast_unsigned() << 2) & 0x03ff_ffff);
        write32(bytes, patched, true);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            Self::j_type(0x03, 0).to_be_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(3), // 26-bit PC-rel JAL
                addend: -4,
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
        Self::emit_w(code, Self::i_type(0x13, target_reg, 0, 0), span); // jalr target_reg
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_diagnostics::FileId;

    #[test]
    fn branch_relaxes_over_j_disp26_and_rejects_overflow() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = DlxEmitter;
        let mut code = CodeEmitter::new();
        let (idx, off) = em.emit_branch_nz(&mut code, 4, sp);
        #[expect(clippy::indexing_slicing, reason = "idx came from emit_jump")]
        {
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, off + 0x1_0004, true)
                    .is_ok()
            );
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, off + 4 + 0x0200_0000, true)
                    .is_err()
            );
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, off + 6, true)
                    .is_err()
            );
        }
    }
}

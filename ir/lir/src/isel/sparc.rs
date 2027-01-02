//! SPARC (`sparc`/`sparc64`) hardware instruction emitter.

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
    let is64 = module.target().ptr_bytes() == 8;
    emit_generic_function(module, func, SparcEmitter { is64 })
}

struct SparcEmitter {
    is64: bool,
}

const SPARC_G6: u8 = 6;
const SPARC_SP: u8 = 14;
const SPARC_RA: u8 = 15;
const SPARC_FP: u8 = 30;

impl SparcEmitter {
    fn f3_reg(op: u32, rd: u8, op3: u32, rs1: u8, rs2: u8) -> u32 {
        (op << 30) | (u32::from(rd) << 25) | (op3 << 19) | (u32::from(rs1) << 14) | u32::from(rs2)
    }

    fn f3_imm(op: u32, rd: u8, op3: u32, rs1: u8, simm13: i32) -> u32 {
        #[expect(clippy::cast_sign_loss, reason = "13-bit SPARC immediate")]
        let u = (simm13 as u32) & 0x1fff;
        (op << 30) | (u32::from(rd) << 25) | (op3 << 19) | (u32::from(rs1) << 14) | (1 << 13) | u
    }

    fn emit(code: &mut CodeEmitter, word: u32, span: Span) -> usize {
        code.push(word.to_be_bytes().to_vec(), span)
    }

    fn emit_u32_imm(code: &mut CodeEmitter, dst: u8, v: u32, span: Span) {
        Self::emit(code, (u32::from(dst) << 25) | (4 << 22) | (v >> 10), span); // sethi
        Self::emit(
            code,
            Self::f3_imm(2, dst, 0x02, dst, (v & 0x3ff).cast_signed()),
            span,
        ); // or
    }

    /// Folds any load/store displacement outside `-4096..=max_disp` into `%g6` using exact
    /// unsigned-magnitude `add`/`sub` so negative 64-bit offsets never clobber `%g6`.
    fn prepare_addr(
        code: &mut CodeEmitter,
        base: u8,
        offset: i32,
        max_disp: i32,
        span: Span,
    ) -> (u8, i32) {
        if (-4096..=max_disp).contains(&offset) {
            (base, offset)
        } else {
            Self::emit_u32_imm(code, SPARC_G6, offset.unsigned_abs(), span);
            let op3 = if offset >= 0 { 0x00 } else { 0x04 }; // add / sub
            Self::emit(code, Self::f3_reg(2, SPARC_G6, op3, base, SPARC_G6), span);
            (SPARC_G6, 0)
        }
    }
}

impl TargetEmitter for SparcEmitter {
    fn word_bytes(&self) -> u32 {
        if self.is64 { 8 } else { 4 }
    }

    fn fp_header_bytes(&self) -> u32 {
        self.word_bytes() * 2
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let st = if self.is64 { 0x0e } else { 0x04 };
        let w = i32::try_from(self.word_bytes()).unwrap_or(4);
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        if alloc <= 4095 {
            Self::emit(
                code,
                Self::f3_imm(2, SPARC_SP, 0x00, SPARC_SP, -alloc),
                span,
            );
            Self::emit(
                code,
                Self::f3_imm(3, SPARC_RA, st, SPARC_SP, alloc - w),
                span,
            );
            Self::emit(
                code,
                Self::f3_imm(3, SPARC_FP, st, SPARC_SP, alloc - 2 * w),
                span,
            );
            Self::emit(code, Self::f3_imm(2, SPARC_FP, 0x00, SPARC_SP, alloc), span);
        } else {
            Self::emit_u32_imm(code, SPARC_G6, alloc_size, span);
            Self::emit(
                code,
                Self::f3_reg(2, SPARC_SP, 0x04, SPARC_SP, SPARC_G6),
                span,
            ); // sub %sp, %g6, %sp
            Self::emit(
                code,
                Self::f3_reg(2, SPARC_G6, 0x00, SPARC_SP, SPARC_G6),
                span,
            ); // add %sp, %g6, %g6 (== old %sp == new %fp)
            Self::emit(code, Self::f3_imm(3, SPARC_RA, st, SPARC_G6, -w), span);
            Self::emit(code, Self::f3_imm(3, SPARC_FP, st, SPARC_G6, -2 * w), span);
            Self::emit(code, Self::f3_reg(2, SPARC_FP, 0x02, 0, SPARC_G6), span); // mov %g6, %fp
        }
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        let ld = if self.is64 { 0x0b } else { 0x00 };
        let w = i32::try_from(self.word_bytes()).unwrap_or(4);
        Self::emit(code, Self::f3_imm(3, SPARC_RA, ld, SPARC_FP, -w), span);
        Self::emit(code, Self::f3_imm(3, SPARC_G6, ld, SPARC_FP, -2 * w), span);
        Self::emit(code, Self::f3_reg(2, SPARC_SP, 0x02, 0, SPARC_FP), span);
        Self::emit(code, Self::f3_reg(2, SPARC_FP, 0x02, 0, SPARC_G6), span);
        Self::emit(code, 0x81c3_e008, span); // retl
        Self::emit(code, 0x0100_0000, span); // delay-slot nop
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, 0x0100_0000, span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, 0x91d0_2000, span); // ta 0
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        let s = imm.cast_signed();
        if (-4096..=4095).contains(&s) {
            #[expect(clippy::cast_possible_truncation, reason = "13-bit signed SPARC imm")]
            Self::emit(code, Self::f3_imm(2, dst, 0x02, 0, s as i32), span);
            return;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "low 32-bit SPARC immediate"
        )]
        let lo32 = imm as u32;
        if !self.is64 || u32::try_from(imm).is_ok() {
            Self::emit_u32_imm(code, dst, lo32, span);
            return;
        }
        // Full 64-bit SPARC V9 materialization: (hi32 << 32) | lo32.
        let hi32 = (imm >> 32) as u32;
        Self::emit_u32_imm(code, dst, hi32, span);
        Self::emit(code, Self::f3_imm(2, dst, 0x25, dst, 32) | (1 << 12), span); // sllx dst, 32, dst
        Self::emit_u32_imm(code, SPARC_G6, lo32, span);
        Self::emit(code, Self::f3_reg(2, dst, 0x02, dst, SPARC_G6), span); // or dst, %g6, dst
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit(code, Self::f3_reg(2, dst, 0x02, 0, src), span); // mov src, dst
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
            ((u32::from(dst) << 25) | (4 << 22)).to_be_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(9), // R_SPARC_HI22
                addend,
                pc_relative: Some(false),
            },
        );
        code.push_with_fixup(
            Self::f3_imm(2, dst, 0x02, dst, 0).to_be_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(12), // R_SPARC_LO10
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
        let op3 = match size {
            MemSize::B1 => 0x01,
            MemSize::B2 => 0x02,
            MemSize::B4 => 0x00,
            // `MemSize::B8` is only reachable on SPARC64 (`GenericIsel::emit_all` rejects `I64`/`F64`
            // on 32-bit SPARC via `validate_native_widths`).
            MemSize::B8 => 0x0b,
        };
        let (b, d) = Self::prepare_addr(code, base, offset, 4095, span);
        Self::emit(code, Self::f3_imm(3, dst, op3, b, d), span);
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
        let op3 = match size {
            MemSize::B1 => 0x05,
            MemSize::B2 => 0x06,
            MemSize::B4 => 0x04,
            // `MemSize::B8` is only reachable on SPARC64 (`GenericIsel::emit_all` rejects `I64`/`F64`
            // on 32-bit SPARC via `validate_native_widths`).
            MemSize::B8 => 0x0e,
        };
        let (b, d) = Self::prepare_addr(code, base, offset, 4095, span);
        Self::emit(code, Self::f3_imm(3, src, op3, b, d), span);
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
        let xbit = if self.is64 { 1 << 12 } else { 0 };
        let w = match op {
            CoreAluOp::Add => Self::f3_reg(2, dst, 0x00, lhs, rhs),
            CoreAluOp::Sub => Self::f3_reg(2, dst, 0x04, lhs, rhs),
            CoreAluOp::And => Self::f3_reg(2, dst, 0x01, lhs, rhs),
            CoreAluOp::Or => Self::f3_reg(2, dst, 0x02, lhs, rhs),
            CoreAluOp::Xor => Self::f3_reg(2, dst, 0x03, lhs, rhs),
            CoreAluOp::Shl => Self::f3_reg(2, dst, 0x25, lhs, rhs) | xbit,
            CoreAluOp::LShr => Self::f3_reg(2, dst, 0x26, lhs, rhs) | xbit,
            CoreAluOp::AShr => Self::f3_reg(2, dst, 0x27, lhs, rhs) | xbit,
        };
        Self::emit(code, w, span);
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
        // SPARC V8 `sdiv`/`udiv` read the upper 32 bits of the 64-bit dividend from `%y`.
        if !self.is64 {
            match op {
                MulDivOp::SDiv | MulDivOp::SRem => {
                    Self::emit(code, Self::f3_imm(2, SPARC_G6, 0x27, lhs, 31), span); // sra lhs, 31, %g6
                    Self::emit(code, Self::f3_imm(2, 0, 0x30, SPARC_G6, 0), span); // wr %g6, 0, %y
                    for _ in 0..3 {
                        Self::emit(code, 0x0100_0000, span); // 3-cycle %y write delay
                    }
                }
                MulDivOp::UDiv | MulDivOp::URem => {
                    Self::emit(code, Self::f3_imm(2, 0, 0x30, 0, 0), span); // wr %g0, 0, %y
                    for _ in 0..3 {
                        Self::emit(code, 0x0100_0000, span);
                    }
                }
                MulDivOp::Mul => {}
            }
        }
        let op3 = match (op, self.is64) {
            (MulDivOp::Mul, true) => 0x09,
            (MulDivOp::Mul, false) => 0x0b,
            (MulDivOp::SDiv | MulDivOp::SRem, true) => 0x2d,
            (MulDivOp::SDiv | MulDivOp::SRem, false) => 0x0f,
            (MulDivOp::UDiv | MulDivOp::URem, true) => 0x0d,
            (MulDivOp::UDiv | MulDivOp::URem, false) => 0x0e,
        };
        if matches!(op, MulDivOp::SRem | MulDivOp::URem) {
            Self::emit(code, Self::f3_reg(2, SPARC_G6, op3, lhs, rhs), span);
            let mul_op3 = if self.is64 { 0x09 } else { 0x0b };
            Self::emit(
                code,
                Self::f3_reg(2, SPARC_G6, mul_op3, SPARC_G6, rhs),
                span,
            );
            Self::emit(code, Self::f3_reg(2, dst, 0x04, lhs, SPARC_G6), span);
        } else {
            Self::emit(code, Self::f3_reg(2, dst, op3, lhs, rhs), span);
        }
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
        let cond: u32 = match pred {
            CmpKind::Eq => 0x1,  // be / bpe
            CmpKind::Slt => 0x3, // bl / bpl
            CmpKind::Ult => 0x5, // bcs / bpcs
        };
        Self::emit(code, Self::f3_reg(2, 0, 0x14, lhs, rhs), span); // cmp lhs, rhs (subcc)
        let br_word = if self.is64 {
            // SPARC V9 BPcc on 64-bit `%xcc` (op2=1, cc=2, p=1, disp19=+3 words).
            (cond << 25) | (1 << 22) | (2 << 20) | (1 << 19) | 3
        } else {
            // SPARC V8 Bicc on 32-bit `%icc` (op2=2, disp22=+3 words).
            (cond << 25) | (2 << 22) | 3
        };
        Self::emit(code, br_word, span);
        Self::emit(code, Self::f3_imm(2, dst, 0x02, 0, 1), span); // delay slot: mov 1, dst
        Self::emit(code, Self::f3_imm(2, dst, 0x02, 0, 0), span); // fallthrough: mov 0, dst
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit(code, 0x1080_0000, span); // ba
        Self::emit(code, 0x0100_0000, span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::emit(code, Self::f3_imm(2, 0, 0x14, cond, 0), span); // cmp cond, 0
        let off = code.byte_offset;
        let br = if self.is64 {
            // bpne %xcc, target (cond=9, op2=1, cc=2, p=1)
            (0x9 << 25) | (1 << 22) | (2 << 20) | (1 << 19)
        } else {
            0x1280_0000 // bne %icc, target
        };
        let idx = Self::emit(code, br, span);
        Self::emit(code, 0x0100_0000, span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        is_cond: bool,
    ) -> Result<()> {
        let bits = if self.is64 && is_cond { 19 } else { 22 };
        let words =
            checked_branch_disp("SPARC", inst_offset, target_offset, 0, 2, bits)?.cast_unsigned();
        let orig = dec32(bytes, true);
        let mask = (1_u32 << bits) - 1;
        let patched = (orig & !mask) | (words & mask);
        write32(bytes, patched, true);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            0x4000_0000_u32.to_be_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(7), // R_SPARC_WDISP30
                addend: 0,
                pc_relative: Some(true),
            },
        );
        Self::emit(code, 0x0100_0000, span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        Self::emit(code, Self::f3_imm(2, SPARC_RA, 0x38, target_reg, 0), span); // jmpl target, %o7
        Self::emit(code, 0x0100_0000, span);
        Ok(())
    }

    fn emit_load_hw_fpr(
        &mut self,
        code: &mut CodeEmitter,
        fpr: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) -> bool {
        let (b, d) = Self::prepare_addr(code, base, offset, 4095, span);
        if size == MemSize::B8 {
            Self::emit(code, Self::f3_imm(3, fpr & !1, 0x23, b, d), span); // ldd [b+d], %fN
        } else {
            Self::emit(code, Self::f3_imm(3, fpr, 0x20, b, d), span); // ld [b+d], %fN
        }
        true
    }

    fn emit_store_hw_fpr(
        &mut self,
        code: &mut CodeEmitter,
        fpr: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) -> bool {
        let (b, d) = Self::prepare_addr(code, base, offset, 4095, span);
        if size == MemSize::B8 {
            Self::emit(code, Self::f3_imm(3, fpr & !1, 0x27, b, d), span); // std %fN, [b+d]
        } else {
            Self::emit(code, Self::f3_imm(3, fpr, 0x24, b, d), span); // st %fN, [b+d]
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_overflow() {
        let mut em64 = SparcEmitter { is64: true };
        let mut bytes = [0x10, 0x80, 0x00, 0x00];
        // 19-bit signed word displacement (±1 MiB) on 64-bit cond branch.
        assert!(em64.patch_branch(&mut bytes, 0, 0x0010_0000, true).is_err());
        // 22-bit signed word displacement (±8 MiB) on uncond branch.
        assert!(
            em64.patch_branch(&mut bytes, 0, 0x0080_0000, false)
                .is_err()
        );
    }
}

//! DEC Alpha (`alpha`) hardware instruction emitter.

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
    emit_generic_function(module, func, AlphaEmitter)
}

struct AlphaEmitter;

const ALPHA_FP: u8 = 15;
const ALPHA_RA: u8 = 26;
const ALPHA_AT: u8 = 28;
const ALPHA_GP: u8 = 29;
const ALPHA_SP: u8 = 30;
const ALPHA_ZERO: u8 = 31;

impl AlphaEmitter {
    fn opr(op: u32, ra: u8, rb: u8, func: u32, rc: u8) -> u32 {
        (op << 26) | (u32::from(ra) << 21) | (u32::from(rb) << 16) | (func << 5) | u32::from(rc)
    }

    fn opr_lit(op: u32, ra: u8, lit: u8, func: u32, rc: u8) -> u32 {
        (op << 26)
            | (u32::from(ra) << 21)
            | (u32::from(lit) << 13)
            | (1 << 12)
            | (func << 5)
            | u32::from(rc)
    }

    fn mem(op: u32, ra: u8, rb: u8, disp: i16) -> u32 {
        (op << 26) | (u32::from(ra) << 21) | (u32::from(rb) << 16) | u32::from(disp.cast_unsigned())
    }

    fn br(op: u32, ra: u8, disp: i32) -> u32 {
        #[expect(clippy::cast_sign_loss, reason = "21-bit Alpha branch displacement")]
        let u = (disp as u32) & 0x001f_ffff;
        (op << 26) | (u32::from(ra) << 21) | u
    }

    fn emit(code: &mut CodeEmitter, word: u32, span: Span) -> usize {
        code.push(word.to_le_bytes().to_vec(), span)
    }

    fn prepare_addr(
        &mut self,
        code: &mut CodeEmitter,
        base: u8,
        offset: i32,
        span: Span,
    ) -> (u8, i16) {
        if (-32768..=32767).contains(&offset) {
            #[expect(clippy::cast_possible_truncation, reason = "checked in -32768..=32767")]
            (base, offset as i16)
        } else {
            self.emit_mov_imm(code, ALPHA_AT, i64::from(offset).cast_unsigned(), span);
            Self::emit(code, Self::opr(0x10, base, ALPHA_AT, 0x20, ALPHA_AT), span); // addq base, at, at
            (ALPHA_AT, 0)
        }
    }
}

impl TargetEmitter for AlphaEmitter {
    fn word_bytes(&self) -> u32 {
        8
    }

    fn fp_header_bytes(&self) -> u32 {
        16
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        if alloc <= 32767 {
            #[expect(clippy::cast_possible_truncation, reason = "checked in 0..=32767")]
            let a16 = alloc as i16;
            Self::emit(code, Self::mem(0x08, ALPHA_SP, ALPHA_SP, -a16), span); // lda sp, -alloc(sp)
            self.emit_store(code, ALPHA_RA, ALPHA_SP, alloc - 8, MemSize::B8, span);
            self.emit_store(code, ALPHA_FP, ALPHA_SP, alloc - 16, MemSize::B8, span);
            Self::emit(code, Self::mem(0x08, ALPHA_FP, ALPHA_SP, a16), span); // lda fp, alloc(sp)
        } else {
            self.emit_mov_imm(code, ALPHA_AT, i64::from(-alloc).cast_unsigned(), span);
            Self::emit(
                code,
                Self::opr(0x10, ALPHA_SP, ALPHA_AT, 0x20, ALPHA_SP),
                span,
            );
            self.emit_store(code, ALPHA_RA, ALPHA_SP, alloc - 8, MemSize::B8, span);
            self.emit_store(code, ALPHA_FP, ALPHA_SP, alloc - 16, MemSize::B8, span);
            self.emit_mov_imm(code, ALPHA_AT, i64::from(alloc).cast_unsigned(), span);
            Self::emit(
                code,
                Self::opr(0x10, ALPHA_SP, ALPHA_AT, 0x20, ALPHA_FP),
                span,
            );
        }
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit(code, Self::mem(0x29, ALPHA_RA, ALPHA_FP, -8), span); // ldq ra
        Self::emit(code, Self::mem(0x29, ALPHA_AT, ALPHA_FP, -16), span); // ldq at, -16(fp)
        Self::emit(
            code,
            Self::opr(0x11, ALPHA_FP, ALPHA_ZERO, 0x20, ALPHA_SP),
            span,
        ); // mov fp, sp
        Self::emit(
            code,
            Self::opr(0x11, ALPHA_AT, ALPHA_ZERO, 0x20, ALPHA_FP),
            span,
        ); // mov at, fp
        Self::emit(code, 0x6bfa_8001, span); // ret r31, (r26), 1
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, 0x47ff_041f, span); // nop
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, 0x0000_0080, span); // call_pal bpt
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        // `lda` + `ldah` represents `i64::from(lo) + i64::from(hi) * 65536`, whose exact range
        // without `hi` wrapping out of `i16` is `-0x8000_8000..=0x7fff_7fff` (values in
        // `0x7fff_8000..=0x7fff_ffff` would require `hi = +32768`, which overflows `i16`).
        let s = imm.cast_signed();
        if (-0x8000_8000_i64..=0x7fff_7fff_i64).contains(&s) {
            #[expect(clippy::cast_possible_truncation, reason = "Alpha lda+ldah immediate")]
            let lo = imm as i16;
            #[expect(
                clippy::cast_possible_truncation,
                reason = "adjusted high 16-bit immediate fits in i16 for -0x8000_8000..=0x7fff_7fff"
            )]
            let hi = ((s - i64::from(lo)) >> 16) as i16;
            Self::emit(code, Self::mem(0x08, dst, ALPHA_ZERO, lo), span); // lda
            Self::emit(code, Self::mem(0x09, dst, dst, hi), span); // ldah
            return;
        }
        // Full 64-bit signed 16-bit chunk decomposition:
        // ((((d3 << 16) + d2) << 16 + d1) << 16) + d0 == imm (mod 2^64).
        #[expect(clippy::cast_possible_truncation, reason = "16-bit signed chunk")]
        let d0 = imm as i16;
        let r1 = imm.wrapping_sub(i64::from(d0).cast_unsigned()) >> 16;
        #[expect(clippy::cast_possible_truncation, reason = "16-bit signed chunk")]
        let d1 = r1 as i16;
        let r2 = r1.wrapping_sub(i64::from(d1).cast_unsigned()) >> 16;
        #[expect(clippy::cast_possible_truncation, reason = "16-bit signed chunk")]
        let d2 = r2 as i16;
        let r3 = r2.wrapping_sub(i64::from(d2).cast_unsigned()) >> 16;
        let d3 = r3 as i16;

        Self::emit(code, Self::mem(0x08, dst, ALPHA_ZERO, d3), span); // lda dst, d3(r31)
        Self::emit(code, Self::opr_lit(0x12, dst, 16, 0x39, dst), span); // sll dst, #16, dst
        Self::emit(code, Self::mem(0x08, dst, dst, d2), span); // lda dst, d2(dst)
        Self::emit(code, Self::opr_lit(0x12, dst, 16, 0x39, dst), span); // sll dst, #16, dst
        Self::emit(code, Self::mem(0x08, dst, dst, d1), span); // lda dst, d1(dst)
        Self::emit(code, Self::opr_lit(0x12, dst, 16, 0x39, dst), span); // sll dst, #16, dst
        Self::emit(code, Self::mem(0x08, dst, dst, d0), span); // lda dst, d0(dst)
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit(code, Self::opr(0x11, src, ALPHA_ZERO, 0x20, dst), span); // bis src, zero, dst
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
            Self::mem(0x09, dst, ALPHA_GP, 0).to_le_bytes().to_vec(), // ldah dst, sym($gp)!gprelhigh
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(17), // R_ALPHA_GPRELHIGH
                addend,
                pc_relative: Some(false),
            },
        );
        code.push_with_fixup(
            Self::mem(0x08, dst, dst, 0).to_le_bytes().to_vec(), // lda dst, sym(dst)!gprellow
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(18), // R_ALPHA_GPRELLOW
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
            MemSize::B1 => 0x0a, // ldbu
            MemSize::B2 => 0x0c, // ldwu
            MemSize::B4 => 0x28, // ldl (sign-extends -> mask high 32 bits via zapnot)
            MemSize::B8 => 0x29, // ldq
        };
        let (b, d) = self.prepare_addr(code, base, offset, span);
        Self::emit(code, Self::mem(op, dst, b, d), span);
        if size == MemSize::B4 {
            Self::emit(code, Self::opr_lit(0x12, dst, 0x0f, 0x31, dst), span); // zapnot dst, 0x0f, dst
        }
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
            MemSize::B1 => 0x0e, // stb
            MemSize::B2 => 0x0d, // stw
            MemSize::B4 => 0x2c, // stl
            MemSize::B8 => 0x2d, // stq
        };
        let (b, d) = self.prepare_addr(code, base, offset, span);
        Self::emit(code, Self::mem(op, src, b, d), span);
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
        let (opc, func) = match op {
            CoreAluOp::Add => (0x10, 0x20),
            CoreAluOp::Sub => (0x10, 0x29),
            CoreAluOp::And => (0x11, 0x00),
            CoreAluOp::Or => (0x11, 0x20),
            CoreAluOp::Xor => (0x11, 0x40),
            CoreAluOp::Shl => (0x12, 0x39),
            CoreAluOp::LShr => (0x12, 0x34),
            CoreAluOp::AShr => (0x12, 0x3c),
        };
        Self::emit(code, Self::opr(opc, lhs, rhs, func, dst), span);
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
        if op == MulDivOp::Mul {
            Self::emit(code, Self::opr(0x13, lhs, rhs, 0x20, dst), span); // mulq
            true
        } else {
            false
        }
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
        let func = match pred {
            CmpKind::Eq => 0x2d,  // cmpeq
            CmpKind::Slt => 0x4d, // cmplt
            CmpKind::Ult => 0x1d, // cmpult
        };
        Self::emit(code, Self::opr(0x10, lhs, rhs, func, dst), span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit(code, Self::br(0x30, ALPHA_ZERO, 0), span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit(code, Self::br(0x3d, cond, 0), span); // bne cond, disp
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let words =
            checked_branch_disp("Alpha", inst_offset, target_offset, 4, 2, 21)?.cast_unsigned();
        let patched = (dec32(bytes, false) & 0xffe0_0000) | (words & 0x001f_ffff);
        write32(bytes, patched, false);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            Self::br(0x34, ALPHA_RA, 0).to_le_bytes().to_vec(), // bsr ra, sym
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(7), // R_ALPHA_BRADDR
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
        Self::emit(
            code,
            (0x1a << 26) | (u32::from(ALPHA_RA) << 21) | (u32::from(target_reg) << 16) | 0x4000,
            span,
        ); // jsr ra, (target), 0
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
        let op = if size == MemSize::B8 { 0x23 } else { 0x22 }; // ldt / lds
        let (b, d) = self.prepare_addr(code, base, offset, span);
        Self::emit(code, Self::mem(op, fpr, b, d), span);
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
        let op = if size == MemSize::B8 { 0x27 } else { 0x26 }; // stt / sts
        let (b, d) = self.prepare_addr(code, base, offset, span);
        Self::emit(code, Self::mem(op, fpr, b, d), span);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_overflow() {
        let mut em = AlphaEmitter;
        let mut bytes = [0; 4];
        assert!(
            em.patch_branch(&mut bytes, 0, 4 + 0x40_0000, false)
                .is_err()
        );
    }
}

//! Ubicom IP2K (`ip2k`) instruction selection — 16-bit big-endian Harvard architecture with 16
//! file-register virtual slots `r0..r15` at `0x20..0x3f` (`r14` FP, `r15` SP).

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_abs_branch_addr;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::{Expr, MemoryOperand, Operand};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

const FP: u8 = 14;
const SP: u8 = 15;
const FR_STATUS: i128 = 0x03;
const FR_DPH: i128 = 0x04;
const FR_DPL: i128 = 0x05;
const FR_SCR_HI: i128 = 0x40;
const FR_SCR_LO: i128 = 0x41;
const FR_SCR_CNT: i128 = 0x42;
const BIT_C: i128 = 0;
const BIT_Z: i128 = 2;

const R_IP2K_ADDR16CJP: u32 = 5;
const R_IP2K_LO8DATA: u32 = 7;
const R_IP2K_HI8DATA: u32 = 8;

/// File-register address of high byte of 16-bit virtual register `r` (`0x20 + 2*r`).
const fn fr_hi(r: u8) -> i128 {
    0x20 + (r as i128) * 2
}
const fn fr_lo(r: u8) -> i128 {
    0x21 + (r as i128) * 2
}

/// Emits machine code for a framed Ubicom IP2K function.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        Ip2kEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Ip2kEmitter {
    coder: AsmCoder,
}

impl Ip2kEmitter {
    fn fr(addr: i128) -> Operand {
        Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(addr)),
        })
    }

    fn dp_off(&mut self, off: i128) -> Operand {
        let dp = self.coder.named_reg("dp");
        Operand::Memory(MemoryOperand {
            base: Some(dp),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(off)),
        })
    }

    fn load_dp(&mut self, code: &mut CodeEmitter, base: u8, offset: i32, span: Span) {
        let w = self.coder.reg("w");
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit IP2K address offset"
        )]
        let off16 = offset as u16;
        if off16 == 0 {
            self.coder
                .emit(code, "mov", &[w.clone(), Self::fr(fr_hi(base))], span);
            self.coder
                .emit(code, "mov", &[Self::fr(FR_DPH), w.clone()], span);
            self.coder
                .emit(code, "mov", &[w.clone(), Self::fr(fr_lo(base))], span);
            self.coder.emit(code, "mov", &[Self::fr(FR_DPL), w], span);
        } else {
            self.coder.emit(
                code,
                "mov",
                &[w.clone(), AsmCoder::imm(i128::from(off16 & 0xff))],
                span,
            );
            self.coder
                .emit(code, "add", &[w.clone(), Self::fr(fr_lo(base))], span);
            self.coder
                .emit(code, "mov", &[Self::fr(FR_DPL), w.clone()], span);
            self.coder.emit(
                code,
                "mov",
                &[w.clone(), AsmCoder::imm(i128::from(off16 >> 8))],
                span,
            );
            self.coder
                .emit(code, "addc", &[w.clone(), Self::fr(fr_hi(base))], span);
            self.coder.emit(code, "mov", &[Self::fr(FR_DPH), w], span);
        }
    }

    fn sub16_imm(&mut self, em: &mut CodeEmitter, reg: u8, imm: u16, span: Span) {
        let w = self.coder.reg("w");
        self.coder.emit(
            em,
            "mov",
            &[w.clone(), AsmCoder::imm(i128::from(imm & 0xff))],
            span,
        );
        self.coder
            .emit(em, "sub", &[w.clone(), Self::fr(fr_lo(reg))], span);
        self.coder
            .emit(em, "mov", &[Self::fr(fr_lo(reg)), w.clone()], span);
        self.coder.emit(
            em,
            "mov",
            &[w.clone(), AsmCoder::imm(i128::from(imm >> 8))],
            span,
        );
        self.coder
            .emit(em, "subc", &[w.clone(), Self::fr(fr_hi(reg))], span);
        self.coder.emit(em, "mov", &[Self::fr(fr_hi(reg)), w], span);
    }
}

impl TargetEmitter for Ip2kEmitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        self.coder.emit(code, "push", &[Self::fr(fr_hi(FP))], span);
        self.coder.emit(code, "push", &[Self::fr(fr_lo(FP))], span);
        self.emit_mov_reg(code, FP, SP, span);
        let frame = u16::try_from(alloc_size).unwrap_or(0);
        self.sub16_imm(code, SP, frame, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_mov_reg(code, SP, FP, span);
        self.coder.emit(code, "pop", &[Self::fr(fr_lo(FP))], span);
        self.coder.emit(code, "pop", &[Self::fr(fr_hi(FP))], span);
        self.coder.emit(code, "ret", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "break", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        let w = self.coder.reg("w");
        #[expect(clippy::cast_possible_truncation, reason = "16-bit IP2K immediate")]
        let imm16 = imm as u16;
        self.coder.emit(
            code,
            "mov",
            &[w.clone(), AsmCoder::imm(i128::from(imm16 >> 8))],
            span,
        );
        self.coder
            .emit(code, "mov", &[Self::fr(fr_hi(dst)), w.clone()], span);
        self.coder.emit(
            code,
            "mov",
            &[w.clone(), AsmCoder::imm(i128::from(imm16 & 0xff))],
            span,
        );
        self.coder
            .emit(code, "mov", &[Self::fr(fr_lo(dst)), w], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        if dst != src {
            let w = self.coder.reg("w");
            self.coder
                .emit(code, "mov", &[w.clone(), Self::fr(fr_hi(src))], span);
            self.coder
                .emit(code, "mov", &[Self::fr(fr_hi(dst)), w.clone()], span);
            self.coder
                .emit(code, "mov", &[w.clone(), Self::fr(fr_lo(src))], span);
            self.coder
                .emit(code, "mov", &[Self::fr(fr_lo(dst)), w], span);
        }
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        let w = self.coder.reg("w");
        self.coder.emit_fixup(
            code,
            "mov",
            &[w.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 1,
                width: 1,
                target,
                kind: RelocKind::Other(R_IP2K_HI8DATA),
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder
            .emit(code, "mov", &[Self::fr(fr_hi(dst)), w.clone()], span);
        self.coder.emit_fixup(
            code,
            "mov",
            &[w.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 1,
                width: 1,
                target,
                kind: RelocKind::Other(R_IP2K_LO8DATA),
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder
            .emit(code, "mov", &[Self::fr(fr_lo(dst)), w], span);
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
        self.load_dp(code, base, offset, span);
        let w = self.coder.reg("w");
        let dp0 = self.dp_off(0);
        match size {
            MemSize::B1 => {
                self.coder.emit(code, "clr", &[Self::fr(fr_hi(dst))], span);
                self.coder.emit(code, "mov", &[w.clone(), dp0], span);
                self.coder
                    .emit(code, "mov", &[Self::fr(fr_lo(dst)), w], span);
            }
            MemSize::B2 | MemSize::B4 | MemSize::B8 => {
                let dp1 = self.dp_off(1);
                self.coder.emit(code, "mov", &[w.clone(), dp0], span);
                self.coder
                    .emit(code, "mov", &[Self::fr(fr_hi(dst)), w.clone()], span);
                self.coder.emit(code, "mov", &[w.clone(), dp1], span);
                self.coder
                    .emit(code, "mov", &[Self::fr(fr_lo(dst)), w], span);
            }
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
        self.load_dp(code, base, offset, span);
        let w = self.coder.reg("w");
        let dp0 = self.dp_off(0);
        match size {
            MemSize::B1 => {
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_lo(src))], span);
                self.coder.emit(code, "mov", &[dp0, w], span);
            }
            MemSize::B2 | MemSize::B4 | MemSize::B8 => {
                let dp1 = self.dp_off(1);
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_hi(src))], span);
                self.coder.emit(code, "mov", &[dp0, w.clone()], span);
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_lo(src))], span);
                self.coder.emit(code, "mov", &[dp1, w], span);
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "byte-serial 8-bit IP2K ALU with relocated local-label shift loop"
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
        let w = self.coder.reg("w");
        match op {
            CoreAluOp::Add | CoreAluOp::Sub | CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                // IP2K `sub W, fr` computes `fr - W`, so load rhs into W first.
                let (op_lo, op_hi) = match op {
                    CoreAluOp::Add => ("add", "addc"),
                    CoreAluOp::Sub => ("sub", "subc"),
                    CoreAluOp::And => ("and", "and"),
                    CoreAluOp::Or => ("or", "or"),
                    _ => ("xor", "xor"),
                };
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_lo(rhs))], span);
                self.coder
                    .emit(code, op_lo, &[w.clone(), Self::fr(fr_lo(lhs))], span);
                self.coder
                    .emit(code, "mov", &[Self::fr(FR_SCR_LO), w.clone()], span);
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_hi(rhs))], span);
                self.coder
                    .emit(code, op_hi, &[w.clone(), Self::fr(fr_hi(lhs))], span);
                self.coder
                    .emit(code, "mov", &[Self::fr(fr_hi(dst)), w.clone()], span);
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(FR_SCR_LO)], span);
                self.coder
                    .emit(code, "mov", &[Self::fr(fr_lo(dst)), w], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_lo(rhs))], span);
                self.coder
                    .emit(code, "and", &[w.clone(), AsmCoder::imm(15)], span);
                self.coder
                    .emit(code, "mov", &[Self::fr(FR_SCR_CNT), w], span);
                self.emit_mov_reg(code, dst, lhs, span);
                let loop_off = code.byte_offset;
                let loop_lbl = code.alloc_local_label();
                let loop_idx = self.coder.emit(code, "test", &[Self::fr(FR_SCR_CNT)], span);
                code.attach_local_label(loop_idx, loop_lbl);
                self.coder.emit(
                    code,
                    "snb",
                    &[Self::fr(FR_STATUS), AsmCoder::imm(BIT_Z)],
                    span,
                );
                let (br_done_idx, _) = self.emit_jump(code, span);
                self.coder.emit(code, "dec", &[Self::fr(FR_SCR_CNT)], span);
                self.coder.emit(
                    code,
                    "clrb",
                    &[Self::fr(FR_STATUS), AsmCoder::imm(BIT_C)],
                    span,
                );
                if matches!(op, CoreAluOp::Shl) {
                    self.coder.emit(code, "rl", &[Self::fr(fr_lo(dst))], span);
                    self.coder.emit(code, "rl", &[Self::fr(fr_hi(dst))], span);
                } else {
                    if matches!(op, CoreAluOp::AShr) {
                        self.coder.emit(
                            code,
                            "snb",
                            &[Self::fr(fr_hi(dst)), AsmCoder::imm(7)],
                            span,
                        );
                        self.coder.emit(
                            code,
                            "setb",
                            &[Self::fr(FR_STATUS), AsmCoder::imm(BIT_C)],
                            span,
                        );
                    }
                    self.coder.emit(code, "rr", &[Self::fr(fr_hi(dst))], span);
                    self.coder.emit(code, "rr", &[Self::fr(fr_lo(dst))], span);
                }
                let back_idx = self.coder.emit(
                    code,
                    "jmp",
                    &[AsmCoder::imm(i128::from(loop_off & 0x3ffe))],
                    span,
                );
                code.add_local_fixup(
                    back_idx,
                    LocalLabelFixup {
                        offset: 0,
                        width: 2,
                        label_id: loop_lbl,
                        kind: RelocKind::Other(R_IP2K_ADDR16CJP),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
                let done_off = code.byte_offset;
                let done_lbl = code.alloc_local_label();
                let done_idx = self.coder.emit(code, "nop", &[], span);
                code.attach_local_label(done_idx, done_lbl);
                self.coder
                    .patch_inst_disp(code, br_done_idx, i128::from(done_off & 0x3ffe));
                code.add_local_fixup(
                    br_done_idx,
                    LocalLabelFixup {
                        offset: 0,
                        width: 2,
                        label_id: done_lbl,
                        kind: RelocKind::Other(R_IP2K_ADDR16CJP),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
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
        let w = self.coder.reg("w");
        let (skip_mn, bit) = match pred {
            CmpKind::Eq => {
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_lo(lhs))], span);
                self.coder
                    .emit(code, "xor", &[w.clone(), Self::fr(fr_lo(rhs))], span);
                self.coder
                    .emit(code, "mov", &[Self::fr(FR_SCR_LO), w.clone()], span);
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_hi(lhs))], span);
                self.coder
                    .emit(code, "xor", &[w.clone(), Self::fr(fr_hi(rhs))], span);
                self.coder
                    .emit(code, "or", &[w.clone(), Self::fr(FR_SCR_LO)], span);
                // Z == 1 iff equal; skip `mov w, #1` when Z == 0.
                ("snb", BIT_Z)
            }
            CmpKind::Ult => {
                // Compute lhs - rhs: C == 0 iff lhs < rhs; skip `mov w, #1` when C == 1.
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_lo(rhs))], span);
                self.coder
                    .emit(code, "sub", &[w.clone(), Self::fr(fr_lo(lhs))], span);
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_hi(rhs))], span);
                self.coder
                    .emit(code, "subc", &[w.clone(), Self::fr(fr_hi(lhs))], span);
                ("sb", BIT_C)
            }
            CmpKind::Slt => {
                // Flip MSB of both high bytes so signed order matches unsigned order.
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_hi(lhs))], span);
                self.coder
                    .emit(code, "xor", &[w.clone(), AsmCoder::imm(0x80)], span);
                self.coder
                    .emit(code, "mov", &[Self::fr(FR_SCR_HI), w.clone()], span);
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_hi(rhs))], span);
                self.coder
                    .emit(code, "xor", &[w.clone(), AsmCoder::imm(0x80)], span);
                self.coder
                    .emit(code, "mov", &[Self::fr(FR_SCR_LO), w.clone()], span);
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(fr_lo(rhs))], span);
                self.coder
                    .emit(code, "sub", &[w.clone(), Self::fr(fr_lo(lhs))], span);
                self.coder
                    .emit(code, "mov", &[w.clone(), Self::fr(FR_SCR_LO)], span);
                self.coder
                    .emit(code, "subc", &[w.clone(), Self::fr(FR_SCR_HI)], span);
                ("sb", BIT_C)
            }
        };
        // Use flag-preserving `mov w, #lit` / `mov fr, w` instead of `clr` (which unconditionally
        // sets `STATUS.Z = 1`) so `STATUS.Z`/`STATUS.C` remain intact for `snb`/`sb`.
        self.coder
            .emit(code, "mov", &[w.clone(), AsmCoder::imm(0)], span);
        self.coder
            .emit(code, "mov", &[Self::fr(fr_hi(dst)), w.clone()], span);
        self.coder.emit(
            code,
            skip_mn,
            &[Self::fr(FR_STATUS), AsmCoder::imm(bit)],
            span,
        );
        self.coder
            .emit(code, "mov", &[w.clone(), AsmCoder::imm(1)], span);
        self.coder
            .emit(code, "mov", &[Self::fr(fr_lo(dst)), w], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jmp", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let w = self.coder.reg("w");
        self.coder
            .emit(code, "mov", &[w.clone(), Self::fr(fr_lo(cond))], span);
        self.coder
            .emit(code, "or", &[w, Self::fr(fr_hi(cond))], span);
        // Skip `jmp` when Z == 1 (cond == 0).
        self.coder.emit(
            code,
            "sb",
            &[Self::fr(FR_STATUS), AsmCoder::imm(BIT_Z)],
            span,
        );
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let word = checked_abs_branch_addr("IP2K", target_offset, 1, 13)?;
        self.coder
            .patch_branch_disp(bytes, i128::from(u64::from(word) << 1))
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 2, RelocKind::Other(R_IP2K_ADDR16CJP)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.coder.emit_fixup(
            code,
            "call",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(R_IP2K_ADDR16CJP),
                addend: 0,
                pc_relative: Some(false),
            },
            span,
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // Push return label (`ret_lbl`) onto IP2K hardware return stack, then push `target_reg`
        // and execute `ret` so the callee's `ret` returns to `ret_lbl`.
        let ret_lbl = code.alloc_local_label();
        let w = self.coder.reg("w");
        let hi_idx = self
            .coder
            .emit(code, "mov", &[w.clone(), AsmCoder::imm(0)], span);
        code.add_local_fixup(
            hi_idx,
            LocalLabelFixup {
                offset: 1,
                width: 1,
                label_id: ret_lbl,
                kind: RelocKind::Other(R_IP2K_HI8DATA),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        self.coder
            .emit(code, "mov", &[Self::fr(FR_SCR_HI), w.clone()], span);
        let lo_idx = self
            .coder
            .emit(code, "mov", &[w.clone(), AsmCoder::imm(0)], span);
        code.add_local_fixup(
            lo_idx,
            LocalLabelFixup {
                offset: 1,
                width: 1,
                label_id: ret_lbl,
                kind: RelocKind::Other(R_IP2K_LO8DATA),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        self.coder
            .emit(code, "mov", &[Self::fr(FR_SCR_LO), w], span);
        self.coder.emit(code, "push", &[Self::fr(FR_SCR_HI)], span);
        self.coder.emit(code, "push", &[Self::fr(FR_SCR_LO)], span);
        self.coder
            .emit(code, "push", &[Self::fr(fr_hi(target_reg))], span);
        self.coder
            .emit(code, "push", &[Self::fr(fr_lo(target_reg))], span);
        self.coder.emit(code, "ret", &[], span);
        let ret_idx = self.coder.emit(code, "nop", &[], span);
        code.attach_local_label(ret_idx, ret_lbl);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    #[test]
    #[expect(clippy::indexing_slicing, reason = "idx came from emit_jump")]
    fn patch_branch_rejects_overflow_and_odd_target() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Ip2kEmitter {
            coder: AsmCoder::new(LirTarget::Ip2kElf, None),
        };
        let mut code = CodeEmitter::new();
        let (idx, off) = em.emit_jump(&mut code, sp);
        assert!(
            em.patch_branch(&mut code.insts[idx].bytes, off, 0x3ffe, false)
                .is_ok()
        );
        assert!(
            em.patch_branch(&mut code.insts[idx].bytes, off, 0x4000, false)
                .is_err()
        );
        assert!(
            em.patch_branch(&mut code.insts[idx].bytes, off, 0x101, false)
                .is_err()
        );
    }
}

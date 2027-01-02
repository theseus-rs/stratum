//! Hitachi/Renesas `H8/300` (`h8300`) 16-bit big-endian CISC instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::{Expr, MemoryOperand, Operand};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        H8300Emitter {
            coder: AsmCoder::new(module.target(), Some("r")),
        },
    )
}

struct H8300Emitter {
    coder: AsmCoder,
}

const H8_FP: u8 = 6;
const H8_SP: u8 = 7;

impl H8300Emitter {
    fn r16(&mut self, idx: u8) -> Operand {
        let name = format!("r{idx}");
        self.coder.reg_classed(&name, "gpr16", u16::from(idx))
    }

    fn r8h(&mut self, idx: u8) -> Operand {
        let name = format!("r{idx}h");
        self.coder.reg_classed(&name, "gpr8", u16::from(idx))
    }

    fn r8l(&mut self, idx: u8) -> Operand {
        let name = format!("r{idx}l");
        self.coder.reg_classed(&name, "gpr8", u16::from(idx + 8))
    }

    fn mem16(&mut self, base: u8, disp: Option<i16>) -> Operand {
        let name = format!("r{base}");
        let br = self.coder.reg_classed_reg(&name, "gpr16", u16::from(base));
        let mut m = MemoryOperand::new();
        m.base = Some(br);
        m.displacement = disp.map(|d| Expr::Integer(i128::from(d.cast_unsigned())));
        Operand::Memory(m)
    }

    /// Selects a push/popped scratch GPR in `{r3, r4, r5}` distinct from both `dst` and `lhs`.
    const fn alu_scratch(dst: u8, lhs: u8) -> u8 {
        match (dst, lhs) {
            (5, 4) | (4, 5) => 3,
            (5, _) | (_, 5) => 4,
            _ => 5,
        }
    }
}

impl TargetEmitter for H8300Emitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        2
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        4 // [FP+0] = saved FP (2B), [FP+2] = return address pushed by jsr (2B)
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // Save old FP on stack (`push r6`), set FP = SP, then subtract full `alloc_size` from SP
        // directly via unallocated scratch `r5` (never pushing/popping around an SP update).
        let fp = self.r16(H8_FP);
        self.coder.emit(code, "push", &[fp], span);
        self.emit_mov_reg(code, H8_FP, H8_SP, span);
        self.emit_mov_imm(code, 5, u64::from(alloc_size), span);
        let tmp = self.r16(5);
        let sp = self.r16(H8_SP);
        self.coder.emit(code, "sub", &[tmp, sp], span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_mov_reg(code, H8_SP, H8_FP, span);
        let fp = self.r16(H8_FP);
        self.coder.emit(code, "pop", &[fp], span);
        self.coder.emit(code, "rts", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "sleep", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "16-bit H8/300 immediate")]
        let v = imm as u16;
        let d = self.r16(dst);
        self.coder
            .emit(code, "mov", &[AsmCoder::imm(i128::from(v)), d], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let s = self.r16(src);
        let d = self.r16(dst);
        self.coder.emit(code, "mov", &[s, d], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // 4-byte `mov.w #imm16, rD` (`0x79, 0x0D, hi, lo`) with 16-bit payload at offset 2.
        let d = self.r16(dst);
        self.coder.emit_fixup(
            code,
            "mov",
            &[AsmCoder::imm(0), d],
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(17), // R_H8_DIR16
                addend,
                pc_relative: Some(false),
            },
            span,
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
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit H8/300 displacement"
        )]
        let disp = offset as i16;
        let m = self.mem16(base, if disp == 0 { None } else { Some(disp) });
        match size {
            MemSize::B1 => {
                let dh = self.r8h(dst);
                let dl = self.r8l(dst);
                self.coder.emit(code, "mov", &[m, dl], span);
                self.coder.emit(code, "mov", &[AsmCoder::imm(0), dh], span);
            }
            MemSize::B2 | MemSize::B4 | MemSize::B8 => {
                let d = self.r16(dst);
                self.coder.emit(code, "mov", &[m, d], span);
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
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit H8/300 displacement"
        )]
        let disp = offset as i16;
        let m = self.mem16(base, if disp == 0 { None } else { Some(disp) });
        match size {
            MemSize::B1 => {
                let sl = self.r8l(src);
                self.coder.emit(code, "mov", &[sl, m], span);
            }
            MemSize::B2 | MemSize::B4 | MemSize::B8 => {
                let s = self.r16(src);
                self.coder.emit(code, "mov", &[s, m], span);
            }
        }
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
        let need_save_rhs = dst == rhs && dst != lhs;
        let tmp_rhs = Self::alu_scratch(dst, lhs);
        let eff_rhs = if need_save_rhs {
            let t = self.r16(tmp_rhs);
            self.coder.emit(code, "push", &[t], span);
            self.emit_mov_reg(code, tmp_rhs, rhs, span);
            tmp_rhs
        } else {
            rhs
        };
        if dst != lhs {
            self.emit_mov_reg(code, dst, lhs, span);
        }
        match op {
            CoreAluOp::Add | CoreAluOp::Sub => {
                let mnem = if op == CoreAluOp::Add { "add" } else { "sub" };
                let r = self.r16(eff_rhs);
                let d = self.r16(dst);
                self.coder.emit(code, mnem, &[r, d], span);
            }
            CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let mnem = match op {
                    CoreAluOp::And => "and",
                    CoreAluOp::Or => "or",
                    _ => "xor",
                };
                // H8/300 bitwise ops operate on 8-bit halves (`rNh` and `rNl`).
                let rh = self.r8h(eff_rhs);
                let dh = self.r8h(dst);
                self.coder.emit(code, mnem, &[rh, dh], span);
                let rl = self.r8l(eff_rhs);
                let dl = self.r8l(dst);
                self.coder.emit(code, mnem, &[rl, dl], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                // 16-bit variable shift via byte-level count loop using `shll`/`shlr`/`shar` + `rotxl`/`rotxr`.
                let cnt = tmp_rhs;
                let cnt_op = self.r16(cnt);
                if !need_save_rhs {
                    self.coder
                        .emit(code, "push", core::slice::from_ref(&cnt_op), span);
                    self.emit_mov_reg(code, cnt, eff_rhs, span);
                }
                let cnt_l = self.r8l(cnt);
                self.coder
                    .emit(code, "and", &[AsmCoder::imm(0x0f), cnt_l.clone()], span);
                let loop_off = code.byte_offset;
                self.coder
                    .emit(code, "cmp", &[AsmCoder::imm(0), cnt_l.clone()], span);
                let br_off = code.byte_offset;
                let br_idx = self.coder.emit(code, "beq", &[AsmCoder::expr(0)], span);
                match op {
                    CoreAluOp::Shl => {
                        let dl = self.r8l(dst);
                        let dh = self.r8h(dst);
                        self.coder.emit(code, "shll", &[dl], span);
                        self.coder.emit(code, "rotxl", &[dh], span);
                    }
                    CoreAluOp::LShr => {
                        let dh = self.r8h(dst);
                        let dl = self.r8l(dst);
                        self.coder.emit(code, "shlr", &[dh], span);
                        self.coder.emit(code, "rotxr", &[dl], span);
                    }
                    _ => {
                        let dh = self.r8h(dst);
                        let dl = self.r8l(dst);
                        self.coder.emit(code, "shar", &[dh], span);
                        self.coder.emit(code, "rotxr", &[dl], span);
                    }
                }
                self.coder.emit(code, "dec", &[cnt_l], span);
                let back_off = code.byte_offset;
                let back_idx = self.coder.emit(code, "bra", &[AsmCoder::expr(0)], span);
                let done = code.byte_offset;
                self.coder.patch_inst_rel(code, br_idx, br_off, done, 2, 0);
                self.coder
                    .patch_inst_rel(code, back_idx, back_off, loop_off, 2, 0);
                if !need_save_rhs {
                    self.coder.emit(code, "pop", &[cnt_op], span);
                }
            }
        }
        if need_save_rhs {
            let t = self.r16(tmp_rhs);
            self.coder.emit(code, "pop", &[t], span);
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
        // Branch immediately after `cmp` because `mov #imm, rD` modifies N/Z/V flags.
        let r = self.r16(rhs);
        let l = self.r16(lhs);
        self.coder.emit(code, "cmp", &[r, l], span);
        let br = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "bcs",
        };
        let br_true_off = code.byte_offset;
        let br_true_idx = self.coder.emit(code, br, &[AsmCoder::expr(0)], span);
        self.emit_mov_imm(code, dst, 0, span);
        let br_done_off = code.byte_offset;
        let br_done_idx = self.coder.emit(code, "bra", &[AsmCoder::expr(0)], span);
        let true_off = code.byte_offset;
        self.emit_mov_imm(code, dst, 1, span);
        let done_off = code.byte_offset;
        self.coder
            .patch_inst_rel(code, br_true_idx, br_true_off, true_off, 2, 0);
        self.coder
            .patch_inst_rel(code, br_done_idx, br_done_off, done_off, 2, 0);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // 4-byte `jmp @aa:16` (`0x5a, 0x00, hi, lo`) supports full 64 KiB code space.
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jmp", &[AsmCoder::expr(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.r16(cond);
        let ch = self.r8h(cond);
        let cl = self.r8l(cond);
        // Set Z flag from 16-bit register via `mov rC, rC` (`cmp` with 0 is 8-bit on H8/300).
        let _ = (ch, cl);
        self.coder.emit(code, "mov", &[c.clone(), c], span);
        // Skip 4-byte `jmp` when Z == 1.
        self.coder.emit(code, "beq", &[AsmCoder::expr(4)], span);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jmp", &[AsmCoder::expr(0)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        self.coder
            .patch_branch_disp(bytes, i128::from(target_offset))
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((2, 2, RelocKind::Other(17))) // R_H8_DIR16 in 4-byte `jmp @aa:16`
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // 4-byte `jsr @aa:16` (`0x5e, 0x00, hi, lo`) with 16-bit target at offset 2.
        self.coder.emit_fixup(
            code,
            "jsr",
            &[AsmCoder::expr(0)],
            EmittedFixup {
                offset: 2,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(17), // R_H8_DIR16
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
        let r = self.r16(target_reg);
        self.coder.emit(code, "jsr", &[r], span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit test verifies fixed 4-instruction H8/300 prologue sequence"
)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    #[test]
    fn emit_prologue_subtracts_full_alloc_without_push_pop_around_sp() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = H8300Emitter {
            coder: AsmCoder::new(LirTarget::H8300Elf, Some("r")),
        };
        let mut code = CodeEmitter::new();
        em.emit_prologue(&mut code, 24, sp);
        // Expected sequence: `push r6`, `mov r7, r6`, `mov #24, r5`, `sub r5, r7` (4 instructions).
        assert_eq!(code.insts.len(), 4);
        let fp_op = em.r16(H8_FP);
        let sp_op = em.r16(H8_SP);
        let scratch_op = em.r16(5);
        let push_r6 = em.coder.encode("push", core::slice::from_ref(&fp_op));
        let mov_sp_fp = em.coder.encode("mov", &[sp_op.clone(), fp_op]);
        let mov_alloc_r5 = em
            .coder
            .encode("mov", &[AsmCoder::imm(24), scratch_op.clone()]);
        let sub_r5_sp = em.coder.encode("sub", &[scratch_op, sp_op]);
        assert_eq!(code.insts[0].bytes, push_r6);
        assert_eq!(code.insts[1].bytes, mov_sp_fp);
        assert_eq!(code.insts[2].bytes, mov_alloc_r5);
        assert_eq!(code.insts[3].bytes, sub_r5_sp);
    }

    #[test]
    fn emit_alu_avoids_clobbering_lhs_when_dst_equals_rhs_on_s0_s1() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = H8300Emitter {
            coder: AsmCoder::new(LirTarget::H8300Elf, Some("r")),
        };
        let r3 = em.r16(3);
        let r4 = em.r16(4);
        let r5 = em.r16(5);
        let push_r3 = em.coder.encode("push", core::slice::from_ref(&r3));
        let pop_r3 = em.coder.encode("pop", core::slice::from_ref(&r3));
        let mov_r5_r3 = em.coder.encode("mov", &[r5.clone(), r3.clone()]);
        let mov_r4_r5 = em.coder.encode("mov", &[r4.clone(), r5.clone()]);
        let mov_r4_r3 = em.coder.encode("mov", &[r4.clone(), r3.clone()]);
        let mov_r5_r4 = em.coder.encode("mov", &[r5.clone(), r4.clone()]);
        let r3h = em.r8h(3);
        let r3l = em.r8l(3);
        let r5h = em.r8h(5);
        let r5l = em.r8l(5);
        let and_r3h_r5h = em.coder.encode("and", &[r3h, r5h]);
        let and_r3l_r5l = em.coder.encode("and", &[r3l.clone(), r5l]);

        // `(dst=5, lhs=4, rhs=5)` with `And` must save `r5` into `r3`, never `r4`.
        let mut and_code = CodeEmitter::new();
        em.emit_alu(&mut and_code, CoreAluOp::And, 5, 4, 5, sp);
        assert_eq!(and_code.insts.len(), 6);
        assert_eq!(and_code.insts[0].bytes, push_r3);
        assert_eq!(and_code.insts[1].bytes, mov_r5_r3);
        assert_eq!(and_code.insts[2].bytes, mov_r4_r5);
        assert_eq!(and_code.insts[3].bytes, and_r3h_r5h);
        assert_eq!(and_code.insts[4].bytes, and_r3l_r5l);
        assert_eq!(and_code.insts[5].bytes, pop_r3);

        // `(dst=5, lhs=4, rhs=5)` with `AShr` must use `r3` both to save `rhs` and as loop counter.
        let mut ashr_code = CodeEmitter::new();
        em.emit_alu(&mut ashr_code, CoreAluOp::AShr, 5, 4, 5, sp);
        let and_cnt_r3l = em.coder.encode("and", &[AsmCoder::imm(0x0f), r3l]);
        assert_eq!(ashr_code.insts[0].bytes, push_r3);
        assert_eq!(ashr_code.insts[1].bytes, mov_r5_r3);
        assert_eq!(ashr_code.insts[2].bytes, mov_r4_r5);
        assert_eq!(ashr_code.insts[3].bytes, and_cnt_r3l);
        assert_eq!(ashr_code.insts[ashr_code.insts.len() - 1].bytes, pop_r3);

        // Symmetric `(dst=4, lhs=5, rhs=4)` also stages through `r3`.
        let mut sym_code = CodeEmitter::new();
        em.emit_alu(&mut sym_code, CoreAluOp::And, 4, 5, 4, sp);
        assert_eq!(sym_code.insts[0].bytes, push_r3);
        assert_eq!(sym_code.insts[1].bytes, mov_r4_r3);
        assert_eq!(sym_code.insts[2].bytes, mov_r5_r4);
        assert_eq!(sym_code.insts[sym_code.insts.len() - 1].bytes, pop_r3);

        // Non-colliding `(5, 0)` and `(0, 5)` stage through `r4`, while `(4, 0)` uses `r5`.
        let push_r4 = em.coder.encode("push", core::slice::from_ref(&r4));
        let push_r5 = em.coder.encode("push", core::slice::from_ref(&r5));
        let mut c50 = CodeEmitter::new();
        em.emit_alu(&mut c50, CoreAluOp::And, 5, 0, 5, sp);
        assert_eq!(c50.insts[0].bytes, push_r4);
        let mut c05 = CodeEmitter::new();
        em.emit_alu(&mut c05, CoreAluOp::And, 0, 5, 0, sp);
        assert_eq!(c05.insts[0].bytes, push_r4);
        let mut c40 = CodeEmitter::new();
        em.emit_alu(&mut c40, CoreAluOp::And, 4, 0, 4, sp);
        assert_eq!(c40.insts[0].bytes, push_r5);
    }
}

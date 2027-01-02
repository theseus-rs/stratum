//! Renesas `M32C/80` (`m32c`) 32-bit little-endian CISC instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::{Expr, MemoryOperand, Operand};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        M32cEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct M32cEmitter {
    coder: AsmCoder,
}

const M32C_FP: u8 = 14;
const M32C_SP: u8 = 15;

impl M32cEmitter {
    /// Virtual register bank at fixed low SRAM addresses `0x0400 + 4 * reg` (16 x 32-bit slots),
    /// matching M32C/80's small hardware register file (`r0..r3`, `a0..a1`, `fb`, `sp`).
    const fn vreg_addr(reg: u8) -> i128 {
        0x0400 + (reg as i128) * 4
    }

    fn abs_mem(addr: i128) -> Operand {
        let mut m = MemoryOperand::new();
        m.displacement = Some(Expr::Integer(addr));
        Operand::Memory(m)
    }

    fn a_mem(&mut self, aname: &str) -> Operand {
        let br = self.coder.named_reg(aname);
        let mut m = MemoryOperand::new();
        m.base = Some(br);
        Operand::Memory(m)
    }

    /// Loads 32-bit virtual register `reg` into M32C `r2r0` (`r0` low 16, `r2` high 16).
    fn load_to_r0r2(&mut self, code: &mut CodeEmitter, reg: u8, span: Span) {
        let r0 = self.coder.reg("r0");
        let r2 = self.coder.reg("r2");
        self.coder.emit(
            code,
            "mov.w",
            &[Self::abs_mem(Self::vreg_addr(reg)), r0],
            span,
        );
        self.coder.emit(
            code,
            "mov.w",
            &[Self::abs_mem(Self::vreg_addr(reg) + 2), r2],
            span,
        );
    }

    /// Stores M32C `r2r0` into 32-bit virtual register `reg`.
    fn store_from_r0r2(&mut self, code: &mut CodeEmitter, reg: u8, span: Span) {
        let r0 = self.coder.reg("r0");
        let r2 = self.coder.reg("r2");
        self.coder.emit(
            code,
            "mov.w",
            &[r0, Self::abs_mem(Self::vreg_addr(reg))],
            span,
        );
        self.coder.emit(
            code,
            "mov.w",
            &[r2, Self::abs_mem(Self::vreg_addr(reg) + 2)],
            span,
        );
    }

    fn load_to_a0(&mut self, code: &mut CodeEmitter, reg: u8, offset: i32, span: Span) {
        let a0 = self.coder.reg("a0");
        self.coder.emit(
            code,
            "mov.l",
            &[Self::abs_mem(Self::vreg_addr(reg)), a0.clone()],
            span,
        );
        if offset != 0 {
            self.coder.emit(
                code,
                "add.l",
                &[AsmCoder::imm(i128::from(offset)), a0],
                span,
            );
        }
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let a0 = self.coder.reg("a0");
        self.coder.emit(
            code,
            "mov.l",
            &[Self::abs_mem(Self::vreg_addr(src)), a0.clone()],
            span,
        );
        self.coder.emit(
            code,
            "add.l",
            &[AsmCoder::imm(i128::from(imm)), a0.clone()],
            span,
        );
        self.coder.emit(
            code,
            "mov.l",
            &[a0, Self::abs_mem(Self::vreg_addr(dst))],
            span,
        );
    }
}

impl TargetEmitter for M32cEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, M32C_SP, M32C_SP, -alloc, span);
        self.emit_store(code, M32C_FP, M32C_SP, alloc - 4, MemSize::B4, span);
        self.emit_add_imm(code, M32C_FP, M32C_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, 11, M32C_FP, -4, MemSize::B4, span);
        self.emit_mov_reg(code, M32C_SP, M32C_FP, span);
        self.emit_mov_reg(code, M32C_FP, 11, span);
        self.coder.emit(code, "rts", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "brk", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit M32C immediate")]
        let v = imm as u32;
        let a0 = self.coder.reg("a0");
        self.coder.emit(
            code,
            "mov.l",
            &[AsmCoder::imm(i128::from(v)), a0.clone()],
            span,
        );
        self.coder.emit(
            code,
            "mov.l",
            &[a0, Self::abs_mem(Self::vreg_addr(dst))],
            span,
        );
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let a0 = self.coder.reg("a0");
        self.coder.emit(
            code,
            "mov.l",
            &[Self::abs_mem(Self::vreg_addr(src)), a0.clone()],
            span,
        );
        self.coder.emit(
            code,
            "mov.l",
            &[a0, Self::abs_mem(Self::vreg_addr(dst))],
            span,
        );
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // 6-byte `mov.l:g #imm32, r2r0` with 32-bit payload at offset 2..6.
        let r2r0 = self.coder.reg("r2r0");
        let mut bytes =
            self.coder
                .encode_into(code, "mov.l:g", &[AsmCoder::imm(0x1234_5678), r2r0.clone()]);
        let off = bytes.len().saturating_sub(4);
        #[expect(
            clippy::indexing_slicing,
            reason = "32-bit immediate lies at bytes[off..off+4]"
        )]
        bytes[off..off + 4].fill(0);
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: off as u64,
                width: 4,
                target,
                kind: RelocKind::Absolute32,
                addend,
                pc_relative: Some(false),
            },
        );
        self.coder.emit(
            code,
            "mov.l",
            &[r2r0, Self::abs_mem(Self::vreg_addr(dst))],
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
        self.load_to_a0(code, base, offset, span);
        let m = self.a_mem("a0");
        match size {
            MemSize::B1 => {
                let r0l = self.coder.reg("r0l");
                let r0 = self.coder.reg("r0");
                let r2 = self.coder.reg("r2");
                self.coder
                    .emit(code, "mov.w", &[AsmCoder::imm(0), r0], span);
                self.coder
                    .emit(code, "mov.w", &[AsmCoder::imm(0), r2], span);
                self.coder.emit(code, "mov.b", &[m, r0l], span);
                self.store_from_r0r2(code, dst, span);
            }
            MemSize::B2 => {
                let r0 = self.coder.reg("r0");
                let r2 = self.coder.reg("r2");
                self.coder.emit(code, "mov.w", &[m, r0], span);
                self.coder
                    .emit(code, "mov.w", &[AsmCoder::imm(0), r2], span);
                self.store_from_r0r2(code, dst, span);
            }
            MemSize::B4 | MemSize::B8 => {
                let a1 = self.coder.reg("a1");
                self.coder.emit(code, "mov.l", &[m, a1.clone()], span);
                self.coder.emit(
                    code,
                    "mov.l",
                    &[a1, Self::abs_mem(Self::vreg_addr(dst))],
                    span,
                );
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
        self.load_to_a0(code, base, offset, span);
        let m = self.a_mem("a0");
        match size {
            MemSize::B1 => {
                let r0l = self.coder.reg("r0l");
                self.coder.emit(
                    code,
                    "mov.b",
                    &[Self::abs_mem(Self::vreg_addr(src)), r0l.clone()],
                    span,
                );
                self.coder.emit(code, "mov.b", &[r0l, m], span);
            }
            MemSize::B2 => {
                let r0 = self.coder.reg("r0");
                self.coder.emit(
                    code,
                    "mov.w",
                    &[Self::abs_mem(Self::vreg_addr(src)), r0.clone()],
                    span,
                );
                self.coder.emit(code, "mov.w", &[r0, m], span);
            }
            MemSize::B4 | MemSize::B8 => {
                let a1 = self.coder.reg("a1");
                self.coder.emit(
                    code,
                    "mov.l",
                    &[Self::abs_mem(Self::vreg_addr(src)), a1.clone()],
                    span,
                );
                self.coder.emit(code, "mov.l", &[a1, m], span);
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
        match op {
            CoreAluOp::Add | CoreAluOp::Sub => {
                let a0 = self.coder.reg("a0");
                let a1 = self.coder.reg("a1");
                self.coder.emit(
                    code,
                    "mov.l",
                    &[Self::abs_mem(Self::vreg_addr(lhs)), a0.clone()],
                    span,
                );
                self.coder.emit(
                    code,
                    "mov.l",
                    &[Self::abs_mem(Self::vreg_addr(rhs)), a1.clone()],
                    span,
                );
                let mnem = if op == CoreAluOp::Add {
                    "add.l"
                } else {
                    "sub.l"
                };
                self.coder.emit(code, mnem, &[a1, a0.clone()], span);
                self.coder.emit(
                    code,
                    "mov.l",
                    &[a0, Self::abs_mem(Self::vreg_addr(dst))],
                    span,
                );
            }
            CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let mnem = match op {
                    CoreAluOp::And => "and.w",
                    CoreAluOp::Or => "or.w",
                    _ => "xor.w",
                };
                self.load_to_r0r2(code, lhs, span);
                let r0 = self.coder.reg("r0");
                let r1 = self.coder.reg("r1");
                let r2 = self.coder.reg("r2");
                let r3 = self.coder.reg("r3");
                self.coder.emit(
                    code,
                    "mov.w",
                    &[Self::abs_mem(Self::vreg_addr(rhs)), r1.clone()],
                    span,
                );
                self.coder.emit(
                    code,
                    "mov.w",
                    &[Self::abs_mem(Self::vreg_addr(rhs) + 2), r3.clone()],
                    span,
                );
                self.coder.emit(code, mnem, &[r1, r0], span);
                self.coder.emit(code, mnem, &[r3, r2], span);
                self.store_from_r0r2(code, dst, span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                self.load_to_r0r2(code, lhs, span);
                let r1h = self.coder.reg("r1h");
                self.coder.emit(
                    code,
                    "mov.b",
                    &[Self::abs_mem(Self::vreg_addr(rhs)), r1h.clone()],
                    span,
                );
                self.coder
                    .emit(code, "and.b", &[AsmCoder::imm(31), r1h.clone()], span);
                if op != CoreAluOp::Shl {
                    self.coder
                        .emit(code, "neg.b", core::slice::from_ref(&r1h), span);
                }
                let r2r0 = self.coder.reg("r2r0");
                let mnem = if op == CoreAluOp::AShr {
                    "sha.l"
                } else {
                    "shl.l"
                };
                self.coder.emit(code, mnem, &[r1h, r2r0], span);
                self.store_from_r0r2(code, dst, span);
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
        let a0 = self.coder.reg("a0");
        let a1 = self.coder.reg("a1");
        self.coder.emit(
            code,
            "mov.l",
            &[Self::abs_mem(Self::vreg_addr(lhs)), a0.clone()],
            span,
        );
        self.coder.emit(
            code,
            "mov.l",
            &[Self::abs_mem(Self::vreg_addr(rhs)), a1.clone()],
            span,
        );
        self.coder.emit(code, "cmp.l", &[a1, a0], span);
        let br = match pred {
            CmpKind::Eq => "jeq",
            CmpKind::Slt => "jlt",
            CmpKind::Ult => "jltu",
        };
        // Branch immediately after `cmp.l` before any `mov.l` clobbers the S/Z condition flags.
        // M32C's assembler encoder applies the manual `-1` PC bias itself, so `pc_bias = 0`.
        let br_off = code.byte_offset;
        let br_idx = self.coder.emit(code, br, &[AsmCoder::expr(0)], span);
        self.emit_mov_imm(code, dst, 0, span);
        let jmp_off = code.byte_offset;
        let jmp_idx = self.coder.emit(code, "jmp.w", &[AsmCoder::expr(0)], span);
        let true_off = code.byte_offset;
        self.emit_mov_imm(code, dst, 1, span);
        let done = code.byte_offset;
        self.coder
            .patch_inst_rel(code, br_idx, br_off, true_off, 0, 0);
        self.coder
            .patch_inst_rel(code, jmp_idx, jmp_off, done, 0, 0);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // 3-byte PC-relative `jmp.w disp16` (`0xce, lo, hi`, ±32 KiB) is position-independent.
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jmp.w", &[AsmCoder::expr(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let a0 = self.coder.reg("a0");
        self.coder.emit(
            code,
            "mov.l",
            &[Self::abs_mem(Self::vreg_addr(cond)), a0.clone()],
            span,
        );
        self.coder
            .emit(code, "cmp.l", &[AsmCoder::imm(0), a0], span);
        let br_off = code.byte_offset;
        let br_idx = self.coder.emit(code, "jeq", &[AsmCoder::expr(0)], span);
        let jmp_off = code.byte_offset;
        let jmp_idx = self.coder.emit(code, "jmp.w", &[AsmCoder::expr(0)], span);
        let after = code.byte_offset;
        self.coder.patch_inst_rel(code, br_idx, br_off, after, 0, 0);
        (jmp_idx, jmp_off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let delta = checked_branch_disp("M32C", inst_offset, target_offset, 1, 0, 16)?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked signed 16-bit M32C jump displacement"
        )]
        let disp = delta as i16;
        #[expect(clippy::indexing_slicing, reason = "jmp.w is always 3 bytes")]
        bytes[1..3].copy_from_slice(&disp.to_le_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // 4-byte `jsr.a target24` (`0xcd, b0, b1, b2`); zero 24-bit placeholder after encoding.
        let mut bytes = self
            .coder
            .encode_into(code, "jsr.a", &[AsmCoder::expr(0x1_0000)]);
        #[expect(
            clippy::indexing_slicing,
            reason = "4-byte M32C jsr.a has 3-byte addr at 1..4"
        )]
        bytes[1..4].fill(0);
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 1,
                width: 3,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(2), // R_M32C_24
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
        let a0 = self.coder.reg("a0");
        self.coder.emit(
            code,
            "mov.l",
            &[Self::abs_mem(Self::vreg_addr(target_reg)), a0.clone()],
            span,
        );
        self.coder.emit(code, "jsri.a", &[a0], span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;

    #[test]
    fn patch_branch_rejects_overflow() {
        let mut em = M32cEmitter {
            coder: AsmCoder::new(LirTarget::M32cElf, None),
        };
        let mut bytes = [0xce, 0x00, 0x00];
        assert!(em.patch_branch(&mut bytes, 0, 1 + 0x8000, false).is_err());
    }
}

//! Renesas RL78 (`rl78`) instruction selection — 16-bit little-endian architecture with 8 virtual
//! 16-bit register slots `r0..r7` at RAM `0xfe00..0xfe0f` (`r6` FP, `r7` SP).

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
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

const FP: u8 = 6;
const SP: u8 = 7;
/// RAM base address of virtual 16-bit register `r` (`0xfe00 + 2*r`, little-endian).
const fn ram_reg(r: u8) -> i128 {
    0xfe00 + (r as i128) * 2
}
const RAM_SCR_LO: i128 = 0xfe10;
const RAM_SCR_HI: i128 = 0xfe11;
const RAM_SCR_CNT: i128 = 0xfe12;
const R_RL78_DIR16: u32 = 3;

// RL78 architectural branch / call opcodes outside the 56-form ALU subset.
const OP_BR_REL8: u8 = 0xef;
const OP_BR_ABS16: u8 = 0xed;
const OP_BC_REL8: u8 = 0xdc;
const OP_BZ_REL8: u8 = 0xdd;
const OP_CALL_ABS16: u8 = 0xfd;

/// Emits machine code for a framed Renesas RL78 function.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        Rl78Emitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Rl78Emitter {
    coder: AsmCoder,
}

impl Rl78Emitter {
    fn mem_dir(addr: i128) -> Operand {
        Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(addr)),
        })
    }

    fn mem_hl(&mut self) -> Operand {
        let hl = self.coder.named_reg("hl");
        Operand::Memory(MemoryOperand {
            base: Some(hl),
            index: None,
            scale: 1,
            displacement: None,
        })
    }

    fn emit_rel_br(em: &mut CodeEmitter, op: u8, disp: i8, span: Span) {
        em.push(vec![op], span);
        em.push_data(vec![disp.cast_unsigned()], span);
    }

    fn load_ptr_hl(&mut self, code: &mut CodeEmitter, base: u8, offset: i32, span: Span) {
        let ax = self.coder.reg("ax");
        let hl = self.coder.reg("hl");
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit RL78 address offset"
        )]
        let off16 = offset as u16;
        if off16 == 0 {
            self.coder.emit(
                code,
                "movw",
                &[ax.clone(), Self::mem_dir(ram_reg(base))],
                span,
            );
        } else {
            let a = self.coder.reg("a");
            let lo = ram_reg(base);
            let hi = lo + 1;
            self.coder
                .emit(code, "mov", &[a.clone(), Self::mem_dir(lo)], span);
            self.coder.emit(
                code,
                "add",
                &[a.clone(), AsmCoder::imm(i128::from(off16 & 0xff))],
                span,
            );
            self.coder
                .emit(code, "mov", &[Self::mem_dir(RAM_SCR_LO), a.clone()], span);
            self.coder
                .emit(code, "mov", &[a.clone(), Self::mem_dir(hi)], span);
            self.coder.emit(
                code,
                "addc",
                &[a.clone(), AsmCoder::imm(i128::from(off16 >> 8))],
                span,
            );
            self.coder
                .emit(code, "mov", &[Self::mem_dir(RAM_SCR_HI), a], span);
            self.coder
                .emit(code, "movw", &[ax.clone(), Self::mem_dir(RAM_SCR_LO)], span);
        }
        self.coder.emit(code, "movw", &[hl, ax], span);
    }

    fn inc_hl(&mut self, em: &mut CodeEmitter, span: Span) {
        let ax = self.coder.reg("ax");
        let hl = self.coder.reg("hl");
        let a = self.coder.reg("a");
        self.coder.emit(em, "movw", &[ax.clone(), hl.clone()], span);
        self.coder
            .emit(em, "movw", &[Self::mem_dir(RAM_SCR_LO), ax.clone()], span);
        self.coder
            .emit(em, "mov", &[a.clone(), Self::mem_dir(RAM_SCR_LO)], span);
        self.coder
            .emit(em, "add", &[a.clone(), AsmCoder::imm(1)], span);
        self.coder
            .emit(em, "mov", &[Self::mem_dir(RAM_SCR_LO), a.clone()], span);
        self.coder
            .emit(em, "mov", &[a.clone(), Self::mem_dir(RAM_SCR_HI)], span);
        self.coder
            .emit(em, "addc", &[a.clone(), AsmCoder::imm(0)], span);
        self.coder
            .emit(em, "mov", &[Self::mem_dir(RAM_SCR_HI), a], span);
        self.coder
            .emit(em, "movw", &[ax.clone(), Self::mem_dir(RAM_SCR_LO)], span);
        self.coder.emit(em, "movw", &[hl, ax], span);
    }

    fn sub16_imm(&mut self, em: &mut CodeEmitter, reg: u8, imm: u16, span: Span) {
        let a = self.coder.reg("a");
        let lo = ram_reg(reg);
        let hi = lo + 1;
        self.coder
            .emit(em, "mov", &[a.clone(), Self::mem_dir(lo)], span);
        self.coder.emit(
            em,
            "sub",
            &[a.clone(), AsmCoder::imm(i128::from(imm & 0xff))],
            span,
        );
        self.coder
            .emit(em, "mov", &[Self::mem_dir(lo), a.clone()], span);
        self.coder
            .emit(em, "mov", &[a.clone(), Self::mem_dir(hi)], span);
        self.coder.emit(
            em,
            "subc",
            &[a.clone(), AsmCoder::imm(i128::from(imm >> 8))],
            span,
        );
        self.coder.emit(em, "mov", &[Self::mem_dir(hi), a], span);
    }
}

impl TargetEmitter for Rl78Emitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let ax = self.coder.reg("ax");
        self.coder.emit(
            code,
            "movw",
            &[ax.clone(), Self::mem_dir(ram_reg(FP))],
            span,
        );
        self.coder
            .emit(code, "push", core::slice::from_ref(&ax), span);
        self.coder.emit(
            code,
            "movw",
            &[ax.clone(), Self::mem_dir(ram_reg(SP))],
            span,
        );
        self.coder
            .emit(code, "movw", &[Self::mem_dir(ram_reg(FP)), ax], span);
        let frame = u16::try_from(alloc_size).unwrap_or(0);
        self.sub16_imm(code, SP, frame, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        let ax = self.coder.reg("ax");
        self.coder.emit(
            code,
            "movw",
            &[ax.clone(), Self::mem_dir(ram_reg(FP))],
            span,
        );
        self.coder.emit(
            code,
            "movw",
            &[Self::mem_dir(ram_reg(SP)), ax.clone()],
            span,
        );
        self.coder
            .emit(code, "pop", core::slice::from_ref(&ax), span);
        self.coder
            .emit(code, "movw", &[Self::mem_dir(ram_reg(FP)), ax], span);
        self.coder.emit(code, "ret", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "brk", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        let ax = self.coder.reg("ax");
        let imm16 = i128::from(imm & 0xffff);
        self.coder
            .emit(code, "movw", &[ax.clone(), AsmCoder::imm(imm16)], span);
        self.coder
            .emit(code, "movw", &[Self::mem_dir(ram_reg(dst)), ax], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        if dst != src {
            let ax = self.coder.reg("ax");
            self.coder.emit(
                code,
                "movw",
                &[ax.clone(), Self::mem_dir(ram_reg(src))],
                span,
            );
            self.coder
                .emit(code, "movw", &[Self::mem_dir(ram_reg(dst)), ax], span);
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
        let ax = self.coder.reg("ax");
        self.coder.emit_fixup(
            code,
            "movw",
            &[ax.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 1,
                width: 2,
                target,
                kind: RelocKind::Other(R_RL78_DIR16),
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder
            .emit(code, "movw", &[Self::mem_dir(ram_reg(dst)), ax], span);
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
        self.load_ptr_hl(code, base, offset, span);
        let a = self.coder.reg("a");
        let mhl = self.mem_hl();
        let dlo = ram_reg(dst);
        let dhi = dlo + 1;
        self.coder
            .emit(code, "mov", &[a.clone(), mhl.clone()], span);
        self.coder
            .emit(code, "mov", &[Self::mem_dir(dlo), a.clone()], span);
        match size {
            MemSize::B1 => {
                self.coder
                    .emit(code, "clrb", core::slice::from_ref(&a), span);
                self.coder.emit(code, "mov", &[Self::mem_dir(dhi), a], span);
            }
            MemSize::B2 | MemSize::B4 | MemSize::B8 => {
                self.inc_hl(code, span);
                self.coder.emit(code, "mov", &[a.clone(), mhl], span);
                self.coder.emit(code, "mov", &[Self::mem_dir(dhi), a], span);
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
        self.load_ptr_hl(code, base, offset, span);
        let a = self.coder.reg("a");
        let mhl = self.mem_hl();
        let slo = ram_reg(src);
        let shi = slo + 1;
        self.coder
            .emit(code, "mov", &[a.clone(), Self::mem_dir(slo)], span);
        self.coder
            .emit(code, "mov", &[mhl.clone(), a.clone()], span);
        if !matches!(size, MemSize::B1) {
            self.inc_hl(code, span);
            self.coder
                .emit(code, "mov", &[a.clone(), Self::mem_dir(shi)], span);
            self.coder.emit(code, "mov", &[mhl, a], span);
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
        let a = self.coder.reg("a");
        let llo = ram_reg(lhs);
        let lhi = llo + 1;
        let rlo = ram_reg(rhs);
        let rhi = rlo + 1;
        let dlo = ram_reg(dst);
        let dhi = dlo + 1;
        match op {
            CoreAluOp::Add | CoreAluOp::Sub | CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let (op_lo, op_hi) = match op {
                    CoreAluOp::Add => ("add", "addc"),
                    CoreAluOp::Sub => ("sub", "subc"),
                    CoreAluOp::And => ("and", "and"),
                    CoreAluOp::Or => ("or", "or"),
                    _ => ("xor", "xor"),
                };
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(llo)], span);
                self.coder
                    .emit(code, op_lo, &[a.clone(), Self::mem_dir(rlo)], span);
                self.coder
                    .emit(code, "mov", &[Self::mem_dir(RAM_SCR_LO), a.clone()], span);
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(lhi)], span);
                self.coder
                    .emit(code, op_hi, &[a.clone(), Self::mem_dir(rhi)], span);
                self.coder
                    .emit(code, "mov", &[Self::mem_dir(dhi), a.clone()], span);
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(RAM_SCR_LO)], span);
                self.coder.emit(code, "mov", &[Self::mem_dir(dlo), a], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(rlo)], span);
                self.coder
                    .emit(code, "and", &[a.clone(), AsmCoder::imm(15)], span);
                self.coder
                    .emit(code, "mov", &[Self::mem_dir(RAM_SCR_CNT), a.clone()], span);
                self.emit_mov_reg(code, dst, lhs, span);
                let loop_start = code.byte_offset;
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(RAM_SCR_CNT)], span);
                self.coder
                    .emit(code, "cmp", &[a.clone(), AsmCoder::imm(0)], span);
                code.push(vec![OP_BZ_REL8], span);
                let br_disp_idx = code.push_data(vec![0], span);
                let after_bz = code.byte_offset;
                self.coder
                    .emit(code, "dec", &[Self::mem_dir(RAM_SCR_CNT)], span);
                if matches!(op, CoreAluOp::Shl) {
                    self.coder
                        .emit(code, "mov", &[a.clone(), Self::mem_dir(dlo)], span);
                    self.coder
                        .emit(code, "shl", &[a.clone(), AsmCoder::imm(1)], span);
                    self.coder
                        .emit(code, "mov", &[Self::mem_dir(dlo), a.clone()], span);
                    self.coder
                        .emit(code, "mov", &[a.clone(), Self::mem_dir(dhi)], span);
                    // RL78 `rolc a, 1` (`0x61, 0xdc`) rotates through carry from `dlo`.
                    code.push_data(vec![0x61, 0xdc], span);
                    self.coder.emit(code, "mov", &[Self::mem_dir(dhi), a], span);
                } else {
                    let hi_shift = if matches!(op, CoreAluOp::AShr) {
                        "sar"
                    } else {
                        "shr"
                    };
                    self.coder
                        .emit(code, "mov", &[a.clone(), Self::mem_dir(dhi)], span);
                    self.coder
                        .emit(code, hi_shift, &[a.clone(), AsmCoder::imm(1)], span);
                    self.coder
                        .emit(code, "mov", &[Self::mem_dir(dhi), a.clone()], span);
                    self.coder
                        .emit(code, "mov", &[a.clone(), Self::mem_dir(dlo)], span);
                    // RL78 `rorc a, 1` (`0x61, 0xfb`) rotates through carry from `dhi`.
                    code.push_data(vec![0x61, 0xfb], span);
                    self.coder.emit(code, "mov", &[Self::mem_dir(dlo), a], span);
                }
                #[expect(clippy::cast_possible_truncation, reason = "local rel8 loop offset")]
                let back_disp = (loop_start.wrapping_sub(code.byte_offset + 2).cast_signed()) as i8;
                Self::emit_rel_br(code, OP_BR_REL8, back_disp, span);
                #[expect(clippy::cast_possible_truncation, reason = "local rel8 branch offset")]
                let fwd_disp = (code.byte_offset.wrapping_sub(after_bz).cast_signed()) as i8;
                #[expect(
                    clippy::indexing_slicing,
                    reason = "br_disp_idx came from code.push_data"
                )]
                {
                    code.insts[br_disp_idx].bytes = vec![fwd_disp.cast_unsigned()];
                }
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
        let a = self.coder.reg("a");
        let x = self.coder.reg("x");
        let llo = ram_reg(lhs);
        let lhi = llo + 1;
        let rlo = ram_reg(rhs);
        let rhi = rlo + 1;
        let dlo = ram_reg(dst);
        let dhi = dlo + 1;
        let br_true = match pred {
            CmpKind::Eq => {
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(llo)], span);
                self.coder
                    .emit(code, "xor", &[a.clone(), Self::mem_dir(rlo)], span);
                self.coder.emit(code, "mov", &[x.clone(), a.clone()], span);
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(lhi)], span);
                self.coder
                    .emit(code, "xor", &[a.clone(), Self::mem_dir(rhi)], span);
                self.coder.emit(code, "or", &[a.clone(), x], span);
                OP_BZ_REL8
            }
            CmpKind::Ult => {
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(llo)], span);
                self.coder
                    .emit(code, "sub", &[a.clone(), Self::mem_dir(rlo)], span);
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(lhi)], span);
                self.coder
                    .emit(code, "subc", &[a.clone(), Self::mem_dir(rhi)], span);
                OP_BC_REL8
            }
            CmpKind::Slt => {
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(rhi)], span);
                self.coder
                    .emit(code, "xor", &[a.clone(), AsmCoder::imm(0x80)], span);
                self.coder
                    .emit(code, "mov", &[Self::mem_dir(RAM_SCR_HI), a.clone()], span);
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(llo)], span);
                self.coder
                    .emit(code, "sub", &[a.clone(), Self::mem_dir(rlo)], span);
                self.coder
                    .emit(code, "mov", &[a.clone(), Self::mem_dir(lhi)], span);
                self.coder
                    .emit(code, "xor", &[a.clone(), AsmCoder::imm(0x80)], span);
                self.coder
                    .emit(code, "subc", &[a.clone(), Self::mem_dir(RAM_SCR_HI)], span);
                OP_BC_REL8
            }
        };
        // Skip `clrb a` (1B) + `br +1` (2B) = +3 bytes when true.
        Self::emit_rel_br(code, br_true, 3, span);
        self.coder
            .emit(code, "clrb", core::slice::from_ref(&a), span);
        Self::emit_rel_br(code, OP_BR_REL8, 1, span);
        self.coder
            .emit(code, "oneb", core::slice::from_ref(&a), span);
        self.coder
            .emit(code, "mov", &[Self::mem_dir(dlo), a.clone()], span);
        self.coder
            .emit(code, "clrb", core::slice::from_ref(&a), span);
        self.coder.emit(code, "mov", &[Self::mem_dir(dhi), a], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        code.push(vec![OP_BR_ABS16], span);
        let idx = code.push_data(vec![0, 0], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let a = self.coder.reg("a");
        let lo = ram_reg(cond);
        let hi = lo + 1;
        self.coder
            .emit(code, "mov", &[a.clone(), Self::mem_dir(lo)], span);
        self.coder.emit(code, "or", &[a, Self::mem_dir(hi)], span);
        // Skip 3-byte `br !addr16` when cond == 0.
        Self::emit_rel_br(code, OP_BZ_REL8, 3, span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit RL78 branch target"
        )]
        let addr16 = checked_abs_branch_addr("RL78", target_offset, 0, 16)? as u16;
        bytes.copy_from_slice(&addr16.to_le_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 2, RelocKind::Other(R_RL78_DIR16)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push(vec![OP_CALL_ABS16], span);
        code.push_data_with_fixup(
            vec![0, 0],
            span,
            EmittedFixup {
                offset: 0,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(R_RL78_DIR16),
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
        let ax = self.coder.reg("ax");
        self.coder.emit(
            code,
            "movw",
            &[ax, Self::mem_dir(ram_reg(target_reg))],
            span,
        );
        // RL78 `call ax` (`0x61 0xca`).
        code.push(vec![0x61], span);
        code.push_data(vec![0xca], span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit tests inspect fixed RL78 instruction sequences"
)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    fn flatten(code: &CodeEmitter) -> Vec<u8> {
        let mut out = Vec::new();
        for inst in &code.insts {
            out.extend_from_slice(&inst.bytes);
        }
        out
    }

    #[test]
    fn rl78_branches_and_shift_rotates_use_exact_opcodes() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Rl78Emitter {
            coder: AsmCoder::new(LirTarget::Rl78Elf, None),
        };

        // `emit_jump` uses absolute `BR !addr16` (`0xed`), not PC-relative `BR $!addr20` (`0xee`).
        let mut jmp = CodeEmitter::new();
        let (idx, off) = em.emit_jump(&mut jmp, sp);
        assert_eq!(off, 0);
        assert_eq!(flatten(&jmp), vec![0xed, 0x00, 0x00]);
        em.patch_branch(&mut jmp.insts[idx].bytes, off, 0x1234, false)
            .unwrap();
        assert_eq!(flatten(&jmp), vec![0xed, 0x34, 0x12]);
        assert!(
            em.patch_branch(&mut jmp.insts[idx].bytes, off, 0x1_0000, false)
                .is_err()
        );
        assert_eq!(
            em.abs_branch_reloc(),
            Some((0, 2, RelocKind::Other(R_RL78_DIR16)))
        );

        // `emit_branch_nz` finishes with `0xed` (`BR !addr16`).
        let mut bnz = CodeEmitter::new();
        let _ = em.emit_branch_nz(&mut bnz, 0, sp);
        assert!(flatten(&bnz).ends_with(&[0xdd, 0x03, 0xed, 0x00, 0x00]));

        // `Shl` uses `ROLC A, 1` (`0x61, 0xdc`).
        let mut shl = CodeEmitter::new();
        em.emit_alu(&mut shl, CoreAluOp::Shl, 0, 0, 1, sp);
        let left_bytes = flatten(&shl);
        assert!(left_bytes.windows(2).any(|w| w == [0x61, 0xdc]));
        assert!(!left_bytes.windows(2).any(|w| w == [0x61, 0xfb]));
        assert!(!left_bytes.windows(2).any(|w| w == [0x61, 0xcb]));

        // `LShr` and `AShr` use `RORC A, 1` (`0x61, 0xfb`), never `BR AX` (`0x61, 0xcb`).
        for op in [CoreAluOp::LShr, CoreAluOp::AShr] {
            let mut shr = CodeEmitter::new();
            em.emit_alu(&mut shr, op, 0, 0, 1, sp);
            let right_bytes = flatten(&shr);
            assert!(right_bytes.windows(2).any(|w| w == [0x61, 0xfb]));
            assert!(!right_bytes.windows(2).any(|w| w == [0x61, 0xcb]));
        }
    }
}

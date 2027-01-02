//! Motorola 68HC11 (`m68hc11`) instruction selection — 16-bit big-endian accumulator architecture
//! with 8 direct-page virtual registers `r0..r7` at `$10..$1f` (`r6` FP, `r7` SP).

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
/// Direct-page address of virtual 16-bit register `r` (`$10 + 2*r`, big-endian).
const fn dp_reg(r: u8) -> i128 {
    0x10 + (r as i128) * 2
}
const DP_SCR_CNT: i128 = 0x20;
const R_M68HC11_16: u32 = 5;

/// Emits machine code for a framed Motorola 68HC11 function.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        M68hc11Emitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct M68hc11Emitter {
    coder: AsmCoder,
}

impl M68hc11Emitter {
    fn mem_abs(addr: i128) -> Operand {
        Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(addr)),
        })
    }

    fn mem_ix(&mut self, off: i128) -> Operand {
        let x = self.coder.named_reg("x");
        Operand::Memory(MemoryOperand {
            base: Some(x),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(off)),
        })
    }

    fn load_ptr_x(&mut self, code: &mut CodeEmitter, base: u8, offset: i32, span: Span) {
        self.coder
            .emit(code, "ldd", &[Self::mem_abs(dp_reg(base))], span);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit M68HC11 address offset"
        )]
        let off16 = i128::from(offset as u16);
        if off16 != 0 {
            self.coder.emit(code, "addd", &[AsmCoder::imm(off16)], span);
        }
        self.coder.emit(code, "xgdx", &[], span);
    }
}

impl TargetEmitter for M68hc11Emitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        self.coder
            .emit(code, "ldd", &[Self::mem_abs(dp_reg(FP))], span);
        self.coder.emit(code, "pshb", &[], span);
        self.coder.emit(code, "psha", &[], span);
        self.coder
            .emit(code, "ldd", &[Self::mem_abs(dp_reg(SP))], span);
        self.coder
            .emit(code, "std", &[Self::mem_abs(dp_reg(FP))], span);
        let frame = u16::try_from(alloc_size).unwrap_or(0);
        self.coder
            .emit(code, "subd", &[AsmCoder::imm(i128::from(frame))], span);
        self.coder
            .emit(code, "std", &[Self::mem_abs(dp_reg(SP))], span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.coder
            .emit(code, "ldd", &[Self::mem_abs(dp_reg(FP))], span);
        self.coder
            .emit(code, "std", &[Self::mem_abs(dp_reg(SP))], span);
        self.coder.emit(code, "pula", &[], span);
        self.coder.emit(code, "pulb", &[], span);
        self.coder
            .emit(code, "std", &[Self::mem_abs(dp_reg(FP))], span);
        self.coder.emit(code, "rts", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "swi", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        let imm16 = i128::from(imm & 0xffff);
        self.coder.emit(code, "ldd", &[AsmCoder::imm(imm16)], span);
        self.coder
            .emit(code, "std", &[Self::mem_abs(dp_reg(dst))], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        self.coder
            .emit(code, "ldd", &[Self::mem_abs(dp_reg(src))], span);
        self.coder
            .emit(code, "std", &[Self::mem_abs(dp_reg(dst))], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        self.coder.emit_fixup(
            code,
            "ldd",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 1,
                width: 2,
                target,
                kind: RelocKind::Other(R_M68HC11_16),
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder
            .emit(code, "std", &[Self::mem_abs(dp_reg(dst))], span);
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
        self.load_ptr_x(code, base, offset, span);
        let ix0 = self.mem_ix(0);
        match size {
            MemSize::B1 => {
                self.coder.emit(code, "clra", &[], span);
                self.coder.emit(code, "ldab", &[ix0], span);
            }
            MemSize::B2 | MemSize::B4 | MemSize::B8 => {
                self.coder.emit(code, "ldd", &[ix0], span);
            }
        }
        self.coder
            .emit(code, "std", &[Self::mem_abs(dp_reg(dst))], span);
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
        self.load_ptr_x(code, base, offset, span);
        self.coder
            .emit(code, "ldd", &[Self::mem_abs(dp_reg(src))], span);
        let ix0 = self.mem_ix(0);
        match size {
            MemSize::B1 => {
                self.coder.emit(code, "stab", &[ix0], span);
            }
            MemSize::B2 | MemSize::B4 | MemSize::B8 => {
                self.coder.emit(code, "std", &[ix0], span);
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
        let lhi = dp_reg(lhs);
        let llo = lhi + 1;
        let rhi = dp_reg(rhs);
        let rlo = rhi + 1;
        let d = dp_reg(dst);
        match op {
            CoreAluOp::Add => {
                self.coder.emit(code, "ldd", &[Self::mem_abs(lhi)], span);
                self.coder.emit(code, "addd", &[Self::mem_abs(rhi)], span);
                self.coder.emit(code, "std", &[Self::mem_abs(d)], span);
            }
            CoreAluOp::Sub => {
                self.coder.emit(code, "ldd", &[Self::mem_abs(lhi)], span);
                self.coder.emit(code, "subd", &[Self::mem_abs(rhi)], span);
                self.coder.emit(code, "std", &[Self::mem_abs(d)], span);
            }
            CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let (opa, opb) = match op {
                    CoreAluOp::And => ("anda", "andb"),
                    CoreAluOp::Or => ("oraa", "orab"),
                    _ => ("eora", "eorb"),
                };
                self.coder.emit(code, "ldaa", &[Self::mem_abs(lhi)], span);
                self.coder.emit(code, opa, &[Self::mem_abs(rhi)], span);
                self.coder.emit(code, "ldab", &[Self::mem_abs(llo)], span);
                self.coder.emit(code, opb, &[Self::mem_abs(rlo)], span);
                self.coder.emit(code, "std", &[Self::mem_abs(d)], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                self.coder.emit(code, "ldab", &[Self::mem_abs(rlo)], span);
                self.coder.emit(code, "andb", &[AsmCoder::imm(15)], span);
                self.coder
                    .emit(code, "stab", &[Self::mem_abs(DP_SCR_CNT)], span);
                self.coder.emit(code, "ldd", &[Self::mem_abs(lhi)], span);
                self.coder.emit(code, "std", &[Self::mem_abs(d)], span);
                let is_ashr = matches!(op, CoreAluOp::AShr);
                let done_off = if is_ashr { 11 } else { 10 };
                let back_off = if is_ashr { -15 } else { -14 };
                self.coder
                    .emit(code, "ldab", &[Self::mem_abs(DP_SCR_CNT)], span);
                self.coder
                    .emit(code, "beq", &[AsmCoder::expr(done_off)], span);
                self.coder.emit(code, "decb", &[], span);
                self.coder
                    .emit(code, "stab", &[Self::mem_abs(DP_SCR_CNT)], span);
                self.coder.emit(code, "ldd", &[Self::mem_abs(d)], span);
                match op {
                    CoreAluOp::Shl => {
                        self.coder.emit(code, "asld", &[], span);
                    }
                    CoreAluOp::LShr => {
                        self.coder.emit(code, "lsrd", &[], span);
                    }
                    _ => {
                        self.coder.emit(code, "asra", &[], span);
                        self.coder.emit(code, "rorb", &[], span);
                    }
                }
                self.coder.emit(code, "std", &[Self::mem_abs(d)], span);
                self.coder
                    .emit(code, "bra", &[AsmCoder::expr(back_off)], span);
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
        self.coder
            .emit(code, "ldd", &[Self::mem_abs(dp_reg(lhs))], span);
        self.coder
            .emit(code, "cpd", &[Self::mem_abs(dp_reg(rhs))], span);
        let br = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "bcs",
        };
        // Skip `ldd #0` (3B) + `bra +3` (2B) = +5 bytes when true.
        self.coder.emit(code, br, &[AsmCoder::expr(5)], span);
        self.coder.emit(code, "ldd", &[AsmCoder::imm(0)], span);
        self.coder.emit(code, "bra", &[AsmCoder::expr(3)], span);
        self.coder.emit(code, "ldd", &[AsmCoder::imm(1)], span);
        self.coder
            .emit(code, "std", &[Self::mem_abs(dp_reg(dst))], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jmp", &[AsmCoder::expr(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        self.coder
            .emit(code, "ldd", &[Self::mem_abs(dp_reg(cond))], span);
        self.coder.emit(code, "subd", &[AsmCoder::imm(0)], span);
        // Skip 3-byte `jmp ext16` when cond == 0.
        self.coder.emit(code, "beq", &[AsmCoder::expr(3)], span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let addr16 = checked_abs_branch_addr("M68HC11", target_offset, 0, 16)?;
        self.coder.patch_branch_disp(bytes, i128::from(addr16))
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((1, 2, RelocKind::Other(R_M68HC11_16)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // `jsr ext16` (`0xbd hi lo`) selects ExtendedMemory16 for addresses >= 0x100.
        let mut bytes = self.coder.encode_into(code, "jsr", &[Self::mem_abs(0x100)]);
        #[expect(clippy::indexing_slicing, reason = "extended jsr is always 3 bytes")]
        {
            bytes[1] = 0;
            bytes[2] = 0;
        }
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 1,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(R_M68HC11_16),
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
        self.coder
            .emit(code, "ldx", &[Self::mem_abs(dp_reg(target_reg))], span);
        let ix0 = self.mem_ix(0);
        self.coder.emit(code, "jsr", &[ix0], span);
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
    fn patch_branch_rejects_16bit_overflow() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = M68hc11Emitter {
            coder: AsmCoder::new(LirTarget::M68hc11Elf, None),
        };
        let mut code = CodeEmitter::new();
        let (idx, off) = em.emit_jump(&mut code, sp);
        assert!(
            em.patch_branch(&mut code.insts[idx].bytes, off, 0xffff, false)
                .is_ok()
        );
        assert!(
            em.patch_branch(&mut code.insts[idx].bytes, off, 0x1_0000, false)
                .is_err()
        );
    }
}

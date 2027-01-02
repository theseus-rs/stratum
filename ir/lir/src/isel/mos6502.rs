//! MOS 6502 (`mos6502-unknown-elf`) hardware instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::accum::{ACCUM_FP, ACCUM_SP};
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
    emit_generic_function(module, func, Mos6502Emitter { base_addr })
}

struct Mos6502Emitter {
    base_addr: u64,
}

const M6502_PTR_LO: u8 = 0x30;
const M6502_PTR_HI: u8 = 0x31;
const M6502_TMP0: u8 = 0x32;
const M6502_TMP1: u8 = 0x33;

impl Mos6502Emitter {
    const fn zp_lo(r: u8) -> u8 {
        0x20 + r * 2
    }

    const fn zp_hi(r: u8) -> u8 {
        0x21 + r * 2
    }

    fn emit(code: &mut CodeEmitter, bytes: &[u8], span: Span) -> usize {
        code.push(bytes.to_vec(), span)
    }

    fn compute_ptr(code: &mut CodeEmitter, base: u8, offset: i32, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit offset"
        )]
        let [lo, hi] = (offset as u16).to_le_bytes();
        Self::emit(code, &[0x18], span); // CLC
        Self::emit(code, &[0xa5, Self::zp_lo(base)], span); // LDA base_lo
        Self::emit(code, &[0x69, lo], span); // ADC #lo
        Self::emit(code, &[0x85, M6502_PTR_LO], span); // STA ptr_lo
        Self::emit(code, &[0xa5, Self::zp_hi(base)], span); // LDA base_hi
        Self::emit(code, &[0x69, hi], span); // ADC #hi
        Self::emit(code, &[0x85, M6502_PTR_HI], span); // STA ptr_hi
    }
}

impl TargetEmitter for Mos6502Emitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        0
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // Push old FP onto 6502 stack; FP = SP; SP -= alloc_size.
        Self::emit(code, &[0xa5, Self::zp_lo(ACCUM_FP)], span);
        Self::emit(code, &[0x48], span); // PHA
        Self::emit(code, &[0xa5, Self::zp_hi(ACCUM_FP)], span);
        Self::emit(code, &[0x48], span); // PHA
        Self::emit(code, &[0xa5, Self::zp_lo(ACCUM_SP)], span);
        Self::emit(code, &[0x85, Self::zp_lo(ACCUM_FP)], span);
        Self::emit(code, &[0xa5, Self::zp_hi(ACCUM_SP)], span);
        Self::emit(code, &[0x85, Self::zp_hi(ACCUM_FP)], span);
        #[expect(clippy::cast_possible_truncation, reason = "16-bit frame size")]
        let [lo, hi] = (alloc_size as u16).to_le_bytes();
        Self::emit(code, &[0x38], span); // SEC
        Self::emit(code, &[0xa5, Self::zp_lo(ACCUM_SP)], span);
        Self::emit(code, &[0xe9, lo], span); // SBC #lo
        Self::emit(code, &[0x85, Self::zp_lo(ACCUM_SP)], span);
        Self::emit(code, &[0xa5, Self::zp_hi(ACCUM_SP)], span);
        Self::emit(code, &[0xe9, hi], span); // SBC #hi
        Self::emit(code, &[0x85, Self::zp_hi(ACCUM_SP)], span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit(code, &[0xa5, Self::zp_lo(ACCUM_FP)], span);
        Self::emit(code, &[0x85, Self::zp_lo(ACCUM_SP)], span);
        Self::emit(code, &[0xa5, Self::zp_hi(ACCUM_FP)], span);
        Self::emit(code, &[0x85, Self::zp_hi(ACCUM_SP)], span);
        Self::emit(code, &[0x68], span); // PLA -> hi
        Self::emit(code, &[0x85, Self::zp_hi(ACCUM_FP)], span);
        Self::emit(code, &[0x68], span); // PLA -> lo
        Self::emit(code, &[0x85, Self::zp_lo(ACCUM_FP)], span);
        Self::emit(code, &[0x60], span); // RTS
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, &[0xea], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, &[0x00], span); // BRK -> halt
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "16-bit immediate")]
        let [lo, hi] = (imm as u16).to_le_bytes();
        Self::emit(code, &[0xa9, lo], span);
        Self::emit(code, &[0x85, Self::zp_lo(dst)], span);
        Self::emit(code, &[0xa9, hi], span);
        Self::emit(code, &[0x85, Self::zp_hi(dst)], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit(code, &[0xa5, Self::zp_lo(src)], span);
        Self::emit(code, &[0x85, Self::zp_lo(dst)], span);
        Self::emit(code, &[0xa5, Self::zp_hi(src)], span);
        Self::emit(code, &[0x85, Self::zp_hi(dst)], span);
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
            vec![0xa9, 0],
            span,
            EmittedFixup {
                offset: 1,
                width: 1,
                target,
                kind: RelocKind::Other(20), // lo8
                addend,
                pc_relative: Some(false),
            },
        );
        Self::emit(code, &[0x85, Self::zp_lo(dst)], span);
        code.push_with_fixup(
            vec![0xa9, 0],
            span,
            EmittedFixup {
                offset: 1,
                width: 1,
                target,
                kind: RelocKind::Other(21), // hi8
                addend,
                pc_relative: Some(false),
            },
        );
        Self::emit(code, &[0x85, Self::zp_hi(dst)], span);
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
        Self::compute_ptr(code, base, offset, span);
        Self::emit(code, &[0xa0, 0x00], span); // LDY #0
        Self::emit(code, &[0xb1, M6502_PTR_LO], span); // LDA (ptr),Y
        Self::emit(code, &[0x85, M6502_TMP0], span);
        if matches!(size, MemSize::B1) {
            Self::emit(code, &[0xa9, 0x00], span);
        } else {
            Self::emit(code, &[0xc8], span); // INY
            Self::emit(code, &[0xb1, M6502_PTR_LO], span);
        }
        Self::emit(code, &[0x85, Self::zp_hi(dst)], span);
        Self::emit(code, &[0xa5, M6502_TMP0], span);
        Self::emit(code, &[0x85, Self::zp_lo(dst)], span);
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
        Self::compute_ptr(code, base, offset, span);
        Self::emit(code, &[0xa0, 0x00], span); // LDY #0
        Self::emit(code, &[0xa5, Self::zp_lo(src)], span);
        Self::emit(code, &[0x91, M6502_PTR_LO], span); // STA (ptr),Y
        if !matches!(size, MemSize::B1) {
            Self::emit(code, &[0xc8], span); // INY
            Self::emit(code, &[0xa5, Self::zp_hi(src)], span);
            Self::emit(code, &[0x91, M6502_PTR_LO], span);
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
            CoreAluOp::Add => {
                Self::emit(code, &[0x18], span); // CLC
                Self::emit(code, &[0xa5, Self::zp_lo(lhs)], span);
                Self::emit(code, &[0x65, Self::zp_lo(rhs)], span);
                Self::emit(code, &[0x85, M6502_TMP0], span);
                Self::emit(code, &[0xa5, Self::zp_hi(lhs)], span);
                Self::emit(code, &[0x65, Self::zp_hi(rhs)], span);
                Self::emit(code, &[0x85, Self::zp_hi(dst)], span);
                Self::emit(code, &[0xa5, M6502_TMP0], span);
                Self::emit(code, &[0x85, Self::zp_lo(dst)], span);
            }
            CoreAluOp::Sub => {
                Self::emit(code, &[0x38], span); // SEC
                Self::emit(code, &[0xa5, Self::zp_lo(lhs)], span);
                Self::emit(code, &[0xe5, Self::zp_lo(rhs)], span);
                Self::emit(code, &[0x85, M6502_TMP0], span);
                Self::emit(code, &[0xa5, Self::zp_hi(lhs)], span);
                Self::emit(code, &[0xe5, Self::zp_hi(rhs)], span);
                Self::emit(code, &[0x85, Self::zp_hi(dst)], span);
                Self::emit(code, &[0xa5, M6502_TMP0], span);
                Self::emit(code, &[0x85, Self::zp_lo(dst)], span);
            }
            CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let alu_op = match op {
                    CoreAluOp::And => 0x25,
                    CoreAluOp::Or => 0x05,
                    _ => 0x45,
                };
                Self::emit(code, &[0xa5, Self::zp_lo(lhs)], span);
                Self::emit(code, &[alu_op, Self::zp_lo(rhs)], span);
                Self::emit(code, &[0x85, M6502_TMP0], span);
                Self::emit(code, &[0xa5, Self::zp_hi(lhs)], span);
                Self::emit(code, &[alu_op, Self::zp_hi(rhs)], span);
                Self::emit(code, &[0x85, Self::zp_hi(dst)], span);
                Self::emit(code, &[0xa5, M6502_TMP0], span);
                Self::emit(code, &[0x85, Self::zp_lo(dst)], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                Self::emit(code, &[0xa5, Self::zp_lo(rhs)], span);
                Self::emit(code, &[0x29, 0x0f], span); // AND #15
                Self::emit(code, &[0xaa], span); // TAX (X = count)
                Self::emit(code, &[0xa5, Self::zp_lo(lhs)], span);
                Self::emit(code, &[0x85, M6502_TMP0], span);
                Self::emit(code, &[0xa5, Self::zp_hi(lhs)], span);
                Self::emit(code, &[0x85, M6502_TMP1], span);
                Self::emit(code, &[0xe0, 0x00], span); // CPX #0
                let beq_idx = Self::emit(code, &[0xf0, 0x00], span);
                let beq_after = code.byte_offset;
                let loop_off = beq_after;
                match op {
                    CoreAluOp::Shl => {
                        Self::emit(code, &[0x06, M6502_TMP0], span); // ASL tmp0
                        Self::emit(code, &[0x26, M6502_TMP1], span); // ROL tmp1
                    }
                    CoreAluOp::LShr => {
                        Self::emit(code, &[0x46, M6502_TMP1], span); // LSR tmp1
                        Self::emit(code, &[0x66, M6502_TMP0], span); // ROR tmp0
                    }
                    _ => {
                        // AShr: C = bit7(tmp1) via LDA tmp1; ASL A; ROR tmp1; ROR tmp0
                        Self::emit(code, &[0xa5, M6502_TMP1], span);
                        Self::emit(code, &[0x0a], span); // ASL A
                        Self::emit(code, &[0x66, M6502_TMP1], span); // ROR tmp1
                        Self::emit(code, &[0x66, M6502_TMP0], span); // ROR tmp0
                    }
                }
                Self::emit(code, &[0xca], span); // DEX
                let bne_after = code.byte_offset + 2;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short 6502 loop"
                )]
                let back = (loop_off as i64 - bne_after as i64) as i8;
                Self::emit(code, &[0xd0, back.cast_unsigned()], span); // BNE loop
                let done_off = code.byte_offset;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short forward skip"
                )]
                let fwd = (done_off as i64 - beq_after as i64) as i8;
                #[expect(clippy::indexing_slicing, reason = "BEQ is 2 bytes")]
                {
                    code.insts[beq_idx].bytes[1] = fwd.cast_unsigned();
                }
                Self::emit(code, &[0xa5, M6502_TMP0], span);
                Self::emit(code, &[0x85, Self::zp_lo(dst)], span);
                Self::emit(code, &[0xa5, M6502_TMP1], span);
                Self::emit(code, &[0x85, Self::zp_hi(dst)], span);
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
        match pred {
            CmpKind::Eq => {
                Self::emit(code, &[0xa5, Self::zp_lo(lhs)], span);
                Self::emit(code, &[0x45, Self::zp_lo(rhs)], span); // EOR
                Self::emit(code, &[0x85, M6502_TMP0], span);
                Self::emit(code, &[0xa5, Self::zp_hi(lhs)], span);
                Self::emit(code, &[0x45, Self::zp_hi(rhs)], span);
                Self::emit(code, &[0x05, M6502_TMP0], span); // ORA tmp0
                Self::emit(code, &[0xd0, 0x04], span); // BNE +4 (skip LDA #1 + BNE +2)
                Self::emit(code, &[0xa9, 0x01], span); // LDA #1 (Z=0!)
                Self::emit(code, &[0xd0, 0x02], span); // BNE +2 (always taken since A=1!)
                Self::emit(code, &[0xa9, 0x00], span); // LDA #0
                Self::emit(code, &[0x85, Self::zp_lo(dst)], span);
                Self::emit(code, &[0xa9, 0x00], span);
                Self::emit(code, &[0x85, Self::zp_hi(dst)], span);
            }
            CmpKind::Ult | CmpKind::Slt => {
                Self::emit(code, &[0xa5, Self::zp_hi(lhs)], span);
                if pred == CmpKind::Slt {
                    Self::emit(code, &[0x49, 0x80], span);
                }
                Self::emit(code, &[0x85, M6502_TMP0], span);
                Self::emit(code, &[0xa5, Self::zp_hi(rhs)], span);
                if pred == CmpKind::Slt {
                    Self::emit(code, &[0x49, 0x80], span);
                }
                Self::emit(code, &[0x85, M6502_TMP1], span);
                // 16-bit SBC: SEC; LDA lhs_lo; SBC rhs_lo; LDA tmp0; SBC tmp1 -> C=0 iff lhs < rhs!
                Self::emit(code, &[0x38], span); // SEC
                Self::emit(code, &[0xa5, Self::zp_lo(lhs)], span);
                Self::emit(code, &[0xe5, Self::zp_lo(rhs)], span);
                Self::emit(code, &[0xa5, M6502_TMP0], span);
                Self::emit(code, &[0xe5, M6502_TMP1], span);
                // If C == 0 (BCC) -> 1, else 0.
                Self::emit(code, &[0xb0, 0x04], span); // BCS +4 (skip LDA #1 + BNE +2)
                Self::emit(code, &[0xa9, 0x01], span);
                Self::emit(code, &[0xd0, 0x02], span); // BNE +2 (always taken)
                Self::emit(code, &[0xa9, 0x00], span);
                Self::emit(code, &[0x85, Self::zp_lo(dst)], span);
                Self::emit(code, &[0xa9, 0x00], span);
                Self::emit(code, &[0x85, Self::zp_hi(dst)], span);
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit(code, &[0x4c, 0, 0], span); // JMP abs16
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::emit(code, &[0xa5, Self::zp_lo(cond)], span);
        Self::emit(code, &[0x05, Self::zp_hi(cond)], span); // ORA hi (Z=1 iff cond==0)
        Self::emit(code, &[0xf0, 0x03], span); // BEQ +3 (skip 3-byte JMP)
        self.emit_jump(code, span)
    }

    #[expect(clippy::indexing_slicing, reason = "6502 JMP abs16 is always 3 bytes")]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit 6502 code address"
        )]
        let addr = checked_abs_branch_addr(
            "MOS 6502",
            self.base_addr.saturating_add(target_offset),
            0,
            16,
        )? as u16;
        bytes[1..3].copy_from_slice(&addr.to_le_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((1, 2, RelocKind::Other(1)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            vec![0x20, 0, 0], // JSR abs16
            span,
            EmittedFixup {
                offset: 1,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(1),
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
        // JSR trampoline: push (ret_pc - 1), JMP (zp) using indirect JMP 0x6C (total 9 bytes -> +8).
        let base_lbl = code.alloc_local_label();
        let hi_idx = Self::emit(code, &[0xa9, 0x00], span); // 2
        code.attach_local_label(hi_idx, base_lbl);
        code.add_local_fixup(
            hi_idx,
            LocalLabelFixup {
                offset: 1,
                width: 1,
                label_id: base_lbl,
                kind: RelocKind::Other(21),
                addend: 8,
                pc_relative: Some(false),
            },
        );
        Self::emit(code, &[0x48], span); // 1 (3)
        let lo_idx = Self::emit(code, &[0xa9, 0x00], span); // 2 (5)
        code.add_local_fixup(
            lo_idx,
            LocalLabelFixup {
                offset: 1,
                width: 1,
                label_id: base_lbl,
                kind: RelocKind::Other(20),
                addend: 8,
                pc_relative: Some(false),
            },
        );
        Self::emit(code, &[0x48], span); // 1 (6)
        Self::emit(code, &[0x6c, Self::zp_lo(target_reg), 0x00], span); // 3 (9)
        let fix = self.base_addr.wrapping_add(code.byte_offset - 1);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "exact 6502 RTS return address - 1"
        )]
        let [flo, fhi] = (fix as u16).to_le_bytes();
        #[expect(clippy::indexing_slicing, reason = "hi_idx/lo_idx came from emit")]
        {
            code.insts[hi_idx].bytes[1] = fhi;
            code.insts[lo_idx].bytes[1] = flo;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_16bit_overflow() {
        let mut em = Mos6502Emitter { base_addr: 0 };
        let mut buf = [0x4c, 0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0xffff, false).is_ok());
        assert_eq!(buf, [0x4c, 0xff, 0xff]);
        assert!(em.patch_branch(&mut buf, 0, 0x1_0000, false).is_err());
    }
}

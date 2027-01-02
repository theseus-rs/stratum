//! National Semiconductor `CRX` (`crx`) 32-bit little-endian CompactRISC-X emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        CrxEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct CrxEmitter {
    coder: AsmCoder,
}

const CRX_TMP: u8 = 6;
const CRX_FP: u8 = 13;
const CRX_RA: u8 = 14;
const CRX_SP: u8 = 15;

impl CrxEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if dst != src {
            self.emit_mov_reg(code, dst, src, span);
        }
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "addd", &[AsmCoder::imm(i128::from(imm)), d], span);
    }
}

impl TargetEmitter for CrxEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, CRX_SP, CRX_SP, -alloc, span);
        self.emit_store(code, CRX_RA, CRX_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, CRX_FP, CRX_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, CRX_FP, CRX_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, CRX_RA, CRX_FP, -4, MemSize::B4, span);
        self.emit_load(code, CRX_TMP, CRX_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, CRX_SP, CRX_FP, span);
        self.emit_mov_reg(code, CRX_FP, CRX_TMP, span);
        let ra = self.coder.gpr(CRX_RA);
        self.coder.emit(code, "jump", &[ra], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        let svc = self.coder.reg("svc");
        self.coder.emit(code, "excp", &[svc], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit CRX immediate")]
        let v = (imm as u32).cast_signed();
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "movd", &[AsmCoder::imm(i128::from(v)), d], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "movd", &[s, d], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Force 6-byte `movd imm32, rd` form (2-byte opcode + 4-byte middle-endian imm32 at offset 2),
        // then zero the immediate payload and emit `R_CRX_IMM32` (17).
        let d = self.coder.gpr(dst);
        let mut bytes = self
            .coder
            .encode_into(code, "movd", &[AsmCoder::imm(0x1234_5678), d]);
        #[expect(clippy::indexing_slicing, reason = "long CRX movd is always 6 bytes")]
        bytes[2..6].fill(0);
        code.push_data_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 2,
                width: 4,
                target,
                kind: RelocKind::Other(17), // R_CRX_IMM32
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
        let mnem = match size {
            MemSize::B1 => "loadb",
            MemSize::B2 => "loadw",
            MemSize::B4 | MemSize::B8 => "loadd",
        };
        let (eff_base, eff_off) = if (-32768..=32767).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, CRX_TMP, base, offset, span);
            (CRX_TMP, 0)
        };
        let m = self.coder.mem(eff_base, i128::from(eff_off));
        let d = self.coder.gpr(dst);
        self.coder.emit(code, mnem, &[m, d.clone()], span);
        match size {
            MemSize::B1 => {
                self.coder.emit(code, "zextbd", &[d.clone(), d], span);
            }
            MemSize::B2 => {
                self.coder.emit(code, "zextwd", &[d.clone(), d], span);
            }
            MemSize::B4 | MemSize::B8 => {}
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
        let mnem = match size {
            MemSize::B1 => "storb",
            MemSize::B2 => "storw",
            MemSize::B4 | MemSize::B8 => "stord",
        };
        let (eff_base, eff_off) = if (-32768..=32767).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, CRX_TMP, base, offset, span);
            (CRX_TMP, 0)
        };
        let s = self.coder.gpr(src);
        let m = self.coder.mem(eff_base, i128::from(eff_off));
        self.coder.emit(code, mnem, &[s, m], span);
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
        let mnem = match op {
            CoreAluOp::Add => "addd",
            CoreAluOp::Sub => "subd",
            CoreAluOp::And => "andd",
            CoreAluOp::Or => "ord",
            CoreAluOp::Xor => "xord",
            CoreAluOp::Shl => "slld",
            CoreAluOp::LShr => "srld",
            CoreAluOp::AShr => "srad",
        };
        let eff_rhs = if dst == rhs {
            self.emit_mov_reg(code, CRX_TMP, rhs, span);
            CRX_TMP
        } else {
            rhs
        };
        if dst != lhs {
            self.emit_mov_reg(code, dst, lhs, span);
        }
        let r = self.coder.gpr(eff_rhs);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, mnem, &[r, d], span);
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
        // CRX `cmpd src, dst` sets flags for `dst - src`.
        let r = self.coder.gpr(rhs);
        let l = self.coder.gpr(lhs);
        self.coder.emit(code, "cmpd", &[r, l], span);
        let set_op = match pred {
            CmpKind::Eq => "seq",
            CmpKind::Slt => "slt",
            CmpKind::Ult => "slo",
        };
        let d = self.coder.gpr(dst);
        self.coder.emit(code, set_op, &[d], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // CRX 48-bit `br disp32` (`0x7e7f` LE + 2 halfwords of halfword-scaled disp32).
        let off = code.byte_offset;
        code.push(vec![0x7f, 0x7e], span);
        let idx = code.push_data(vec![0, 0, 0, 0], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "cmpd", &[AsmCoder::imm(0), c], span);
        // Short `beq +8` skips 2B `beq` + 6B `br disp32` = 8 bytes when cond == 0.
        self.coder.emit(code, "beq", &[AsmCoder::imm(8)], span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        // CRX 48-bit `br disp32` stores halfword-scaled PC-relative disp32 in two LE halfwords:
        // high 16 bits at bytes[0..2], low 16 bits at bytes[2..4].
        let disp =
            checked_branch_disp("CRX", inst_offset, target_offset, 0, 1, 32)?.cast_unsigned();
        let hi = (disp >> 16) as u16;
        #[expect(clippy::cast_possible_truncation, reason = "low halfword of disp32")]
        let lo = disp as u16;
        #[expect(clippy::indexing_slicing, reason = "emit_jump pushes 4 payload bytes")]
        {
            bytes[0..2].copy_from_slice(&hi.to_le_bytes());
            bytes[2..4].copy_from_slice(&lo.to_le_bytes());
        }
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // Force 6-byte `bal ra, disp32` form, then zero the 32-bit displacement halfwords.
        let ra = self.coder.gpr(CRX_RA);
        let mut bytes = self
            .coder
            .encode_into(code, "bal", &[ra, AsmCoder::imm(0x1_0000)]);
        #[expect(clippy::indexing_slicing, reason = "long CRX bal is always 6 bytes")]
        bytes[2..6].fill(0);
        code.push_data_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 0,
                width: 6,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(6), // R_CRX_REL32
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
        let ra = self.coder.gpr(CRX_RA);
        let t = self.coder.gpr(target_reg);
        self.coder.emit(code, "jal", &[ra, t], span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;

    #[test]
    fn patch_branch_rejects_overflow_and_odd_target() {
        let mut em = CrxEmitter {
            coder: AsmCoder::new(LirTarget::CrxElf, None),
        };
        let mut bytes = [0; 4];
        assert!(
            em.patch_branch(&mut bytes, 0, 0x1_0000_0000, false)
                .is_err()
        );
        assert!(em.patch_branch(&mut bytes, 0, 3, false).is_err());
    }
}

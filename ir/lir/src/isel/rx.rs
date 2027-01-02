//! Renesas `RX` (`rx`) 32-bit little-endian CISC instruction emitter.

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
        RxEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct RxEmitter {
    coder: AsmCoder,
}

const RX_SP: u8 = 0;
const RX_TMP: u8 = 5;
const RX_FP: u8 = 6;

impl RxEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if (-32768..=32767).contains(&imm) {
            if dst != src {
                self.emit_mov_reg(code, dst, src, span);
            }
            let d = self.coder.gpr(dst);
            self.coder
                .emit(code, "add", &[AsmCoder::imm(i128::from(imm)), d], span);
        } else if dst != src {
            self.emit_mov_imm(code, dst, i64::from(imm).cast_unsigned(), span);
            let s = self.coder.gpr(src);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "add", &[s, d], span);
        } else {
            self.emit_mov_imm(code, RX_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(RX_TMP);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "add", &[t, d], span);
        }
    }
}

impl TargetEmitter for RxEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        4 // [FP+0] = return address pushed by bsr.a/jsr
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, RX_SP, RX_SP, -alloc, span);
        self.emit_store(code, RX_FP, RX_SP, alloc - 4, MemSize::B4, span);
        self.emit_add_imm(code, RX_FP, RX_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, RX_TMP, RX_FP, -4, MemSize::B4, span);
        self.emit_mov_reg(code, RX_SP, RX_FP, span);
        self.emit_mov_reg(code, RX_FP, RX_TMP, span);
        self.coder.emit(code, "rts", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "brk", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit RX immediate")]
        let v = (imm as u32).cast_signed();
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "mov.l", &[AsmCoder::imm(i128::from(v)), d], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "mov.l", &[s, d], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Force 6-byte `mov.l #imm32, rD` (`0xfb, d<<4|2, b0..b3`) with zeroed 32-bit payload at offset 2.
        let d = self.coder.gpr(dst);
        let mut bytes = self
            .coder
            .encode_into(code, "mov.l", &[AsmCoder::imm(0x1234_5678), d]);
        let off = bytes.len().saturating_sub(4);
        #[expect(
            clippy::indexing_slicing,
            reason = "32-bit immediate lies at bytes[off..off+4]"
        )]
        bytes[off..off + 4].fill(0);
        code.push_data_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: off as u64,
                width: 4,
                target,
                kind: RelocKind::Other(1), // R_RX_DIR32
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
        let (mnem, scale, max_off) = match size {
            MemSize::B1 => ("mov.b", 1, 255),
            MemSize::B2 => ("mov.w", 2, 510),
            MemSize::B4 | MemSize::B8 => ("mov.l", 4, 1020),
        };
        let (eff_base, eff_off) = if offset >= 0 && offset <= max_off && (offset % scale) == 0 {
            (base, offset)
        } else {
            self.emit_add_imm(code, RX_TMP, base, offset, span);
            (RX_TMP, 0)
        };
        let m = self.coder.mem(eff_base, i128::from(eff_off));
        let d = self.coder.gpr(dst);
        self.coder.emit(code, mnem, &[m, d.clone()], span);
        match size {
            MemSize::B1 => {
                self.coder
                    .emit(code, "and", &[AsmCoder::imm(0xff), d], span);
            }
            MemSize::B2 => {
                self.coder
                    .emit(code, "and", &[AsmCoder::imm(0xffff), d], span);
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
        let (mnem, scale, max_off) = match size {
            MemSize::B1 => ("mov.b", 1, 255),
            MemSize::B2 => ("mov.w", 2, 510),
            MemSize::B4 | MemSize::B8 => ("mov.l", 4, 1020),
        };
        let (eff_base, eff_off) = if offset >= 0 && offset <= max_off && (offset % scale) == 0 {
            (base, offset)
        } else {
            self.emit_add_imm(code, RX_TMP, base, offset, span);
            (RX_TMP, 0)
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
        let eff_rhs = if dst == rhs {
            self.emit_mov_reg(code, RX_TMP, rhs, span);
            RX_TMP
        } else {
            rhs
        };
        if dst != lhs {
            self.emit_mov_reg(code, dst, lhs, span);
        }
        let mnem = match op {
            CoreAluOp::Add => "add",
            CoreAluOp::Sub => "sub",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "shll",
            CoreAluOp::LShr => "shlr",
            CoreAluOp::AShr => "shar",
        };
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
        // RX `cmp rs, rd` computes `rd - rs` (Z: eq, S^O: slt, !C: ult).
        // Branch immediately before writing `dst` because `mov.l #imm, rD` modifies S/Z flags.
        let r = self.coder.gpr(rhs);
        let l = self.coder.gpr(lhs);
        self.coder.emit(code, "cmp", &[r, l], span);
        // RX 2-byte `bcc.b disp8`: `beq.b` = 0x20, `blt.b` = 0x29, `bnc.b` (ult) = 0x23;
        // `bra.b disp8` = 0x2e (PC-relative to branch instruction address).
        let br_op = match pred {
            CmpKind::Eq => 0x20_u8,
            CmpKind::Slt => 0x29,
            CmpKind::Ult => 0x23,
        };
        let d = self.coder.gpr(dst);
        let br_true_off = code.byte_offset;
        code.push(vec![br_op], span);
        let br_true_disp_idx = code.push_data(vec![0], span);
        self.coder
            .emit(code, "mov.l", &[AsmCoder::imm(0), d.clone()], span);
        let br_done_off = code.byte_offset;
        code.push(vec![0x2e], span); // bra.b disp8
        let br_done_disp_idx = code.push_data(vec![0], span);
        let true_off = code.byte_offset;
        self.coder.emit(code, "mov.l", &[AsmCoder::imm(1), d], span);
        let done_off = code.byte_offset;
        #[expect(
            clippy::indexing_slicing,
            clippy::cast_possible_truncation,
            reason = "small forward branch offsets fit in u8"
        )]
        {
            code.insts[br_true_disp_idx].bytes[0] = (true_off - br_true_off) as u8;
            code.insts[br_done_disp_idx].bytes[0] = (done_off - br_done_off) as u8;
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // RX 4-byte `bra.a disp24` (`0x04, b0, b1, b2`) supports ±8 MiB PC-relative branches.
        let off = code.byte_offset;
        code.push(vec![0x04], span);
        let idx = code.push_data(vec![0x00, 0x00, 0x00], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "cmp", &[AsmCoder::imm(0), c], span);
        // 2-byte `beq.b +6` skips `beq.b` (2B) + `bra.a` (4B) = 6 bytes when cond == 0.
        code.push(vec![0x20], span);
        code.push_data(vec![6], span);
        let off = code.byte_offset;
        code.push(vec![0x04], span);
        let idx = code.push_data(vec![0x00, 0x00, 0x00], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let delta =
            checked_branch_disp("RX", inst_offset, target_offset, 0, 0, 24)?.cast_unsigned();
        #[expect(clippy::indexing_slicing, reason = "emit_jump pushes 3 payload bytes")]
        {
            bytes[0] = (delta & 0xff) as u8;
            bytes[1] = ((delta >> 8) & 0xff) as u8;
            bytes[2] = ((delta >> 16) & 0xff) as u8;
        }
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // RX 4-byte `bsr.a disp24` (`0x05, b0, b1, b2`) with R_RX_DIR24S_PCREL (6) on disp24.
        code.push(vec![0x05], span);
        code.push_data_with_fixup(
            vec![0x00, 0x00, 0x00],
            span,
            EmittedFixup {
                offset: 0,
                width: 3,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(6), // R_RX_DIR24S_PCREL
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
        // RX 2-byte `jsr rS` (`0x7f, 0x10 | rS`).
        code.push(vec![0x7f], span);
        code.push_data(vec![0x10 | (target_reg & 0x0f)], span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;

    #[test]
    fn patch_branch_rejects_overflow() {
        let mut em = RxEmitter {
            coder: AsmCoder::new(LirTarget::RxElf, None),
        };
        let mut bytes = [0; 3];
        assert!(em.patch_branch(&mut bytes, 0, 0x0080_0000, false).is_err());
    }
}

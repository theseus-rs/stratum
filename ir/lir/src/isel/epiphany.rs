//! Adapteva `Epiphany` (`epiphany`) 32-bit little-endian RISC instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::Operand;
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        EpiphanyEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct EpiphanyEmitter {
    coder: AsmCoder,
}

const EPI_FP: u8 = 11;
const EPI_TMP: u8 = 12;
const EPI_SP: u8 = 13;
const EPI_LR: u8 = 14;

impl EpiphanyEmitter {
    fn mem_disp(&mut self, base: u8, disp: i32) -> Operand {
        let b = self.coder.gpr(base);
        let kreg = self.coder.named_reg("mem_disp");
        Operand::TargetSpecific {
            kind: kreg.name,
            fields: vec![b, AsmCoder::imm(i128::from(disp)), AsmCoder::imm(0)],
        }
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if (-1024..=1023).contains(&imm) {
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            self.coder
                .emit(code, "add.l", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else {
            self.emit_mov_imm(code, EPI_TMP, i64::from(imm).cast_unsigned(), span);
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(EPI_TMP);
            self.coder.emit(code, "add.l", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for EpiphanyEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, EPI_SP, EPI_SP, -alloc, span);
        self.emit_store(code, EPI_LR, EPI_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, EPI_FP, EPI_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, EPI_FP, EPI_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, EPI_LR, EPI_FP, -4, MemSize::B4, span);
        self.emit_load(code, EPI_TMP, EPI_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, EPI_SP, EPI_FP, span);
        self.emit_mov_reg(code, EPI_FP, EPI_TMP, span);
        self.coder.emit(code, "rts", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "trap", &[AsmCoder::imm(0)], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit Epiphany immediate")]
        let v = imm as u32;
        let d = self.coder.gpr(dst);
        self.coder.emit(
            code,
            "mov.l",
            &[d.clone(), AsmCoder::imm(i128::from(v & 0xffff))],
            span,
        );
        if (v >> 16) != 0 {
            self.coder
                .emit(code, "movt", &[d, AsmCoder::imm(i128::from(v >> 16))], span);
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "mov.l", &[d, s], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        let d = self.coder.gpr(dst);
        self.coder.emit_fixup(
            code,
            "mov.l",
            &[d.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(10), // R_EPIPHANY_LOW
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit_fixup(
            code,
            "movt",
            &[d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(9), // R_EPIPHANY_HIGH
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
        let (mnem, shift) = match size {
            MemSize::B1 => ("ldrb.l", 0),
            MemSize::B2 => ("ldrh.l", 1),
            MemSize::B4 | MemSize::B8 => ("ldr.l", 2),
        };
        let scaled = offset >> shift;
        let (eff_base, eff_disp) =
            if (offset & ((1 << shift) - 1)) == 0 && (-2047..=2047).contains(&scaled) {
                (base, scaled)
            } else {
                self.emit_mov_imm(code, EPI_TMP, i64::from(offset).cast_unsigned(), span);
                let t = self.coder.gpr(EPI_TMP);
                let b = self.coder.gpr(base);
                self.coder.emit(code, "add.l", &[t.clone(), b, t], span);
                (EPI_TMP, 0)
            };
        let d = self.coder.gpr(dst);
        let m = self.mem_disp(eff_base, eff_disp);
        self.coder.emit(code, mnem, &[d, m], span);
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
        let (mnem, shift) = match size {
            MemSize::B1 => ("strb.l", 0),
            MemSize::B2 => ("strh.l", 1),
            MemSize::B4 | MemSize::B8 => ("str.l", 2),
        };
        let scaled = offset >> shift;
        let (eff_base, eff_disp) =
            if (offset & ((1 << shift) - 1)) == 0 && (-2047..=2047).contains(&scaled) {
                (base, scaled)
            } else {
                self.emit_mov_imm(code, EPI_TMP, i64::from(offset).cast_unsigned(), span);
                let t = self.coder.gpr(EPI_TMP);
                let b = self.coder.gpr(base);
                self.coder.emit(code, "add.l", &[t.clone(), b, t], span);
                (EPI_TMP, 0)
            };
        let s = self.coder.gpr(src);
        let m = self.mem_disp(eff_base, eff_disp);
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
            CoreAluOp::Add => "add.l",
            CoreAluOp::Sub => "sub.l",
            CoreAluOp::And => "and.l",
            CoreAluOp::Or => "orr.l",
            CoreAluOp::Xor => "eor.l",
            CoreAluOp::Shl => "lsl.l",
            CoreAluOp::LShr => "lsr.l",
            CoreAluOp::AShr => "asr.l",
        };
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        self.coder.emit(code, mnem, &[d, l, r], span);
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
        let t = self.coder.gpr(EPI_TMP);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        // `sub.l r12, lhs, rhs` sets AZ/AN/AV/AC flags without clobbering dst before branch.
        self.coder.emit(code, "sub.l", &[t, l, r], span);
        self.emit_mov_imm(code, dst, 1, span);
        let br_op = match pred {
            CmpKind::Eq => "beq.l",
            CmpKind::Slt => "blt.l",
            CmpKind::Ult => "bltu.l",
        };
        let br_off = code.byte_offset;
        let br_idx = self.coder.emit(code, br_op, &[AsmCoder::imm(0)], span);
        self.emit_mov_imm(code, dst, 0, span);
        let done = code.byte_offset;
        self.coder.patch_inst_rel(code, br_idx, br_off, done, 0, 0);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "b.l", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let t = self.coder.gpr(EPI_TMP);
        let c = self.coder.gpr(cond);
        self.coder
            .emit(code, "sub.l", &[t, c, AsmCoder::imm(0)], span);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "bne.l", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        self.coder
            .patch_branch_rel(bytes, inst_offset, target_offset, 0, 0)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.coder.emit_fixup(
            code,
            "bl.l",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(8), // R_EPIPHANY_SIM24
                addend: 0,
                pc_relative: Some(true),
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
        let t = self.coder.gpr(target_reg);
        self.coder.emit(code, "jalr", &[t], span);
        Ok(())
    }
}

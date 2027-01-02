//! Fujitsu `FR-V` (`frv`) 32-bit big-endian VLIW/RISC instruction emitter.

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
        FrvEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct FrvEmitter {
    coder: AsmCoder,
}

const FRV_ZERO: u8 = 0;
const FRV_SP: u8 = 1;
const FRV_FP: u8 = 2;
const FRV_TMP: u8 = 3;

impl FrvEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if (-2048..=2047).contains(&imm) {
            let s = self.coder.gpr(src);
            let d = self.coder.gpr(dst);
            self.coder
                .emit(code, "addi", &[s, AsmCoder::imm(i128::from(imm)), d], span);
        } else {
            self.emit_mov_imm(code, FRV_TMP, i64::from(imm).cast_unsigned(), span);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(FRV_TMP);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "add", &[s, t, d], span);
        }
    }

    fn prepare_mem(
        &mut self,
        code: &mut CodeEmitter,
        base: u8,
        offset: i32,
        span: Span,
    ) -> Operand {
        if (-2048..=2047).contains(&offset) {
            self.coder.mem(base, i128::from(offset))
        } else {
            self.emit_mov_imm(code, FRV_TMP, i64::from(offset).cast_unsigned(), span);
            let b = self.coder.gpr(base);
            let t = self.coder.gpr(FRV_TMP);
            self.coder.emit(code, "add", &[b, t.clone(), t], span);
            self.coder.mem(FRV_TMP, 0)
        }
    }
}

impl TargetEmitter for FrvEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, FRV_SP, FRV_SP, -alloc, span);
        self.emit_store(code, FRV_FP, FRV_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, FRV_FP, FRV_SP, alloc, span);
        let lr = self.coder.reg("lr");
        let tmp = self.coder.gpr(FRV_TMP);
        self.coder.emit(code, "movsg", &[lr, tmp], span);
        self.emit_store(code, FRV_TMP, FRV_FP, -4, MemSize::B4, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, FRV_TMP, FRV_FP, -4, MemSize::B4, span);
        let tmp = self.coder.gpr(FRV_TMP);
        let lr = self.coder.reg("lr");
        self.coder.emit(code, "movgs", &[tmp, lr], span);
        self.emit_load(code, FRV_TMP, FRV_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, FRV_SP, FRV_FP, span);
        self.emit_mov_reg(code, FRV_FP, FRV_TMP, span);
        self.coder.emit(code, "ret", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "break", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit FR-V immediate")]
        let v = imm as u32;
        let hi16 = i128::from(v >> 16);
        let lo16 = i128::from(v & 0xffff);
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "sethi", &[AsmCoder::imm(hi16), d.clone()], span);
        self.coder
            .emit(code, "setlo", &[AsmCoder::imm(lo16), d], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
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
        let d = self.coder.gpr(dst);
        self.coder.emit_fixup(
            code,
            "sethi",
            &[AsmCoder::imm(0), d.clone()],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(5), // R_FRV_HI16
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit_fixup(
            code,
            "setlo",
            &[AsmCoder::imm(0), d],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(4), // R_FRV_LO16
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
        let mnem = match size {
            MemSize::B1 => "ldubi",
            MemSize::B2 => "lduhi",
            MemSize::B4 | MemSize::B8 => "ldi",
        };
        let m = self.prepare_mem(code, base, offset, span);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, mnem, &[m, d], span);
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
            MemSize::B1 => "stbi",
            MemSize::B2 => "sthi",
            MemSize::B4 | MemSize::B8 => "sti",
        };
        let m = self.prepare_mem(code, base, offset, span);
        let s = self.coder.gpr(src);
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
            CoreAluOp::Add => "add",
            CoreAluOp::Sub => "sub",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "sll",
            CoreAluOp::LShr => "srl",
            CoreAluOp::AShr => "sra",
        };
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        let d = self.coder.gpr(dst);
        // FR-V 3-operand ALU syntax is `op lhs, rhs, dst`.
        self.coder.emit(code, mnem, &[l, r, d], span);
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
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        let icc0 = self.coder.reg("icc0");
        self.coder.emit(code, "cmp", &[l, r, icc0.clone()], span);
        self.emit_mov_imm(code, dst, 1, span);
        let br_op = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "bc",
        };
        let br_off = code.byte_offset;
        let br_idx = self.coder.emit(
            code,
            br_op,
            &[icc0, AsmCoder::imm(2), AsmCoder::imm(0)],
            span,
        );
        self.emit_mov_imm(code, dst, 0, span);
        let done = code.byte_offset;
        self.coder.patch_inst_rel(code, br_idx, br_off, done, 0, 0);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "bra", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        let icc0 = self.coder.reg("icc0");
        self.coder
            .emit(code, "cmpi", &[c, AsmCoder::imm(0), icc0.clone()], span);
        let off = code.byte_offset;
        let idx = self.coder.emit(
            code,
            "bne",
            &[icc0, AsmCoder::imm(2), AsmCoder::imm(0)],
            span,
        );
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
            "call",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(3), // R_FRV_LABEL24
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
        let m = self.coder.mem_indexed(target_reg, FRV_ZERO);
        self.coder.emit(code, "calll", &[m], span);
        Ok(())
    }
}

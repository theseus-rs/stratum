//! C-SKY v2 (`csky`) 32-bit little-endian RISC instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        CskyEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct CskyEmitter {
    coder: AsmCoder,
}

const CSKY_FP: u8 = 8;
const CSKY_TMP: u8 = 11;
const CSKY_SP: u8 = 14;
const CSKY_LR: u8 = 15;

impl CskyEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        if (1..=4096).contains(&imm) {
            self.coder.emit(
                code,
                "addi32",
                &[d, s, AsmCoder::imm(i128::from(imm))],
                span,
            );
        } else if (-4096..=-1).contains(&imm) {
            self.coder.emit(
                code,
                "subi32",
                &[d, s, AsmCoder::imm(i128::from(-imm))],
                span,
            );
        } else {
            self.emit_mov_imm(code, CSKY_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(CSKY_TMP);
            self.coder.emit(code, "addu32", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for CskyEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, CSKY_SP, CSKY_SP, -alloc, span);
        self.emit_store(code, CSKY_LR, CSKY_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, CSKY_FP, CSKY_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, CSKY_FP, CSKY_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, CSKY_LR, CSKY_FP, -4, MemSize::B4, span);
        self.emit_load(code, CSKY_TMP, CSKY_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, CSKY_SP, CSKY_FP, span);
        self.emit_mov_reg(code, CSKY_FP, CSKY_TMP, span);
        self.coder.emit(code, "rts32", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop32", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "bkpt", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit C-SKY immediate")]
        let v = imm as u32;
        let d = self.coder.gpr(dst);
        let hi = v >> 16;
        let lo = v & 0xffff;
        if hi == 0 {
            self.coder
                .emit(code, "movi32", &[d, AsmCoder::imm(i128::from(lo))], span);
        } else {
            self.coder.emit(
                code,
                "movih32",
                &[d.clone(), AsmCoder::imm(i128::from(hi))],
                span,
            );
            if lo != 0 {
                self.coder.emit(
                    code,
                    "ori32",
                    &[d.clone(), d, AsmCoder::imm(i128::from(lo))],
                    span,
                );
            }
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "mov32", &[d, s], span);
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
            "movih32",
            &[d.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(24), // R_CKCORE_ADDR_HI16
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit_fixup(
            code,
            "ori32",
            &[d.clone(), d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(25), // R_CKCORE_ADDR_LO16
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
        let (mnem, scale, max_off) = match size {
            MemSize::B1 => ("ld32.b", 1, 4095),
            MemSize::B2 => ("ld32.h", 2, 8190),
            MemSize::B4 | MemSize::B8 => ("ld32.w", 4, 16380),
        };
        let (eff_base, eff_off) = if offset >= 0 && offset <= max_off && (offset % scale) == 0 {
            (base, offset)
        } else {
            self.emit_add_imm(code, CSKY_TMP, base, offset, span);
            (CSKY_TMP, 0)
        };
        let d = self.coder.gpr(dst);
        let b = self.coder.gpr(eff_base);
        self.coder.emit(
            code,
            mnem,
            &[d, b, AsmCoder::imm(i128::from(eff_off))],
            span,
        );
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
            MemSize::B1 => ("st32.b", 1, 4095),
            MemSize::B2 => ("st32.h", 2, 8190),
            MemSize::B4 | MemSize::B8 => ("st32.w", 4, 16380),
        };
        let (eff_base, eff_off) = if offset >= 0 && offset <= max_off && (offset % scale) == 0 {
            (base, offset)
        } else {
            self.emit_add_imm(code, CSKY_TMP, base, offset, span);
            (CSKY_TMP, 0)
        };
        let s = self.coder.gpr(src);
        let b = self.coder.gpr(eff_base);
        self.coder.emit(
            code,
            mnem,
            &[s, b, AsmCoder::imm(i128::from(eff_off))],
            span,
        );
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
            CoreAluOp::Add => "addu32",
            CoreAluOp::Sub => "subu32",
            CoreAluOp::And => "and32",
            CoreAluOp::Or => "or32",
            CoreAluOp::Xor => "xor32",
            CoreAluOp::Shl => "lsl32",
            CoreAluOp::LShr => "lsr32",
            CoreAluOp::AShr => "asr32",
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
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        let (cmp_op, br_op) = match pred {
            // `cmpne32` sets C=1 when lhs != rhs -> `bf32` branches when lhs == rhs!
            CmpKind::Eq => ("cmpne32", "bf32"),
            // `cmplt32` sets C=1 when lhs <_s rhs -> `bt32` branches when true!
            CmpKind::Slt => ("cmplt32", "bt32"),
            // `cmphs32` sets C=1 when lhs >=_u rhs -> `bf32` branches when lhs <_u rhs!
            CmpKind::Ult => ("cmphs32", "bf32"),
        };
        self.coder.emit(code, cmp_op, &[l, r], span);
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "movi32", &[d.clone(), AsmCoder::imm(1)], span);
        self.coder.emit(code, br_op, &[AsmCoder::imm(8)], span);
        self.coder
            .emit(code, "movi32", &[d, AsmCoder::imm(0)], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "br32", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        let off = code.byte_offset;
        let idx = self
            .coder
            .emit(code, "bnez32", &[c, AsmCoder::imm(0)], span);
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
            "bsr32",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(40), // R_CKCORE_PCREL_JSR_IMM26BY2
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
        self.coder.emit(code, "jsr32", &[t], span);
        Ok(())
    }
}

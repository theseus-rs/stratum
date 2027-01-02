//! FTDI `FT32` (`ft32`) 32-bit little-endian Harvard-RISC instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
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
        Ft32Emitter {
            coder: AsmCoder::new(module.target(), Some("$r")),
        },
    )
}

struct Ft32Emitter {
    coder: AsmCoder,
}

const FT32_TMP: u8 = 27;
const FT32_FP: u8 = 30;
const FT32_SP: u8 = 31;

impl Ft32Emitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        if (-512..=511).contains(&imm) {
            self.coder
                .emit(code, "add.l", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else {
            self.emit_mov_imm(code, FT32_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(FT32_TMP);
            self.coder.emit(code, "add.l", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for Ft32Emitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // FT32 `call`/`return` use an implicit hardware return stack; save old FP in frame header.
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, FT32_SP, FT32_SP, -alloc, span);
        self.emit_store(code, FT32_FP, FT32_SP, alloc - 4, MemSize::B4, span);
        self.emit_add_imm(code, FT32_FP, FT32_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, FT32_TMP, FT32_FP, -4, MemSize::B4, span);
        self.emit_mov_reg(code, FT32_SP, FT32_FP, span);
        self.emit_mov_reg(code, FT32_FP, FT32_TMP, span);
        self.coder.emit(code, "return", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "halt", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit FT32 immediate")]
        let v = imm as u32;
        let sv = v.cast_signed();
        let d = self.coder.gpr(dst);
        if (-524_288..=524_287).contains(&sv) {
            self.coder
                .emit(code, "ldk.l", &[d, AsmCoder::imm(i128::from(sv))], span);
        } else {
            let hi = ((v >> 16) as u16).cast_signed();
            let b1 = (v >> 8) & 0xff;
            let b0 = v & 0xff;
            self.coder.emit(
                code,
                "ldk.l",
                &[d.clone(), AsmCoder::imm(i128::from(hi))],
                span,
            );
            self.coder.emit(
                code,
                "ashl.l",
                &[d.clone(), d.clone(), AsmCoder::imm(8)],
                span,
            );
            self.coder.emit(
                code,
                "or.l",
                &[d.clone(), d.clone(), AsmCoder::imm(i128::from(b1))],
                span,
            );
            self.coder.emit(
                code,
                "ashl.l",
                &[d.clone(), d.clone(), AsmCoder::imm(8)],
                span,
            );
            self.coder.emit(
                code,
                "or.l",
                &[d.clone(), d, AsmCoder::imm(i128::from(b0))],
                span,
            );
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "move.l", &[d, s], span);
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
            "ldk.l",
            &[d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(5), // R_FT32_20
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
            MemSize::B1 => "ldi.b",
            MemSize::B2 => "ldi.s",
            MemSize::B4 | MemSize::B8 => "ldi.l",
        };
        let (eff_base, eff_off) = if (-128..=127).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, FT32_TMP, base, offset, span);
            (FT32_TMP, 0)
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
        let mnem = match size {
            MemSize::B1 => "sti.b",
            MemSize::B2 => "sti.s",
            MemSize::B4 | MemSize::B8 => "sti.l",
        };
        let (eff_base, eff_off) = if (-128..=127).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, FT32_TMP, base, offset, span);
            (FT32_TMP, 0)
        };
        let b = self.coder.gpr(eff_base);
        let s = self.coder.gpr(src);
        self.coder.emit(
            code,
            mnem,
            &[b, AsmCoder::imm(i128::from(eff_off)), s],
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
            CoreAluOp::Add => "add.l",
            CoreAluOp::Sub => "sub.l",
            CoreAluOp::And => "and.l",
            CoreAluOp::Or => "or.l",
            CoreAluOp::Xor => "xor.l",
            CoreAluOp::Shl => "ashl.l",
            CoreAluOp::LShr => "lshr.l",
            CoreAluOp::AShr => "ashr.l",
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
        self.coder.emit(code, "cmp.l", &[l, r], span);
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "ldk.l", &[d.clone(), AsmCoder::imm(1)], span);
        let cc = match pred {
            CmpKind::Eq => "z",
            CmpKind::Slt => "lt",
            CmpKind::Ult => "b",
        };
        let cc_op = self.coder.cc(cc);
        let target_after_zero = code.byte_offset + 8;
        let jmpc_idx = self.coder.emit(
            code,
            "jmpc",
            &[cc_op, AsmCoder::imm(i128::from(target_after_zero))],
            span,
        );
        let jmpc_lbl = code.alloc_local_label();
        code.attach_local_label(jmpc_idx, jmpc_lbl);
        code.add_local_fixup(
            jmpc_idx,
            LocalLabelFixup {
                offset: 0,
                width: 4,
                label_id: jmpc_lbl,
                kind: RelocKind::Other(7), // R_FT32_18
                addend: 8,
                pc_relative: Some(false),
            },
        );
        self.coder.emit(code, "ldk.l", &[d, AsmCoder::imm(0)], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jmp", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "cmp.l", &[c, AsmCoder::imm(0)], span);
        let cc = self.coder.cc("nz");
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jmpc", &[cc, AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        // FT32 `jmp`/`jmpc` encode absolute word-aligned byte addresses within program memory.
        self.coder
            .patch_branch_disp(bytes, i128::from(target_offset))
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 4, RelocKind::Other(7))) // R_FT32_18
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
                kind: RelocKind::Other(7), // R_FT32_18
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
        let t = self.coder.gpr(target_reg);
        self.coder.emit(code, "calli", &[t], span);
        Ok(())
    }
}

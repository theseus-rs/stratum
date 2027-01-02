//! Mitsubishi/Renesas `D10V` (`d10v`) 32-bit big-endian VLIW instruction emitter.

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
        D10vEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct D10vEmitter {
    coder: AsmCoder,
}

const D10V_FP: u8 = 11;
const D10V_LR: u8 = 13;
const D10V_TMP: u8 = 14;
const D10V_SP: u8 = 15;

impl D10vEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit D10V signed immediate"
        )]
        let imm16 = imm as i16;
        self.coder.emit(
            code,
            "add3",
            &[d, s, AsmCoder::imm(i128::from(imm16))],
            span,
        );
    }
}

impl TargetEmitter for D10vEmitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(8);
        self.emit_add_imm(code, D10V_SP, D10V_SP, -alloc, span);
        self.emit_store(code, D10V_LR, D10V_SP, alloc - 2, MemSize::B2, span);
        self.emit_store(code, D10V_FP, D10V_SP, alloc - 4, MemSize::B2, span);
        self.emit_add_imm(code, D10V_FP, D10V_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, D10V_LR, D10V_FP, -2, MemSize::B2, span);
        self.emit_load(code, D10V_TMP, D10V_FP, -4, MemSize::B2, span);
        self.emit_mov_reg(code, D10V_SP, D10V_FP, span);
        self.emit_mov_reg(code, D10V_FP, D10V_TMP, span);
        let lr = self.coder.gpr(D10V_LR);
        self.coder.emit(code, "jmp", &[lr], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "trap", &[AsmCoder::imm(0)], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "16-bit D10V immediate")]
        let v = (imm as u16).cast_signed();
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "ldi.l", &[d, AsmCoder::imm(i128::from(v))], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "mv", &[d, s], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // 32-bit `ldi.l dst, imm16` places 16-bit BE address in bytes[2..4].
        let d = self.coder.gpr(dst);
        self.coder.emit_fixup(
            code,
            "ldi.l",
            &[d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(4), // R_D10V_16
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
            MemSize::B1 => "ldub",
            MemSize::B2 | MemSize::B4 | MemSize::B8 => "ld",
        };
        let (eff_base, eff_off) = if (-32768..=32767).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, D10V_TMP, base, offset, span);
            (D10V_TMP, 0)
        };
        let d = self.coder.gpr(dst);
        let m = self.coder.mem(eff_base, i128::from(eff_off));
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
        let mnem = match size {
            MemSize::B1 => "stb",
            MemSize::B2 | MemSize::B4 | MemSize::B8 => "st",
        };
        let (eff_base, eff_off) = if (-32768..=32767).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, D10V_TMP, base, offset, span);
            (D10V_TMP, 0)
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
            self.emit_mov_reg(code, D10V_TMP, rhs, span);
            D10V_TMP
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
            CoreAluOp::Shl => "sll",
            CoreAluOp::LShr => "srl",
            CoreAluOp::AShr => "sra",
        };
        let d = self.coder.gpr(dst);
        let r = self.coder.gpr(eff_rhs);
        self.coder.emit(code, mnem, &[d, r], span);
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
        let cmp_op = match pred {
            CmpKind::Eq => "cmpeq",
            CmpKind::Slt => "cmp",
            CmpKind::Ult => "cmpu",
        };
        // D10V `cmpeq` sets F0 = (lhs == rhs); `cmp`/`cmpu` sets F0 = (lhs < rhs).
        self.coder.emit(code, cmp_op, &[l, r], span);
        self.emit_mov_imm(code, dst, 1, span);
        // `brf0t.l +2` (word-scaled by 4: +2 packets = skip `brf0t.l` + `ldi.l dst, 0`).
        self.coder.emit(code, "brf0t.l", &[AsmCoder::imm(2)], span);
        self.emit_mov_imm(code, dst, 0, span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "bra.l", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder
            .emit(code, "cmpeqi.l", &[c, AsmCoder::imm(0)], span);
        let off = code.byte_offset;
        // Branch when F0 is false (`cond != 0`).
        let idx = self.coder.emit(code, "brf0f.l", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        // D10V `bra.l`/`brf0f.l` encode 16-bit packet displacement (`delta >> 2`).
        self.coder
            .patch_branch_rel(bytes, inst_offset, target_offset, 0, 2)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.coder.emit_fixup(
            code,
            "bl.l",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 2,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(3), // R_D10V_18_PCREL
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
        self.coder.emit(code, "jl", &[t], span);
        Ok(())
    }
}

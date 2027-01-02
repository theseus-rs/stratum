//! Mitsubishi/Renesas `D30V` (`d30v`) 64-bit big-endian VLIW instruction emitter.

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
        D30vEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct D30vEmitter {
    coder: AsmCoder,
}

const D30V_ZERO: u8 = 0;
const D30V_TMP: u8 = 60;
const D30V_FP: u8 = 61;
const D30V_LR: u8 = 62;
const D30V_SP: u8 = 63;

impl D30vEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder
            .emit(code, "add.l", &[d, s, AsmCoder::imm(i128::from(imm))], span);
    }
}

impl TargetEmitter for D30vEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, D30V_SP, D30V_SP, -alloc, span);
        self.emit_store(code, D30V_LR, D30V_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, D30V_FP, D30V_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, D30V_FP, D30V_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, D30V_LR, D30V_FP, -4, MemSize::B4, span);
        self.emit_load(code, D30V_TMP, D30V_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, D30V_SP, D30V_FP, span);
        self.emit_mov_reg(code, D30V_FP, D30V_TMP, span);
        let lr = self.coder.gpr(D30V_LR);
        self.coder.emit(code, "jmp", &[lr], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "trap", &[AsmCoder::imm(0)], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        // D30V 64-bit long `or.l dst, r0, imm32` loads any full 32-bit immediate in one bundle.
        #[expect(clippy::cast_possible_truncation, reason = "32-bit D30V immediate")]
        let v = (imm as u32).cast_signed();
        let d = self.coder.gpr(dst);
        let z = self.coder.gpr(D30V_ZERO);
        self.coder
            .emit(code, "or.l", &[d, z, AsmCoder::imm(i128::from(v))], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        let z = self.coder.gpr(D30V_ZERO);
        self.coder.emit(code, "or", &[d, s, z], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // 64-bit long `or.l dst, r0, imm32` bundle carries the full 32-bit address in its long slot.
        let d = self.coder.gpr(dst);
        let z = self.coder.gpr(D30V_ZERO);
        self.coder.emit_fixup(
            code,
            "or.l",
            &[d, z, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 8,
                target,
                kind: RelocKind::Other(10), // R_D30V_32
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
            MemSize::B1 => "ldbu.l",
            MemSize::B2 => "ldhu.l",
            MemSize::B4 | MemSize::B8 => "ldw.l",
        };
        let d = self.coder.gpr(dst);
        let m = self.coder.mem(base, i128::from(offset));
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
            MemSize::B1 => "stb.l",
            MemSize::B2 => "sth.l",
            MemSize::B4 | MemSize::B8 => "stw.l",
        };
        let s = self.coder.gpr(src);
        let m = self.coder.mem(base, i128::from(offset));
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
        let dst_op = self.coder.gpr(dst);
        let lhs_op = self.coder.gpr(lhs);
        let rhs_op = self.coder.gpr(rhs);
        match op {
            CoreAluOp::Add => {
                self.coder
                    .emit(code, "add", &[dst_op, lhs_op, rhs_op], span);
            }
            CoreAluOp::Sub => {
                self.coder
                    .emit(code, "sub", &[dst_op, lhs_op, rhs_op], span);
            }
            CoreAluOp::And => {
                self.coder
                    .emit(code, "and", &[dst_op, lhs_op, rhs_op], span);
            }
            CoreAluOp::Or => {
                self.coder.emit(code, "or", &[dst_op, lhs_op, rhs_op], span);
            }
            CoreAluOp::Xor => {
                self.coder
                    .emit(code, "xor", &[dst_op, lhs_op, rhs_op], span);
            }
            CoreAluOp::LShr => {
                self.coder
                    .emit(code, "srl", &[dst_op, lhs_op, rhs_op], span);
            }
            CoreAluOp::AShr => {
                self.coder
                    .emit(code, "sra", &[dst_op, lhs_op, rhs_op], span);
            }
            CoreAluOp::Shl => {
                // D30V `srl dst, lhs, -rhs` shifts left by `rhs` (negative right shift)!
                let zero_op = self.coder.gpr(D30V_ZERO);
                let tmp_op = self.coder.gpr(D30V_TMP);
                self.coder
                    .emit(code, "sub", &[tmp_op.clone(), zero_op, rhs_op], span);
                self.coder
                    .emit(code, "srl", &[dst_op, lhs_op, tmp_op], span);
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
        let f0 = self.coder.reg("f0");
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        let cmp_op = match pred {
            CmpKind::Eq => "cmpeq",
            CmpKind::Slt => "cmplt",
            CmpKind::Ult => "cmpult",
        };
        self.coder.emit(code, cmp_op, &[f0, l, r], span);
        // Set `dst = 1` unconditionally, then clear to `0` predicated on `/tx` (`!f0`, i.e. `or/fx`)!
        let d = self.coder.gpr(dst);
        let z = self.coder.gpr(D30V_ZERO);
        self.coder.emit(
            code,
            "or.l",
            &[d.clone(), z.clone(), AsmCoder::imm(1)],
            span,
        );
        self.coder.emit(code, "or/fx", &[d, z.clone(), z], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "bra.l", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        let off = code.byte_offset;
        let idx = self
            .coder
            .emit(code, "bratnz.l", &[c, AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        // D30V `bra.l`/`bratnz.l` encode 32-bit PC-relative byte offsets (8-byte bundle aligned).
        self.coder
            .patch_branch_rel(bytes, inst_offset, target_offset, 0, 0)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.coder.emit_fixup(
            code,
            "bsr.l",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 8,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(11), // R_D30V_32_PCREL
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
        self.coder.emit(code, "jsr", &[t], span);
        Ok(())
    }
}

//! `Visium` (`visium`) 32-bit big-endian RISC instruction emitter.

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
        VisiumEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct VisiumEmitter {
    coder: AsmCoder,
}

const VIS_ZERO: u8 = 0;
const VIS_TMP: u8 = 20;
const VIS_LR: u8 = 21;
const VIS_FP: u8 = 22;
const VIS_SP: u8 = 23;

impl VisiumEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if dst == src && (-65535..0).contains(&imm) {
            let d = self.coder.gpr(dst);
            self.coder
                .emit(code, "subi", &[d, AsmCoder::imm(i128::from(-imm))], span);
        } else {
            self.emit_mov_imm(code, VIS_TMP, i64::from(imm).cast_unsigned(), span);
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(VIS_TMP);
            self.coder.emit(code, "add.l", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for VisiumEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, VIS_SP, VIS_SP, -alloc, span);
        self.emit_store(code, VIS_LR, VIS_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, VIS_FP, VIS_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, VIS_FP, VIS_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, VIS_LR, VIS_FP, -4, MemSize::B4, span);
        self.emit_load(code, VIS_TMP, VIS_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, VIS_SP, VIS_FP, span);
        self.emit_mov_reg(code, VIS_FP, VIS_TMP, span);
        let tr = self.coder.cc("tr");
        let lr = self.coder.gpr(VIS_LR);
        let z = self.coder.gpr(VIS_ZERO);
        self.coder.emit(code, "bra", &[tr, lr, z], span);
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "dsi", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit Visium immediate")]
        let v = imm as u32;
        let lo = v & 0xffff;
        let hi = (v >> 16) & 0xffff;
        let d = self.coder.gpr(dst);
        self.coder.emit(
            code,
            "movil",
            &[d.clone(), AsmCoder::imm(i128::from(lo))],
            span,
        );
        self.coder
            .emit(code, "moviu", &[d, AsmCoder::imm(i128::from(hi))], span);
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
            "movil",
            &[d.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(9), // R_VISIUM_LO16
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit_fixup(
            code,
            "moviu",
            &[d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(8), // R_VISIUM_HI16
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
        let (mnem, scale) = match size {
            MemSize::B1 => ("read.b", 1),
            MemSize::B2 => ("read.w", 2),
            MemSize::B4 | MemSize::B8 => ("read.l", 4),
        };
        let (eff_base, eff_idx) = if offset >= 0 && (offset % scale) == 0 && (offset / scale) <= 31
        {
            (base, offset / scale)
        } else {
            self.emit_add_imm(code, VIS_TMP, base, offset, span);
            (VIS_TMP, 0)
        };
        let d = self.coder.gpr(dst);
        let m = self.coder.mem(eff_base, i128::from(eff_idx));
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
        let (mnem, scale) = match size {
            MemSize::B1 => ("write.b", 1),
            MemSize::B2 => ("write.w", 2),
            MemSize::B4 | MemSize::B8 => ("write.l", 4),
        };
        let (eff_base, eff_idx) = if offset >= 0 && (offset % scale) == 0 && (offset / scale) <= 31
        {
            (base, offset / scale)
        } else {
            self.emit_add_imm(code, VIS_TMP, base, offset, span);
            (VIS_TMP, 0)
        };
        let m = self.coder.mem(eff_base, i128::from(eff_idx));
        let s = self.coder.gpr(src);
        self.coder.emit(code, mnem, &[m, s], span);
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
            CoreAluOp::Shl => "asl.l",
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
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        self.coder.emit(code, "cmp.l", &[l, r], span);
        self.emit_mov_imm(code, dst, 1, span);
        let cc = match pred {
            CmpKind::Eq => "eq",
            CmpKind::Slt => "lt",
            CmpKind::Ult => "cs",
        };
        let cc_op = self.coder.cc(cc);
        // `brr cc, +4` (4 words = brr + delay nop + movil + moviu).
        self.coder
            .emit(code, "brr", &[cc_op, AsmCoder::imm(4)], span);
        self.coder.emit(code, "nop", &[], span);
        self.emit_mov_imm(code, dst, 0, span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let tr = self.coder.cc("tr");
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "brr", &[tr, AsmCoder::imm(0)], span);
        self.coder.emit(code, "nop", &[], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        let z = self.coder.gpr(VIS_ZERO);
        self.coder.emit(code, "cmp.l", &[c, z], span);
        let ne = self.coder.cc("ne");
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "brr", &[ne, AsmCoder::imm(0)], span);
        self.coder.emit(code, "nop", &[], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        // Visium `brr` encodes signed 16-bit word displacement from the branch instruction.
        self.coder
            .patch_branch_rel(bytes, inst_offset, target_offset, 0, 2)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.emit_sym_addr(code, VIS_TMP, LirSymbolRef::Func(fid), 0, span);
        self.emit_bra_call(code, VIS_TMP, span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        self.emit_bra_call(code, target_reg, span);
        Ok(())
    }
}

impl VisiumEmitter {
    fn emit_bra_call(&mut self, code: &mut CodeEmitter, target_reg: u8, span: Span) {
        let tr = self.coder.cc("tr");
        let t = self.coder.gpr(target_reg);
        let lr = self.coder.gpr(VIS_LR);
        self.coder.emit(code, "bra", &[tr, t, lr], span);
        self.coder.emit(code, "nop", &[], span);
    }
}

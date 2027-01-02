//! Motorola `M*Core` (`mcore`) 32-bit bi-endian 16-bit-instruction RISC emitter.

use crate::alloc_prelude::*;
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
        McoreEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct McoreEmitter {
    coder: AsmCoder,
}

const MCORE_SP: u8 = 0;
const MCORE_TMP: u8 = 1;
const MCORE_FP: u8 = 8;
const MCORE_LR: u8 = 15;

impl McoreEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        if (1..=32).contains(&imm) || (-32..=-1).contains(&imm) {
            if dst != src {
                self.emit_mov_reg(code, dst, src, span);
            }
            if imm > 0 {
                self.coder
                    .emit(code, "addi", &[d, AsmCoder::imm(i128::from(imm))], span);
            } else {
                self.coder
                    .emit(code, "subi", &[d, AsmCoder::imm(i128::from(-imm))], span);
            }
        } else if dst == src {
            self.emit_mov_imm(code, MCORE_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(MCORE_TMP);
            self.coder.emit(code, "addu", &[d, t], span);
        } else {
            self.emit_mov_imm(code, dst, i64::from(imm).cast_unsigned(), span);
            let s = self.coder.gpr(src);
            self.coder.emit(code, "addu", &[d, s], span);
        }
    }
}

impl TargetEmitter for McoreEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, MCORE_SP, MCORE_SP, -alloc, span);
        self.emit_store(code, MCORE_LR, MCORE_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, MCORE_FP, MCORE_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, MCORE_FP, MCORE_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, MCORE_LR, MCORE_FP, -4, MemSize::B4, span);
        self.emit_load(code, MCORE_TMP, MCORE_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, MCORE_SP, MCORE_FP, span);
        self.emit_mov_reg(code, MCORE_FP, MCORE_TMP, span);
        let lr = self.coder.gpr(MCORE_LR);
        self.coder.emit(code, "jmp", &[lr], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "bkpt", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit M*Core immediate")]
        let v = imm as u32;
        let d = self.coder.gpr(dst);
        if v <= 127 {
            self.coder
                .emit(code, "movi", &[d, AsmCoder::imm(i128::from(v))], span);
        } else {
            // Inline 4-byte-aligned PC-relative literal pool loaded via 2-byte `lrw dst, disp`.
            let lrw_off = code.byte_offset;
            let lrw_idx = self.coder.emit(code, "lrw", &[d, AsmCoder::expr(0)], span);
            let br_off = code.byte_offset;
            let br_idx = self.coder.emit(code, "br", &[AsmCoder::imm(0)], span);
            if (code.byte_offset & 3) != 0 {
                code.push_data(vec![0, 0], span);
            }
            let lit_off = code.byte_offset;
            code.push_data(v.to_le_bytes().to_vec(), span);
            let after_lit = code.byte_offset;
            let lrw_base = (lrw_off + 2) & !3;
            #[expect(clippy::cast_possible_wrap, reason = "small positive literal offset")]
            let lrw_disp = i128::from(lit_off as i64 - lrw_base as i64);
            self.coder.patch_inst_disp(code, lrw_idx, lrw_disp);
            self.coder
                .patch_inst_rel(code, br_idx, br_off, after_lit, 2, 0);
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "mov", &[d, s], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Architectural M*Core `lrw dst, [pc + lit]` over an inline 4-byte-aligned R_MCORE_ADDR32 slot.
        let ld = self.coder.gpr(dst);
        let lrw_off = code.byte_offset;
        let lrw_idx = self.coder.emit(code, "lrw", &[ld, AsmCoder::expr(0)], span);
        let br_off = code.byte_offset;
        let br_idx = self.coder.emit(code, "br", &[AsmCoder::imm(0)], span);
        if (code.byte_offset & 3) != 0 {
            code.push_data(vec![0, 0], span);
        }
        let lit_off = code.byte_offset;
        code.push_data_with_fixup(
            vec![0, 0, 0, 0],
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Absolute32,
                addend,
                pc_relative: Some(false),
            },
        );
        let after_lit = code.byte_offset;
        let lrw_base = (lrw_off + 2) & !3;
        #[expect(clippy::cast_possible_wrap, reason = "small positive literal offset")]
        let lrw_disp = i128::from(lit_off as i64 - lrw_base as i64);
        self.coder.patch_inst_disp(code, lrw_idx, lrw_disp);
        self.coder
            .patch_inst_rel(code, br_idx, br_off, after_lit, 2, 0);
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
            MemSize::B1 => ("ld.b", 1),
            MemSize::B2 => ("ld.h", 2),
            MemSize::B4 | MemSize::B8 => ("ld.w", 4),
        };
        let max_off = 15 * scale;
        let (eff_base, eff_off) = if offset >= 0 && offset <= max_off && (offset % scale) == 0 {
            (base, offset)
        } else {
            self.emit_add_imm(code, MCORE_TMP, base, offset, span);
            (MCORE_TMP, 0)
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
        let (mnem, scale) = match size {
            MemSize::B1 => ("st.b", 1),
            MemSize::B2 => ("st.h", 2),
            MemSize::B4 | MemSize::B8 => ("st.w", 4),
        };
        let max_off = 15 * scale;
        let (eff_base, eff_off) = if offset >= 0 && offset <= max_off && (offset % scale) == 0 {
            (base, offset)
        } else {
            self.emit_add_imm(code, MCORE_TMP, base, offset, span);
            (MCORE_TMP, 0)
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
            CoreAluOp::Add => "addu",
            CoreAluOp::Sub => "subu",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "lsl",
            CoreAluOp::LShr => "lsr",
            CoreAluOp::AShr => "asr",
        };
        let eff_rhs = if dst == rhs {
            self.emit_mov_reg(code, MCORE_TMP, rhs, span);
            MCORE_TMP
        } else {
            rhs
        };
        if dst != lhs {
            self.emit_mov_reg(code, dst, lhs, span);
        }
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
        let (cmp_op, br_op) = match pred {
            CmpKind::Eq => ("cmpne", "bf"),
            CmpKind::Slt => ("cmplt", "bt"),
            CmpKind::Ult => ("cmphs", "bf"),
        };
        self.coder.emit(code, cmp_op, &[l, r], span);
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "movi", &[d.clone(), AsmCoder::imm(1)], span);
        self.coder.emit(code, br_op, &[AsmCoder::imm(2)], span);
        self.coder.emit(code, "movi", &[d, AsmCoder::imm(0)], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // M*Core `br`/`bt`/`bf` only reach ±2048 bytes; emit an unrestricted 32-bit indirect jump
        // via PC-relative `jmpi` over a 4-byte-aligned inline address slot without clobbering GPRs.
        let jmpi_off = code.byte_offset;
        let jmpi_idx = self.coder.emit(code, "jmpi", &[AsmCoder::expr(0)], span);
        if (code.byte_offset & 3) != 0 {
            code.push_data(vec![0, 0], span);
        }
        let lit_off = code.byte_offset;
        let lit_idx = code.push_data(vec![0, 0, 0, 0], span);
        let jmpi_base = (jmpi_off + 2) & !3;
        #[expect(clippy::cast_possible_wrap, reason = "small positive literal offset")]
        let jmpi_disp = i128::from(lit_off as i64 - jmpi_base as i64);
        self.coder.patch_inst_disp(code, jmpi_idx, jmpi_disp);
        (lit_idx, lit_off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder
            .emit(code, "cmpnei", &[c, AsmCoder::imm(0)], span);
        let bf_off = code.byte_offset;
        let bf_idx = self.coder.emit(code, "bf", &[AsmCoder::imm(0)], span);
        let jmp = self.emit_jump(code, span);
        let after = code.byte_offset;
        self.coder.patch_inst_rel(code, bf_idx, bf_off, after, 2, 0);
        jmp
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "32-bit M*Core target address"
        )]
        let addr = target_offset as u32;
        bytes.copy_from_slice(&addr.to_le_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 4, RelocKind::Absolute32))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.coder.emit_fixup(
            code,
            "bsr",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(3), // R_MCORE_PCRELIMM11BY2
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

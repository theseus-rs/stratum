//! Imagination `MetaG` (`metag`) 32-bit little-endian DSP/RISC instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::{Expr, MemoryOperand, Operand};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        MetagEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct MetagEmitter {
    coder: AsmCoder,
}

const MG_TMP: u8 = 5; // d0.5
const MG_LR: u8 = 13; // d1.5
const MG_FP: u8 = 14; // a0frp (a0.1)
const MG_SP: u8 = 15; // a0stp (a0.0)

impl MetagEmitter {
    fn reg_name(idx: u8) -> String {
        match idx {
            0..=7 => format!("d0.{idx}"),
            8..=13 => format!("d1.{}", idx - 8),
            14 => String::from("a0frp"),
            _ => String::from("a0stp"),
        }
    }

    fn mreg(&mut self, idx: u8) -> Operand {
        let name = Self::reg_name(idx);
        self.coder.reg(&name)
    }

    fn mem_a(&mut self, base_name: &str, disp: i32) -> Operand {
        let br = self.coder.named_reg(base_name);
        let mut m = MemoryOperand::new();
        m.base = Some(br);
        m.displacement = Some(Expr::Integer(i128::from(disp)));
        Operand::Memory(m)
    }

    fn ensure_addr(&mut self, code: &mut CodeEmitter, base: u8, span: Span) -> &'static str {
        match base {
            MG_FP => "a0frp",
            MG_SP => "a0stp",
            _ => {
                // Copy data register address into scratch address register `a0.2`.
                let a2 = self.coder.reg("a0.2");
                let b = self.mreg(base);
                self.coder.emit(code, "mov", &[a2, b], span);
                "a0.2"
            }
        }
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.mreg(dst);
        let s = self.mreg(src);
        if (-32768..=32767).contains(&imm) && dst == src {
            self.coder
                .emit(code, "add", &[d, AsmCoder::imm(i128::from(imm))], span);
        } else if dst == src {
            self.emit_mov_imm(code, MG_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.mreg(MG_TMP);
            self.coder.emit(code, "add", &[d.clone(), d, t], span);
        } else {
            self.coder.emit(code, "mov", &[d, s], span);
            self.emit_add_imm(code, dst, dst, imm, span);
        }
    }
}

impl TargetEmitter for MetagEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, MG_SP, MG_SP, -alloc, span);
        self.emit_store(code, MG_LR, MG_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, MG_FP, MG_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, MG_FP, MG_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, MG_LR, MG_FP, -4, MemSize::B4, span);
        self.emit_load(code, MG_TMP, MG_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, MG_SP, MG_FP, span);
        self.emit_mov_reg(code, MG_FP, MG_TMP, span);
        let lr = self.mreg(MG_LR);
        self.coder.emit(code, "jump", &[lr, AsmCoder::imm(0)], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "rth", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit MetaG immediate")]
        let v = imm as u32;
        let hi = (v >> 16) & 0xffff;
        let lo = v & 0xffff;
        let d = self.mreg(dst);
        if hi == 0 {
            self.coder
                .emit(code, "mov", &[d, AsmCoder::imm(i128::from(lo))], span);
        } else {
            self.coder.emit(
                code,
                "movt",
                &[d.clone(), AsmCoder::imm(i128::from(hi))],
                span,
            );
            if lo != 0 {
                self.coder.emit(
                    code,
                    "or",
                    &[d.clone(), d, AsmCoder::imm(i128::from(lo))],
                    span,
                );
            }
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.mreg(dst);
        let s = self.mreg(src);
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
        let d = self.mreg(dst);
        self.coder.emit_fixup(
            code,
            "movt",
            &[d.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(0), // R_METAG_HIADDR16
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit_fixup(
            code,
            "or",
            &[d.clone(), d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(1), // R_METAG_LOADDR16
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
        let (mnem, scale, min_off, max_off) = match size {
            MemSize::B1 => ("getb", 1, -32, 31),
            MemSize::B2 => ("getw", 2, -64, 62),
            MemSize::B4 | MemSize::B8 => ("getd", 4, -128, 124),
        };
        let (base_name, eff_off) =
            if offset >= min_off && offset <= max_off && (offset % scale) == 0 {
                (self.ensure_addr(code, base, span), offset)
            } else {
                let a2 = self.coder.reg("a0.2");
                let b = self.mreg(base);
                self.coder.emit(code, "mov", &[a2.clone(), b], span);
                self.emit_mov_imm(code, MG_TMP, i64::from(offset).cast_unsigned(), span);
                let t = self.mreg(MG_TMP);
                self.coder.emit(code, "add", &[a2.clone(), a2, t], span);
                ("a0.2", 0)
            };
        let d = self.mreg(dst);
        let m = self.mem_a(base_name, eff_off);
        self.coder.emit(code, mnem, &[d.clone(), m], span);
        // Zero-extend sub-word loads (`getb`/`getw` sign-extend on MetaG).
        match size {
            MemSize::B1 => {
                self.coder
                    .emit(code, "and", &[d.clone(), d, AsmCoder::imm(0xff)], span);
            }
            MemSize::B2 => {
                self.coder
                    .emit(code, "and", &[d.clone(), d, AsmCoder::imm(0xffff)], span);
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
        let (mnem, scale, min_off, max_off) = match size {
            MemSize::B1 => ("setb", 1, -32, 31),
            MemSize::B2 => ("setw", 2, -64, 62),
            MemSize::B4 | MemSize::B8 => ("setd", 4, -128, 124),
        };
        let (base_name, eff_off) =
            if offset >= min_off && offset <= max_off && (offset % scale) == 0 {
                (self.ensure_addr(code, base, span), offset)
            } else {
                let a2 = self.coder.reg("a0.2");
                let b = self.mreg(base);
                self.coder.emit(code, "mov", &[a2.clone(), b], span);
                self.emit_mov_imm(code, MG_TMP, i64::from(offset).cast_unsigned(), span);
                let t = self.mreg(MG_TMP);
                self.coder.emit(code, "add", &[a2.clone(), a2, t], span);
                ("a0.2", 0)
            };
        let m = self.mem_a(base_name, eff_off);
        let s = self.mreg(src);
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
            CoreAluOp::Add => "add",
            CoreAluOp::Sub => "sub",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "lsl",
            CoreAluOp::LShr => "lsr",
            CoreAluOp::AShr => "asr",
        };
        // MetaG 3-op ALU requires `dst` and `lhs` in the same data unit; execute in `d0` via `MG_TMP`.
        let l_in_d0 = if lhs < 8 {
            lhs
        } else {
            self.emit_mov_reg(code, MG_TMP, lhs, span);
            MG_TMP
        };
        let out_reg = if dst < 8 { dst } else { MG_TMP };
        let d = self.mreg(out_reg);
        let l = self.mreg(l_in_d0);
        let r = self.mreg(rhs);
        self.coder.emit(code, mnem, &[d, l, r], span);
        if out_reg != dst {
            self.emit_mov_reg(code, dst, out_reg, span);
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
        // Generic selector passes scratch registers `s0`/`s1` (D0.6/D0.7, `< 8`) as `lhs`.
        let l = self.mreg(lhs);
        let r = self.mreg(rhs);
        self.coder.emit(code, "cmp", &[l, r], span);
        let d = self.mreg(dst);
        self.coder
            .emit(code, "mov", &[d.clone(), AsmCoder::imm(1)], span);
        let br = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "blo",
        };
        // Skip 4-byte `mov dst, 0` (`+2` 32-bit words = `+8` bytes from branch PC).
        self.coder.emit(code, br, &[AsmCoder::imm(2)], span);
        self.coder.emit(code, "mov", &[d, AsmCoder::imm(0)], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "b", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // Generic selector passes scratch registers `s0`/`s1` (D0.5/D0.6, `< 8`) as `cond`.
        let c = self.mreg(cond);
        self.coder.emit(code, "cmp", &[c, AsmCoder::imm(0)], span);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "bne", &[AsmCoder::imm(0)], span);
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
            .patch_branch_rel(bytes, inst_offset, target_offset, 0, 2)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        let lr = self.mreg(MG_LR);
        self.coder.emit_fixup(
            code,
            "callr",
            &[lr, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(4), // R_METAG_RELBRANCH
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
        let t = self.mreg(target_reg);
        let a2 = self.coder.reg("a0.2");
        self.coder.emit(code, "mov", &[a2.clone(), t], span);
        // Save return address in LR via `callr` trampoline -> `b +8` -> `jump a0.2, 0`.
        let lr = self.mreg(MG_LR);
        self.coder
            .emit(code, "callr", &[lr, AsmCoder::imm(2)], span);
        self.coder.emit(code, "b", &[AsmCoder::imm(2)], span);
        self.coder.emit(code, "jump", &[a2, AsmCoder::imm(0)], span);
        Ok(())
    }
}

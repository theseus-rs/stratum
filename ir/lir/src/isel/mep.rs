//! Toshiba `MeP` (`mep`) 32-bit bi-endian Media Embedded Processor instruction emitter.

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
        MepEmitter {
            coder: AsmCoder::new(module.target(), Some("$")),
        },
    )
}

struct MepEmitter {
    coder: AsmCoder,
}

const MEP_FP: u8 = 8;
const MEP_TMP: u8 = 10;
const MEP_SP: u8 = 15;
const MEP_CR_LP: i128 = 1;

impl MepEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        if (-32768..=32767).contains(&imm) {
            self.coder
                .emit(code, "add3", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else {
            self.emit_mov_imm(code, MEP_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(MEP_TMP);
            self.coder.emit(code, "add3", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for MepEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, MEP_SP, MEP_SP, -alloc, span);
        self.emit_store(code, MEP_FP, MEP_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, MEP_FP, MEP_SP, alloc, span);
        let t = self.coder.gpr(MEP_TMP);
        self.coder
            .emit(code, "stc", &[t, AsmCoder::imm(MEP_CR_LP)], span);
        self.emit_store(code, MEP_TMP, MEP_FP, -4, MemSize::B4, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, MEP_TMP, MEP_FP, -4, MemSize::B4, span);
        let t = self.coder.gpr(MEP_TMP);
        self.coder
            .emit(code, "ldc", &[t, AsmCoder::imm(MEP_CR_LP)], span);
        self.emit_load(code, MEP_TMP, MEP_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, MEP_SP, MEP_FP, span);
        self.emit_mov_reg(code, MEP_FP, MEP_TMP, span);
        self.coder.emit(code, "ret", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "break", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit MeP immediate")]
        let v = imm as u32;
        let sv = v.cast_signed();
        let d = self.coder.gpr(dst);
        if (-32768..=32767).contains(&sv) {
            self.coder
                .emit(code, "mov", &[d, AsmCoder::imm(i128::from(sv))], span);
        } else {
            let hi = (v >> 16) & 0xffff;
            let lo = v & 0xffff;
            self.coder.emit(
                code,
                "movh",
                &[d.clone(), AsmCoder::imm(i128::from(hi))],
                span,
            );
            if lo != 0 {
                self.coder.emit(
                    code,
                    "or3",
                    &[d.clone(), d, AsmCoder::imm(i128::from(lo))],
                    span,
                );
            }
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
        let d = self.coder.gpr(dst);
        self.coder.emit_fixup(
            code,
            "movh",
            &[d.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(11), // R_MEP_HI16U
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit_fixup(
            code,
            "or3",
            &[d.clone(), d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(10), // R_MEP_LOW16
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
            MemSize::B1 => "lbu",
            MemSize::B2 => "lhu",
            MemSize::B4 | MemSize::B8 => "lw",
        };
        let (eff_base, eff_off) = if (-32768..=32767).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, MEP_TMP, base, offset, span);
            (MEP_TMP, 0)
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
            MemSize::B1 => "sb",
            MemSize::B2 => "sh",
            MemSize::B4 | MemSize::B8 => "sw",
        };
        let (eff_base, eff_off) = if (-32768..=32767).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, MEP_TMP, base, offset, span);
            (MEP_TMP, 0)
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
            CoreAluOp::Add => {
                let d = self.coder.gpr(dst);
                let l = self.coder.gpr(lhs);
                let r = self.coder.gpr(rhs);
                self.coder.emit(code, "add3", &[d, l, r], span);
                return;
            }
            CoreAluOp::Sub => "sub",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "sll",
            CoreAluOp::LShr => "srl",
            CoreAluOp::AShr => "sra",
        };
        let eff_rhs = if dst == rhs {
            self.emit_mov_reg(code, MEP_TMP, rhs, span);
            MEP_TMP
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
        match pred {
            CmpKind::Eq => {
                // `mov tmp, 1; beq lhs, rhs, +6; mov tmp, 0; mov dst, tmp` (mov is 2B, beq is 4B).
                self.emit_mov_imm(code, MEP_TMP, 1, span);
                let l = self.coder.gpr(lhs);
                let r = self.coder.gpr(rhs);
                self.coder
                    .emit(code, "beq", &[l, r, AsmCoder::imm(6)], span);
                self.emit_mov_imm(code, MEP_TMP, 0, span);
                self.emit_mov_reg(code, dst, MEP_TMP, span);
            }
            CmpKind::Slt | CmpKind::Ult => {
                // MeP `slt3`/`sltu3` reg-reg requires destination `$0`. Preserve `$0` in `MEP_TMP`
                // whenever `dst != 0` so live values in `$0` are never clobbered.
                let op = if pred == CmpKind::Slt {
                    "slt3"
                } else {
                    "sltu3"
                };
                if dst != 0 {
                    self.emit_mov_reg(code, MEP_TMP, 0, span);
                }
                let r0 = self.coder.gpr(0);
                let l = self.coder.gpr(lhs);
                let r = self.coder.gpr(rhs);
                self.coder.emit(code, op, &[r0, l, r], span);
                if dst != 0 {
                    self.emit_mov_reg(code, dst, 0, span);
                    self.emit_mov_reg(code, 0, MEP_TMP, span);
                }
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // `beq $0, $0, disp` is always 32-bit (`disp17`, ±64 KiB) with fixed width.
        let r0 = self.coder.gpr(0);
        let off = code.byte_offset;
        let idx = self
            .coder
            .emit(code, "beq", &[r0.clone(), r0, AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `mov tmp, 0; bne cond, tmp, disp` is always 32-bit (`disp17`, ±64 KiB).
        self.emit_mov_imm(code, MEP_TMP, 0, span);
        let c = self.coder.gpr(cond);
        let t = self.coder.gpr(MEP_TMP);
        let off = code.byte_offset;
        let idx = self
            .coder
            .emit(code, "bne", &[c, t, AsmCoder::imm(0)], span);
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
        // Pass disp = 4096 to force the 32-bit `bsr` encoding (24-bit PC-relative range),
        // then clear all 23 encoded `disp24` bits (`hw0[10:4]` and `hw1[15:0]`) to zero.
        let mut bytes = self.coder.encode_into(code, "bsr", &[AsmCoder::imm(4096)]);
        #[expect(clippy::indexing_slicing, reason = "32-bit MeP bsr is always 4 bytes")]
        {
            let hw0 = u16::from_le_bytes([bytes[0], bytes[1]]) & 0xF80F;
            bytes[0..2].copy_from_slice(&hw0.to_le_bytes());
            bytes[2..4].fill(0);
        }
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(8), // R_MEP_PCREL24A2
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
        let t = self.coder.gpr(target_reg);
        self.coder.emit(code, "jsr", &[t], span);
        Ok(())
    }
}

//! Tensilica `Xtensa` (`xtensa`) 24-bit little-endian RISC instruction emitter.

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
        XtensaEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct XtensaEmitter {
    coder: AsmCoder,
}

const XT_RA: u8 = 0;
const XT_SP: u8 = 1;
const XT_TMP: u8 = 14;
const XT_FP: u8 = 15;

impl XtensaEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        if (-128..=127).contains(&imm) {
            self.coder
                .emit(code, "addi", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else if (-32768..=32512).contains(&imm) && imm.trailing_zeros() >= 8 {
            self.coder
                .emit(code, "addmi", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else {
            self.emit_mov_imm(code, XT_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(XT_TMP);
            self.coder.emit(code, "add", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for XtensaEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, XT_SP, XT_SP, -alloc, span);
        self.emit_store(code, XT_RA, XT_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, XT_FP, XT_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, XT_FP, XT_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, XT_RA, XT_FP, -4, MemSize::B4, span);
        self.emit_load(code, XT_TMP, XT_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, XT_SP, XT_FP, span);
        self.emit_mov_reg(code, XT_FP, XT_TMP, span);
        self.coder.emit(code, "ret", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "ill", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit Xtensa immediate")]
        let v = imm as u32;
        let sv = v.cast_signed();
        let d = self.coder.gpr(dst);
        if (-2048..=2047).contains(&sv) {
            self.coder
                .emit(code, "movi", &[d, AsmCoder::imm(i128::from(sv))], span);
        } else {
            // Exact 32-bit build using signed 12-bit `movi` + `slli` + `addi` / `addmi` (no literal pool).
            // Decompose v into three signed-offsetable chunks:
            // top12 (bits 31..20), mid12 (bits 19..8 via addmi/addi), lo8 (bits 7..0).
            let lo8 = (v & 0xff).cast_signed();
            let lo_s = if lo8 >= 128 { lo8 - 256 } else { lo8 };
            #[expect(clippy::cast_sign_loss, reason = "two's complement carry adjustment")]
            let rem1 = v.wrapping_sub(lo_s as u32) >> 8; // 24-bit unsigned value
            let mid8 = (rem1 & 0xff).cast_signed();
            let mid_s = if mid8 >= 128 { mid8 - 256 } else { mid8 };
            #[expect(clippy::cast_sign_loss, reason = "two's complement carry adjustment")]
            let rem2 = rem1.wrapping_sub(mid_s as u32) >> 8; // 16-bit value
            let hi8 = (rem2 & 0xff).cast_signed();
            let hi_s = if hi8 >= 128 { hi8 - 256 } else { hi8 };
            #[expect(clippy::cast_sign_loss, reason = "two's complement carry adjustment")]
            let top8 = ((rem2.wrapping_sub(hi_s as u32) >> 8) as u8).cast_signed();
            self.coder.emit(
                code,
                "movi",
                &[d.clone(), AsmCoder::imm(i128::from(top8))],
                span,
            );
            self.coder.emit(
                code,
                "slli",
                &[d.clone(), d.clone(), AsmCoder::imm(8)],
                span,
            );
            if hi_s != 0 {
                self.coder.emit(
                    code,
                    "addi",
                    &[d.clone(), d.clone(), AsmCoder::imm(i128::from(hi_s))],
                    span,
                );
            }
            self.coder.emit(
                code,
                "slli",
                &[d.clone(), d.clone(), AsmCoder::imm(8)],
                span,
            );
            if mid_s != 0 {
                self.coder.emit(
                    code,
                    "addi",
                    &[d.clone(), d.clone(), AsmCoder::imm(i128::from(mid_s))],
                    span,
                );
            }
            self.coder.emit(
                code,
                "slli",
                &[d.clone(), d.clone(), AsmCoder::imm(8)],
                span,
            );
            if lo_s != 0 {
                self.coder.emit(
                    code,
                    "addi",
                    &[d.clone(), d, AsmCoder::imm(i128::from(lo_s))],
                    span,
                );
            }
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "or", &[d, s.clone(), s], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Architectural Xtensa PC-relative literal pool: jump past a 4-byte-aligned 32-bit
        // R_XTENSA_32 data slot, then load it via `l32r dst, -4` (since `((PC + 3) & !3) - 4`
        // points directly at the literal word immediately preceding `l32r`).
        let j_off = code.byte_offset;
        let j_idx = self.coder.emit(code, "j", &[AsmCoder::imm(4)], span);
        let pad = (4 - (code.byte_offset & 3)) & 3;
        if pad != 0 {
            code.push_data(vec![0; pad as usize], span);
        }
        code.push_data_with_fixup(
            vec![0, 0, 0, 0],
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(1), // R_XTENSA_32
                addend,
                pc_relative: Some(false),
            },
        );
        let after_lit = code.byte_offset;
        self.coder
            .patch_inst_rel(code, j_idx, j_off, after_lit, 0, 0);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "l32r", &[d, AsmCoder::imm(-4)], span);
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
            MemSize::B1 => ("l8ui", 1, 255),
            MemSize::B2 => ("l16ui", 2, 510),
            MemSize::B4 | MemSize::B8 => ("l32i", 4, 1020),
        };
        let (eff_base, eff_off) = if offset >= 0 && offset <= max_off && (offset % scale) == 0 {
            (base, offset)
        } else {
            self.emit_add_imm(code, XT_TMP, base, offset, span);
            (XT_TMP, 0)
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
            MemSize::B1 => ("s8i", 1, 255),
            MemSize::B2 => ("s16i", 2, 510),
            MemSize::B4 | MemSize::B8 => ("s32i", 4, 1020),
        };
        let (eff_base, eff_off) = if offset >= 0 && offset <= max_off && (offset % scale) == 0 {
            (base, offset)
        } else {
            self.emit_add_imm(code, XT_TMP, base, offset, span);
            (XT_TMP, 0)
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
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        match op {
            CoreAluOp::Add => {
                self.coder.emit(code, "add", &[d, l, r], span);
            }
            CoreAluOp::Sub => {
                self.coder.emit(code, "sub", &[d, l, r], span);
            }
            CoreAluOp::And => {
                self.coder.emit(code, "and", &[d, l, r], span);
            }
            CoreAluOp::Or => {
                self.coder.emit(code, "or", &[d, l, r], span);
            }
            CoreAluOp::Xor => {
                self.coder.emit(code, "xor", &[d, l, r], span);
            }
            CoreAluOp::Shl => {
                self.coder.emit(code, "ssl", &[r], span);
                self.coder.emit(code, "sll", &[d, l], span);
            }
            CoreAluOp::LShr => {
                self.coder.emit(code, "ssr", &[r], span);
                self.coder.emit(code, "srl", &[d, l], span);
            }
            CoreAluOp::AShr => {
                self.coder.emit(code, "ssr", &[r], span);
                self.coder.emit(code, "sra", &[d, l], span);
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
        // Compute result into `XT_TMP` first so `dst == lhs`/`dst == rhs` never aliases.
        let t = self.coder.gpr(XT_TMP);
        self.coder
            .emit(code, "movi", &[t.clone(), AsmCoder::imm(1)], span);
        let br_op = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "bltu",
        };
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        // `br_op` (3B) + `movi tmp, 0` (3B) = +6 bytes from branch start.
        self.coder
            .emit(code, br_op, &[l, r, AsmCoder::imm(6)], span);
        self.coder.emit(code, "movi", &[t, AsmCoder::imm(0)], span);
        self.emit_mov_reg(code, dst, XT_TMP, span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "j", &[AsmCoder::imm(4)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `bnez` has 12-bit offset (±2 KiB); for unrestricted function size, skip a 3-byte `j`
        // with `beqz cond, +6` (`beqz` = 3B, `j` = 3B).
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "beqz", &[c, AsmCoder::imm(6)], span);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "j", &[AsmCoder::imm(4)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        // `be/asm/xtensa` internally subtracts the architectural `PC + 4` bias (`bias: 4`).
        self.coder
            .patch_branch_rel(bytes, inst_offset, target_offset, 0, 0)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.coder.emit_fixup(
            code,
            "call0",
            &[AsmCoder::imm(4)],
            EmittedFixup {
                offset: 0,
                width: 3,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(20), // R_XTENSA_SLOT0_OP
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
        self.coder.emit(code, "callx0", &[t], span);
        Ok(())
    }
}

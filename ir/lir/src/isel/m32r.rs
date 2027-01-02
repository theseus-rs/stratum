//! Renesas `M32R` (`m32r`) 32-bit big-endian RISC instruction emitter.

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
        M32rEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct M32rEmitter {
    coder: AsmCoder,
}

const M32R_TMP: u8 = 7;
const M32R_FP: u8 = 13;
const M32R_LR: u8 = 14;
const M32R_SP: u8 = 15;

impl M32rEmitter {
    /// Emits a 2-byte M32R instruction paired with a 2-byte `nop` to preserve 32-bit fetch-packet
    /// alignment so all branch targets remain 4-byte aligned.
    fn emit_short(&mut self, code: &mut CodeEmitter, mnem: &str, ops: &[Operand], span: Span) {
        self.coder.emit(code, mnem, ops, span);
        self.coder.emit(code, "nop", &[], span);
    }

    fn mem_plain(&mut self, base: u8) -> Operand {
        self.coder.mem_ind(base)
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        if (-32768..=32767).contains(&imm) {
            self.coder
                .emit(code, "add3", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else if dst == src {
            self.emit_mov_imm(code, M32R_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(M32R_TMP);
            self.emit_short(code, "add", &[d, t], span);
        } else {
            self.emit_mov_imm(code, dst, i64::from(imm).cast_unsigned(), span);
            self.emit_short(code, "add", &[d, s], span);
        }
    }
}

impl TargetEmitter for M32rEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, M32R_SP, M32R_SP, -alloc, span);
        self.emit_store(code, M32R_LR, M32R_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, M32R_FP, M32R_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, M32R_FP, M32R_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, M32R_LR, M32R_FP, -4, MemSize::B4, span);
        self.emit_load(code, M32R_TMP, M32R_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, M32R_SP, M32R_FP, span);
        self.emit_mov_reg(code, M32R_FP, M32R_TMP, span);
        let lr = self.coder.gpr(M32R_LR);
        self.emit_short(code, "jmp", &[lr], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.emit_short(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.emit_short(code, "trap", &[AsmCoder::imm(0)], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit M32R immediate")]
        let v = imm as u32;
        let d = self.coder.gpr(dst);
        let hi = (v >> 16) & 0xffff;
        let lo = v & 0xffff;
        self.coder.emit(
            code,
            "seth",
            &[d.clone(), AsmCoder::imm(i128::from(hi))],
            span,
        );
        self.coder.emit(
            code,
            "or3",
            &[d.clone(), d, AsmCoder::imm(i128::from(lo))],
            span,
        );
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.emit_short(code, "mv", &[d, s], span);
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
            "seth",
            &[d.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(39), // R_M32R_HI16_ULO_RELA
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
                kind: RelocKind::Other(41), // R_M32R_LO16_RELA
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
            MemSize::B2 => "lduh",
            MemSize::B4 | MemSize::B8 => "ld",
        };
        let (eff_base, eff_off) = if (-32768..=32767).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, M32R_TMP, base, offset, span);
            (M32R_TMP, 0)
        };
        let d = self.coder.gpr(dst);
        let m = self.mem_plain(eff_base);
        self.coder.emit(
            code,
            mnem,
            &[d, m, AsmCoder::imm(i128::from(eff_off))],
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
            MemSize::B1 => "stb",
            MemSize::B2 => "sth",
            MemSize::B4 | MemSize::B8 => "st",
        };
        let (eff_base, eff_off) = if (-32768..=32767).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, M32R_TMP, base, offset, span);
            (M32R_TMP, 0)
        };
        let s = self.coder.gpr(src);
        let m = self.mem_plain(eff_base);
        self.coder.emit(
            code,
            mnem,
            &[s, m, AsmCoder::imm(i128::from(eff_off))],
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
            CoreAluOp::Add => "add",
            CoreAluOp::Sub => "sub",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "sll",
            CoreAluOp::LShr => "srl",
            CoreAluOp::AShr => "sra",
        };
        let eff_rhs = if dst == rhs {
            self.emit_mov_reg(code, M32R_TMP, rhs, span);
            M32R_TMP
        } else {
            rhs
        };
        if dst != lhs {
            self.emit_mov_reg(code, dst, lhs, span);
        }
        let d = self.coder.gpr(dst);
        let r = self.coder.gpr(eff_rhs);
        self.emit_short(code, mnem, &[d, r], span);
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
        match pred {
            CmpKind::Eq => {
                // `seth+or3` is 8B; use `ldi tmp, 1` (4B) + `beq l, r, +8` (4B) + `ldi tmp, 0` (4B).
                let t = self.coder.gpr(M32R_TMP);
                self.emit_short(code, "ldi", &[t.clone(), AsmCoder::imm(1)], span);
                self.coder
                    .emit(code, "beq", &[l, r, AsmCoder::expr(8)], span);
                self.emit_short(code, "ldi", &[t, AsmCoder::imm(0)], span);
                self.emit_mov_reg(code, dst, M32R_TMP, span);
            }
            CmpKind::Slt | CmpKind::Ult => {
                let cmp_op = if pred == CmpKind::Slt { "cmp" } else { "cmpu" };
                self.emit_short(code, cmp_op, &[l, r], span);
                let t = self.coder.gpr(M32R_TMP);
                self.emit_short(code, "ldi", &[t.clone(), AsmCoder::imm(1)], span);
                // `bc +8` (2B + 2B nop = 4B) skips `ldi tmp, 0` (4B) when C == 1.
                self.emit_short(code, "bc", &[AsmCoder::expr(8)], span);
                self.emit_short(code, "ldi", &[t, AsmCoder::imm(0)], span);
                self.emit_mov_reg(code, dst, M32R_TMP, span);
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // `beq r0, r0, disp` is always 4 bytes (`disp16 * 4`, ±128 KiB).
        let r0 = self.coder.gpr(0);
        let off = code.byte_offset;
        let idx = self
            .coder
            .emit(code, "beq", &[r0.clone(), r0, AsmCoder::expr(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `bnez cond, disp` is always 4 bytes (`disp16 * 4`, ±128 KiB).
        let c = self.coder.gpr(cond);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "bnez", &[c, AsmCoder::expr(0)], span);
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
        // Pass disp = 512 to select the 4-byte `bl` form (`0xfe, disp24`), then zero disp24.
        let mut bytes = self.coder.encode_into(code, "bl", &[AsmCoder::expr(512)]);
        #[expect(clippy::indexing_slicing, reason = "long M32R bl is always 4 bytes")]
        bytes[1..4].fill(0);
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(38), // R_M32R_26_PCREL_RELA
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
        self.emit_short(code, "jl", &[t], span);
        Ok(())
    }
}

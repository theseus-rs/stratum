//! Sunplus `S+core` (`score`) 32-bit big-endian RISC instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::{checked_branch_disp, dec32, write32};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        ScoreEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct ScoreEmitter {
    coder: AsmCoder,
}

const SCORE_SP: u8 = 0;
const SCORE_TMP: u8 = 1;
const SCORE_FP: u8 = 2;
const SCORE_RA: u8 = 3;

impl ScoreEmitter {
    fn encode_bc(cond: u32, disp_hw: i32) -> [u8; 4] {
        // Real S+core7 32-bit PC-relative conditional branch `b<cond> disp20`:
        // S+core7 packs 30 logical bits into two 15-bit parcels with mandatory P-bits at bits 31
        // and 15 (`0x8000_8000`), placing major opcode `0x04` in raw bits 30:26, `hi10` in 25:16,
        // `cond` in 13:10, and `lo9` in 9:1.
        #[expect(
            clippy::cast_sign_loss,
            reason = "S+core 19-bit signed halfword branch"
        )]
        let u = disp_hw as u32;
        let hi10 = (u >> 9) & 0x3ff;
        let lo9 = u & 0x1ff;
        let word: u32 =
            0x8000_8000 | (0x04 << 26) | (hi10 << 16) | ((cond & 0x0f) << 10) | (lo9 << 1);
        word.to_be_bytes()
    }

    fn patch_bc(bytes: &mut [u8], inst_offset: u64, target_offset: u64) -> Result<()> {
        let u =
            checked_branch_disp("S+core", inst_offset, target_offset, 0, 1, 19)?.cast_unsigned();
        let hi10 = (u >> 9) & 0x3ff;
        let lo9 = u & 0x1ff;
        let orig = dec32(bytes, true);
        let patched = (orig & 0xfc00_fc01) | (hi10 << 16) | (lo9 << 1);
        write32(bytes, patched, true);
        Ok(())
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if (-8192..=8191).contains(&imm) {
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            self.coder
                .emit(code, "addri", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else {
            self.emit_mov_imm(code, SCORE_TMP, i64::from(imm).cast_unsigned(), span);
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(SCORE_TMP);
            self.coder.emit(code, "add", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for ScoreEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, SCORE_SP, SCORE_SP, -alloc, span);
        self.emit_store(code, SCORE_RA, SCORE_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, SCORE_FP, SCORE_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, SCORE_FP, SCORE_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, SCORE_RA, SCORE_FP, -4, MemSize::B4, span);
        self.emit_load(code, SCORE_TMP, SCORE_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, SCORE_SP, SCORE_FP, span);
        self.emit_mov_reg(code, SCORE_FP, SCORE_TMP, span);
        let ra = self.coder.gpr(SCORE_RA);
        self.coder.emit(code, "br", &[ra], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        // Real S+core `sdbbp 0` software debug breakpoint.
        code.push(0x8000_8006_u32.to_be_bytes().to_vec(), span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit S+core immediate")]
        let v = imm as u32;
        let d = self.coder.gpr(dst);
        let hi16 = i128::from(((v >> 16) as u16).cast_signed());
        let lo16 = i128::from(v & 0xffff);
        self.coder
            .emit(code, "ldi", &[d.clone(), AsmCoder::imm(hi16)], span);
        self.coder.emit(
            code,
            "slli",
            &[d.clone(), d.clone(), AsmCoder::imm(16)],
            span,
        );
        self.coder
            .emit(code, "ori", &[d, AsmCoder::imm(lo16)], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder
            .emit(code, "addri", &[d, s, AsmCoder::imm(0)], span);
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
            "ldi",
            &[d.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(1), // R_SCORE_HI16
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit(
            code,
            "slli",
            &[d.clone(), d.clone(), AsmCoder::imm(16)],
            span,
        );
        self.coder.emit_fixup(
            code,
            "ori",
            &[d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(2), // R_SCORE_LO16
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
        let (eff_base, eff_off) = if (-16384..=16383).contains(&offset) {
            (base, offset)
        } else {
            self.emit_mov_imm(code, SCORE_TMP, i64::from(offset).cast_unsigned(), span);
            let t = self.coder.gpr(SCORE_TMP);
            let b = self.coder.gpr(base);
            self.coder.emit(code, "add", &[t.clone(), b, t], span);
            (SCORE_TMP, 0)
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
        let (eff_base, eff_off) = if (-16384..=16383).contains(&offset) {
            (base, offset)
        } else {
            self.emit_mov_imm(code, SCORE_TMP, i64::from(offset).cast_unsigned(), span);
            let t = self.coder.gpr(SCORE_TMP);
            let b = self.coder.gpr(base);
            self.coder.emit(code, "add", &[t.clone(), b, t], span);
            (SCORE_TMP, 0)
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
        self.coder.emit(code, "cmp.c", &[l, r], span);
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "ldi", &[d.clone(), AsmCoder::imm(1)], span);
        let cc = match pred {
            CmpKind::Eq => 0x4,  // beq
            CmpKind::Slt => 0x9, // blt
            CmpKind::Ult => 0x1, // bcc/blu
        };
        let br_off = code.byte_offset;
        let br_idx = code.push(Self::encode_bc(cc, 0).to_vec(), span);
        self.coder.emit(code, "ldi", &[d, AsmCoder::imm(0)], span);
        let done = code.byte_offset;
        #[expect(
            clippy::indexing_slicing,
            clippy::cast_possible_truncation,
            reason = "br_idx came from code.push and skips a single ldi instruction"
        )]
        {
            code.insts[br_idx].bytes = Self::encode_bc(cc, ((done - br_off) >> 1) as i32).to_vec();
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = code.push(Self::encode_bc(0x0f, 0).to_vec(), span); // b (unconditional)
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder
            .emit(code, "cmpi.c", &[c, AsmCoder::imm(0)], span);
        let off = code.byte_offset;
        let idx = code.push(Self::encode_bc(0x5, 0).to_vec(), span); // bne
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        Self::patch_bc(bytes, inst_offset, target_offset)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.emit_sym_addr(code, SCORE_TMP, LirSymbolRef::Func(fid), 0, span);
        let t = self.coder.gpr(SCORE_TMP);
        self.coder.emit(code, "brl", &[t], span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        let t = self.coder.gpr(target_reg);
        self.coder.emit(code, "brl", &[t], span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;

    #[test]
    fn encode_bc_and_patch_branch_preserve_score7_parcel_p_bits() {
        // S+core7 32-bit branch words must keep P-bits 31 and 15 set and pack major opcode 0x04
        // in raw bits 30:26 and `hi10` in raw bits 25:16.
        assert_eq!(
            u32::from_be_bytes(ScoreEmitter::encode_bc(0x4, 4)),
            0x9000_9008
        );
        assert_eq!(
            u32::from_be_bytes(ScoreEmitter::encode_bc(0x5, 4)),
            0x9000_9408
        );
        assert_eq!(
            u32::from_be_bytes(ScoreEmitter::encode_bc(0x4, 1024)),
            0x9002_9000
        );
        assert_eq!(
            u32::from_be_bytes(ScoreEmitter::encode_bc(0x4, -4)),
            0x93ff_93f8
        );

        let mut em = ScoreEmitter {
            coder: AsmCoder::new(LirTarget::ScoreElf, None),
        };
        for (inst_off, target_off, expected) in [
            (0_u64, 8_u64, 0x9000_9008_u32),
            (0, 2048, 0x9002_9000),
            (16, 8, 0x93ff_93f8),
        ] {
            let mut bytes = ScoreEmitter::encode_bc(0x4, 0);
            em.patch_branch(&mut bytes, inst_off, target_off, true)
                .unwrap();
            let word = u32::from_be_bytes(bytes);
            assert_eq!(word & 0x8000_8000, 0x8000_8000);
            assert_eq!((word >> 26) & 0x1f, 0x04);
            assert_eq!(word, expected);
        }
        // Out-of-range (>±512 KiB) and misaligned halfword offsets return Err(Error::Codegen).
        let mut bytes = ScoreEmitter::encode_bc(0x4, 0);
        assert!(em.patch_branch(&mut bytes, 0, 0x8_0000, true).is_err());
        assert!(em.patch_branch(&mut bytes, 0, 3, true).is_err());
    }

    #[test]
    fn emit_cmp_encodes_blt_condition_code_0x9_for_slt() {
        let sp = Span::new(stratum_diagnostics::FileId::from_raw(0), 0, 0);
        let mut em = ScoreEmitter {
            coder: AsmCoder::new(LirTarget::ScoreElf, None),
        };
        for (pred, expected_cc) in [
            (CmpKind::Eq, 0x4_u32),
            (CmpKind::Slt, 0x9_u32),
            (CmpKind::Ult, 0x1_u32),
        ] {
            let mut code = CodeEmitter::new();
            em.emit_cmp(&mut code, pred, 4, 5, 6, sp);
            assert!(code.insts.len() >= 4);
            let branch = code.insts.get(code.insts.len() - 2).unwrap();
            let word = dec32(&branch.bytes, true);
            assert_eq!(word & 0x3c00, expected_cc << 10);
            assert_eq!((word >> 10) & 0x0f, expected_cc);
        }
    }
}

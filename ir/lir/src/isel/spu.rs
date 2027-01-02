//! IBM Cell `SPU` (`spu`) 32-bit big-endian SIMD-RISC instruction emitter.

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
        SpuEmitter {
            coder: AsmCoder::new(module.target(), Some("$")),
        },
    )
}

struct SpuEmitter {
    coder: AsmCoder,
}

const SPU_LR: u8 = 0;
const SPU_SP: u8 = 1;
const SPU_TMP2: u8 = 26; // quadword load / read-modify-write buffer
const SPU_TMP3: u8 = 27; // byte/halfword/word insertion shuffle pattern
const SPU_TMP: u8 = 30;
const SPU_FP: u8 = 31;

/// Encodes a genuine Cell SPU 32-bit big-endian control/shift word (`br`/`brnz`/`brsl`/`bi`/`bisl`/`rotma`/`stop`).
fn emit_spu_word(code: &mut CodeEmitter, word: u32, span: Span) -> usize {
    code.push(word.to_be_bytes().to_vec(), span)
}

/// Encodes a Cell SPU RR-form instruction (`op11 << 21 | rb << 14 | ra << 7 | rt`).
fn spu_rr(op_shifted: u32, rt: u8, ra: u8, rb: u8) -> u32 {
    op_shifted | (u32::from(rb & 0x7f) << 14) | (u32::from(ra & 0x7f) << 7) | u32::from(rt & 0x7f)
}

/// Encodes Cell SPU RRR-form `shufb rt, ra, rb, rc` (`0xB << 28 | rt << 21 | rb << 14 | ra << 7 | rc`).
fn spu_shufb(rt: u8, ra: u8, rb: u8, rc: u8) -> u32 {
    0xb000_0000
        | (u32::from(rt & 0x7f) << 21)
        | (u32::from(rb & 0x7f) << 14)
        | (u32::from(ra & 0x7f) << 7)
        | u32::from(rc & 0x7f)
}

impl SpuEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if (-512..=511).contains(&imm) {
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            self.coder
                .emit(code, "ai", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else {
            self.emit_mov_imm(code, SPU_TMP, i64::from(imm).cast_unsigned(), span);
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(SPU_TMP);
            self.coder.emit(code, "a", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for SpuEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        32
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // SPU quadword-aligned stack (16-byte slots for LR and FP).
        let alloc = i32::try_from(alloc_size.max(32)).unwrap_or(32);
        self.emit_add_imm(code, SPU_SP, SPU_SP, -alloc, span);
        self.emit_store(code, SPU_LR, SPU_SP, alloc - 16, MemSize::B4, span);
        self.emit_store(code, SPU_FP, SPU_SP, alloc - 32, MemSize::B4, span);
        self.emit_add_imm(code, SPU_FP, SPU_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, SPU_LR, SPU_FP, -16, MemSize::B4, span);
        self.emit_load(code, SPU_TMP, SPU_FP, -32, MemSize::B4, span);
        self.emit_mov_reg(code, SPU_SP, SPU_FP, span);
        self.emit_mov_reg(code, SPU_FP, SPU_TMP, span);
        // SPU `bi $0` (Branch Indirect to link register): opcode 0x3500_0000 | (ra << 7).
        emit_spu_word(code, 0x3500_0000 | (u32::from(SPU_LR) << 7), span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        // SPU `stop 0` (`0x0000_0000`).
        emit_spu_word(code, 0x0000_0000, span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit SPU immediate")]
        let v = imm as u32;
        let d = self.coder.gpr(dst);
        let sv = v.cast_signed();
        if (-32768..=32767).contains(&sv) {
            self.coder
                .emit(code, "il", &[d, AsmCoder::imm(i128::from(sv))], span);
        } else {
            self.coder.emit(
                code,
                "ilhu",
                &[d.clone(), AsmCoder::imm(i128::from(v >> 16))],
                span,
            );
            self.coder.emit(
                code,
                "iohl",
                &[d, AsmCoder::imm(i128::from(v & 0xffff))],
                span,
            );
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder
            .emit(code, "ori", &[d, s, AsmCoder::imm(0)], span);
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
            "ilhu",
            &[d.clone(), AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(3), // R_SPU_ADDR16_HI
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit_fixup(
            code,
            "iohl",
            &[d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(4), // R_SPU_ADDR16_LO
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
        // Cell SPU `lqx` loads the 16-byte aligned quadword at `(base + offset) & ~15`.
        // Rotate the requested byte/halfword/word into preferred slot word 0 (`rotqby`),
        // loading via `SPU_TMP2` first so `dst == base` never clobbers `base` before EA math.
        self.emit_mov_imm(code, SPU_TMP, i64::from(offset).cast_unsigned(), span);
        let q = self.coder.gpr(SPU_TMP2);
        let b = self.coder.gpr(base);
        let t = self.coder.gpr(SPU_TMP);
        self.coder
            .emit(code, "lqx", &[q, b.clone(), t.clone()], span);
        // Compute byte effective address `SPU_TMP = base + offset`.
        self.coder.emit(code, "a", &[t.clone(), b, t.clone()], span);
        match size {
            MemSize::B1 => {
                // Move byte at `(ea & 15)` into preferred-word byte 3 (`rot = ea - 3`).
                self.coder
                    .emit(code, "ai", &[t.clone(), t, AsmCoder::imm(-3)], span);
            }
            MemSize::B2 => {
                // Move halfword at `(ea & 15)` into preferred-word bytes 2..3 (`rot = ea - 2`).
                self.coder
                    .emit(code, "ai", &[t.clone(), t, AsmCoder::imm(-2)], span);
            }
            MemSize::B4 | MemSize::B8 => {}
        }
        // `rotqby dst, SPU_TMP2, SPU_TMP` (op11 = 0x1DC -> 0x3B80_0000).
        emit_spu_word(code, spu_rr(0x3b80_0000, dst, SPU_TMP2, SPU_TMP), span);
        match size {
            MemSize::B1 => {
                let d = self.coder.gpr(dst);
                self.coder
                    .emit(code, "andi", &[d.clone(), d, AsmCoder::imm(0xff)], span);
            }
            MemSize::B2 => {
                self.emit_mov_imm(code, SPU_TMP, 0xffff, span);
                let d = self.coder.gpr(dst);
                let t = self.coder.gpr(SPU_TMP);
                self.coder.emit(code, "and", &[d.clone(), d, t], span);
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
        // Cell SPU quadword read-modify-write: load enclosing 16-byte quadword (`lqx`),
        // build byte/halfword/word insertion mask (`cbx`/`chx`/`cwx`), merge preferred slot of
        // `src` into the target lane (`shufb`), and write back (`stqx`) without touching neighbors.
        self.emit_mov_imm(code, SPU_TMP, i64::from(offset).cast_unsigned(), span);
        let q = self.coder.gpr(SPU_TMP2);
        let b = self.coder.gpr(base);
        let t = self.coder.gpr(SPU_TMP);
        self.coder
            .emit(code, "lqx", &[q.clone(), b.clone(), t.clone()], span);
        let cx_op = match size {
            MemSize::B1 => 0x3a80_0000_u32,           // cbx (0x1D4 << 21)
            MemSize::B2 => 0x3aa0_0000,               // chx (0x1D5 << 21)
            MemSize::B4 | MemSize::B8 => 0x3ac0_0000, // cwx (0x1D6 << 21)
        };
        emit_spu_word(code, spu_rr(cx_op, SPU_TMP3, base, SPU_TMP), span);
        emit_spu_word(code, spu_shufb(SPU_TMP2, src, SPU_TMP2, SPU_TMP3), span);
        self.coder.emit(code, "stqx", &[q, b, t], span);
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
                self.coder.emit(code, "a", &[d, l, r], span);
            }
            CoreAluOp::Sub => {
                // SPU `sf rt, ra, rb` computes `rb - ra`.
                self.coder.emit(code, "sf", &[d, r, l], span);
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
                self.coder.emit(code, "shl", &[d, l, r], span);
            }
            CoreAluOp::LShr => {
                // SPU `rotm rt, ra, rb` shifts right logically by `-rb`.
                self.emit_mov_imm(code, SPU_TMP, 0, span);
                let t = self.coder.gpr(SPU_TMP);
                self.coder
                    .emit(code, "sf", &[t.clone(), r, t.clone()], span);
                self.coder.emit(code, "rotm", &[d, l, t], span);
            }
            CoreAluOp::AShr => {
                // SPU `rotma rt, ra, rb` (`0x0b40_0000`) shifts right arithmetically by `-rb`.
                self.emit_mov_imm(code, SPU_TMP, 0, span);
                let t = self.coder.gpr(SPU_TMP);
                self.coder.emit(code, "sf", &[t.clone(), r, t], span);
                let word = 0x0b40_0000
                    | (u32::from(SPU_TMP) << 14)
                    | (u32::from(lhs) << 7)
                    | u32::from(dst);
                emit_spu_word(code, word, span);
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
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        match pred {
            CmpKind::Eq => {
                self.coder.emit(code, "ceq", &[d.clone(), l, r], span);
            }
            CmpKind::Slt => {
                // `lhs < rhs` iff `rhs > lhs` (`cgt dst, rhs, lhs`).
                self.coder.emit(code, "cgt", &[d.clone(), r, l], span);
            }
            CmpKind::Ult => {
                self.coder.emit(code, "clgt", &[d.clone(), r, l], span);
            }
        }
        // SPU compares yield 0xFFFF_FFFF on true; mask to 0/1.
        self.coder
            .emit(code, "andi", &[d.clone(), d, AsmCoder::imm(1)], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        // SPU `br disp16`: `0x3200_0000 | (i16 << 7)`.
        let idx = emit_spu_word(code, 0x3200_0000, span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        // SPU `brnz rt, disp16`: `0x2100_0000 | (i16 << 7) | rt`.
        let idx = emit_spu_word(code, 0x2100_0000 | u32::from(cond), span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let orig = dec32(bytes, true);
        let disp16 = checked_branch_disp("SPU", inst_offset, target_offset, 0, 2, 16)?
            .cast_unsigned()
            & 0xffff;
        write32(bytes, (orig & 0xff80_007f) | (disp16 << 7), true);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // SPU `brsl $0, disp16`: `0x3300_0000 | (i16 << 7) | rt`.
        code.push_with_fixup(
            (0x3300_0000_u32 | u32::from(SPU_LR)).to_be_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(7), // R_SPU_REL16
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
        // SPU `bisl $0, target_reg`: `0x3520_0000 | (ra << 7) | rt`.
        let word = 0x3520_0000 | (u32::from(target_reg) << 7) | u32::from(SPU_LR);
        emit_spu_word(code, word, span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;

    #[test]
    fn patch_branch_rejects_overflow() {
        let mut em = SpuEmitter {
            coder: AsmCoder::new(LirTarget::SpuElf, Some("$")),
        };
        let mut bytes = [0x32, 0x00, 0x00, 0x00];
        assert!(em.patch_branch(&mut bytes, 0, 0x2_0000, false).is_err());
    }
}

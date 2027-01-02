//! Analog Devices `Blackfin` (`bfin`) 32-bit little-endian DSP/RISC instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        BfinEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct BfinEmitter {
    coder: AsmCoder,
}

// Blackfin register numbering in target_profiles.rs:
// r0..r7 = 0..7 (r3 = temp data reg, r6..r7 = scratch), p0..p5 = 8..13 (p0 = temp ptr), fp = 14 (p7/fp), sp = 15 (p6/sp).
const BF_TMP_D: u8 = 3; // r3
const BF_P0: u8 = 8; // p0 (pointer index 0)
const BF_FP: u8 = 14; // fp (pointer index 7)
const BF_SP: u8 = 15; // sp (pointer index 6)

fn emit16(code: &mut CodeEmitter, w: u16, span: Span) -> usize {
    code.push(w.to_le_bytes().to_vec(), span)
}

fn emit32(code: &mut CodeEmitter, hw0: u16, hw1: u16, span: Span) -> usize {
    let idx = emit16(code, hw0, span);
    code.push_data(hw1.to_le_bytes().to_vec(), span);
    idx
}

/// Maps LIR register index `8..=15` to Blackfin 3-bit P-register code (`p0..p5` = 0..5, `sp` = 6, `fp` = 7).
fn preg_code(reg: u8) -> u16 {
    match reg {
        BF_SP => 6,
        BF_FP => 7,
        r => u16::from(r.saturating_sub(8) & 7),
    }
}

/// Returns the `(hw0, hw1)` halfwords of Blackfin `rD.L = imm16` (`0xe100`) or `rD.H = imm16` (`0xe140`).
fn bfin_load_half_words(is_high: bool, reg: u8, imm16: u16) -> (u16, u16) {
    let hw0 = 0xe100 | (u16::from(is_high) << 6) | u16::from(reg & 7);
    (hw0, imm16)
}

/// Encodes Blackfin `dst = src` (16-bit `RegMv` `0x3000 | (dst_grp<<9) | (src_grp<<6) | (dst<<3) | src`).
fn bfin_regmv(dst: u8, src: u8) -> u16 {
    let dg = u16::from(dst >= 8);
    let sg = u16::from(src >= 8);
    let dr = if dst < 8 {
        u16::from(dst & 7)
    } else {
        preg_code(dst)
    };
    let sr = if src < 8 {
        u16::from(src & 7)
    } else {
        preg_code(src)
    };
    0x3000 | (dg << 9) | (sg << 6) | (dr << 3) | sr
}

impl BfinEmitter {
    fn ensure_p(&mut self, code: &mut CodeEmitter, base: u8, offset: i32, span: Span) -> u8 {
        if base >= 8 && offset == 0 {
            return base;
        }
        emit16(code, bfin_regmv(BF_P0, base), span);
        if offset != 0 {
            self.emit_mov_imm(code, BF_TMP_D, i64::from(offset).cast_unsigned(), span);
            // `p0 = p0 + r3` via `p1`? Use `p0 += imm` (`r3 -> p1`, `p0 = p0 + p1` = `0x5a08`).
            emit16(code, bfin_regmv(9, BF_TMP_D), span); // p1 = r3
            emit16(code, 0x5a08, span); // p0 = p0 + p1
        }
        BF_P0
    }
}

impl TargetEmitter for BfinEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        8 // LINK pushes RETS and FP, leaving [FP+0]=saved FP, [FP+4]=saved RETS, [FP+8]=stack args
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // Blackfin `LINK alloc_size` (`0xe800, (alloc/4)`): pushes RETS & FP, sets FP = SP, SP -= alloc.
        let aligned = alloc_size.max(8).saturating_add(3) & !3;
        let words = aligned >> 2;
        if words <= 0xffff {
            #[expect(clippy::cast_possible_truncation, reason = "checked <= 0xffff")]
            emit32(code, 0xe800, words as u16, span);
        } else {
            // Allocate max `LINK 0x3fffc`, then adjust `SP += -remaining` via `r3` -> `p1`
            // (both scratch/dead at prologue; `UNLINK` restores `SP = FP` cleanly on return).
            emit32(code, 0xe800, 0xffff, span);
            let remaining = aligned - (0xffff * 4);
            let neg_rem = 0_u32.wrapping_sub(remaining);
            self.emit_mov_imm(code, BF_TMP_D, u64::from(neg_rem), span);
            emit16(code, bfin_regmv(9, BF_TMP_D), span); // p1 = r3
            emit16(code, 0x5a00 | (6 << 6) | (1 << 3) | 6, span); // sp = sp + p1 (0x5b8e)
        }
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        // Blackfin `UNLINK` (`0xe801, 0x0000`) + canonical `rts` (`0x0010`).
        emit32(code, 0xe801, 0x0000, span);
        self.coder.emit(code, "rts", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "abort", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit Blackfin immediate")]
        let v = imm as u32;
        #[expect(clippy::cast_possible_truncation, reason = "low 16-bit Blackfin half")]
        let lo16 = v as u16;
        let (l0, l1) = bfin_load_half_words(false, dst, lo16);
        emit32(code, l0, l1, span);
        let (h0, h1) = bfin_load_half_words(true, dst, (v >> 16) as u16);
        emit32(code, h0, h1, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        emit16(code, bfin_regmv(dst, src), span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // `dst.L = lo(sym)` + `dst.H = hi(sym)` with R_BFIN_LUIMM16 (0x06) / R_BFIN_HUIMM16 (0x07) on imm16 halfword.
        let (l0, _) = bfin_load_half_words(false, dst, 0);
        emit16(code, l0, span);
        code.push_data_with_fixup(
            vec![0, 0],
            span,
            EmittedFixup {
                offset: 0,
                width: 2,
                target,
                kind: RelocKind::Other(0x06), // R_BFIN_LUIMM16
                addend,
                pc_relative: Some(false),
            },
        );
        let (h0, _) = bfin_load_half_words(true, dst, 0);
        emit16(code, h0, span);
        code.push_data_with_fixup(
            vec![0, 0],
            span,
            EmittedFixup {
                offset: 0,
                width: 2,
                target,
                kind: RelocKind::Other(0x07), // R_BFIN_HUIMM16
                addend,
                pc_relative: Some(false),
            },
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
        let p = self.ensure_p(code, base, offset, span);
        let pc = preg_code(p);
        let eff_dst = if dst >= 8 { BF_TMP_D } else { dst };
        let d = u16::from(eff_dst & 7);
        // Blackfin `[pN]` loads: `rD = [pN]` (0x9100), `rD = W[pN] (Z)` (0x9500), `rD = B[pN] (Z)` (0x9900).
        let base_op = match size {
            MemSize::B1 => 0x9900_u16,
            MemSize::B2 => 0x9500,
            MemSize::B4 | MemSize::B8 => 0x9100,
        };
        emit16(code, base_op | (pc << 3) | d, span);
        if dst >= 8 {
            emit16(code, bfin_regmv(dst, BF_TMP_D), span);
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
        let p = self.ensure_p(code, base, offset, span);
        let pc = preg_code(p);
        let eff_src = if src >= 8 {
            emit16(code, bfin_regmv(BF_TMP_D, src), span);
            BF_TMP_D
        } else {
            src
        };
        let s = u16::from(eff_src & 7);
        // Blackfin `[pN]` stores: `[pN] = rS` (0x9300), `W[pN] = rS` (0x9700), `B[pN] = rS` (0x9b00).
        let base_op = match size {
            MemSize::B1 => 0x9b00_u16,
            MemSize::B2 => 0x9700,
            MemSize::B4 | MemSize::B8 => 0x9300,
        };
        emit16(code, base_op | (pc << 3) | s, span);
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
        // Stage P-register operands (e.g. SP in DynAlloca, FP in StackAddr) through `BF_TMP_D` (`r3`).
        let eff_lhs = if lhs >= 8 {
            emit16(code, bfin_regmv(BF_TMP_D, lhs), span);
            BF_TMP_D
        } else {
            lhs
        };
        let eff_dst = if dst >= 8 { BF_TMP_D } else { dst };
        let d = u16::from(eff_dst & 7);
        let l = u16::from(eff_lhs & 7);
        let r = u16::from(rhs & 7);
        match op {
            CoreAluOp::Add => {
                emit16(code, 0x5000 | (d << 6) | (r << 3) | l, span);
            }
            CoreAluOp::Sub => {
                emit16(code, 0x5200 | (d << 6) | (r << 3) | l, span);
            }
            CoreAluOp::And => {
                emit16(code, 0x5400 | (d << 6) | (r << 3) | l, span);
            }
            CoreAluOp::Or => {
                emit16(code, 0x5600 | (d << 6) | (r << 3) | l, span);
            }
            CoreAluOp::Xor => {
                emit16(code, 0x5800 | (d << 6) | (r << 3) | l, span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                // Blackfin 16-bit 2-op shifts: `rD <<= rR` (`0x4080`), `rD >>= rR` (`0x4040`),
                // `rD >>>= rR` (`0x4000`).
                let eff_r = if eff_dst == rhs {
                    emit16(code, bfin_regmv(BF_TMP_D, rhs), span);
                    u16::from(BF_TMP_D)
                } else {
                    r
                };
                if eff_dst != eff_lhs {
                    emit16(code, bfin_regmv(eff_dst, eff_lhs), span);
                }
                let base_op = match op {
                    CoreAluOp::Shl => 0x4080_u16,
                    CoreAluOp::LShr => 0x4040,
                    _ => 0x4000,
                };
                emit16(code, base_op | (eff_r << 3) | d, span);
            }
        }
        if dst >= 8 {
            emit16(code, bfin_regmv(dst, BF_TMP_D), span);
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
        // Blackfin `cc = rL == rR` (`0x0800`), `cc = rL < rR` (`0x0880`), `cc = rL < rR (iu)` (`0x0980`),
        // followed by canonical `dreg_from_cc rD` (`rD = cc`).
        let op = match pred {
            CmpKind::Eq => 0x0800_u16,
            CmpKind::Slt => 0x0880,
            CmpKind::Ult => 0x0980,
        };
        emit16(
            code,
            op | (u16::from(rhs & 7) << 3) | u16::from(lhs & 7),
            span,
        );
        let d = self.coder.reg(&format!("r{}", dst & 7));
        self.coder.emit(code, "dreg_from_cc", &[d], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // Blackfin 32-bit `jump.l disp24` (`0xe200, 0x0000`, ±16 MiB PC-relative halfword offset).
        let off = code.byte_offset;
        let idx = code.push_data(vec![0x00, 0xe2, 0x00, 0x00], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // Canonical `cc_from_dreg cond` (`cc = cond`), then `if !cc jump +6` (2B `if !cc jump` + 4B `jump.l`).
        let c = self.coder.reg(&format!("r{}", cond & 7));
        self.coder.emit(code, "cc_from_dreg", &[c], span);
        // `if !cc jump +6` (`0x1003`: disp = 6>>1 = 3).
        emit16(code, 0x1003, span);
        let off = code.byte_offset;
        let idx = code.push_data(vec![0x00, 0xe2, 0x00, 0x00], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let disp24 = checked_branch_disp("Blackfin", inst_offset, target_offset, 0, 1, 24)?
            .cast_unsigned()
            & 0x00ff_ffff;
        let hw0 = 0xe200_u16 | ((disp24 >> 16) as u16);
        let hw1 = (disp24 & 0xffff) as u16;
        #[expect(clippy::indexing_slicing, reason = "emit_jump pushes 4 bytes")]
        {
            bytes[..2].copy_from_slice(&hw0.to_le_bytes());
            bytes[2..4].copy_from_slice(&hw1.to_le_bytes());
        }
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // Blackfin 32-bit `call disp24` (`0xe300, 0x0000`) with R_BFIN_PCREL24 (0x0a).
        code.push_data_with_fixup(
            vec![0x00, 0xe3, 0x00, 0x00],
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(0x0a), // R_BFIN_PCREL24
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
        let p = self.ensure_p(code, target_reg, 0, span);
        #[expect(clippy::indexing_slicing, reason = "preg_code returns 0..=7")]
        let pname = ["p0", "p1", "p2", "p3", "p4", "p5", "sp", "fp"][usize::from(preg_code(p))];
        let p_op = self.coder.reg(pname);
        self.coder.emit(code, "call", &[p_op], span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    fn flatten_u16(code: &CodeEmitter) -> Vec<u16> {
        let mut bytes = Vec::new();
        for inst in &code.insts {
            bytes.extend_from_slice(&inst.bytes);
        }
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect()
    }

    #[test]
    fn emit_cmp_encodes_dreg_register_register_compares() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = BfinEmitter {
            coder: AsmCoder::new(LirTarget::BfinElf, None),
        };

        // `cc = r0 == r1` (0x0808) + `r4 = cc` (0x0204).
        let mut eq = CodeEmitter::new();
        em.emit_cmp(&mut eq, CmpKind::Eq, 4, 0, 1, sp);
        assert_eq!(flatten_u16(&eq), vec![0x0808, 0x0204]);

        // `cc = r2 < r3` (0x089a) + `r5 = cc` (0x0205).
        let mut slt = CodeEmitter::new();
        em.emit_cmp(&mut slt, CmpKind::Slt, 5, 2, 3, sp);
        assert_eq!(flatten_u16(&slt), vec![0x089a, 0x0205]);

        // `cc = r2 < r3 (iu)` (0x099a) + `r6 = cc` (0x0206).
        let mut ult = CodeEmitter::new();
        em.emit_cmp(&mut ult, CmpKind::Ult, 6, 2, 3, sp);
        assert_eq!(flatten_u16(&ult), vec![0x099a, 0x0206]);
    }

    #[test]
    fn emit_prologue_handles_frames_over_256kib_without_clamping() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = BfinEmitter {
            coder: AsmCoder::new(LirTarget::BfinElf, None),
        };
        // Normal frame fits directly in `LINK words`.
        let mut small = CodeEmitter::new();
        em.emit_prologue(&mut small, 0x3_fffc, sp);
        assert_eq!(flatten_u16(&small), vec![0xe800, 0xffff]);

        // Frame > 262,140 bytes emits `LINK 0x3fffc` + `r3 = -remaining; p1 = r3; sp = sp + p1`.
        let mut large = CodeEmitter::new();
        em.emit_prologue(&mut large, 300_000, sp);
        let rem = 300_000_u32 - 0x3_fffc;
        let neg = 0_u32.wrapping_sub(rem);
        #[expect(clippy::cast_possible_truncation, reason = "low 16 bits")]
        let neg_lo = neg as u16;
        let neg_hi = (neg >> 16) as u16;
        assert_eq!(
            flatten_u16(&large),
            vec![
                0xe800,
                0xffff, // LINK 0x3fffc
                0xe103,
                neg_lo, // r3.L = lo(-remaining)
                0xe143,
                neg_hi,           // r3.H = hi(-remaining)
                bfin_regmv(9, 3), // p1 = r3
                0x5b8e,           // sp = sp + p1
            ]
        );
    }

    #[test]
    fn patch_branch_rejects_out_of_range_and_misaligned_jump_l() {
        let mut em = BfinEmitter {
            coder: AsmCoder::new(LirTarget::BfinElf, None),
        };
        let mut bytes = [0x00, 0xe2, 0x00, 0x00];
        assert!(em.patch_branch(&mut bytes, 0, 0x0100_0000, false).is_err());
        assert!(em.patch_branch(&mut bytes, 0, 3, false).is_err());
    }
}

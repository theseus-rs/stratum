//! Texas Instruments `TMS320C4x` (`tic4x`) 32-bit little-endian DSP instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::{checked_branch_disp, dec32, write32};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::{Expr, MemoryOperand, Operand};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        Tic4xEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Tic4xEmitter {
    coder: AsmCoder,
}

const C4X_AR0: u8 = 8; // temp address register
const C4X_AR1: u8 = 9; // sub-word lane / RMW scratch
const C4X_AR2: u8 = 10; // sub-word inverted mask scratch
const C4X_FP: u8 = 11; // ar3
const C4X_AR4: u8 = 12; // sub-word shifted value scratch
const C4X_SP: u8 = 15; // ar7

fn emit_c4x_word(code: &mut CodeEmitter, word: u32, span: Span) -> usize {
    code.push(word.to_le_bytes().to_vec(), span)
}

impl Tic4xEmitter {
    fn mem_ar(&mut self, ar: u8, disp: i32) -> Operand {
        let br = self.coder.gpr_reg(ar);
        let mut m = MemoryOperand::new();
        m.base = Some(br);
        if disp != 0 {
            m.displacement = Some(Expr::Integer(i128::from(disp)));
        }
        Operand::Memory(m)
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        if (-32768..=32767).contains(&imm) {
            if dst != src {
                self.emit_mov_reg(code, dst, src, span);
            }
            if imm != 0 {
                self.coder
                    .emit(code, "addi", &[AsmCoder::imm(i128::from(imm)), d], span);
            }
        } else if dst == src {
            self.emit_mov_imm(code, C4X_AR0, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(C4X_AR0);
            self.coder.emit(code, "addi", &[t, d], span);
        } else {
            self.emit_mov_imm(code, dst, i64::from(imm).cast_unsigned(), span);
            let s = self.coder.gpr(src);
            self.coder.emit(code, "addi", &[s, d], span);
        }
    }

    fn prepare_ar(
        &mut self,
        code: &mut CodeEmitter,
        base: u8,
        offset: i32,
        span: Span,
    ) -> (u8, i32) {
        if base >= 8 && (-255..=255).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, C4X_AR0, base, offset, span);
            (C4X_AR0, 0)
        }
    }

    /// Aligned 32-bit little-endian enclosing-word load + lane extraction for `B1`/`B2`.
    fn emit_load_subword(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) {
        let (lane_mask, val_mask) = if size == MemSize::B1 {
            (3_i128, 0xff_i128)
        } else {
            (2_i128, 0xffff_i128)
        };
        self.emit_add_imm(code, C4X_AR0, base, offset, span);
        let ar0 = self.coder.gpr(C4X_AR0);
        let ar1 = self.coder.gpr(C4X_AR1);
        let d = self.coder.gpr(dst);
        let m = self.mem_ar(C4X_AR0, 0);
        self.coder
            .emit(code, "ldi", &[ar0.clone(), ar1.clone()], span);
        self.coder
            .emit(code, "and", &[AsmCoder::imm(3), ar1.clone()], span);
        self.coder.emit(code, "subi", &[ar1.clone(), ar0], span);
        self.coder
            .emit(code, "and", &[AsmCoder::imm(lane_mask), ar1.clone()], span);
        self.coder
            .emit(code, "lsh", &[AsmCoder::imm(3), ar1.clone()], span);
        self.coder
            .emit(code, "negi", &[ar1.clone(), ar1.clone()], span);
        self.coder.emit(code, "ldi", &[m, d.clone()], span);
        self.coder.emit(code, "lsh", &[ar1, d.clone()], span);
        self.coder
            .emit(code, "and", &[AsmCoder::imm(val_mask), d], span);
    }

    /// Aligned 32-bit little-endian read-modify-write store for `B1`/`B2` preserving all
    /// adjacent bytes in the enclosing 4-byte word.
    fn emit_store_subword(
        &mut self,
        code: &mut CodeEmitter,
        src: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) {
        let (lane_mask, val_mask) = if size == MemSize::B1 {
            (3_i128, 0xff_i128)
        } else {
            (2_i128, 0xffff_i128)
        };
        self.emit_add_imm(code, C4X_AR0, base, offset, span);
        let ar0 = self.coder.gpr(C4X_AR0);
        let ar1 = self.coder.gpr(C4X_AR1);
        let ar2 = self.coder.gpr(C4X_AR2);
        let ar4 = self.coder.gpr(C4X_AR4);
        let s = self.coder.gpr(src);
        let m = self.mem_ar(C4X_AR0, 0);
        self.coder
            .emit(code, "ldi", &[ar0.clone(), ar1.clone()], span);
        self.coder
            .emit(code, "and", &[AsmCoder::imm(3), ar1.clone()], span);
        self.coder.emit(code, "subi", &[ar1.clone(), ar0], span);
        self.coder
            .emit(code, "and", &[AsmCoder::imm(lane_mask), ar1.clone()], span);
        self.coder
            .emit(code, "lsh", &[AsmCoder::imm(3), ar1.clone()], span);
        // Load unsigned val_mask via `ldi 0` + unsigned `or` because `ldi imm16` sign-extends 0xffff.
        self.coder
            .emit(code, "ldi", &[AsmCoder::imm(0), ar2.clone()], span);
        self.coder
            .emit(code, "or", &[AsmCoder::imm(val_mask), ar2.clone()], span);
        self.coder
            .emit(code, "lsh", &[ar1.clone(), ar2.clone()], span);
        self.coder
            .emit(code, "not", &[ar2.clone(), ar2.clone()], span);
        // Stage `(src & val_mask) << shift` in ar4.
        self.coder.emit(code, "ldi", &[s, ar4.clone()], span);
        self.coder
            .emit(code, "and", &[AsmCoder::imm(val_mask), ar4.clone()], span);
        self.coder
            .emit(code, "lsh", &[ar1.clone(), ar4.clone()], span);
        // Read-modify-write aligned enclosing word at `*ar0`.
        self.coder
            .emit(code, "ldi", &[m.clone(), ar1.clone()], span);
        self.coder.emit(code, "and", &[ar2, ar1.clone()], span);
        self.coder.emit(code, "or", &[ar4, ar1.clone()], span);
        self.coder.emit(code, "sti", &[ar1, m], span);
    }
}

impl TargetEmitter for Tic4xEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, C4X_SP, C4X_SP, -alloc, span);
        self.emit_store(code, C4X_FP, C4X_SP, alloc - 4, MemSize::B4, span);
        self.emit_add_imm(code, C4X_FP, C4X_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, C4X_AR0, C4X_FP, -4, MemSize::B4, span);
        self.emit_mov_reg(code, C4X_SP, C4X_FP, span);
        self.emit_mov_reg(code, C4X_FP, C4X_AR0, span);
        // TMS320C4x `retsu` (`0x7880_0000`).
        emit_c4x_word(code, 0x7880_0000, span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        // TMS320C4x `trapu 0` (`0x7400_0000`).
        emit_c4x_word(code, 0x7400_0000, span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "32-bit TMS320C4x immediate"
        )]
        let v = imm as u32;
        let sv = v.cast_signed();
        let d = self.coder.gpr(dst);
        if (-32768..=32767).contains(&sv) {
            self.coder
                .emit(code, "ldi", &[AsmCoder::imm(i128::from(sv)), d], span);
        } else {
            let hi = ((v >> 16) as u16).cast_signed();
            let lo = v & 0xffff;
            self.coder.emit(
                code,
                "ldi",
                &[AsmCoder::imm(i128::from(hi)), d.clone()],
                span,
            );
            self.coder
                .emit(code, "lsh", &[AsmCoder::imm(16), d.clone()], span);
            if lo != 0 {
                self.coder
                    .emit(code, "or", &[AsmCoder::imm(i128::from(lo)), d], span);
            }
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "ldi", &[s, d], span);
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
            &[AsmCoder::imm(0), d.clone()],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(2), // R_TIC4X_HI16
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder
            .emit(code, "lsh", &[AsmCoder::imm(16), d.clone()], span);
        self.coder.emit_fixup(
            code,
            "or",
            &[AsmCoder::imm(0), d],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(3), // R_TIC4X_LO16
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
        if matches!(size, MemSize::B1 | MemSize::B2) {
            self.emit_load_subword(code, dst, base, offset, size, span);
            return;
        }
        let (ar, disp) = self.prepare_ar(code, base, offset, span);
        let m = self.mem_ar(ar, disp);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "ldi", &[m, d], span);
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
        if matches!(size, MemSize::B1 | MemSize::B2) {
            self.emit_store_subword(code, src, base, offset, size, span);
            return;
        }
        let (ar, disp) = self.prepare_ar(code, base, offset, span);
        let s = self.coder.gpr(src);
        let m = self.mem_ar(ar, disp);
        self.coder.emit(code, "sti", &[s, m], span);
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
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        let d = self.coder.gpr(dst);
        match op {
            CoreAluOp::Add => {
                self.coder.emit(code, "addi", &[l, r, d], span);
            }
            CoreAluOp::Sub => {
                // TMS320C4x `subi src1, src2, dst` computes `src2 - src1`.
                self.coder.emit(code, "subi", &[r, l, d], span);
            }
            CoreAluOp::And => {
                self.coder.emit(code, "and", &[l, r, d], span);
            }
            CoreAluOp::Or => {
                self.coder.emit(code, "or", &[l, r, d], span);
            }
            CoreAluOp::Xor => {
                self.coder.emit(code, "xor", &[l, r, d], span);
            }
            CoreAluOp::Shl => {
                // Generic selector guarantees `dst != rhs` for all `Shl` emissions.
                if dst != lhs {
                    self.emit_mov_reg(code, dst, lhs, span);
                }
                self.coder.emit(code, "lsh", &[r, d], span);
            }
            CoreAluOp::LShr | CoreAluOp::AShr => {
                let mnem = if op == CoreAluOp::LShr { "lsh" } else { "ash" };
                let t = self.coder.gpr(C4X_AR0);
                self.coder.emit(code, "negi", &[r, t.clone()], span);
                if dst != lhs {
                    self.emit_mov_reg(code, dst, lhs, span);
                }
                self.coder.emit(code, mnem, &[t, d], span);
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
        // Branch immediately after `cmpi` because `ldi` modifies N/Z/V status flags.
        let r = self.coder.gpr(rhs);
        let l = self.coder.gpr(lhs);
        self.coder.emit(code, "cmpi", &[r, l], span);
        // TMS320C4x PC-relative `b<cond> +2`: cc: EQ/Z = 0x05, LT/N = 0x07, LO = 0x01.
        let cc: u32 = match pred {
            CmpKind::Eq => 0x05,
            CmpKind::Slt => 0x07,
            CmpKind::Ult => 0x01,
        };
        let d = self.coder.gpr(dst);
        emit_c4x_word(code, 0x6a00_0002 | (cc << 16), span); // b<cond> +2 (skip ldi 0 + bu +1)
        self.coder
            .emit(code, "ldi", &[AsmCoder::imm(0), d.clone()], span);
        emit_c4x_word(code, 0x6000_0001, span); // bu +1 (skip `ldi 1, d`)
        self.coder.emit(code, "ldi", &[AsmCoder::imm(1), d], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        // TMS320C4x `bu disp24`: `0x6000_0000 | disp24` (PC-relative word offset on C4x).
        let idx = emit_c4x_word(code, 0x6000_0000, span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "cmpi", &[AsmCoder::imm(0), c], span);
        // `bz +1` (cc = 0x05) skips `bu disp24` when cond == 0.
        emit_c4x_word(code, 0x6a05_0001, span);
        let off = code.byte_offset;
        let idx = emit_c4x_word(code, 0x6000_0000, span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let orig = dec32(bytes, false);
        let disp24 = checked_branch_disp("TIC4x", inst_offset, target_offset, 4, 2, 24)?
            .cast_unsigned()
            & 0x00ff_ffff;
        write32(bytes, (orig & 0xff00_0000) | disp24, false);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            0x6200_0000_u32.to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(1), // R_TIC4X_24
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
        emit_c4x_word(code, 0x7000_0000 | u32::from(target_reg & 0x1f), span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    reason = "unit tests simulate emitted 32-bit little-endian TMS320C4x sub-word RMW words"
)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    fn run_c4x_subword_seq(code: &CodeEmitter, regs: &mut [u32; 16], mem: &mut [u8]) {
        for inst in &code.insts {
            let w =
                u32::from_le_bytes([inst.bytes[0], inst.bytes[1], inst.bytes[2], inst.bytes[3]]);
            let op = w & 0xffe0_0000;
            let dst = ((w >> 16) & 0x1f) as usize;
            let low16 = w & 0xffff;
            let simm = i32::from(low16 as u16 as i16);
            match op {
                0x0800_0000 => regs[dst] = regs[(low16 & 0x1f) as usize],
                0x0860_0000 => regs[dst] = simm.cast_unsigned(),
                0x0840_0000 => {
                    let ar = (((low16 >> 8) & 7) + 8) as usize;
                    let addr = regs[ar] as usize;
                    assert_eq!(addr % 4, 0, "C4x aligned word load");
                    regs[dst] = u32::from_le_bytes([
                        mem[addr],
                        mem[addr + 1],
                        mem[addr + 2],
                        mem[addr + 3],
                    ]);
                }
                0x1540_0000 => {
                    let ar = (((low16 >> 8) & 7) + 8) as usize;
                    let addr = regs[ar] as usize;
                    assert_eq!(addr % 4, 0, "C4x aligned word store");
                    mem[addr..addr + 4].copy_from_slice(&regs[dst].to_le_bytes());
                }
                0x0260_0000 => regs[dst] = regs[dst].wrapping_add(simm.cast_unsigned()),
                0x0280_0000 => regs[dst] &= regs[(low16 & 0x1f) as usize],
                0x02e0_0000 => regs[dst] &= low16,
                0x1000_0000 => regs[dst] |= regs[(low16 & 0x1f) as usize],
                0x1060_0000 => regs[dst] |= low16,
                0x1800_0000 => regs[dst] = regs[dst].wrapping_sub(regs[(low16 & 0x1f) as usize]),
                0x0d80_0000 => regs[dst] = !regs[(low16 & 0x1f) as usize],
                0x0c00_0000 => regs[dst] = regs[(low16 & 0x1f) as usize].wrapping_neg(),
                0x09e0_0000 => regs[dst] = regs[dst].wrapping_shl(simm.cast_unsigned()),
                _ => {
                    assert_eq!(op, 0x0980_0000, "unexpected C4x opcode {op:#010x}");
                    let cnt = regs[(low16 & 0x1f) as usize] as i32;
                    regs[dst] = if cnt >= 0 {
                        regs[dst].wrapping_shl(cnt.cast_unsigned())
                    } else {
                        regs[dst].wrapping_shr(cnt.wrapping_neg().cast_unsigned())
                    };
                }
            }
        }
    }

    #[test]
    fn subword_b1_and_b2_stores_preserve_adjacent_bytes_and_roundtrip() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Tic4xEmitter {
            coder: AsmCoder::new(LirTarget::Tic4xElf, None),
        };

        for lane in 0..4_u8 {
            let mut mem = [0u8; 32];
            mem[8..12].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
            let mut regs = [0u32; 16];
            regs[1] = 8;
            regs[2] = 0xdead_00ab;

            let mut st = CodeEmitter::new();
            em.emit_store(&mut st, 2, 1, i32::from(lane), MemSize::B1, sp);
            run_c4x_subword_seq(&st, &mut regs, &mut mem);
            let mut expected = [0x11, 0x22, 0x33, 0x44];
            expected[usize::from(lane)] = 0xab;
            assert_eq!(&mem[8..12], &expected);

            let mut ld = CodeEmitter::new();
            em.emit_load(&mut ld, 3, 1, i32::from(lane), MemSize::B1, sp);
            run_c4x_subword_seq(&ld, &mut regs, &mut mem);
            assert_eq!(regs[3], 0xab);
        }

        for lane in [0_u8, 2_u8] {
            let mut mem = [0u8; 32];
            mem[8..12].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
            let mut regs = [0u32; 16];
            regs[1] = 8;
            regs[2] = 0xdead_cdef;

            let mut st = CodeEmitter::new();
            em.emit_store(&mut st, 2, 1, i32::from(lane), MemSize::B2, sp);
            run_c4x_subword_seq(&st, &mut regs, &mut mem);
            let mut expected = [0x11, 0x22, 0x33, 0x44];
            let idx = usize::from(lane);
            expected[idx..idx + 2].copy_from_slice(&0xcdef_u16.to_le_bytes());
            assert_eq!(&mem[8..12], &expected);

            let mut ld = CodeEmitter::new();
            em.emit_load(&mut ld, 3, 1, i32::from(lane), MemSize::B2, sp);
            run_c4x_subword_seq(&ld, &mut regs, &mut mem);
            assert_eq!(regs[3], 0xcdef);
        }
    }

    #[test]
    fn patch_branch_rejects_overflow() {
        let mut em = Tic4xEmitter {
            coder: AsmCoder::new(LirTarget::Tic4xElf, None),
        };
        let mut bytes = [0x00, 0x00, 0x00, 0x60];
        assert!(
            em.patch_branch(&mut bytes, 0, 4 + 0x0200_0000, false)
                .is_err()
        );
    }
}

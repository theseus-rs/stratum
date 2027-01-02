//! Texas Instruments `TMS320C30` (`tic30`) 32-bit little-endian DSP instruction emitter.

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
        Tic30Emitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Tic30Emitter {
    coder: AsmCoder,
}

const C30_AR0: u8 = 8; // temp address register
const C30_AR1: u8 = 9; // sub-word lane / RMW scratch
const C30_AR2: u8 = 10; // sub-word inverted mask scratch
const C30_FP: u8 = 11; // ar3
const C30_AR4: u8 = 12; // sub-word shifted value scratch
const C30_SP: u8 = 15; // ar7

/// Emits a genuine `TMS320C3x` 32-bit LE instruction word.
fn emit_c30_word(code: &mut CodeEmitter, word: u32, span: Span) -> usize {
    code.push(word.to_le_bytes().to_vec(), span)
}

/// Encodes a `TMS320C3x` 2-operand register-to-register word (`G = 0b00`) for any of `r0..r7, ar0..ar7`.
fn c30_rr(op: u32, src: u8, dst: u8) -> u32 {
    op | (u32::from(dst & 0x1f) << 16) | u32::from(src & 0x1f)
}

/// Encodes a `TMS320C3x` 2-operand imm16 word (`G = 0b11`) for any of `r0..r7, ar0..ar7`.
fn c30_imm(op: u32, imm16: u16, dst: u8) -> u32 {
    op | 0x0060_0000 | (u32::from(dst & 0x1f) << 16) | u32::from(imm16)
}

/// Encodes a `TMS320C3x` 3-operand register word (`op | dst<<16 | src2<<8 | src1`).
fn c30_rrr(op: u32, src1: u8, src2: u8, dst: u8) -> u32 {
    op | (u32::from(dst & 0x1f) << 16) | (u32::from(src2 & 0x1f) << 8) | u32::from(src1 & 0x1f)
}

/// Encodes a `TMS320C3x` indirect load/store (`G = 0b10`, unsigned disp8) for any `r0..r7, ar0..ar7`.
fn c30_ind(op: u32, reg: u8, ar: u8, disp: i32) -> u32 {
    let mag = disp.cast_unsigned() & 0xff;
    op | 0x0040_0000 | (u32::from(reg & 0x1f) << 16) | (u32::from(ar & 7) << 8) | mag
}

impl Tic30Emitter {
    fn mem_ar(&mut self, ar: u8, disp: i32) -> Operand {
        const AR_NAMES: [&str; 8] = ["ar0", "ar1", "ar2", "ar3", "ar4", "ar5", "ar6", "ar7"];
        #[expect(
            clippy::indexing_slicing,
            reason = "masked 3-bit index into 8-element table"
        )]
        let name = AR_NAMES[usize::from(ar & 7)];
        let br = self.coder.named_reg(name);
        let mut m = MemoryOperand::new();
        m.base = Some(br);
        if disp != 0 {
            m.displacement = Some(Expr::Integer(i128::from(disp)));
        }
        Operand::Memory(m)
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if (-32768..=32767).contains(&imm) {
            if dst != src {
                self.emit_mov_reg(code, dst, src, span);
            }
            if imm != 0 {
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "checked in -32768..=32767"
                )]
                let imm16 = imm as u16;
                emit_c30_word(code, c30_imm(0x0200_0000, imm16, dst), span);
            }
        } else if dst == src {
            self.emit_mov_imm(code, C30_AR0, i64::from(imm).cast_unsigned(), span);
            emit_c30_word(code, c30_rr(0x0200_0000, C30_AR0, dst), span);
        } else {
            self.emit_mov_imm(code, dst, i64::from(imm).cast_unsigned(), span);
            emit_c30_word(code, c30_rr(0x0200_0000, src, dst), span);
        }
    }

    fn prepare_ar(
        &mut self,
        code: &mut CodeEmitter,
        base: u8,
        offset: i32,
        span: Span,
    ) -> (u8, i32) {
        if base >= 8 && (0..=255).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, C30_AR0, base, offset, span);
            (C30_AR0, 0)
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
            (3_u16, 0xff_u16)
        } else {
            (2_u16, 0xffff_u16)
        };
        self.emit_add_imm(code, C30_AR0, base, offset, span);
        emit_c30_word(code, c30_rr(0x0800_0000, C30_AR0, C30_AR1), span); // ldi ar0, ar1
        emit_c30_word(code, c30_imm(0x0280_0000, 3, C30_AR1), span); // and 3, ar1
        emit_c30_word(code, c30_rr(0x1800_0000, C30_AR1, C30_AR0), span); // subi ar1, ar0
        emit_c30_word(code, c30_imm(0x0280_0000, lane_mask, C30_AR1), span); // and lane_mask, ar1
        emit_c30_word(code, c30_imm(0x0980_0000, 3, C30_AR1), span); // lsh 3, ar1
        emit_c30_word(code, c30_rr(0x0c00_0000, C30_AR1, C30_AR1), span); // negi ar1, ar1
        emit_c30_word(code, c30_ind(0x0800_0000, dst, C30_AR0, 0), span); // ldi *+ar0(0), dst
        emit_c30_word(code, c30_rr(0x0980_0000, C30_AR1, dst), span); // lsh ar1, dst
        emit_c30_word(code, c30_imm(0x0280_0000, val_mask, dst), span); // and val_mask, dst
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
            (3_u16, 0xff_u16)
        } else {
            (2_u16, 0xffff_u16)
        };
        self.emit_add_imm(code, C30_AR0, base, offset, span);
        emit_c30_word(code, c30_rr(0x0800_0000, C30_AR0, C30_AR1), span); // ldi ar0, ar1
        emit_c30_word(code, c30_imm(0x0280_0000, 3, C30_AR1), span); // and 3, ar1
        emit_c30_word(code, c30_rr(0x1800_0000, C30_AR1, C30_AR0), span); // subi ar1, ar0
        emit_c30_word(code, c30_imm(0x0280_0000, lane_mask, C30_AR1), span); // and lane_mask, ar1
        emit_c30_word(code, c30_imm(0x0980_0000, 3, C30_AR1), span); // lsh 3, ar1
        // Load unsigned val_mask via `ldi 0` + unsigned `or` because `ldi imm16` sign-extends 0xffff.
        emit_c30_word(code, c30_imm(0x0800_0000, 0, C30_AR2), span); // ldi 0, ar2
        emit_c30_word(code, c30_imm(0x1000_0000, val_mask, C30_AR2), span); // or val_mask, ar2
        emit_c30_word(code, c30_rr(0x0980_0000, C30_AR1, C30_AR2), span); // lsh ar1, ar2
        emit_c30_word(code, c30_rr(0x0d80_0000, C30_AR2, C30_AR2), span); // not ar2, ar2
        // Stage `(src & val_mask) << shift` in ar4.
        emit_c30_word(code, c30_rr(0x0800_0000, src, C30_AR4), span); // ldi src, ar4
        emit_c30_word(code, c30_imm(0x0280_0000, val_mask, C30_AR4), span); // and val_mask, ar4
        emit_c30_word(code, c30_rr(0x0980_0000, C30_AR1, C30_AR4), span); // lsh ar1, ar4
        // Read-modify-write aligned enclosing word at `*+ar0(0)`.
        emit_c30_word(code, c30_ind(0x0800_0000, C30_AR1, C30_AR0, 0), span); // ldi *+ar0(0), ar1
        emit_c30_word(code, c30_rr(0x0280_0000, C30_AR2, C30_AR1), span); // and ar2, ar1
        emit_c30_word(code, c30_rr(0x1000_0000, C30_AR4, C30_AR1), span); // or ar4, ar1
        emit_c30_word(code, c30_ind(0x1540_0000, C30_AR1, C30_AR0, 0), span); // sti ar1, *+ar0(0)
    }
}

impl TargetEmitter for Tic30Emitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, C30_SP, C30_SP, -alloc, span);
        self.emit_store(code, C30_FP, C30_SP, alloc - 4, MemSize::B4, span);
        self.emit_add_imm(code, C30_FP, C30_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, C30_AR0, C30_FP, -4, MemSize::B4, span);
        self.emit_mov_reg(code, C30_SP, C30_FP, span);
        self.emit_mov_reg(code, C30_FP, C30_AR0, span);
        self.coder.emit(code, "rets", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "swi", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "32-bit TMS320C30 immediate"
        )]
        let v = imm as u32;
        let sv = v.cast_signed();
        if (-32768..=32767).contains(&sv) {
            let d = self.coder.gpr(dst);
            self.coder
                .emit(code, "ldi", &[AsmCoder::imm(i128::from(sv)), d], span);
        } else {
            let hi = ((v >> 16) as u16).cast_signed();
            let lo = (v & 0xffff) as u16;
            if dst < 8 {
                let d = self.coder.gpr(dst);
                self.coder.emit(
                    code,
                    "ldi",
                    &[AsmCoder::imm(i128::from(hi)), d.clone()],
                    span,
                );
                emit_c30_word(code, c30_imm(0x0980_0000, 16, dst), span);
                if lo != 0 {
                    self.coder
                        .emit(code, "or", &[AsmCoder::imm(i128::from(lo)), d], span);
                }
            } else {
                emit_c30_word(code, c30_imm(0x0800_0000, hi.cast_unsigned(), dst), span);
                emit_c30_word(code, c30_imm(0x0980_0000, 16, dst), span);
                if lo != 0 {
                    emit_c30_word(code, c30_imm(0x1000_0000, lo, dst), span);
                }
            }
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        if dst < 8 && src < 8 {
            let s = self.coder.gpr(src);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "ldi", &[s, d], span);
        } else {
            emit_c30_word(code, c30_rr(0x0800_0000, src, dst), span);
        }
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
                kind: RelocKind::Other(2), // R_TIC30_HI16
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        emit_c30_word(code, c30_imm(0x0980_0000, 16, dst), span);
        self.coder.emit_fixup(
            code,
            "or",
            &[AsmCoder::imm(0), d],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(3), // R_TIC30_LO16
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
        if dst < 8 {
            let m = self.mem_ar(ar, disp);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "ldi", &[m, d], span);
        } else {
            emit_c30_word(code, c30_ind(0x0800_0000, dst, ar, disp), span);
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
        if matches!(size, MemSize::B1 | MemSize::B2) {
            self.emit_store_subword(code, src, base, offset, size, span);
            return;
        }
        let (ar, disp) = self.prepare_ar(code, base, offset, span);
        if src < 8 {
            let s = self.coder.gpr(src);
            let m = self.mem_ar(ar, disp);
            self.coder.emit(code, "sti", &[s, m], span);
        } else {
            emit_c30_word(code, c30_ind(0x1540_0000, src, ar, disp), span);
        }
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
        let all_r = dst < 8 && lhs < 8 && rhs < 8;
        match op {
            CoreAluOp::Add | CoreAluOp::Sub | CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let (mnem, raw_op, a, b) = match op {
                    CoreAluOp::Add => ("addi3", 0x2100_0000_u32, lhs, rhs),
                    CoreAluOp::Sub => ("subi3", 0x2700_0000, rhs, lhs),
                    CoreAluOp::And => ("and3", 0x2180_0000, lhs, rhs),
                    CoreAluOp::Or => ("or3", 0x2580_0000, lhs, rhs),
                    _ => ("xor3", 0x2800_0000, lhs, rhs),
                };
                if all_r {
                    let ops = [self.coder.gpr(a), self.coder.gpr(b), self.coder.gpr(dst)];
                    self.coder.emit(code, mnem, &ops, span);
                } else {
                    emit_c30_word(code, c30_rrr(raw_op, a, b, dst), span);
                }
            }
            CoreAluOp::Shl => {
                // Generic selector guarantees `dst != rhs` for all `Shl` emissions.
                if dst != lhs {
                    self.emit_mov_reg(code, dst, lhs, span);
                }
                emit_c30_word(code, c30_rr(0x0980_0000, rhs, dst), span);
            }
            CoreAluOp::LShr | CoreAluOp::AShr => {
                // TMS320C30 `lsh`/`ash` shift right when count is negative (`-rhs`).
                let sh_op = if op == CoreAluOp::LShr {
                    0x0980_0000_u32
                } else {
                    0x0380_0000
                };
                emit_c30_word(code, c30_rr(0x0c00_0000, rhs, C30_AR0), span);
                if dst != lhs {
                    self.emit_mov_reg(code, dst, lhs, span);
                }
                emit_c30_word(code, c30_rr(sh_op, C30_AR0, dst), span);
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
        // Compute `lhs - rhs` into `C30_AR0` to set status flags without modifying lhs/rhs,
        // then branch immediately before `ldi` (which modifies N/Z/V status flags).
        emit_c30_word(code, c30_rrr(0x2700_0000, rhs, lhs, C30_AR0), span);
        // TMS320C30 PC-relative `b<cond> +2` skips `ldi 0, d` + `bu +1`:
        // `0x6a00_0000 | (cc << 16) | disp16` (cc: EQ/Z = 0x05, LT/N = 0x07, LO = 0x01).
        let cc: u32 = match pred {
            CmpKind::Eq => 0x05,
            CmpKind::Slt => 0x07,
            CmpKind::Ult => 0x01,
        };
        let d = self.coder.gpr(dst);
        emit_c30_word(code, 0x6a00_0002 | (cc << 16), span);
        self.coder
            .emit(code, "ldi", &[AsmCoder::imm(0), d.clone()], span);
        emit_c30_word(code, 0x6a00_0001, span); // bu +1 (skip `ldi 1, d`)
        self.coder.emit(code, "ldi", &[AsmCoder::imm(1), d], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        // TMS320C30 unconditional PC-relative `bu disp16`: `0x6a00_0000 | disp16`.
        let idx = emit_c30_word(code, 0x6a00_0000, span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        emit_c30_word(code, c30_rr(0x0800_0000, cond, C30_AR0), span);
        let off = code.byte_offset;
        // TMS320C30 PC-relative `bnz disp16` (cc = 0x06): `0x6a06_0000 | disp16`.
        let idx = emit_c30_word(code, 0x6a06_0000, span);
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
        // TMS320C30 PC-relative branch disp16 is in words relative to `PC + 1` (inst + 4).
        let disp16 = checked_branch_disp("TIC30", inst_offset, target_offset, 4, 2, 16)?
            .cast_unsigned()
            & 0xffff;
        write32(bytes, (orig & 0xffff_0000) | disp16, false);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // TMS320C30 `call addr24` (`0x6200_0000 | addr24`).
        code.push_with_fixup(
            0x6200_0000_u32.to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(1), // R_TIC30_24
                addend: 0,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // TMS320C30 `callu reg` (`0x7000_0000 | reg`).
        emit_c30_word(code, 0x7000_0000 | u32::from(target_reg & 0x1f), span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::cast_possible_wrap,
    reason = "unit tests simulate emitted 32-bit little-endian TMS320C30 sub-word RMW words"
)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    fn run_c30_subword_seq(code: &CodeEmitter, regs: &mut [u32; 16], mem: &mut [u8]) {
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
                    assert_eq!(addr % 4, 0, "C30 aligned word load");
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
                    assert_eq!(addr % 4, 0, "C30 aligned word store");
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
                    assert_eq!(op, 0x0980_0000, "unexpected C30 opcode {op:#010x}");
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
        let mut em = Tic30Emitter {
            coder: AsmCoder::new(LirTarget::Tic30Elf, None),
        };

        for lane in 0..4_u8 {
            let mut mem = [0u8; 32];
            mem[8..12].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
            let mut regs = [0u32; 16];
            regs[1] = 8;
            regs[2] = 0xdead_00ab;

            let mut st = CodeEmitter::new();
            em.emit_store(&mut st, 2, 1, i32::from(lane), MemSize::B1, sp);
            run_c30_subword_seq(&st, &mut regs, &mut mem);
            let mut expected = [0x11, 0x22, 0x33, 0x44];
            expected[usize::from(lane)] = 0xab;
            assert_eq!(&mem[8..12], &expected);

            let mut ld = CodeEmitter::new();
            em.emit_load(&mut ld, 3, 1, i32::from(lane), MemSize::B1, sp);
            run_c30_subword_seq(&ld, &mut regs, &mut mem);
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
            run_c30_subword_seq(&st, &mut regs, &mut mem);
            let mut expected = [0x11, 0x22, 0x33, 0x44];
            let idx = usize::from(lane);
            expected[idx..idx + 2].copy_from_slice(&0xcdef_u16.to_le_bytes());
            assert_eq!(&mem[8..12], &expected);

            let mut ld = CodeEmitter::new();
            em.emit_load(&mut ld, 3, 1, i32::from(lane), MemSize::B2, sp);
            run_c30_subword_seq(&ld, &mut regs, &mut mem);
            assert_eq!(regs[3], 0xcdef);
        }
    }

    #[test]
    fn patch_branch_rejects_overflow() {
        let mut em = Tic30Emitter {
            coder: AsmCoder::new(LirTarget::Tic30Elf, None),
        };
        let mut bytes = [0x00, 0x00, 0x00, 0x6a];
        assert!(em.patch_branch(&mut bytes, 0, 4 + 0x2_0000, false).is_err());
    }
}

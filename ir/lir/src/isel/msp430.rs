//! TI MSP430 (`msp430-unknown-elf`) 16-bit little-endian hardware instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_abs_branch_addr;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(
    module: &LirModule,
    func: &LirFunction,
    base_addr: u64,
) -> Result<EmittedFunc> {
    emit_generic_function(module, func, Msp430Emitter { base_addr })
}

struct Msp430Emitter {
    base_addr: u64,
}

const MSP_PC: u8 = 0;
const MSP_SP: u8 = 1;
const MSP_SR: u8 = 2;
const MSP_CG: u8 = 3;
const MSP_FP: u8 = 4;

impl Msp430Emitter {
    fn emit_w(code: &mut CodeEmitter, w: u16, span: Span) -> usize {
        code.push(w.to_le_bytes().to_vec(), span)
    }

    fn emit_w2(code: &mut CodeEmitter, w0: u16, w1: u16, span: Span) -> usize {
        let mut v = Vec::with_capacity(4);
        v.extend_from_slice(&w0.to_le_bytes());
        v.extend_from_slice(&w1.to_le_bytes());
        code.push(v, span)
    }

    fn f1_reg(op: u16, src: u8, dst: u8) -> u16 {
        (op << 12) | (u16::from(src) << 8) | u16::from(dst)
    }

    fn emit_bin_rr(code: &mut CodeEmitter, op: u16, dst: u8, lhs: u8, rhs: u8, span: Span) {
        if dst == lhs {
            Self::emit_w(code, Self::f1_reg(op, rhs, dst), span);
        } else if dst == rhs {
            // push rhs (0x1200 | rhs); mov lhs, dst; op @sp+, dst (as=3, src=sp=1)
            Self::emit_w(code, 0x1200 | u16::from(rhs), span);
            Self::emit_w(code, Self::f1_reg(4, lhs, dst), span);
            Self::emit_w(
                code,
                (op << 12) | (u16::from(MSP_SP) << 8) | 0x0030 | u16::from(dst),
                span,
            );
        } else {
            Self::emit_w(code, Self::f1_reg(4, lhs, dst), span);
            Self::emit_w(code, Self::f1_reg(op, rhs, dst), span);
        }
    }
}

impl TargetEmitter for Msp430Emitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        0
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        4
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        Self::emit_w(code, 0x1200 | u16::from(MSP_FP), span); // push r4
        Self::emit_w(code, Self::f1_reg(4, MSP_SP, MSP_FP), span); // mov sp, r4
        #[expect(clippy::cast_possible_truncation, reason = "16-bit frame size")]
        Self::emit_w2(code, 0x8030 | u16::from(MSP_SP), alloc_size as u16, span); // sub #alloc, sp
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit_w(code, Self::f1_reg(4, MSP_FP, MSP_SP), span); // mov r4, sp
        Self::emit_w(code, 0x4130 | u16::from(MSP_FP), span); // pop r4 (mov @sp+, r4)
        Self::emit_w(code, 0x4130 | u16::from(MSP_PC), span); // ret (mov @sp+, pc)
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0x4303, span); // mov r3, r3 (canonical MSP430 NOP)
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0x3fff, span); // jmp $-2 halt
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "16-bit MSP430 immediate")]
        Self::emit_w2(code, 0x4030 | u16::from(dst), imm as u16, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit_w(code, Self::f1_reg(4, src, dst), span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        let mut bytes = Vec::with_capacity(4);
        bytes.extend_from_slice(&(0x4030 | u16::from(dst)).to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(2), // R_MSP430_16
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
        let bw: u16 = if matches!(size, MemSize::B1) {
            0x0040
        } else {
            0
        };
        let op = 0x4010 | bw | (u16::from(base) << 8) | u16::from(dst);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit indexed offset"
        )]
        Self::emit_w2(code, op, offset as u16, span);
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
        let bw: u16 = if matches!(size, MemSize::B1) {
            0x0040
        } else {
            0
        };
        let op = 0x4080 | bw | (u16::from(src) << 8) | u16::from(base);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit indexed offset"
        )]
        Self::emit_w2(code, op, offset as u16, span);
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
        match op {
            CoreAluOp::Add => Self::emit_bin_rr(code, 5, dst, lhs, rhs, span),
            CoreAluOp::Sub => Self::emit_bin_rr(code, 8, dst, lhs, rhs, span),
            CoreAluOp::And => Self::emit_bin_rr(code, 15, dst, lhs, rhs, span),
            CoreAluOp::Or => Self::emit_bin_rr(code, 13, dst, lhs, rhs, span),
            CoreAluOp::Xor => Self::emit_bin_rr(code, 14, dst, lhs, rhs, span),
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                // Counted 1-bit shift loop using pushed counter at 0(sp):
                //   push rhs; mov lhs, dst; and #15, 0(sp)
                // loop: cmp #0, 0(sp); jz done; <shift 1>; sub #1, 0(sp); jmp loop
                // done: add #2, sp
                Self::emit_w(code, 0x1200 | u16::from(rhs), span); // push rhs
                if dst != lhs {
                    Self::emit_w(code, Self::f1_reg(4, lhs, dst), span);
                }
                // and #15, 0(sp): op=15, src=0 as=3 (#imm), ad=1, dst=1(sp)
                let mut and_bytes = Vec::with_capacity(6);
                and_bytes.extend_from_slice(&(0xf0b0 | u16::from(MSP_SP)).to_le_bytes());
                and_bytes.extend_from_slice(&15_u16.to_le_bytes());
                and_bytes.extend_from_slice(&0_u16.to_le_bytes());
                code.push(and_bytes, span);

                // cmp r3(0), 0(sp) (ad=1, dst=sp, src=r3 as=0): 0x9381, 0x0000
                let loop_off = code.byte_offset;
                Self::emit_w2(code, 0x9380 | u16::from(MSP_SP), 0, span);
                let jz_idx = Self::emit_w(code, 0x2400, span); // jz done (patched below)
                let jz_after = code.byte_offset;

                match op {
                    CoreAluOp::Shl => {
                        Self::emit_w(code, Self::f1_reg(5, dst, dst), span); // add dst, dst
                    }
                    CoreAluOp::LShr => {
                        Self::emit_w(code, 0xc310 | u16::from(MSP_SR), span); // clrc (bic #1, sr)
                        Self::emit_w(code, 0x1000 | u16::from(dst), span); // rrc dst
                    }
                    _ => {
                        Self::emit_w(code, 0x1100 | u16::from(dst), span); // rra dst
                    }
                }
                // sub #1, 0(sp) using CG r3 as=1 (#1): 0x8391, 0x0000
                Self::emit_w2(code, 0x8390 | u16::from(MSP_SP), 0, span);
                // jmp loop_off
                let back_after = code.byte_offset + 2;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short backward loop"
                )]
                let back_words = ((loop_off as i64 - back_after as i64) >> 1) as i16;
                #[expect(clippy::cast_sign_loss, reason = "10-bit MSP430 word offset")]
                Self::emit_w(code, 0x3c00 | ((back_words as u16) & 0x03ff), span);

                let done_off = code.byte_offset;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short forward skip"
                )]
                let fwd_words = ((done_off as i64 - jz_after as i64) >> 1) as i16;
                #[expect(
                    clippy::cast_sign_loss,
                    clippy::indexing_slicing,
                    reason = "patch 2-byte jz"
                )]
                code.insts[jz_idx]
                    .bytes
                    .copy_from_slice(&(0x2400 | ((fwd_words as u16) & 0x03ff)).to_le_bytes());

                // add #2, sp (CG r3 as=2 = #2): 0x5321
                Self::emit_w(code, 0x5320 | u16::from(MSP_SP), span);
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
        let jcc: u16 = match pred {
            CmpKind::Eq => 0x2401,  // jz +1 word
            CmpKind::Slt => 0x3801, // jl +1 word
            CmpKind::Ult => 0x2801, // jnc +1 word (borrow on lhs - rhs)
        };
        Self::emit_w(code, Self::f1_reg(9, rhs, lhs), span); // cmp rhs, lhs (lhs - rhs)
        Self::emit_w(code, 0x4310 | u16::from(dst), span); // mov #1, dst (preserves SR)
        Self::emit_w(code, jcc, span); // skip `mov #0, dst` if true
        Self::emit_w(code, 0x4300 | u16::from(dst), span); // mov #0, dst
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit_w2(code, 0x4030 | u16::from(MSP_PC), 0, span); // br #addr16
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::emit_w(code, Self::f1_reg(9, MSP_CG, cond), span); // cmp #0, cond
        Self::emit_w(code, 0x2402, span); // jz +2 words (skip 4-byte br #addr16)
        self.emit_jump(code, span)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "MSP430 br #addr16 is always 4 bytes"
    )]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let word = checked_abs_branch_addr(
            "MSP430",
            self.base_addr.saturating_add(target_offset),
            1,
            15,
        )?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit 2-byte-aligned MSP430 address"
        )]
        let addr = (word << 1) as u16;
        bytes[2..4].copy_from_slice(&addr.to_le_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((2, 2, RelocKind::Other(2))) // R_MSP430_16
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        let mut bytes = Vec::with_capacity(4);
        bytes.extend_from_slice(&0x12b0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 2,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(2), // R_MSP430_16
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
        Self::emit_w(code, 0x1280 | u16::from(target_reg), span); // call reg
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_overflow_and_odd_target() {
        let mut em = Msp430Emitter { base_addr: 0 };
        let mut buf = [0x30, 0x40, 0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0xfffe, false).is_ok());
        assert_eq!(buf, [0x30, 0x40, 0xfe, 0xff]);
        assert!(em.patch_branch(&mut buf, 0, 0x1_0000, false).is_err());
        assert!(em.patch_branch(&mut buf, 0, 0x101, false).is_err());
    }
}

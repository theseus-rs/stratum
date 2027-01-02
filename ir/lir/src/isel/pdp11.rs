//! DEC PDP-11 (`pdp11-unknown-elf`) 16-bit little-endian hardware instruction emitter.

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
    emit_generic_function(module, func, Pdp11Emitter { base_addr })
}

struct Pdp11Emitter {
    base_addr: u64,
}

const PDP_FP: u8 = 5;
const PDP_SP: u8 = 6;

impl Pdp11Emitter {
    fn emit_w(code: &mut CodeEmitter, w: u16, span: Span) -> usize {
        code.push(w.to_le_bytes().to_vec(), span)
    }

    fn emit_w2(code: &mut CodeEmitter, w0: u16, w1: u16, span: Span) -> usize {
        let mut v = Vec::with_capacity(4);
        v.extend_from_slice(&w0.to_le_bytes());
        v.extend_from_slice(&w1.to_le_bytes());
        code.push(v, span)
    }

    fn push_r(code: &mut CodeEmitter, r: u8, span: Span) {
        // mov r, -(sp) -> mode 4 r6 = 0x26
        Self::emit_w(code, 0x1000 | (u16::from(r) << 6) | 0x0026, span);
    }

    fn pop_r(code: &mut CodeEmitter, r: u8, span: Span) {
        // mov (sp)+, r -> mode 2 r6 = 0x16
        Self::emit_w(code, 0x1000 | (0x0016 << 6) | u16::from(r), span);
    }

    fn emit_two_op(code: &mut CodeEmitter, op_hi: u16, dst: u8, lhs: u8, rhs: u8, span: Span) {
        if dst == lhs {
            Self::emit_w(code, op_hi | (u16::from(rhs) << 6) | u16::from(dst), span);
        } else if dst == rhs {
            Self::push_r(code, rhs, span);
            Self::emit_w(code, 0x1000 | (u16::from(lhs) << 6) | u16::from(dst), span);
            Self::emit_w(code, op_hi | (0x0016 << 6) | u16::from(dst), span); // op (sp)+, dst
        } else {
            Self::emit_w(code, 0x1000 | (u16::from(lhs) << 6) | u16::from(dst), span);
            Self::emit_w(code, op_hi | (u16::from(rhs) << 6) | u16::from(dst), span);
        }
    }
}

impl TargetEmitter for Pdp11Emitter {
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
        Self::push_r(code, PDP_FP, span);
        Self::emit_w(
            code,
            0x1000 | (u16::from(PDP_SP) << 6) | u16::from(PDP_FP),
            span,
        ); // mov sp, r5
        #[expect(clippy::cast_possible_truncation, reason = "16-bit frame size")]
        Self::emit_w2(code, 0xe5c0 | u16::from(PDP_SP), alloc_size as u16, span); // sub #alloc, sp
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit_w(
            code,
            0x1000 | (u16::from(PDP_FP) << 6) | u16::from(PDP_SP),
            span,
        ); // mov r5, sp
        Self::pop_r(code, PDP_FP, span);
        Self::emit_w(code, 0x0087, span); // rts pc
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0x00a0, span); // nop
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0x0000, span); // halt
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "16-bit PDP-11 immediate")]
        Self::emit_w2(code, 0x15c0 | u16::from(dst), imm as u16, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit_w(code, 0x1000 | (u16::from(src) << 6) | u16::from(dst), span);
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
        bytes.extend_from_slice(&(0x15c0 | u16::from(dst)).to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(1),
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
        let op = if matches!(size, MemSize::B1) {
            0x9000
        } else {
            0x1000
        };
        let src6 = 0x0030 | u16::from(base); // mode 6: off(base)
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit offset"
        )]
        Self::emit_w2(code, op | (src6 << 6) | u16::from(dst), offset as u16, span);
        if matches!(size, MemSize::B1) {
            // movb sign-extends into register; mask to unsigned byte via bic #0xff00, dst.
            Self::emit_w2(code, 0x45c0 | u16::from(dst), 0xff00, span);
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
        let op = if matches!(size, MemSize::B1) {
            0x9000
        } else {
            0x1000
        };
        let dst6 = 0x0030 | u16::from(base);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit offset"
        )]
        Self::emit_w2(code, op | (u16::from(src) << 6) | dst6, offset as u16, span);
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
            CoreAluOp::Add => Self::emit_two_op(code, 0x6000, dst, lhs, rhs, span),
            CoreAluOp::Sub => Self::emit_two_op(code, 0xe000, dst, lhs, rhs, span),
            CoreAluOp::Or => Self::emit_two_op(code, 0x5000, dst, lhs, rhs, span),
            CoreAluOp::And => {
                // `a & b == a & !(!b)` using `com` + `bic` + `com` entirely in registers
                // (never touching `SP`, which may be odd during `DynAlloca` alignment).
                // `generic.rs` always supplies `lhs != rhs` (`s0` vs `s1`, or `sp` vs `s1`),
                // so commuting `(lhs, rhs)` when `dst == rhs` guarantees `dst != other`.
                let (src, other) = if dst == rhs { (rhs, lhs) } else { (lhs, rhs) };
                if dst != src {
                    Self::emit_w(code, 0x1000 | (u16::from(src) << 6) | u16::from(dst), span);
                }
                Self::emit_w(code, 0x0a40 | u16::from(other), span); // com other
                Self::emit_w(
                    code,
                    0x4000 | (u16::from(other) << 6) | u16::from(dst),
                    span,
                ); // bic other, dst
                Self::emit_w(code, 0x0a40 | u16::from(other), span); // com other
            }
            CoreAluOp::Xor => {
                // PDP-11 EIS `xor reg, dst` (`0x7800 | (reg<<6) | dst`).
                if dst != lhs {
                    Self::emit_w(code, 0x1000 | (u16::from(lhs) << 6) | u16::from(dst), span);
                }
                Self::emit_w(code, 0x7800 | (u16::from(rhs) << 6) | u16::from(dst), span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                // Push count = rhs & 15 onto stack; loop shifting dst 1 bit at a time.
                Self::push_r(code, rhs, span);
                if dst != lhs {
                    Self::emit_w(code, 0x1000 | (u16::from(lhs) << 6) | u16::from(dst), span);
                }
                Self::emit_w2(code, 0x45c0 | 0x000e, 0xfff0, span); // bic #0xfff0, (sp)
                let loop_off = code.byte_offset;
                Self::emit_w(code, 0x0bc0 | 0x000e, span); // tst (sp)
                let beq_idx = Self::emit_w(code, 0x0300, span); // beq done
                let beq_after = code.byte_offset;
                match op {
                    CoreAluOp::Shl => {
                        Self::emit_w(code, 0x0cc0 | u16::from(dst), span); // asl dst
                    }
                    CoreAluOp::LShr => {
                        Self::emit_w(code, 0x00a1, span); // clc
                        Self::emit_w(code, 0x0c00 | u16::from(dst), span); // ror dst
                    }
                    _ => {
                        Self::emit_w(code, 0x0c80 | u16::from(dst), span); // asr dst
                    }
                }
                Self::emit_w(code, 0x0ac0 | 0x000e, span); // dec (sp)
                let br_after = code.byte_offset + 2;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short backward branch"
                )]
                let back = ((loop_off as i64 - br_after as i64) >> 1) as i8;
                Self::emit_w(code, 0x0100 | u16::from(back.cast_unsigned()), span); // br loop
                let done_off = code.byte_offset;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short forward branch"
                )]
                let fwd = ((done_off as i64 - beq_after as i64) >> 1) as i8;
                #[expect(clippy::indexing_slicing, reason = "patch 2-byte beq")]
                code.insts[beq_idx]
                    .bytes
                    .copy_from_slice(&(0x0300 | u16::from(fwd.cast_unsigned())).to_le_bytes());
                Self::emit_w2(code, 0x65c0 | u16::from(PDP_SP), 2, span); // add #2, sp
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
        let br_hi: u16 = match pred {
            CmpKind::Eq => 0x0302,  // beq +2 words (over clr + br)
            CmpKind::Slt => 0x0502, // blt +2 words
            CmpKind::Ult => 0x8702, // bcs/blo +2 words
        };
        Self::emit_w(code, 0x2000 | (u16::from(lhs) << 6) | u16::from(rhs), span); // cmp lhs, rhs
        Self::emit_w(code, br_hi, span);
        Self::emit_w(code, 0x0a00 | u16::from(dst), span); // clr dst
        Self::emit_w(code, 0x0102, span); // br +2 words (over 4-byte mov #1, dst)
        Self::emit_w2(code, 0x15c0 | u16::from(dst), 1, span); // mov #1, dst
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit_w2(code, 0x005f, 0, span); // jmp @#addr16
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::emit_w(code, 0x0bc0 | u16::from(cond), span); // tst cond
        Self::emit_w(code, 0x0302, span); // beq +2 words (skip 4-byte jmp @#addr16)
        self.emit_jump(code, span)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "PDP-11 jmp @#addr16 is always 4 bytes"
    )]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let word = checked_abs_branch_addr(
            "PDP-11",
            self.base_addr.saturating_add(target_offset),
            1,
            15,
        )?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit 2-byte-aligned PDP-11 address"
        )]
        let addr = (word << 1) as u16;
        bytes[2..4].copy_from_slice(&addr.to_le_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((2, 2, RelocKind::Other(1)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        let mut bytes = Vec::with_capacity(4);
        bytes.extend_from_slice(&0x09df_u16.to_le_bytes()); // jsr pc, @#addr16
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 2,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(1),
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
        Self::emit_w(code, 0x09c8 | u16::from(target_reg), span); // jsr pc, (reg)
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_overflow_and_odd_target() {
        let mut em = Pdp11Emitter { base_addr: 0 };
        let mut buf = [0x5f, 0x00, 0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0xfffe, false).is_ok());
        assert_eq!(buf, [0x5f, 0x00, 0xfe, 0xff]);
        assert!(em.patch_branch(&mut buf, 0, 0x1_0000, false).is_err());
        assert!(em.patch_branch(&mut buf, 0, 0x101, false).is_err());
    }
}

//! Renesas `SuperH` SH-4 (`sh4`) hardware instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(module, func, SuperHEmitter)
}

struct SuperHEmitter;

const SH_TMP: u8 = 3;
const SH_FP: u8 = 14;
const SH_SP: u8 = 15;

impl SuperHEmitter {
    fn emit_w(code: &mut CodeEmitter, w: u16, span: Span) -> usize {
        code.push(w.to_le_bytes().to_vec(), span)
    }

    fn r2(op_hi: u16, rn: u8, rm: u8, op_lo: u16) -> u16 {
        (op_hi << 12) | (u16::from(rn & 15) << 8) | (u16::from(rm & 15) << 4) | op_lo
    }

    fn emit_imm32(code: &mut CodeEmitter, dst: u8, imm: u32, span: Span) {
        let s = imm.cast_signed();
        if (-128..=127).contains(&s) {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "SH-4 8-bit sign-extended mov immediate"
            )]
            let b = s as u8;
            Self::emit_w(
                code,
                0xe000 | (u16::from(dst & 15) << 8) | u16::from(b),
                span,
            );
            return;
        }
        // Decompose any 32-bit value into four sign-extended 8-bit chunks:
        // ((((b3 << 8) + b2) << 8) + b1) << 8 + b0 == imm (mod 2^32).
        let b0 = (imm & 0xff) as i8;
        let u1 = imm.wrapping_sub(i32::from(b0).cast_unsigned()) >> 8;
        let b1 = (u1 & 0xff) as i8;
        let u2 = u1.wrapping_sub(i32::from(b1).cast_unsigned()) >> 8;
        let b2 = (u2 & 0xff) as i8;
        let u3 = u2.wrapping_sub(i32::from(b2).cast_unsigned()) >> 8;
        let b3 = (u3 & 0xff) as i8;

        let rd = u16::from(dst & 15) << 8;
        Self::emit_w(code, 0xe000 | rd | u16::from(b3.cast_unsigned()), span); // mov #b3, dst
        Self::emit_w(code, 0x4018 | rd, span); // shll8 dst
        Self::emit_w(code, 0x7000 | rd | u16::from(b2.cast_unsigned()), span); // add #b2, dst
        Self::emit_w(code, 0x4018 | rd, span); // shll8 dst
        Self::emit_w(code, 0x7000 | rd | u16::from(b1.cast_unsigned()), span); // add #b1, dst
        Self::emit_w(code, 0x4018 | rd, span); // shll8 dst
        Self::emit_w(code, 0x7000 | rd | u16::from(b0.cast_unsigned()), span); // add #b0, dst
    }

    fn emit_ea(code: &mut CodeEmitter, base: u8, offset: i32, span: Span) -> u8 {
        if offset == 0 {
            return base;
        }
        Self::emit_imm32(code, SH_TMP, offset.cast_unsigned(), span);
        Self::emit_w(code, Self::r2(3, SH_TMP, base, 0xc), span); // add base, r3
        SH_TMP
    }

    /// Always stages `base + offset` in `SH_TMP` so 8-byte `F64` pair loads/stores that
    /// post-increment or add `+4` to the address register never mutate `base`.
    fn emit_ea_tmp(code: &mut CodeEmitter, base: u8, offset: i32, span: Span) -> u8 {
        Self::emit_imm32(code, SH_TMP, offset.cast_unsigned(), span);
        Self::emit_w(code, Self::r2(3, SH_TMP, base, 0xc), span); // add base, r3
        SH_TMP
    }
}

impl TargetEmitter for SuperHEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        0
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        8 // [FP+0] = saved r14, [FP+4] = saved pr, [FP+8] = caller stack args
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        Self::emit_w(code, 0x4f22, span); // sts.l pr, @-r15
        Self::emit_w(code, Self::r2(2, SH_SP, SH_FP, 6), span); // mov.l r14, @-r15
        Self::emit_w(code, Self::r2(6, SH_FP, SH_SP, 3), span); // mov r15, r14
        if alloc_size <= 128 {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_possible_wrap,
                clippy::cast_sign_loss,
                reason = "SH-4 add #imm8"
            )]
            let neg = (-(alloc_size as i32)) as u8;
            Self::emit_w(code, 0x7f00 | u16::from(neg), span); // add #-alloc, r15
        } else {
            Self::emit_imm32(code, SH_TMP, alloc_size.wrapping_neg(), span);
            Self::emit_w(code, Self::r2(3, SH_SP, SH_TMP, 0xc), span); // add r3, r15
        }
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit_w(code, Self::r2(6, SH_SP, SH_FP, 3), span); // mov r14, r15
        Self::emit_w(code, Self::r2(6, SH_FP, SH_SP, 6), span); // mov.l @r15+, r14
        Self::emit_w(code, 0x4f26, span); // lds.l @r15+, pr
        Self::emit_w(code, 0x000b, span); // rts
        Self::emit_w(code, 0x0009, span); // delay-slot nop
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0x0009, span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0xc300, span); // trapa #0
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit SH-4 immediate")]
        Self::emit_imm32(code, dst, imm as u32, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit_w(code, Self::r2(6, dst, src, 3), span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Real SH-4 PC-relative literal pool:
        //   4-byte aligned PC (4k+0): mov.l @(1,pc), dst ; bra +3 ; nop ; nop ; .long sym
        //   2-byte aligned PC (4k+2): mov.l @(1,pc), dst ; bra +2 ; nop ; .long sym
        // In both cases (PC & ~3) + 4 + 1*4 == 4k + 8 (the 4-byte aligned `.long` entry).
        let aligned4 = code.byte_offset.trailing_zeros() >= 2;
        Self::emit_w(code, 0xd001 | (u16::from(dst & 15) << 8), span); // mov.l @(4,pc), dst
        if aligned4 {
            Self::emit_w(code, 0xa003, span); // bra +6 (skip nop + pad + .long)
            Self::emit_w(code, 0x0009, span); // delay-slot nop
        } else {
            Self::emit_w(code, 0xa002, span); // bra +4 (skip nop + .long)
        }
        Self::emit_w(code, 0x0009, span); // delay-slot / alignment nop
        code.push_data_with_fixup(
            vec![0, 0, 0, 0],
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Absolute32, // R_SH_DIR32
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
        let addr_reg = Self::emit_ea(code, base, offset, span);
        let op_lo = match size {
            MemSize::B1 => 0,               // mov.b @rm, rn
            MemSize::B2 => 1,               // mov.w @rm, rn
            MemSize::B4 | MemSize::B8 => 2, // mov.l @rm, rn
        };
        Self::emit_w(code, Self::r2(6, dst, addr_reg, op_lo), span);
        if size == MemSize::B1 {
            Self::emit_w(code, Self::r2(6, dst, dst, 0xc), span); // extu.b dst, dst
        } else if size == MemSize::B2 {
            Self::emit_w(code, Self::r2(6, dst, dst, 0xd), span); // extu.w dst, dst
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
        let addr_reg = Self::emit_ea(code, base, offset, span);
        let op_lo = match size {
            MemSize::B1 => 0,               // mov.b rm, @rn
            MemSize::B2 => 1,               // mov.w rm, @rn
            MemSize::B4 | MemSize::B8 => 2, // mov.l rm, @rn
        };
        Self::emit_w(code, Self::r2(2, addr_reg, src, op_lo), span);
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
        // Preserve `rhs` in `SH_TMP` if copying `lhs -> dst` would overwrite `rhs`.
        let rhs_reg = if dst == rhs {
            Self::emit_w(code, Self::r2(6, SH_TMP, rhs, 3), span);
            SH_TMP
        } else {
            rhs
        };
        if dst != lhs {
            Self::emit_w(code, Self::r2(6, dst, lhs, 3), span);
        }
        match op {
            CoreAluOp::Add => Self::emit_w(code, Self::r2(3, dst, rhs_reg, 0xc), span),
            CoreAluOp::Sub => Self::emit_w(code, Self::r2(3, dst, rhs_reg, 0x8), span),
            CoreAluOp::And => Self::emit_w(code, Self::r2(2, dst, rhs_reg, 0x9), span),
            CoreAluOp::Or => Self::emit_w(code, Self::r2(2, dst, rhs_reg, 0xb), span),
            CoreAluOp::Xor => Self::emit_w(code, Self::r2(2, dst, rhs_reg, 0xa), span),
            CoreAluOp::Shl => Self::emit_w(code, Self::r2(4, dst, rhs_reg, 0xd), span), // shld
            CoreAluOp::LShr => {
                // SH-4 `shld` shifts right logically when the count register is negative.
                Self::emit_w(code, Self::r2(6, SH_TMP, rhs_reg, 0xb), span); // neg rhs, r3
                Self::emit_w(code, Self::r2(4, dst, SH_TMP, 0xd), span) // shld r3, dst
            }
            CoreAluOp::AShr => {
                // SH-4 `shad` shifts right arithmetically when the count register is negative.
                Self::emit_w(code, Self::r2(6, SH_TMP, rhs_reg, 0xb), span); // neg rhs, r3
                Self::emit_w(code, Self::r2(4, dst, SH_TMP, 0xc), span) // shad r3, dst
            }
        };
    }

    fn emit_mul_div(
        &mut self,
        code: &mut CodeEmitter,
        op: MulDivOp,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) -> bool {
        if op == MulDivOp::Mul {
            Self::emit_w(code, Self::r2(0, lhs, rhs, 7), span); // mul.l
            Self::emit_w(code, 0x001a | (u16::from(dst & 15) << 8), span); // sts macl, dst
            true
        } else {
            false
        }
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
        let w = match pred {
            CmpKind::Eq => Self::r2(3, lhs, rhs, 0),  // cmp/eq
            CmpKind::Slt => Self::r2(3, rhs, lhs, 7), // cmp/gt lhs, rhs (rhs >s lhs)
            CmpKind::Ult => Self::r2(3, rhs, lhs, 6), // cmp/hi lhs, rhs (rhs >u lhs)
        };
        Self::emit_w(code, w, span);
        Self::emit_w(code, 0x0029 | (u16::from(dst & 15) << 8), span); // movt dst
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // Full 32-bit PC-relative jump (`braf r3` with inline 4-byte-aligned literal pool):
        //   4k+0: mov.l @(1,pc), r3 ; braf r3 ; nop ; nop ; .long (target - (braf_off + 4))
        //   4k+2: mov.l @(1,pc), r3 ; braf r3 ; nop ;       .long (target - (braf_off + 4))
        let aligned4 = code.byte_offset.trailing_zeros() >= 2;
        Self::emit_w(code, 0xd001 | (u16::from(SH_TMP) << 8), span); // mov.l @(1,pc), r3
        let braf_off = code.byte_offset;
        Self::emit_w(code, 0x0023 | (u16::from(SH_TMP) << 8), span); // braf r3
        Self::emit_w(code, 0x0009, span); // delay-slot nop
        if aligned4 {
            Self::emit_w(code, 0x0009, span); // alignment pad (skipped by braf)
        }
        let lit_idx = code.push_data(vec![0, 0, 0, 0], span);
        (lit_idx, braf_off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::emit_w(code, Self::r2(2, cond, cond, 8), span); // tst cond, cond (T=1 iff cond==0)
        // Skip the 12-byte (if 4B-aligned) or 10-byte (if 2 mod 4) `emit_jump` sequence when T==1.
        let jump_aligned4 = (code.byte_offset + 2).trailing_zeros() >= 2;
        let skip_disp: u16 = if jump_aligned4 { 5 } else { 4 };
        Self::emit_w(code, 0x8900 | skip_disp, span); // bt skip_disp
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let disp = checked_branch_disp("SuperH", inst_offset, target_offset, 4, 0, 32)?;
        bytes.copy_from_slice(&disp.to_le_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.emit_sym_addr(code, SH_TMP, LirSymbolRef::Func(fid), 0, span);
        Self::emit_w(code, 0x400b | (u16::from(SH_TMP) << 8), span); // jsr @r3
        Self::emit_w(code, 0x0009, span); // delay-slot nop
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        Self::emit_w(code, 0x400b | (u16::from(target_reg & 15) << 8), span); // jsr @rn
        Self::emit_w(code, 0x0009, span);
        Ok(())
    }

    fn emit_load_hw_fpr(
        &mut self,
        code: &mut CodeEmitter,
        fpr: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) -> bool {
        // Note: 32-bit `GenericIsel::emit_all` rejects `F64` via `validate_native_widths`, so live
        // SH-4 functions only pass `MemSize::B4`; `B8` pair transfer is retained and unit-tested.
        if size == MemSize::B8 {
            let addr_reg = Self::emit_ea_tmp(code, base, offset, span);
            // SH-4 little-endian double register pair: lo word -> fr(n+1), hi word -> fr(n).
            let even = fpr & 0x0e;
            Self::emit_w(code, Self::r2(0xf, even + 1, addr_reg, 9), span); // fmov.s @r3+, fr(n+1)
            Self::emit_w(code, Self::r2(0xf, even, addr_reg, 8), span); // fmov.s @r3, fr(n)
        } else {
            let addr_reg = Self::emit_ea(code, base, offset, span);
            Self::emit_w(code, Self::r2(0xf, fpr, addr_reg, 8), span); // fmov.s @rm, fn
        }
        true
    }

    fn emit_store_hw_fpr(
        &mut self,
        code: &mut CodeEmitter,
        fpr: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) -> bool {
        // Note: 32-bit `GenericIsel::emit_all` rejects `F64` via `validate_native_widths`, so live
        // SH-4 functions only pass `MemSize::B4`; `B8` pair transfer is retained and unit-tested.
        if size == MemSize::B8 {
            let addr_reg = Self::emit_ea_tmp(code, base, offset, span);
            let even = fpr & 0x0e;
            Self::emit_w(code, Self::r2(0xf, addr_reg, even + 1, 0xa), span); // fmov.s fr(n+1), @r3
            Self::emit_w(code, 0x7004 | (u16::from(addr_reg & 15) << 8), span); // add #4, r3
            Self::emit_w(code, Self::r2(0xf, addr_reg, even, 0xa), span); // fmov.s fr(n), @r3
        } else {
            let addr_reg = Self::emit_ea(code, base, offset, span);
            Self::emit_w(code, Self::r2(0xf, addr_reg, fpr, 0xa), span); // fmov.s fm, @rn
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_diagnostics::FileId;

    #[test]
    #[expect(
        clippy::indexing_slicing,
        reason = "every SH-4 instruction emitted by emit_load_hw_fpr/emit_store_hw_fpr is 2 bytes"
    )]
    fn hw_fpr_b8_offset_zero_stages_via_sh_tmp_without_mutating_base() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = SuperHEmitter;

        let mut ld_code = CodeEmitter::new();
        assert!(em.emit_load_hw_fpr(&mut ld_code, 2, 4, 0, MemSize::B8, sp));
        let ld_words: Vec<u16> = ld_code
            .insts
            .iter()
            .map(|i| u16::from_le_bytes([i.bytes[0], i.bytes[1]]))
            .collect();
        // `fmov.s @rm+, fn` is `0xfn_m9`: `rm` must be `SH_TMP` (3), never `base` (4).
        assert!(ld_words.contains(&SuperHEmitter::r2(0xf, 3, SH_TMP, 9)));
        assert!(!ld_words.contains(&SuperHEmitter::r2(0xf, 3, 4, 9)));

        let mut st_code = CodeEmitter::new();
        assert!(em.emit_store_hw_fpr(&mut st_code, 2, 4, 0, MemSize::B8, sp));
        let st_words: Vec<u16> = st_code
            .insts
            .iter()
            .map(|i| u16::from_le_bytes([i.bytes[0], i.bytes[1]]))
            .collect();
        // `add #4, rn` is `0x7n04`: must increment `SH_TMP` (3), never `base` (4).
        assert!(st_words.contains(&(0x7004 | (u16::from(SH_TMP) << 8))));
        assert!(!st_words.contains(&(0x7004 | (4_u16 << 8))));

        let mut bytes = [0; 4];
        assert!(
            em.patch_branch(&mut bytes, 0, 4 + 0x8000_0000, false)
                .is_err()
        );
    }
}

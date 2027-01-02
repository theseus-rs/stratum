//! Motorola 68000 (`m68k`) hardware instruction emitter.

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
    emit_generic_function(module, func, M68kEmitter)
}

struct M68kEmitter;

const M68K_TMP_D: u8 = 5; // d5: internal data temp (never allocatable or scratch)
const M68K_TMP_A: u8 = 8; // a0: internal address temp (never allocatable or scratch)

impl M68kEmitter {
    fn emit_w(code: &mut CodeEmitter, w: u16, span: Span) -> usize {
        code.push(w.to_be_bytes().to_vec(), span)
    }

    fn emit_w_i16(code: &mut CodeEmitter, w: u16, imm: i16, span: Span) -> usize {
        let mut v = Vec::with_capacity(4);
        v.extend_from_slice(&w.to_be_bytes());
        v.extend_from_slice(&imm.to_be_bytes());
        code.push(v, span)
    }

    fn emit_w_u32(code: &mut CodeEmitter, w: u16, imm: u32, span: Span) -> usize {
        let mut v = Vec::with_capacity(6);
        v.extend_from_slice(&w.to_be_bytes());
        v.extend_from_slice(&imm.to_be_bytes());
        code.push(v, span)
    }

    fn ea_reg(r: u8) -> u16 {
        if r < 8 {
            u16::from(r)
        } else {
            0x08 | u16::from(r - 8)
        }
    }

    fn move_l(dst: u8, src_ea: u16) -> u16 {
        let d_mode = u16::from(dst >= 8);
        let d_reg = u16::from(dst & 7);
        0x2000 | (d_reg << 9) | (d_mode << 6) | (src_ea & 0x3f)
    }

    fn prepare_base_disp(code: &mut CodeEmitter, base: u8, offset: i32, span: Span) -> (u8, i16) {
        if let Ok(d16) = i16::try_from(offset) {
            let an = if base >= 8 {
                base - 8
            } else {
                Self::emit_w(code, Self::move_l(M68K_TMP_A, Self::ea_reg(base)), span);
                0
            };
            (an, d16)
        } else {
            Self::emit_w(code, Self::move_l(M68K_TMP_A, Self::ea_reg(base)), span);
            Self::emit_w_u32(code, 0xd1fc, offset.cast_unsigned(), span); // adda.l #offset, a0
            (0, 0)
        }
    }

    fn emit_dn_alu(code: &mut CodeEmitter, op: CoreAluOp, dst_dn: u8, rhs_dn: u8, span: Span) {
        let d = u16::from(dst_dn & 7);
        let r = u16::from(rhs_dn & 7);
        let w = match op {
            CoreAluOp::Add => 0xd080 | (d << 9) | r,
            CoreAluOp::Sub => 0x9080 | (d << 9) | r,
            CoreAluOp::And => 0xc080 | (d << 9) | r,
            CoreAluOp::Or => 0x8080 | (d << 9) | r,
            CoreAluOp::Xor => 0xb180 | (r << 9) | d, // eor.l rhs_dn, dst_dn
            CoreAluOp::Shl => 0xe1a8 | (r << 9) | d, // lsl.l rhs_dn, dst_dn
            CoreAluOp::LShr => 0xe0a8 | (r << 9) | d, // lsr.l rhs_dn, dst_dn
            CoreAluOp::AShr => 0xe0a0 | (r << 9) | d, // asr.l rhs_dn, dst_dn
        };
        Self::emit_w(code, w, span);
    }
}

impl TargetEmitter for M68kEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        0
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        if let Ok(neg) = i16::try_from(-i32::try_from(alloc_size).unwrap_or(0)) {
            Self::emit_w_i16(code, 0x4e56, neg, span); // link a6, #-alloc
        } else {
            Self::emit_w_i16(code, 0x4e56, 0, span); // link a6, #0
            Self::emit_w_u32(code, 0x9ffc, alloc_size, span); // suba.l #alloc, a7
        }
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit_w(code, 0x4e5e, span); // unlk a6
        Self::emit_w(code, 0x4e75, span); // rts
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0x4e71, span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_w(code, 0x4afc, span); // illegal
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit m68k immediate")]
        Self::emit_w_u32(code, Self::move_l(dst, 0x3c), imm as u32, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit_w(code, Self::move_l(dst, Self::ea_reg(src)), span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        let mut bytes = Vec::with_capacity(6);
        bytes.extend_from_slice(&Self::move_l(dst, 0x3c).to_be_bytes());
        bytes.extend_from_slice(&0_u32.to_be_bytes());
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 2,
                width: 4,
                target,
                kind: RelocKind::Absolute32,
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
        let (an, disp) = Self::prepare_base_disp(code, base, offset, span);
        let sz_bits: u16 = match size {
            MemSize::B1 => 0x1000,
            MemSize::B2 => 0x3000,
            MemSize::B4 | MemSize::B8 => 0x2000,
        };
        let d_mode = u16::from(dst >= 8);
        let w = sz_bits | (u16::from(dst & 7) << 9) | (d_mode << 6) | 0x28 | u16::from(an);
        Self::emit_w_i16(code, w, disp, span);
        if size == MemSize::B1 {
            Self::emit_w_u32(code, 0x0280 | u16::from(dst), 0xff, span); // andi.l #0xff, dn
        } else if size == MemSize::B2 {
            Self::emit_w_u32(code, 0x0280 | u16::from(dst), 0xffff, span); // andi.l #0xffff, dn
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
        let (an, disp) = Self::prepare_base_disp(code, base, offset, span);
        let sz_bits: u16 = match size {
            MemSize::B1 => 0x1000,
            MemSize::B2 => 0x3000,
            MemSize::B4 | MemSize::B8 => 0x2000,
        };
        let w = sz_bits | (u16::from(an) << 9) | (5 << 6) | Self::ea_reg(src);
        Self::emit_w_i16(code, w, disp, span);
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
        // Address-register destination (e.g. `a7` SP in DynAlloca): route through `d5`
        // so all ALU/bitwise/shift operations execute strictly on data registers `Dn`.
        if dst >= 8 {
            Self::emit_w(code, Self::move_l(M68K_TMP_D, Self::ea_reg(lhs)), span);
            Self::emit_dn_alu(code, op, M68K_TMP_D, rhs, span);
            Self::emit_w(code, Self::move_l(dst, Self::ea_reg(M68K_TMP_D)), span);
            return;
        }
        // Data-register destination: stage `rhs` into `d5` if `rhs` aliases `dst`.
        let rhs_dn = if dst == rhs {
            Self::emit_w(code, Self::move_l(M68K_TMP_D, Self::ea_reg(rhs)), span);
            M68K_TMP_D
        } else {
            rhs
        };
        if dst != lhs {
            Self::emit_w(code, Self::move_l(dst, Self::ea_reg(lhs)), span);
        }
        Self::emit_dn_alu(code, op, dst, rhs_dn, span);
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
        // Base 68000 `muls.w`/`divs.w`/`divu.w` are 16-bit; use generic 32-bit routines.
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
        let d = u16::from(dst & 7);
        Self::emit_w(
            code,
            0xb080 | (u16::from(lhs) << 9) | Self::ea_reg(rhs),
            span,
        ); // cmp.l rhs, lhs
        let scc: u16 = match pred {
            CmpKind::Eq => 0x57c0 | d,  // seq
            CmpKind::Slt => 0x5dc0 | d, // slt
            CmpKind::Ult => 0x55c0 | d, // scs
        };
        Self::emit_w(code, scc, span);
        Self::emit_w_u32(code, 0x0280 | d, 1, span); // andi.l #1, dn
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit_w_i16(code, 0x6000, 0, span); // bra.w
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::emit_w(code, 0x4a80 | Self::ea_reg(cond), span); // tst.l cond
        let off = code.byte_offset;
        let idx = Self::emit_w_i16(code, 0x6600, 0, span); // bne.w
        (idx, off)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "m68k bra.w/bne.w is always 4 bytes"
    )]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        // Signed 16-bit even byte displacement (-32768..=+32766) relative to `inst_offset + 2`.
        let hw = checked_branch_disp("M68k", inst_offset, target_offset, 2, 1, 15)?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked signed 16-bit even M68k displacement"
        )]
        let disp = (hw << 1) as i16;
        bytes[2..4].copy_from_slice(&disp.to_be_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            vec![0x4e, 0xb9, 0, 0, 0, 0], // jsr abs32
            span,
            EmittedFixup {
                offset: 2,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Absolute32,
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
        Self::emit_w(
            code,
            Self::move_l(M68K_TMP_A, Self::ea_reg(target_reg)),
            span,
        ); // movea.l target, a0
        Self::emit_w(code, 0x4e90, span); // jsr (a0)
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_overflow_and_odd_target() {
        let mut em = M68kEmitter;
        let mut bytes = [0x60, 0x00, 0x00, 0x00];
        assert!(em.patch_branch(&mut bytes, 0, 2 + 0x8000, false).is_err());
        assert!(em.patch_branch(&mut bytes, 0, 5, false).is_err());
    }
}

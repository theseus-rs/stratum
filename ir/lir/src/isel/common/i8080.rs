//! Shared Intel 8080-core hardware instruction emitter for Z80 and Intel 8085.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::accum::{ACCUM_FP, ACCUM_SP, ACCUM16_REG_BASE};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_abs_branch_addr;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(in crate::isel) fn emit_function(
    module: &LirModule,
    func: &LirFunction,
    base_addr: u64,
) -> Result<EmittedFunc> {
    emit_generic_function(module, func, I8080Emitter { base_addr })
}

struct I8080Emitter {
    base_addr: u64,
}

impl I8080Emitter {
    const fn reg_addr(r: u8) -> u16 {
        ACCUM16_REG_BASE + (r as u16) * 2
    }

    fn emit_b(code: &mut CodeEmitter, bytes: &[u8], span: Span) -> usize {
        code.push(bytes.to_vec(), span)
    }

    fn emit_op_u16(code: &mut CodeEmitter, op: u8, val: u16, span: Span) -> usize {
        let [lo, hi] = val.to_le_bytes();
        code.push(vec![op, lo, hi], span)
    }

    fn load_hl(code: &mut CodeEmitter, r: u8, span: Span) {
        Self::emit_op_u16(code, 0x2a, Self::reg_addr(r), span); // LHLD / LD HL,(nn)
    }

    fn store_hl(code: &mut CodeEmitter, r: u8, span: Span) {
        Self::emit_op_u16(code, 0x22, Self::reg_addr(r), span); // SHLD / LD (nn),HL
    }

    fn load_de_hl(code: &mut CodeEmitter, lhs: u8, rhs: u8, span: Span) {
        // DE = rhs, HL = lhs
        Self::load_hl(code, rhs, span);
        Self::emit_b(code, &[0xeb], span); // EX DE, HL / XCHG
        Self::load_hl(code, lhs, span);
    }

    /// Computes effective address `HL = reg(base) + offset`.
    fn compute_ea(code: &mut CodeEmitter, base: u8, offset: i32, span: Span) {
        Self::load_hl(code, base, span);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit offset"
        )]
        let off = offset as u16;
        if off != 0 {
            Self::emit_op_u16(code, 0x11, off, span); // LXI D, off
            Self::emit_b(code, &[0x19], span); // DAD D / ADD HL, DE
        }
    }
}

impl TargetEmitter for I8080Emitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        0
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // Push old FP onto hardware stack, FP = SP_virt, SP_virt -= alloc_size.
        Self::load_hl(code, ACCUM_FP, span);
        Self::emit_b(code, &[0xe5], span); // PUSH HL
        Self::load_hl(code, ACCUM_SP, span);
        Self::store_hl(code, ACCUM_FP, span);
        #[expect(clippy::cast_possible_truncation, reason = "16-bit negated frame size")]
        let neg = (0_u16).wrapping_sub(alloc_size as u16);
        Self::emit_op_u16(code, 0x11, neg, span); // LXI D, -alloc_size
        Self::emit_b(code, &[0x19], span); // DAD D
        Self::store_hl(code, ACCUM_SP, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::load_hl(code, ACCUM_FP, span);
        Self::store_hl(code, ACCUM_SP, span);
        Self::emit_b(code, &[0xe1], span); // POP HL
        Self::store_hl(code, ACCUM_FP, span);
        Self::emit_b(code, &[0xc9], span); // RET
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_b(code, &[0x00], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_b(code, &[0x76], span); // HALT / HLT
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "16-bit immediate")]
        Self::emit_op_u16(code, 0x21, imm as u16, span); // LXI H, imm16
        Self::store_hl(code, dst, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::load_hl(code, src, span);
        Self::store_hl(code, dst, span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        code.push_with_fixup(
            vec![0x21, 0, 0],
            span,
            EmittedFixup {
                offset: 1,
                width: 2,
                target,
                kind: RelocKind::Other(1),
                addend,
                pc_relative: Some(false),
            },
        );
        Self::store_hl(code, dst, span);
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
        Self::compute_ea(code, base, offset, span);
        Self::emit_b(code, &[0x5e], span); // MOV E, M (lo)
        if matches!(size, MemSize::B1) {
            Self::emit_b(code, &[0x16, 0x00], span); // MVI D, 0
        } else {
            Self::emit_b(code, &[0x23], span); // INX H
            Self::emit_b(code, &[0x56], span); // MOV D, M (hi)
        }
        Self::emit_b(code, &[0xeb], span); // XCHG -> HL = DE
        Self::store_hl(code, dst, span);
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
        Self::compute_ea(code, base, offset, span);
        Self::emit_b(code, &[0xeb], span); // DE = ea
        Self::load_hl(code, src, span); // HL = value
        Self::emit_b(code, &[0xeb], span); // HL = ea, DE = value
        Self::emit_b(code, &[0x73], span); // MOV M, E
        if !matches!(size, MemSize::B1) {
            Self::emit_b(code, &[0x23], span); // INX H
            Self::emit_b(code, &[0x72], span); // MOV M, D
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
        Self::load_de_hl(code, lhs, rhs, span); // HL = lhs, DE = rhs
        match op {
            CoreAluOp::Add => {
                Self::emit_b(code, &[0x19], span); // DAD D -> HL = lhs + rhs
            }
            CoreAluOp::Sub => {
                // A = L - E -> L; A = H - D - borrow -> H
                Self::emit_b(code, &[0x7d], span); // MOV A, L
                Self::emit_b(code, &[0x93], span); // SUB E
                Self::emit_b(code, &[0x6f], span); // MOV L, A
                Self::emit_b(code, &[0x7c], span); // MOV A, H
                Self::emit_b(code, &[0x9a], span); // SBB D
                Self::emit_b(code, &[0x67], span); // MOV H, A
            }
            CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let (lo_op, hi_op) = match op {
                    CoreAluOp::And => (0xa3, 0xa2), // ANA E / ANA D
                    CoreAluOp::Or => (0xb3, 0xb2),  // ORA E / ORA D
                    _ => (0xab, 0xaa),              // XRA E / XRA D
                };
                Self::emit_b(code, &[0x7d], span);
                Self::emit_b(code, &[lo_op], span);
                Self::emit_b(code, &[0x6f], span);
                Self::emit_b(code, &[0x7c], span);
                Self::emit_b(code, &[hi_op], span);
                Self::emit_b(code, &[0x67], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                // B = E & 15; while B != 0 { shift HL by 1; B--; }
                Self::emit_b(code, &[0x7b], span); // MOV A, E
                Self::emit_b(code, &[0xe6, 0x0f], span); // ANI 15
                Self::emit_b(code, &[0x47], span); // MOV B, A
                Self::emit_b(code, &[0xb7], span); // ORA A (sets Z)
                let jz_idx = Self::emit_op_u16(code, 0xca, 0, span); // JZ done
                let loop_off = code.byte_offset;
                let loop_lbl = code.alloc_local_label();
                let loop_idx = code.insts.len();
                match op {
                    CoreAluOp::Shl => {
                        Self::emit_b(code, &[0x29], span); // DAD H (HL <<= 1)
                    }
                    CoreAluOp::LShr => {
                        Self::emit_b(code, &[0xb7], span); // ORA A (clear C)
                        Self::emit_b(code, &[0x7c], span); // MOV A, H
                        Self::emit_b(code, &[0x1f], span); // RAR
                        Self::emit_b(code, &[0x67], span); // MOV H, A
                        Self::emit_b(code, &[0x7d], span); // MOV A, L
                        Self::emit_b(code, &[0x1f], span); // RAR
                        Self::emit_b(code, &[0x6f], span); // MOV L, A
                    }
                    _ => {
                        // AShr: set C = bit7(H) via MOV A,H; RLC; MOV A,H; RAR; MOV H,A; MOV A,L; RAR; MOV L,A
                        Self::emit_b(code, &[0x7c], span);
                        Self::emit_b(code, &[0x07], span); // RLC (sets C = bit 7)
                        Self::emit_b(code, &[0x7c], span);
                        Self::emit_b(code, &[0x1f], span); // RAR
                        Self::emit_b(code, &[0x67], span);
                        Self::emit_b(code, &[0x7d], span);
                        Self::emit_b(code, &[0x1f], span); // RAR
                        Self::emit_b(code, &[0x6f], span);
                    }
                }
                code.attach_local_label(loop_idx, loop_lbl);
                Self::emit_b(code, &[0x05], span); // DCR B
                #[expect(clippy::cast_possible_truncation, reason = "16-bit code address")]
                let loop_addr = self.base_addr.wrapping_add(loop_off) as u16;
                let back_idx = Self::emit_op_u16(code, 0xc2, loop_addr, span); // JNZ loop
                code.add_local_fixup(
                    back_idx,
                    LocalLabelFixup {
                        offset: 1,
                        width: 2,
                        label_id: loop_lbl,
                        kind: RelocKind::Other(1),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
                let done_off = code.byte_offset;
                #[expect(clippy::cast_possible_truncation, reason = "patch 16-bit JZ target")]
                let done_addr = self.base_addr.wrapping_add(done_off) as u16;
                #[expect(clippy::indexing_slicing, reason = "JZ is 3 bytes")]
                code.insts[jz_idx].bytes[1..3].copy_from_slice(&done_addr.to_le_bytes());
                let done_lbl = code.alloc_local_label();
                code.add_local_fixup(
                    jz_idx,
                    LocalLabelFixup {
                        offset: 1,
                        width: 2,
                        label_id: done_lbl,
                        kind: RelocKind::Other(1),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
                let store_idx = code.insts.len();
                Self::store_hl(code, dst, span);
                code.attach_local_label(store_idx, done_lbl);
                return;
            }
        }
        Self::store_hl(code, dst, span);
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
        Self::load_de_hl(code, lhs, rhs, span); // HL = lhs, DE = rhs
        let skip_idx = match pred {
            CmpKind::Eq => {
                // diff = (L ^ E) | (H ^ D); if diff == 0 -> 1 else 0
                Self::emit_b(code, &[0x7d], span); // MOV A, L
                Self::emit_b(code, &[0xab], span); // XRA E
                Self::emit_b(code, &[0x47], span); // MOV B, A
                Self::emit_b(code, &[0x7c], span); // MOV A, H
                Self::emit_b(code, &[0xaa], span); // XRA D
                Self::emit_b(code, &[0xb0], span); // ORA B
                Self::emit_op_u16(code, 0x21, 0, span); // LXI H, 0 (preserves flags)
                let jnz_idx = Self::emit_op_u16(code, 0xc2, 0, span); // JNZ done
                Self::emit_op_u16(code, 0x21, 1, span); // LXI H, 1
                jnz_idx
            }
            CmpKind::Ult | CmpKind::Slt => {
                if pred == CmpKind::Slt {
                    // Flip sign bits of H and D so unsigned compare equals signed compare.
                    Self::emit_b(code, &[0x7c], span);
                    Self::emit_b(code, &[0xee, 0x80], span);
                    Self::emit_b(code, &[0x67], span);
                    Self::emit_b(code, &[0x7a], span);
                    Self::emit_b(code, &[0xee, 0x80], span);
                    Self::emit_b(code, &[0x57], span);
                }
                // 16-bit subtract (HL - DE): final carry C = 1 iff HL <u DE!
                Self::emit_b(code, &[0x7d], span); // MOV A, L
                Self::emit_b(code, &[0x93], span); // SUB E
                Self::emit_b(code, &[0x7c], span); // MOV A, H
                Self::emit_b(code, &[0x9a], span); // SBB D
                Self::emit_op_u16(code, 0x21, 0, span); // LXI H, 0 (preserves C)
                let jnc_idx = Self::emit_op_u16(code, 0xd2, 0, span); // JNC done
                Self::emit_op_u16(code, 0x21, 1, span); // LXI H, 1
                jnc_idx
            }
        };
        let done_off = code.byte_offset;
        #[expect(clippy::cast_possible_truncation, reason = "16-bit code address")]
        let done_addr = self.base_addr.wrapping_add(done_off) as u16;
        #[expect(clippy::indexing_slicing, reason = "JNZ/JNC is 3 bytes")]
        code.insts[skip_idx].bytes[1..3].copy_from_slice(&done_addr.to_le_bytes());
        let done_lbl = code.alloc_local_label();
        let store_idx = code.insts.len();
        Self::store_hl(code, dst, span);
        code.attach_local_label(store_idx, done_lbl);
        code.add_local_fixup(
            skip_idx,
            LocalLabelFixup {
                offset: 1,
                width: 2,
                label_id: done_lbl,
                kind: RelocKind::Other(1),
                addend: 0,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit_op_u16(code, 0xc3, 0, span); // JP / JMP nn
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::load_hl(code, cond, span);
        Self::emit_b(code, &[0x7d], span); // MOV A, L
        Self::emit_b(code, &[0xb4], span); // ORA H (Z=1 iff HL==0)
        let off = code.byte_offset;
        let idx = Self::emit_op_u16(code, 0xc2, 0, span); // JNZ target16
        (idx, off)
    }

    #[expect(clippy::indexing_slicing, reason = "JMP/JNZ is always 3 bytes")]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit 8080/Z80 code address"
        )]
        let addr = checked_abs_branch_addr(
            "8080/Z80",
            self.base_addr.saturating_add(target_offset),
            0,
            16,
        )? as u16;
        bytes[1..3].copy_from_slice(&addr.to_le_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((1, 2, RelocKind::Other(1)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            vec![0xcd, 0, 0],
            span,
            EmittedFixup {
                offset: 1,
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
        // Push return address (+8 bytes after LXI H) then PCHL:
        // LXI H, ret_addr (3); PUSH H (1); LHLD reg (3); PCHL (1) -> total 8 bytes from LXI H.
        let ret_addr = self.base_addr.wrapping_add(code.byte_offset + 8);
        #[expect(clippy::cast_possible_truncation, reason = "16-bit return address")]
        let lxi_idx = Self::emit_op_u16(code, 0x21, ret_addr as u16, span);
        let lxi_lbl = code.alloc_local_label();
        code.attach_local_label(lxi_idx, lxi_lbl);
        code.add_local_fixup(
            lxi_idx,
            LocalLabelFixup {
                offset: 1,
                width: 2,
                label_id: lxi_lbl,
                kind: RelocKind::Other(1),
                addend: 8,
                pc_relative: Some(false),
            },
        );
        Self::emit_b(code, &[0xe5], span); // PUSH H
        Self::load_hl(code, target_reg, span);
        Self::emit_b(code, &[0xe9], span); // PCHL / JP (HL)
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_16bit_overflow() {
        let mut em = I8080Emitter { base_addr: 0 };
        let mut buf = [0xc3, 0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0xffff, false).is_ok());
        assert_eq!(buf, [0xc3, 0xff, 0xff]);
        assert!(em.patch_branch(&mut buf, 0, 0x1_0000, false).is_err());
    }
}

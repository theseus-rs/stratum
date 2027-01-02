//! Intel MCS-48 / 8048 (`mcs48-unknown-elf`) hardware instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
use crate::error::{Error, Result};
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::accum::{ACCUM_FP, ACCUM_SP, MCS48_REG_BASE};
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
    emit_generic_function(module, func, Mcs48Emitter { base_addr })
}

struct Mcs48Emitter {
    base_addr: u64,
}

impl Mcs48Emitter {
    const fn iram(r: u8) -> u8 {
        MCS48_REG_BASE + r
    }

    fn emit(code: &mut CodeEmitter, bytes: &[u8], span: Span) -> usize {
        code.push(bytes.to_vec(), span)
    }

    fn load_a(code: &mut CodeEmitter, r: u8, span: Span) {
        Self::emit(code, &[0xb8, Self::iram(r)], span); // MOV R0, #addr
        Self::emit(code, &[0xf0], span); // MOV A, @R0
    }

    fn store_a(code: &mut CodeEmitter, r: u8, span: Span) {
        Self::emit(code, &[0xb8, Self::iram(r)], span); // MOV R0, #addr
        Self::emit(code, &[0xa0], span); // MOV @R0, A
    }

    /// Ensures the next `span_bytes` fit inside the same 256-byte MCS-48 ROM page so
    /// intra-page conditional branches (`JZ`/`JC`/`JNC`/`DJNZ`) never cross a page edge.
    fn ensure_page_room(&self, code: &mut CodeEmitter, span_bytes: u64, span: Span) {
        loop {
            let cur = self.base_addr.wrapping_add(code.byte_offset) & 0xff;
            if cur + span_bytes <= 0xff {
                break;
            }
            Self::emit(code, &[0x00], span); // NOP pad to next 256-byte page
        }
    }

    fn encode_jmp11(addr: u16) -> [u8; 2] {
        let hi3 = ((addr >> 8) & 0x07) as u8;
        let lo = (addr & 0xff) as u8;
        [(hi3 << 5) | 0x04, lo]
    }
}

impl TargetEmitter for Mcs48Emitter {
    fn word_bytes(&self) -> u32 {
        1
    }

    fn fp_header_bytes(&self) -> u32 {
        1
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // Save old FP at IRAM[SP - 1], set FP = SP, SP -= alloc_size.
        Self::load_a(code, ACCUM_SP, span);
        Self::emit(code, &[0x07], span); // DEC A
        Self::emit(code, &[0xa8], span); // MOV R0, A (ptr = SP - 1)
        Self::emit(code, &[0xb9, Self::iram(ACCUM_FP)], span); // MOV R1, #fp_slot
        Self::emit(code, &[0xf1], span); // MOV A, @R1 (old FP)
        Self::emit(code, &[0xa0], span); // MOV @R0, A ([SP - 1] = old FP)
        Self::load_a(code, ACCUM_SP, span);
        Self::store_a(code, ACCUM_FP, span);
        #[expect(clippy::cast_possible_truncation, reason = "8-bit MCS-48 frame size")]
        let neg = (0_u8).wrapping_sub(alloc_size as u8);
        Self::emit(code, &[0x03, neg], span); // ADD A, #-alloc_size
        Self::store_a(code, ACCUM_SP, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::load_a(code, ACCUM_FP, span);
        Self::store_a(code, ACCUM_SP, span);
        Self::emit(code, &[0x07], span); // DEC A -> FP - 1
        Self::emit(code, &[0xa8], span); // MOV R0, A
        Self::emit(code, &[0xf0], span); // MOV A, @R0 (old FP)
        Self::store_a(code, ACCUM_FP, span);
        Self::emit(code, &[0x83], span); // RET
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, &[0x00], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, &[0x01], span); // undefined opcode trap sentinel
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "8-bit MCS-48 immediate")]
        Self::emit(code, &[0x23, imm as u8], span); // MOV A, #imm
        Self::store_a(code, dst, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::load_a(code, src, span);
        Self::store_a(code, dst, span);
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
            vec![0x23, 0],
            span,
            EmittedFixup {
                offset: 1,
                width: 1,
                target,
                kind: RelocKind::Other(20),
                addend,
                pc_relative: Some(false),
            },
        );
        Self::store_a(code, dst, span);
    }

    fn emit_load(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        base: u8,
        offset: i32,
        _size: MemSize,
        span: Span,
    ) {
        Self::load_a(code, base, span);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "8-bit IRAM offset"
        )]
        let off = offset as u8;
        if off != 0 {
            Self::emit(code, &[0x03, off], span); // ADD A, #off
        }
        Self::emit(code, &[0xa8], span); // MOV R0, A
        Self::emit(code, &[0xf0], span); // MOV A, @R0
        Self::store_a(code, dst, span);
    }

    fn emit_store(
        &mut self,
        code: &mut CodeEmitter,
        src: u8,
        base: u8,
        offset: i32,
        _size: MemSize,
        span: Span,
    ) {
        Self::load_a(code, src, span);
        Self::emit(code, &[0xaa], span); // MOV R2, A (save value)
        Self::load_a(code, base, span);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "8-bit IRAM offset"
        )]
        let off = offset as u8;
        if off != 0 {
            Self::emit(code, &[0x03, off], span);
        }
        Self::emit(code, &[0xa8], span); // MOV R0, A (ea)
        Self::emit(code, &[0xfa], span); // MOV A, R2
        Self::emit(code, &[0xa0], span); // MOV @R0, A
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
            CoreAluOp::Add => {
                Self::load_a(code, rhs, span);
                Self::emit(code, &[0xaa], span); // R2 = rhs
                Self::load_a(code, lhs, span);
                Self::emit(code, &[0x6a], span); // ADD A, R2
                Self::store_a(code, dst, span);
            }
            CoreAluOp::Sub => {
                // lhs - rhs = lhs + (!rhs) + 1
                Self::load_a(code, rhs, span);
                Self::emit(code, &[0x37], span); // CPL A
                Self::emit(code, &[0x17], span); // INC A
                Self::emit(code, &[0xaa], span); // R2 = -rhs
                Self::load_a(code, lhs, span);
                Self::emit(code, &[0x6a], span); // ADD A, R2
                Self::store_a(code, dst, span);
            }
            CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let r2_op = match op {
                    CoreAluOp::And => 0x5a,
                    CoreAluOp::Or => 0x4a,
                    _ => 0xda,
                };
                Self::load_a(code, rhs, span);
                Self::emit(code, &[0xaa], span);
                Self::load_a(code, lhs, span);
                Self::emit(code, &[r2_op], span);
                Self::store_a(code, dst, span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                Self::load_a(code, rhs, span);
                Self::emit(code, &[0x53, 0x07], span); // ANL A, #7
                Self::emit(code, &[0xab], span); // R3 = count
                Self::load_a(code, lhs, span);
                Self::emit(code, &[0xaa], span); // R2 = val
                self.ensure_page_room(code, 24, span);
                Self::emit(code, &[0xfb], span); // MOV A, R3
                let jz_idx = Self::emit(code, &[0xc6, 0x00], span); // JZ done
                let loop_addr = (self.base_addr.wrapping_add(code.byte_offset) & 0xff) as u8;
                let loop_lbl = code.alloc_local_label();
                let loop_idx = Self::emit(code, &[0xfa], span); // MOV A, R2
                code.attach_local_label(loop_idx, loop_lbl);
                match op {
                    CoreAluOp::Shl => {
                        Self::emit(code, &[0xe7], span); // RL A
                        Self::emit(code, &[0x53, 0xfe], span); // ANL A, #0xfe
                    }
                    CoreAluOp::LShr => {
                        Self::emit(code, &[0x77], span); // RR A
                        Self::emit(code, &[0x53, 0x7f], span); // ANL A, #0x7f
                    }
                    _ => {
                        Self::emit(code, &[0x53, 0x80], span); // sign bit
                        Self::emit(code, &[0xac], span); // R4 = sign bit
                        Self::emit(code, &[0xfa], span); // MOV A, R2
                        Self::emit(code, &[0x77], span); // RR A
                        Self::emit(code, &[0x53, 0x7f], span);
                        Self::emit(code, &[0x4c], span); // ORL A, R4
                    }
                }
                Self::emit(code, &[0xaa], span); // MOV R2, A
                let djnz_idx = Self::emit(code, &[0xeb, loop_addr], span); // DJNZ R3, loop
                code.add_local_fixup(
                    djnz_idx,
                    LocalLabelFixup {
                        offset: 1,
                        width: 1,
                        label_id: loop_lbl,
                        kind: RelocKind::Other(20),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
                let done_lo = (self.base_addr.wrapping_add(code.byte_offset) & 0xff) as u8;
                let done_lbl = code.alloc_local_label();
                let done_idx = Self::emit(code, &[0xfa], span);
                code.attach_local_label(done_idx, done_lbl);
                #[expect(clippy::indexing_slicing, reason = "JZ is 2 bytes")]
                {
                    code.insts[jz_idx].bytes[1] = done_lo;
                }
                code.add_local_fixup(
                    jz_idx,
                    LocalLabelFixup {
                        offset: 1,
                        width: 1,
                        label_id: done_lbl,
                        kind: RelocKind::Other(20),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
                Self::store_a(code, dst, span);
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

    #[expect(
        clippy::too_many_lines,
        reason = "8-bit MCS-48 comparisons with relocated local-label branches"
    )]
    fn emit_cmp(
        &mut self,
        code: &mut CodeEmitter,
        pred: CmpKind,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        self.ensure_page_room(code, 28, span);
        match pred {
            CmpKind::Eq => {
                Self::load_a(code, rhs, span);
                Self::emit(code, &[0xaa], span);
                Self::load_a(code, lhs, span);
                Self::emit(code, &[0xda], span); // XRL A, R2 (0 iff equal)
                let jnz_idx = Self::emit(code, &[0x96, 0x00], span); // JNZ false
                Self::emit(code, &[0x23, 0x01], span); // MOV A, #1
                let jmp_done = self.emit_jump(code, span);
                let false_lo = (self.base_addr.wrapping_add(code.byte_offset) & 0xff) as u8;
                let false_lbl = code.alloc_local_label();
                let false_idx = Self::emit(code, &[0x23, 0x00], span); // MOV A, #0
                code.attach_local_label(false_idx, false_lbl);
                let done_off = code.byte_offset;
                let done_lbl = code.alloc_local_label();
                let done_idx = code.insts.len();
                Self::store_a(code, dst, span);
                code.attach_local_label(done_idx, done_lbl);
                #[expect(
                    clippy::indexing_slicing,
                    clippy::cast_possible_truncation,
                    reason = "patch JNZ and 11-bit JMP"
                )]
                {
                    code.insts[jnz_idx].bytes[1] = false_lo;
                    let addr = self.base_addr.wrapping_add(done_off) as u16;
                    code.insts[jmp_done.0]
                        .bytes
                        .copy_from_slice(&Self::encode_jmp11(addr));
                }
                code.add_local_fixup(
                    jnz_idx,
                    LocalLabelFixup {
                        offset: 1,
                        width: 1,
                        label_id: false_lbl,
                        kind: RelocKind::Other(20),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
                code.add_local_fixup(
                    jmp_done.0,
                    LocalLabelFixup {
                        offset: 0,
                        width: 2,
                        label_id: done_lbl,
                        kind: RelocKind::Other(30),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
            }
            CmpKind::Ult | CmpKind::Slt => {
                // Compute lhs + (!rhs) + 1 via CLR C; CPL C; ADDC A, R2 -> CY = 0 iff lhs < rhs!
                Self::load_a(code, rhs, span);
                if pred == CmpKind::Slt {
                    Self::emit(code, &[0xd3, 0x80], span); // XRL A, #0x80
                }
                Self::emit(code, &[0x37], span); // CPL A
                Self::emit(code, &[0xaa], span); // R2 = !rhs
                Self::load_a(code, lhs, span);
                if pred == CmpKind::Slt {
                    Self::emit(code, &[0xd3, 0x80], span);
                }
                Self::emit(code, &[0x97], span); // CLR C
                Self::emit(code, &[0xa7], span); // CPL C (CY = 1)
                Self::emit(code, &[0x7a], span); // ADDC A, R2 (CY = 1 iff lhs >= rhs, CY = 0 iff lhs < rhs)
                let jc_idx = Self::emit(code, &[0xf6, 0x00], span); // JC false
                Self::emit(code, &[0x23, 0x01], span);
                let jmp_done = self.emit_jump(code, span);
                let false_lo = (self.base_addr.wrapping_add(code.byte_offset) & 0xff) as u8;
                let false_lbl = code.alloc_local_label();
                let false_idx = Self::emit(code, &[0x23, 0x00], span);
                code.attach_local_label(false_idx, false_lbl);
                let done_off = code.byte_offset;
                let done_lbl = code.alloc_local_label();
                let done_idx = code.insts.len();
                Self::store_a(code, dst, span);
                code.attach_local_label(done_idx, done_lbl);
                #[expect(
                    clippy::indexing_slicing,
                    clippy::cast_possible_truncation,
                    reason = "patch JC and 11-bit JMP"
                )]
                {
                    code.insts[jc_idx].bytes[1] = false_lo;
                    let addr = self.base_addr.wrapping_add(done_off) as u16;
                    code.insts[jmp_done.0]
                        .bytes
                        .copy_from_slice(&Self::encode_jmp11(addr));
                }
                code.add_local_fixup(
                    jc_idx,
                    LocalLabelFixup {
                        offset: 1,
                        width: 1,
                        label_id: false_lbl,
                        kind: RelocKind::Other(20),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
                code.add_local_fixup(
                    jmp_done.0,
                    LocalLabelFixup {
                        offset: 0,
                        width: 2,
                        label_id: done_lbl,
                        kind: RelocKind::Other(30),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit(code, &[0x04, 0x00], span); // JMP addr11
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::load_a(code, cond, span);
        self.ensure_page_room(code, 6, span);
        let skip_lo = (self.base_addr.wrapping_add(code.byte_offset + 4) & 0xff) as u8;
        let jz_idx = Self::emit(code, &[0xc6, skip_lo], span); // JZ skip (over 2-byte JMP)
        let jmp = self.emit_jump(code, span);
        let jmp_lbl = code.alloc_local_label();
        code.attach_local_label(jmp.0, jmp_lbl);
        code.add_local_fixup(
            jz_idx,
            LocalLabelFixup {
                offset: 1,
                width: 1,
                label_id: jmp_lbl,
                kind: RelocKind::Other(20),
                addend: 2,
                pc_relative: Some(false),
            },
        );
        jmp
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 11-bit MCS-48 ROM address"
        )]
        let addr = checked_abs_branch_addr(
            "MCS-48",
            self.base_addr.saturating_add(target_offset),
            0,
            11,
        )? as u16;
        let enc = Self::encode_jmp11(addr);
        bytes.copy_from_slice(&enc);
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 2, RelocKind::Other(30)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            vec![0x14, 0x00], // CALL addr11
            span,
            EmittedFixup {
                offset: 0,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(30), // MCS-48 11-bit CALL
                addend: 0,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_call_indirect(
        &mut self,
        _code: &mut CodeEmitter,
        _target_reg: u8,
        _span: Span,
    ) -> Result<()> {
        Err(Error::Unsupported(
            "MCS-48 does not support register-indirect function calls",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_rom_overflow() {
        let mut em = Mcs48Emitter { base_addr: 0 };
        let mut buf = [0x04, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0x7ff, false).is_ok());
        assert_eq!(buf, [0xe4, 0xff]);
        assert!(em.patch_branch(&mut buf, 0, 0x800, false).is_err());
    }
}

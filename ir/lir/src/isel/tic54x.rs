//! Texas Instruments `TMS320C54x` (`tic54x`) instruction selection — 16-bit little-endian DSP
//! with auxiliary registers `ar0..ar7` (`ar6` FP, `ar7` SP) and 40-bit accumulators `a`, `b`.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_abs_branch_addr;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::{MemoryOperand, Operand};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

const FP: u8 = 6;
const SP: u8 = 7;
const R_C54X_16: u32 = 1;

// TMS320C54x architectural 16-bit opcodes outside the 61-form structured subset.
const OP_STLM_A_BASE: u16 = 0x8810; // STLM A, ARn (0x8810 | n)
const OP_B_PMAD: u16 = 0xf073; // B pmad (2-word unconditional branch)
const OP_CALL_PMAD: u16 = 0xf074; // CALL pmad (2-word direct call)
const OP_CALA_A: u16 = 0xf4e3; // CALA A (1-word indirect call via accumulator A)
const OP_BC_AEQ: u16 = 0xf845; // BC pmad, AEQ
const OP_BC_ANEQ: u16 = 0xf844; // BC pmad, ANEQ
const OP_BC_ALT: u16 = 0xf843; // BC pmad, ALT
const OP_BC_BEQ: u16 = 0xf84d; // BC pmad, BEQ

const AR_NAMES: [&str; 8] = ["ar0", "ar1", "ar2", "ar3", "ar4", "ar5", "ar6", "ar7"];

/// Emits machine code for a framed TI `TMS320C54x` function.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        Tic54xEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Tic54xEmitter {
    coder: AsmCoder,
}

impl Tic54xEmitter {
    fn emit_word(em: &mut CodeEmitter, word: u16, span: Span) {
        em.push(word.to_le_bytes().to_vec(), span);
    }

    fn ar(&mut self, idx: u8) -> Operand {
        #[expect(
            clippy::indexing_slicing,
            reason = "masked 3-bit index into 8-element table"
        )]
        let name = AR_NAMES[usize::from(idx & 7)];
        self.coder.reg(name)
    }

    fn mem_ar(&mut self, idx: u8) -> Operand {
        #[expect(
            clippy::indexing_slicing,
            reason = "masked 3-bit index into 8-element table"
        )]
        let base = self.coder.named_reg(AR_NAMES[usize::from(idx & 7)]);
        Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 1,
            displacement: None,
        })
    }

    fn load_ar_to_acc(&mut self, em: &mut CodeEmitter, reg: u8, acc: &str, span: Span) {
        let r = self.ar(reg);
        let a = self.coder.reg(acc);
        self.coder.emit(em, "ldm", &[r, a], span);
    }

    fn store_a_to_ar(em: &mut CodeEmitter, reg: u8, span: Span) {
        Self::emit_word(em, OP_STLM_A_BASE | u16::from(reg & 7), span);
    }

    fn compute_addr_in_a(&mut self, code: &mut CodeEmitter, base: u8, offset: i32, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit C54x address offset"
        )]
        let off16 = i128::from(offset as u16);
        self.load_ar_to_acc(code, base, "a", span);
        let a = self.coder.reg("a");
        self.coder
            .emit(code, "add", &[AsmCoder::imm(off16), a], span);
    }

    /// Aligned 16-bit little-endian enclosing-word byte load for `MemSize::B1`.
    fn emit_load_byte(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        base: u8,
        offset: i32,
        span: Span,
    ) {
        let a = self.coder.reg("a");
        let b = self.coder.reg("b");
        let ar5 = self.ar(5);
        self.compute_addr_in_a(code, base, offset, span);
        self.coder.emit(code, "ld", &[a.clone(), b.clone()], span); // b = ea
        self.coder.emit(code, "and", &[AsmCoder::imm(1), b], span); // b = ea & 1
        self.coder
            .emit(code, "and", &[AsmCoder::imm(0xfffe), a.clone()], span); // a = ea & !1
        self.coder
            .emit(code, "pshm", core::slice::from_ref(&ar5), span);
        Self::store_a_to_ar(code, 5, span);
        let mem = self.mem_ar(5);
        self.coder.emit(code, "ldu", &[mem, a.clone()], span);
        Self::emit_word(code, OP_BC_BEQ, span); // if even byte, skip >> 8
        let done_slot = code.push_data(vec![0, 0], span);
        self.coder
            .emit(code, "ld", &[a.clone(), AsmCoder::imm(-8), a.clone()], span);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit C54x program address"
        )]
        let done_addr = code.byte_offset as u16;
        #[expect(
            clippy::indexing_slicing,
            reason = "done_slot came from code.push_data"
        )]
        {
            code.insts[done_slot].bytes = done_addr.to_le_bytes().to_vec();
        }
        let done_lbl = code.alloc_local_label();
        let mask_idx = self
            .coder
            .emit(code, "and", &[AsmCoder::imm(0xff), a], span);
        code.attach_local_label(mask_idx, done_lbl);
        code.add_local_fixup(
            done_slot,
            LocalLabelFixup {
                offset: 0,
                width: 2,
                label_id: done_lbl,
                kind: RelocKind::Other(R_C54X_16),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        self.coder.emit(code, "popm", &[ar5], span);
        Self::store_a_to_ar(code, dst, span);
    }

    /// Aligned 16-bit little-endian read-modify-write byte store for `MemSize::B1` preserving
    /// the adjacent byte in the enclosing 2-byte word.
    fn emit_store_byte(
        &mut self,
        code: &mut CodeEmitter,
        src: u8,
        base: u8,
        offset: i32,
        span: Span,
    ) {
        let a = self.coder.reg("a");
        let b = self.coder.reg("b");
        let ar4 = self.ar(4);
        let ar5 = self.ar(5);
        // Compute effective address and stage `src & 0xff` before saving/reusing `ar4`/`ar5`
        // so `base == SP`, `base == ar4/ar5`, and `src == ar4/ar5` are all preserved.
        self.compute_addr_in_a(code, base, offset, span);
        self.load_ar_to_acc(code, src, "b", span);
        self.coder
            .emit(code, "and", &[AsmCoder::imm(0xff), b.clone()], span);
        self.coder
            .emit(code, "pshm", core::slice::from_ref(&ar4), span);
        self.coder
            .emit(code, "pshm", core::slice::from_ref(&ar5), span);
        Self::store_a_to_ar(code, 4, span); // ar4 = ea
        self.coder
            .emit(code, "and", &[AsmCoder::imm(0xfffe), a.clone()], span); // a = ea & !1
        Self::store_a_to_ar(code, 5, span); // ar5 = aligned 16-bit word address
        self.load_ar_to_acc(code, 4, "a", span);
        self.coder
            .emit(code, "and", &[AsmCoder::imm(1), a.clone()], span); // a = ea & 1
        Self::emit_word(code, OP_BC_ANEQ, span); // if odd byte, jump to odd_lbl
        let odd_slot = code.push_data(vec![0, 0], span);
        let mem = self.mem_ar(5);
        // Even byte (low 8 bits): preserve high byte `mem16[ar5] & 0xff00`.
        self.coder
            .emit(code, "ldu", &[mem.clone(), a.clone()], span);
        self.coder
            .emit(code, "and", &[AsmCoder::imm(0xff00), a.clone()], span);
        self.coder.emit(code, "or", &[b.clone(), a.clone()], span);
        Self::emit_word(code, OP_B_PMAD, span);
        let done_slot = code.push_data(vec![0, 0], span);
        // Odd byte (high 8 bits): preserve low byte `mem16[ar5] & 0x00ff`.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit C54x program address"
        )]
        let odd_addr = code.byte_offset as u16;
        let odd_lbl = code.alloc_local_label();
        let odd_idx = self
            .coder
            .emit(code, "ldu", &[mem.clone(), a.clone()], span);
        code.attach_local_label(odd_idx, odd_lbl);
        self.coder
            .emit(code, "and", &[AsmCoder::imm(0x00ff), a.clone()], span);
        self.coder
            .emit(code, "ld", &[b.clone(), AsmCoder::imm(8), b.clone()], span);
        self.coder.emit(code, "or", &[b, a.clone()], span);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit C54x program address"
        )]
        let done_addr = code.byte_offset as u16;
        #[expect(
            clippy::indexing_slicing,
            reason = "odd_slot and done_slot came from code.push_data"
        )]
        {
            code.insts[odd_slot].bytes = odd_addr.to_le_bytes().to_vec();
            code.insts[done_slot].bytes = done_addr.to_le_bytes().to_vec();
        }
        let done_lbl = code.alloc_local_label();
        let store_idx = self.coder.emit(code, "stl", &[a, mem], span);
        code.attach_local_label(store_idx, done_lbl);
        code.add_local_fixup(
            odd_slot,
            LocalLabelFixup {
                offset: 0,
                width: 2,
                label_id: odd_lbl,
                kind: RelocKind::Other(R_C54X_16),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        code.add_local_fixup(
            done_slot,
            LocalLabelFixup {
                offset: 0,
                width: 2,
                label_id: done_lbl,
                kind: RelocKind::Other(R_C54X_16),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        self.coder.emit(code, "popm", &[ar5], span);
        self.coder.emit(code, "popm", &[ar4], span);
    }
}

impl TargetEmitter for Tic54xEmitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let fp = self.ar(FP);
        self.coder.emit(code, "pshm", &[fp], span);
        self.emit_mov_reg(code, FP, SP, span);
        let frame = u16::try_from(alloc_size).unwrap_or(0);
        self.load_ar_to_acc(code, SP, "a", span);
        let a = self.coder.reg("a");
        self.coder
            .emit(code, "sub", &[AsmCoder::imm(i128::from(frame)), a], span);
        Self::store_a_to_ar(code, SP, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_mov_reg(code, SP, FP, span);
        let fp = self.ar(FP);
        self.coder.emit(code, "popm", &[fp], span);
        self.coder.emit(code, "ret", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "estop", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        let d = self.ar(dst);
        let imm16 = i128::from(imm & 0xffff);
        self.coder
            .emit(code, "stm", &[AsmCoder::imm(imm16), d], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        self.load_ar_to_acc(code, src, "a", span);
        Self::store_a_to_ar(code, dst, span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        let d = self.ar(dst);
        self.coder.emit_fixup(
            code,
            "stm",
            &[AsmCoder::imm(0), d],
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(R_C54X_16),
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
        if matches!(size, MemSize::B1) {
            self.emit_load_byte(code, dst, base, offset, span);
            return;
        }
        let a = self.coder.reg("a");
        let ptr_ar = if offset == 0 {
            base & 7
        } else {
            self.compute_addr_in_a(code, base, offset, span);
            let ar5 = self.ar(5);
            self.coder.emit(code, "pshm", &[ar5], span);
            Self::store_a_to_ar(code, 5, span);
            5
        };
        let mem = self.mem_ar(ptr_ar);
        self.coder.emit(code, "ld", &[mem, a], span);
        if offset != 0 {
            let ar5 = self.ar(5);
            self.coder.emit(code, "popm", &[ar5], span);
        }
        Self::store_a_to_ar(code, dst, span);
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
        if matches!(size, MemSize::B1) {
            self.emit_store_byte(code, src, base, offset, span);
            return;
        }
        // Stage `src` into accumulator `b` before address computation so `src == ar5` (`s1`) is
        // never clobbered when `offset != 0` temporarily redirects `ar5`.
        self.load_ar_to_acc(code, src, "b", span);
        let ptr_ar = if offset == 0 {
            base & 7
        } else {
            self.compute_addr_in_a(code, base, offset, span);
            let ar5 = self.ar(5);
            self.coder.emit(code, "pshm", &[ar5], span);
            Self::store_a_to_ar(code, 5, span);
            5
        };
        let b = self.coder.reg("b");
        let mem = self.mem_ar(ptr_ar);
        self.coder.emit(code, "stl", &[b, mem], span);
        if offset != 0 {
            let ar5 = self.ar(5);
            self.coder.emit(code, "popm", &[ar5], span);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "handles binary ALU operations and 40-bit sign-extended shift loops in one dispatch"
    )]
    fn emit_alu(
        &mut self,
        code: &mut CodeEmitter,
        op: CoreAluOp,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        self.load_ar_to_acc(code, lhs, "a", span);
        let a = self.coder.reg("a");
        let b = self.coder.reg("b");
        match op {
            CoreAluOp::Add | CoreAluOp::Sub | CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                self.load_ar_to_acc(code, rhs, "b", span);
                let mn = match op {
                    CoreAluOp::Add => "add",
                    CoreAluOp::Sub => "sub",
                    CoreAluOp::And => "and",
                    CoreAluOp::Or => "or",
                    _ => "xor",
                };
                self.coder.emit(code, mn, &[b, a], span);
                Self::store_a_to_ar(code, dst, span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                self.load_ar_to_acc(code, rhs, "b", span);
                self.coder
                    .emit(code, "and", &[AsmCoder::imm(15), b.clone()], span);
                if matches!(op, CoreAluOp::AShr) {
                    // `ldm` zero-extends 16-bit AR values into the 40-bit accumulator.
                    // Enable `SXM = 1`, shift bit 15 up to bit 39 (+12 + +12 = +24), then
                    // arithmetically right-shift back (-12 + -12 = -24) so bits 39..16 replicate
                    // the 16-bit sign bit before the shift loop.
                    let sxm = self.coder.reg("sxm");
                    self.coder.emit(code, "ssbx", &[sxm], span);
                    self.coder
                        .emit(code, "ld", &[a.clone(), AsmCoder::imm(12), a.clone()], span);
                    self.coder
                        .emit(code, "ld", &[a.clone(), AsmCoder::imm(12), a.clone()], span);
                    self.coder.emit(
                        code,
                        "ld",
                        &[a.clone(), AsmCoder::imm(-12), a.clone()],
                        span,
                    );
                    self.coder.emit(
                        code,
                        "ld",
                        &[a.clone(), AsmCoder::imm(-12), a.clone()],
                        span,
                    );
                } else {
                    self.coder
                        .emit(code, "and", &[AsmCoder::imm(0xffff), a.clone()], span);
                }
                let loop_off = code.byte_offset;
                let loop_lbl = code.alloc_local_label();
                let loop_idx = code.insts.len();
                Self::emit_word(code, OP_BC_BEQ, span);
                code.attach_local_label(loop_idx, loop_lbl);
                let done_slot = code.push_data(vec![0, 0], span);
                let shift_amt = if matches!(op, CoreAluOp::Shl) { 1 } else { -1 };
                self.coder.emit(
                    code,
                    "ld",
                    &[a.clone(), AsmCoder::imm(shift_amt), a.clone()],
                    span,
                );
                if matches!(op, CoreAluOp::Shl) {
                    self.coder
                        .emit(code, "and", &[AsmCoder::imm(0xffff), a], span);
                }
                self.coder.emit(code, "sub", &[AsmCoder::imm(1), b], span);
                Self::emit_word(code, OP_B_PMAD, span);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "16-bit C54x program address"
                )]
                let loop_addr = loop_off as u16;
                let loop_slot = code.push_data(loop_addr.to_le_bytes().to_vec(), span);
                code.add_local_fixup(
                    loop_slot,
                    LocalLabelFixup {
                        offset: 0,
                        width: 2,
                        label_id: loop_lbl,
                        kind: RelocKind::Other(R_C54X_16),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "16-bit C54x program address"
                )]
                let done_addr = code.byte_offset as u16;
                #[expect(
                    clippy::indexing_slicing,
                    reason = "done_slot came from code.push_data"
                )]
                {
                    code.insts[done_slot].bytes = done_addr.to_le_bytes().to_vec();
                }
                let done_lbl = code.alloc_local_label();
                let store_idx = code.insts.len();
                Self::store_a_to_ar(code, dst, span);
                code.attach_local_label(store_idx, done_lbl);
                code.add_local_fixup(
                    done_slot,
                    LocalLabelFixup {
                        offset: 0,
                        width: 2,
                        label_id: done_lbl,
                        kind: RelocKind::Other(R_C54X_16),
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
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
        self.load_ar_to_acc(code, lhs, "a", span);
        self.load_ar_to_acc(code, rhs, "b", span);
        let a = self.coder.reg("a");
        let b = self.coder.reg("b");
        match pred {
            CmpKind::Eq => {}
            CmpKind::Slt => {
                // `ldm` zero-extends 16-bit AR values into the 40-bit accumulators.
                // Flipping bit 15 (`xor #0x8000`) maps signed 16-bit order [-32768..32767]
                // monotonically onto unsigned [0..65535] so 40-bit `sub b, a` sets `ALT` iff `lhs <s rhs`.
                self.coder
                    .emit(code, "xor", &[AsmCoder::imm(0x8000), a.clone()], span);
                self.coder
                    .emit(code, "xor", &[AsmCoder::imm(0x8000), b.clone()], span);
            }
            CmpKind::Ult => {
                self.coder
                    .emit(code, "and", &[AsmCoder::imm(0xffff), a.clone()], span);
                self.coder
                    .emit(code, "and", &[AsmCoder::imm(0xffff), b.clone()], span);
            }
        }
        self.coder.emit(code, "sub", &[b, a.clone()], span);
        let bc_op = match pred {
            CmpKind::Eq => OP_BC_AEQ,
            CmpKind::Slt | CmpKind::Ult => OP_BC_ALT,
        };
        Self::emit_word(code, bc_op, span);
        let true_slot = code.push_data(vec![0, 0], span);
        self.coder
            .emit(code, "ld", &[AsmCoder::imm(0), a.clone()], span);
        Self::emit_word(code, OP_B_PMAD, span);
        let done_slot = code.push_data(vec![0, 0], span);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit C54x program address"
        )]
        let true_addr = code.byte_offset as u16;
        let true_lbl = code.alloc_local_label();
        let true_idx = self.coder.emit(code, "ld", &[AsmCoder::imm(1), a], span);
        code.attach_local_label(true_idx, true_lbl);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit C54x program address"
        )]
        let done_addr = code.byte_offset as u16;
        #[expect(clippy::indexing_slicing, reason = "slots came from code.push_data")]
        {
            code.insts[true_slot].bytes = true_addr.to_le_bytes().to_vec();
            code.insts[done_slot].bytes = done_addr.to_le_bytes().to_vec();
        }
        let done_lbl = code.alloc_local_label();
        let store_idx = code.insts.len();
        Self::store_a_to_ar(code, dst, span);
        code.attach_local_label(store_idx, done_lbl);
        code.add_local_fixup(
            true_slot,
            LocalLabelFixup {
                offset: 0,
                width: 2,
                label_id: true_lbl,
                kind: RelocKind::Other(R_C54X_16),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        code.add_local_fixup(
            done_slot,
            LocalLabelFixup {
                offset: 0,
                width: 2,
                label_id: done_lbl,
                kind: RelocKind::Other(R_C54X_16),
                addend: 0,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        Self::emit_word(code, OP_B_PMAD, span);
        let idx = code.push_data(vec![0, 0], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        self.load_ar_to_acc(code, cond, "a", span);
        let off = code.byte_offset;
        Self::emit_word(code, OP_BC_ANEQ, span);
        let idx = code.push_data(vec![0, 0], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let word = checked_abs_branch_addr("TMS320C54x", target_offset, 1, 15)?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit 2-byte-aligned C54x program address"
        )]
        let addr16 = (word << 1) as u16;
        bytes.copy_from_slice(&addr16.to_le_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 2, RelocKind::Other(R_C54X_16)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        Self::emit_word(code, OP_CALL_PMAD, span);
        code.push_data_with_fixup(
            vec![0, 0],
            span,
            EmittedFixup {
                offset: 0,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(R_C54X_16),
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
        self.load_ar_to_acc(code, target_reg, "a", span);
        Self::emit_word(code, OP_CALA_A, span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    #[test]
    #[expect(
        clippy::indexing_slicing,
        reason = "unit test slices verified opcode window in emitted instruction stream"
    )]
    fn ashr_sign_extends_16bit_to_40bit_and_slt_flips_sign_bits() {
        let mut emitter = Tic54xEmitter {
            coder: AsmCoder::new(LirTarget::Tic54xElf, None),
        };
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut ashr_code = CodeEmitter::new();
        emitter.emit_alu(&mut ashr_code, CoreAluOp::AShr, 1, 1, 2, sp);
        let ashr_words: Vec<u16> = ashr_code
            .insts
            .iter()
            .flat_map(|i| {
                i.bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
            })
            .collect();
        // `ssbx sxm` = 0xf7b8, `ld a, 12, a` = 0xf44c, `ld a, -12, a` = 0xf454 (0xf440 | (-12 & 0x1f)).
        let sxm_pos = ashr_words.iter().position(|&w| w == 0xf7b8).unwrap();
        assert_eq!(
            &ashr_words[sxm_pos..sxm_pos + 5],
            &[0xf7b8, 0xf44c, 0xf44c, 0xf454, 0xf454]
        );

        let mut slt_code = CodeEmitter::new();
        emitter.emit_cmp(&mut slt_code, CmpKind::Slt, 1, 1, 2, sp);
        let slt_words: Vec<u16> = slt_code
            .insts
            .iter()
            .flat_map(|i| {
                i.bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
            })
            .collect();
        // `xor #0x8000, a` = [0xf050, 0x8000], `xor #0x8000, b` = [0xf350, 0x8000], before `sub b, a` (0xf620).
        let xor_a = slt_words
            .windows(2)
            .position(|w| w == [0xf050, 0x8000])
            .unwrap();
        let xor_b = slt_words
            .windows(2)
            .position(|w| w == [0xf350, 0x8000])
            .unwrap();
        let sub_ba = slt_words.iter().position(|&w| w == 0xf620).unwrap();
        assert!(xor_a < xor_b);
        assert!(xor_b < sub_ba);
    }

    #[expect(
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        reason = "unit test simulates emitted 16-bit little-endian TMS320C54x byte RMW sequence"
    )]
    fn run_c54x_byte_seq(code: &CodeEmitter, ar: &mut [u16; 8], mem: &mut [u8]) {
        let words: Vec<u16> = code
            .insts
            .iter()
            .flat_map(|i| {
                i.bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
            })
            .collect();
        let mut acc = [0u64; 2];
        let mut pc = 0usize; // word index (byte offset = pc * 2)
        while pc < words.len() {
            let w = words[pc];
            pc += 1;
            if (w & 0xfef8) == 0x4810 {
                // ldm arN, acc
                acc[usize::from((w >> 8) & 1)] = u64::from(ar[usize::from(w & 7)]);
            } else if (w & 0xfff8) == OP_STLM_A_BASE {
                // stlm a, arN
                ar[usize::from(w & 7)] = acc[0] as u16;
            } else if (w & 0xfff8) == 0x4a10 {
                // pshm arN
                ar[7] = ar[7].wrapping_sub(2);
                let sp = usize::from(ar[7]);
                mem[sp..sp + 2].copy_from_slice(&ar[usize::from(w & 7)].to_le_bytes());
            } else if (w & 0xfff8) == 0x8a10 {
                // popm arN
                let sp = usize::from(ar[7]);
                ar[usize::from(w & 7)] = u16::from_le_bytes([mem[sp], mem[sp + 1]]);
                ar[7] = ar[7].wrapping_add(2);
            } else if w == 0xf000 {
                // add #lk, a
                let lk = u64::from(words[pc]);
                pc += 1;
                acc[0] = acc[0].wrapping_add(lk);
            } else if w == 0xf030 || w == 0xf330 {
                // and #lk, a / b
                let lk = u64::from(words[pc]);
                pc += 1;
                let dst = usize::from(w == 0xf330);
                acc[dst] = (acc[dst] & 0xffff) & lk;
            } else if w == 0xf2a0 {
                // or b, a
                acc[0] |= acc[1];
            } else if (w & 0xfef8) == 0x1280 {
                // ldu *arN, acc (unsigned 16-bit load)
                let addr = usize::from(ar[usize::from(w & 7)]);
                assert_eq!(addr % 2, 0, "C54x aligned 16-bit load");
                acc[usize::from((w >> 8) & 1)] =
                    u64::from(u16::from_le_bytes([mem[addr], mem[addr + 1]]));
            } else if (w & 0xfef8) == 0x8080 {
                // stl acc, *arN
                let addr = usize::from(ar[usize::from(w & 7)]);
                assert_eq!(addr % 2, 0, "C54x aligned 16-bit store");
                let v = (acc[usize::from((w >> 8) & 1)] as u16).to_le_bytes();
                mem[addr..addr + 2].copy_from_slice(&v);
            } else if (w & 0xfce0) == 0xf440 {
                // ld src, shift5, dst
                let src = usize::from((w >> 9) & 1);
                let dst = usize::from((w >> 8) & 1);
                let raw5 = (w & 0x1f) as u8;
                let sh = if (raw5 & 0x10) != 0 {
                    (raw5 | 0xe0).cast_signed()
                } else {
                    raw5.cast_signed()
                };
                acc[dst] = if sh >= 0 {
                    acc[src].wrapping_shl(u32::from(sh.cast_unsigned()))
                } else {
                    acc[src].wrapping_shr(u32::from(sh.wrapping_neg().cast_unsigned()))
                };
            } else if w == OP_B_PMAD {
                let target_bytes = usize::from(words[pc]);
                pc = target_bytes / 2;
            } else {
                // OP_BC_BEQ / OP_BC_ANEQ
                let target_bytes = usize::from(words[pc]);
                pc += 1;
                let taken = if w == OP_BC_BEQ {
                    acc[1] == 0
                } else {
                    assert_eq!(w, OP_BC_ANEQ, "unexpected C54x word {w:#06x}");
                    acc[0] != 0
                };
                if taken {
                    pc = target_bytes / 2;
                }
            }
        }
    }

    #[test]
    fn subword_b1_store_preserves_adjacent_byte_and_roundtrips_even_and_odd() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Tic54xEmitter {
            coder: AsmCoder::new(LirTarget::Tic54xElf, None),
        };

        for (lane, src_reg) in [(0_i32, 4_u8), (1_i32, 5_u8)] {
            let mut mem = [0u8; 64];
            mem[16..18].copy_from_slice(&[0x80, 0xfe]);
            let mut ar = [0u16; 8];
            ar[1] = 16; // base
            ar[4] = 0x12ab; // scratch ar4
            ar[5] = 0x34cd; // scratch ar5
            ar[7] = 56; // SP

            let mut st = CodeEmitter::new();
            em.emit_store(&mut st, src_reg, 1, lane, MemSize::B1, sp);
            run_c54x_byte_seq(&st, &mut ar, &mut mem);
            // Adjacent byte in [16..18] preserved; ar4, ar5, and SP restored.
            if lane == 0 {
                assert_eq!(&mem[16..18], &[0xab, 0xfe]);
            } else {
                assert_eq!(&mem[16..18], &[0x80, 0xcd]);
            }
            assert_eq!(ar[4], 0x12ab);
            assert_eq!(ar[5], 0x34cd);
            assert_eq!(ar[7], 56);

            let mut ld = CodeEmitter::new();
            em.emit_load(&mut ld, 2, 1, lane, MemSize::B1, sp);
            run_c54x_byte_seq(&ld, &mut ar, &mut mem);
            assert_eq!(ar[2], if lane == 0 { 0xab } else { 0xcd });
            assert_eq!(ar[5], 0x34cd);
            assert_eq!(ar[7], 56);
        }
    }

    #[test]
    fn patch_branch_rejects_overflow_and_odd_target() {
        let mut em = Tic54xEmitter {
            coder: AsmCoder::new(LirTarget::Tic54xElf, None),
        };
        let mut buf = [0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0xfffe, false).is_ok());
        assert_eq!(buf, [0xfe, 0xff]);
        assert!(em.patch_branch(&mut buf, 0, 0x1_0000, false).is_err());
        assert!(em.patch_branch(&mut buf, 0, 0x101, false).is_err());
    }
}

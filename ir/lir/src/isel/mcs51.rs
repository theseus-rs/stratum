//! Intel MCS-51 / 8051 (`mcs51-unknown-elf`) hardware instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc, LocalLabelFixup};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::accum::{ACCUM_FP, ACCUM_SP};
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
    emit_generic_function(module, func, Mcs51Emitter { base_addr })
}

struct Mcs51Emitter {
    base_addr: u64,
}

const M51_TMP_HI: u8 = 0x30;
const M51_TMP_LO: u8 = 0x31;
const M51_VAL_HI: u8 = 0x32;
const M51_VAL_LO: u8 = 0x33;

impl Mcs51Emitter {
    const fn hi(r: u8) -> u8 {
        0x20 + r * 2
    }

    const fn lo(r: u8) -> u8 {
        0x21 + r * 2
    }

    fn emit(code: &mut CodeEmitter, bytes: &[u8], span: Span) -> usize {
        code.push(bytes.to_vec(), span)
    }

    /// Sets `DPTR (0x83:0x82) = reg(base) + offset`.
    fn set_dptr(code: &mut CodeEmitter, base: u8, offset: i32, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "16-bit XDATA offset"
        )]
        let [hi, lo] = (offset as u16).to_be_bytes();
        Self::emit(code, &[0xe5, Self::lo(base)], span); // MOV A, base_lo
        Self::emit(code, &[0x24, lo], span); // ADD A, #lo (sets CY)
        Self::emit(code, &[0xf5, 0x82], span); // MOV DPL, A
        Self::emit(code, &[0xe5, Self::hi(base)], span); // MOV A, base_hi
        Self::emit(code, &[0x34, hi], span); // ADDC A, #hi
        Self::emit(code, &[0xf5, 0x83], span); // MOV DPH, A
    }
}

impl TargetEmitter for Mcs51Emitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        0
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // Push old FP onto 8051 IRAM stack (PUSH dir = 0xC0 d); FP = SP; SP -= alloc_size.
        Self::emit(code, &[0xc0, Self::hi(ACCUM_FP)], span);
        Self::emit(code, &[0xc0, Self::lo(ACCUM_FP)], span);
        Self::emit(code, &[0xe5, Self::hi(ACCUM_SP)], span);
        Self::emit(code, &[0xf5, Self::hi(ACCUM_FP)], span);
        Self::emit(code, &[0xe5, Self::lo(ACCUM_SP)], span);
        Self::emit(code, &[0xf5, Self::lo(ACCUM_FP)], span);
        #[expect(clippy::cast_possible_truncation, reason = "16-bit frame size")]
        let [hi, lo] = (alloc_size as u16).to_be_bytes();
        Self::emit(code, &[0x75, 0xd0, 0x00], span); // CLR C (MOV PSW, #0)
        Self::emit(code, &[0xe5, Self::lo(ACCUM_SP)], span);
        Self::emit(code, &[0x94, lo], span); // SUBB A, #lo
        Self::emit(code, &[0xf5, Self::lo(ACCUM_SP)], span);
        Self::emit(code, &[0xe5, Self::hi(ACCUM_SP)], span);
        Self::emit(code, &[0x94, hi], span); // SUBB A, #hi
        Self::emit(code, &[0xf5, Self::hi(ACCUM_SP)], span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit(code, &[0xe5, Self::hi(ACCUM_FP)], span);
        Self::emit(code, &[0xf5, Self::hi(ACCUM_SP)], span);
        Self::emit(code, &[0xe5, Self::lo(ACCUM_FP)], span);
        Self::emit(code, &[0xf5, Self::lo(ACCUM_SP)], span);
        Self::emit(code, &[0xd0, Self::lo(ACCUM_FP)], span); // POP lo
        Self::emit(code, &[0xd0, Self::hi(ACCUM_FP)], span); // POP hi
        Self::emit(code, &[0x22], span); // RET
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, &[0x00], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, &[0xa5], span); // 8051 reserved halt sentinel
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "16-bit big-endian immediate"
        )]
        let [hi, lo] = (imm as u16).to_be_bytes();
        Self::emit(code, &[0x75, Self::hi(dst), hi], span); // MOV dir, #hi
        Self::emit(code, &[0x75, Self::lo(dst), lo], span); // MOV dir, #lo
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit(code, &[0xe5, Self::hi(src)], span);
        Self::emit(code, &[0xf5, Self::hi(dst)], span);
        Self::emit(code, &[0xe5, Self::lo(src)], span);
        Self::emit(code, &[0xf5, Self::lo(dst)], span);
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
            vec![0x75, Self::hi(dst), 0],
            span,
            EmittedFixup {
                offset: 2,
                width: 1,
                target,
                kind: RelocKind::Other(21), // hi8
                addend,
                pc_relative: Some(false),
            },
        );
        code.push_with_fixup(
            vec![0x75, Self::lo(dst), 0],
            span,
            EmittedFixup {
                offset: 2,
                width: 1,
                target,
                kind: RelocKind::Other(20), // lo8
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
        Self::set_dptr(code, base, offset, span);
        Self::emit(code, &[0xe0], span); // MOVX A, @DPTR
        if matches!(size, MemSize::B1) {
            Self::emit(code, &[0xf5, Self::lo(dst)], span);
            Self::emit(code, &[0x75, Self::hi(dst), 0x00], span);
        } else {
            Self::emit(code, &[0xf5, M51_TMP_HI], span);
            Self::emit(code, &[0xa3], span); // INC DPTR
            Self::emit(code, &[0xe0], span); // lo byte
            Self::emit(code, &[0xf5, Self::lo(dst)], span);
            Self::emit(code, &[0xe5, M51_TMP_HI], span);
            Self::emit(code, &[0xf5, Self::hi(dst)], span);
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
        Self::emit(code, &[0xe5, Self::hi(src)], span);
        Self::emit(code, &[0xf5, M51_VAL_HI], span);
        Self::emit(code, &[0xe5, Self::lo(src)], span);
        Self::emit(code, &[0xf5, M51_VAL_LO], span);
        Self::set_dptr(code, base, offset, span);
        if !matches!(size, MemSize::B1) {
            Self::emit(code, &[0xe5, M51_VAL_HI], span);
            Self::emit(code, &[0xf0], span);
            Self::emit(code, &[0xa3], span); // INC DPTR
        }
        Self::emit(code, &[0xe5, M51_VAL_LO], span);
        Self::emit(code, &[0xf0], span); // MOVX @DPTR, A
    }

    #[expect(
        clippy::too_many_lines,
        reason = "16-bit software ALU sequences for MCS-51"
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
        match op {
            CoreAluOp::Add => {
                Self::emit(code, &[0xe5, Self::lo(rhs)], span);
                Self::emit(code, &[0xf8], span); // MOV R0, A
                Self::emit(code, &[0xe5, Self::lo(lhs)], span);
                Self::emit(code, &[0x28], span); // ADD A, R0
                Self::emit(code, &[0xf5, M51_TMP_LO], span);
                Self::emit(code, &[0xe5, Self::hi(rhs)], span);
                Self::emit(code, &[0xf8], span);
                Self::emit(code, &[0xe5, Self::hi(lhs)], span);
                Self::emit(code, &[0x38], span); // ADDC A, R0
                Self::emit(code, &[0xf5, Self::hi(dst)], span);
                Self::emit(code, &[0xe5, M51_TMP_LO], span);
                Self::emit(code, &[0xf5, Self::lo(dst)], span);
            }
            CoreAluOp::Sub => {
                Self::emit(code, &[0x75, 0xd0, 0x00], span); // CLR C
                Self::emit(code, &[0xe5, Self::lo(rhs)], span);
                Self::emit(code, &[0xf8], span);
                Self::emit(code, &[0xe5, Self::lo(lhs)], span);
                Self::emit(code, &[0x98], span); // SUBB A, R0
                Self::emit(code, &[0xf5, M51_TMP_LO], span);
                Self::emit(code, &[0xe5, Self::hi(rhs)], span);
                Self::emit(code, &[0xf8], span);
                Self::emit(code, &[0xe5, Self::hi(lhs)], span);
                Self::emit(code, &[0x98], span); // SUBB A, R0
                Self::emit(code, &[0xf5, Self::hi(dst)], span);
                Self::emit(code, &[0xe5, M51_TMP_LO], span);
                Self::emit(code, &[0xf5, Self::lo(dst)], span);
            }
            CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let op_r0 = match op {
                    CoreAluOp::And => 0x58,
                    CoreAluOp::Or => 0x48,
                    _ => 0x68,
                };
                Self::emit(code, &[0xe5, Self::lo(rhs)], span);
                Self::emit(code, &[0xf8], span);
                Self::emit(code, &[0xe5, Self::lo(lhs)], span);
                Self::emit(code, &[op_r0], span);
                Self::emit(code, &[0xf5, M51_TMP_LO], span);
                Self::emit(code, &[0xe5, Self::hi(rhs)], span);
                Self::emit(code, &[0xf8], span);
                Self::emit(code, &[0xe5, Self::hi(lhs)], span);
                Self::emit(code, &[op_r0], span);
                Self::emit(code, &[0xf5, Self::hi(dst)], span);
                Self::emit(code, &[0xe5, M51_TMP_LO], span);
                Self::emit(code, &[0xf5, Self::lo(dst)], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                Self::emit(code, &[0xe5, Self::hi(lhs)], span);
                Self::emit(code, &[0xf5, M51_TMP_HI], span);
                Self::emit(code, &[0xe5, Self::lo(lhs)], span);
                Self::emit(code, &[0xf5, M51_TMP_LO], span);
                Self::emit(code, &[0xe5, Self::lo(rhs)], span);
                Self::emit(code, &[0x54, 0x0f], span); // ANL A, #15
                Self::emit(code, &[0xf9], span); // MOV R1, A
                let jz_idx = Self::emit(code, &[0x60, 0x00], span); // JZ done
                let jz_after = code.byte_offset;
                let loop_off = jz_after;
                if op == CoreAluOp::Shl {
                    // hi = (hi << 1) | (lo >> 7); lo = (lo << 1)
                    Self::emit(code, &[0xe5, M51_TMP_HI], span);
                    Self::emit(code, &[0x23], span); // RL A
                    Self::emit(code, &[0x54, 0xfe], span); // ANL A, #0xfe
                    Self::emit(code, &[0xf8], span); // R0 = hi << 1
                    Self::emit(code, &[0xe5, M51_TMP_LO], span);
                    Self::emit(code, &[0x23], span); // RL A (bit7 -> bit0)
                    Self::emit(code, &[0x54, 0x01], span);
                    Self::emit(code, &[0x48], span); // ORL A, R0
                    Self::emit(code, &[0xf5, M51_TMP_HI], span);
                    Self::emit(code, &[0xe5, M51_TMP_LO], span);
                    Self::emit(code, &[0x23], span);
                    Self::emit(code, &[0x54, 0xfe], span);
                    Self::emit(code, &[0xf5, M51_TMP_LO], span);
                } else {
                    // lo = (lo >> 1) | ((hi & 1) << 7); hi = (hi >> 1) [| (old_hi & 0x80)]
                    Self::emit(code, &[0xe5, M51_TMP_LO], span);
                    Self::emit(code, &[0x03], span); // RR A
                    Self::emit(code, &[0x54, 0x7f], span);
                    Self::emit(code, &[0xf8], span); // R0 = lo >> 1
                    Self::emit(code, &[0xe5, M51_TMP_HI], span);
                    Self::emit(code, &[0x03], span); // RR A (bit0 -> bit7)
                    Self::emit(code, &[0x54, 0x80], span);
                    Self::emit(code, &[0x48], span); // ORL A, R0
                    Self::emit(code, &[0xf5, M51_TMP_LO], span);
                    Self::emit(code, &[0xe5, M51_TMP_HI], span);
                    if op == CoreAluOp::AShr {
                        Self::emit(code, &[0x54, 0x80], span);
                        Self::emit(code, &[0xf8], span); // R0 = sign bit
                        Self::emit(code, &[0xe5, M51_TMP_HI], span);
                        Self::emit(code, &[0x03], span);
                        Self::emit(code, &[0x54, 0x7f], span);
                        Self::emit(code, &[0x48], span); // ORL A, R0
                    } else {
                        Self::emit(code, &[0x03], span);
                        Self::emit(code, &[0x54, 0x7f], span);
                    }
                    Self::emit(code, &[0xf5, M51_TMP_HI], span);
                }
                let djnz_after = code.byte_offset + 2;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short 8051 DJNZ loop"
                )]
                let back = (loop_off as i64 - djnz_after as i64) as i8;
                Self::emit(code, &[0xd9, back.cast_unsigned()], span); // DJNZ R1, loop
                let done_off = code.byte_offset;
                #[expect(
                    clippy::cast_possible_wrap,
                    clippy::cast_possible_truncation,
                    reason = "short forward JZ"
                )]
                let fwd = (done_off as i64 - jz_after as i64) as i8;
                #[expect(clippy::indexing_slicing, reason = "JZ is 2 bytes")]
                {
                    code.insts[jz_idx].bytes[1] = fwd.cast_unsigned();
                }
                Self::emit(code, &[0xe5, M51_TMP_HI], span);
                Self::emit(code, &[0xf5, Self::hi(dst)], span);
                Self::emit(code, &[0xe5, M51_TMP_LO], span);
                Self::emit(code, &[0xf5, Self::lo(dst)], span);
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
        match pred {
            CmpKind::Eq => {
                Self::emit(code, &[0xe5, Self::lo(rhs)], span);
                Self::emit(code, &[0xf8], span);
                Self::emit(code, &[0xe5, Self::lo(lhs)], span);
                Self::emit(code, &[0x68], span); // XRL A, R0
                Self::emit(code, &[0xf5, M51_TMP_LO], span);
                Self::emit(code, &[0xe5, Self::hi(rhs)], span);
                Self::emit(code, &[0xf8], span);
                Self::emit(code, &[0xe5, Self::hi(lhs)], span);
                Self::emit(code, &[0x68], span);
                Self::emit(code, &[0xf8], span);
                Self::emit(code, &[0xe5, M51_TMP_LO], span);
                Self::emit(code, &[0x48], span); // ORL A, R0
                Self::emit(code, &[0x70, 0x04], span); // JNZ +4 (skip MOV A,#1 + SJMP +2)
                Self::emit(code, &[0x74, 0x01], span);
                Self::emit(code, &[0x80, 0x02], span); // SJMP +2
                Self::emit(code, &[0x74, 0x00], span);
                Self::emit(code, &[0xf5, Self::lo(dst)], span);
                Self::emit(code, &[0x75, Self::hi(dst), 0x00], span);
            }
            CmpKind::Ult | CmpKind::Slt => {
                // 16-bit SUBB (lhs - rhs): final CY = 1 iff lhs <u rhs!
                Self::emit(code, &[0xe5, Self::hi(lhs)], span);
                if pred == CmpKind::Slt {
                    Self::emit(code, &[0x64, 0x80], span);
                }
                Self::emit(code, &[0xf5, M51_TMP_HI], span);
                Self::emit(code, &[0xe5, Self::hi(rhs)], span);
                if pred == CmpKind::Slt {
                    Self::emit(code, &[0x64, 0x80], span);
                }
                Self::emit(code, &[0xf5, M51_VAL_HI], span);

                Self::emit(code, &[0x75, 0xd0, 0x00], span); // CLR C
                Self::emit(code, &[0xe5, Self::lo(rhs)], span);
                Self::emit(code, &[0xf8], span);
                Self::emit(code, &[0xe5, Self::lo(lhs)], span);
                Self::emit(code, &[0x98], span); // SUBB A, R0
                Self::emit(code, &[0xe5, M51_VAL_HI], span);
                Self::emit(code, &[0xf8], span);
                Self::emit(code, &[0xe5, M51_TMP_HI], span);
                Self::emit(code, &[0x98], span); // SUBB A, R0 (CY = 1 iff lhs < rhs)
                Self::emit(code, &[0x50, 0x04], span); // JNC +4 (skip MOV A,#1 + SJMP +2)
                Self::emit(code, &[0x74, 0x01], span);
                Self::emit(code, &[0x80, 0x02], span);
                Self::emit(code, &[0x74, 0x00], span);
                Self::emit(code, &[0xf5, Self::lo(dst)], span);
                Self::emit(code, &[0x75, Self::hi(dst), 0x00], span);
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit(code, &[0x02, 0, 0], span); // LJMP addr16
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::emit(code, &[0xe5, Self::hi(cond)], span);
        Self::emit(code, &[0xf8], span); // MOV R0, A
        Self::emit(code, &[0xe5, Self::lo(cond)], span);
        Self::emit(code, &[0x48], span); // ORL A, R0
        Self::emit(code, &[0x60, 0x03], span); // JZ +3 (skip 3-byte LJMP)
        self.emit_jump(code, span)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "8051 LJMP addr16 is always 3 bytes"
    )]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit big-endian code address"
        )]
        let addr = checked_abs_branch_addr(
            "MCS-51",
            self.base_addr.saturating_add(target_offset),
            0,
            16,
        )? as u16;
        bytes[1..3].copy_from_slice(&addr.to_be_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((1, 2, RelocKind::Other(1)))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            vec![0x12, 0, 0], // LCALL addr16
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
        // 8051 RET pops hi then lo. Push ret_lo, ret_hi, target_lo, target_hi, then RET.
        let ret_lbl = code.alloc_local_label();
        let lo_idx = Self::emit(code, &[0x75, M51_TMP_LO, 0x00], span); // MOV M51_TMP_LO, #ret_lo
        code.add_local_fixup(
            lo_idx,
            LocalLabelFixup {
                offset: 2,
                width: 1,
                label_id: ret_lbl,
                kind: RelocKind::Other(20),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        let hi_idx = Self::emit(code, &[0x75, M51_TMP_HI, 0x00], span); // MOV M51_TMP_HI, #ret_hi
        code.add_local_fixup(
            hi_idx,
            LocalLabelFixup {
                offset: 2,
                width: 1,
                label_id: ret_lbl,
                kind: RelocKind::Other(21),
                addend: 0,
                pc_relative: Some(false),
            },
        );
        Self::emit(code, &[0xc0, M51_TMP_LO], span); // PUSH ret_lo
        Self::emit(code, &[0xc0, M51_TMP_HI], span); // PUSH ret_hi
        Self::emit(code, &[0xc0, Self::lo(target_reg)], span); // PUSH target_lo
        Self::emit(code, &[0xc0, Self::hi(target_reg)], span); // PUSH target_hi
        Self::emit(code, &[0x22], span); // RET -> jumps to target_reg
        let ret_off = code.byte_offset;
        let ret_idx = Self::emit(code, &[0x00], span); // NOP (ret_lbl)
        code.attach_local_label(ret_idx, ret_lbl);
        #[expect(clippy::cast_possible_truncation, reason = "16-bit 8051 code address")]
        let ret_addr = self.base_addr.wrapping_add(ret_off) as u16;
        let [rhi, rlo] = ret_addr.to_be_bytes();
        #[expect(clippy::indexing_slicing, reason = "MOV dir, #imm is 3 bytes")]
        {
            code.insts[lo_idx].bytes[2] = rlo;
            code.insts[hi_idx].bytes[2] = rhi;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;

    #[test]
    fn patch_branch_rejects_16bit_overflow() {
        let mut em = Mcs51Emitter { base_addr: 0 };
        let mut buf = [0x02, 0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0xffff, false).is_ok());
        assert_eq!(buf, [0x02, 0xff, 0xff]);
        assert!(matches!(
            em.patch_branch(&mut buf, 0, 0x1_0000, false),
            Err(Error::Codegen(_))
        ));

        let mut high_base = Mcs51Emitter { base_addr: 0xfff0 };
        assert!(matches!(
            high_base.patch_branch(&mut buf, 0, 0x10, false),
            Err(Error::Codegen(_))
        ));
    }
}

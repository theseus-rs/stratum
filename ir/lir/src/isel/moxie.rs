//! Moxie (`moxie-unknown-elf`) 32-bit big-endian hardware instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(
    module: &LirModule,
    func: &LirFunction,
    base_addr: u64,
) -> Result<EmittedFunc> {
    emit_generic_function(module, func, MoxieEmitter { base_addr })
}

struct MoxieEmitter {
    base_addr: u64,
}

const MOXIE_SP: u8 = 1;
const MOXIE_TMP: u8 = 13; // $r11 reserved emitter temp (outside allocatable & scratch regs)

impl MoxieEmitter {
    fn emit_f1(code: &mut CodeEmitter, op: u8, a: u8, b: u8, span: Span) -> usize {
        code.push(vec![op, ((a & 0x0f) << 4) | (b & 0x0f)], span)
    }

    fn emit_f1_u16(code: &mut CodeEmitter, op: u8, a: u8, b: u8, imm: u16, span: Span) -> usize {
        let [hi, lo] = imm.to_be_bytes();
        code.push(vec![op, ((a & 0x0f) << 4) | (b & 0x0f), hi, lo], span)
    }

    fn emit_f1_u32(code: &mut CodeEmitter, op: u8, a: u8, imm: u32, span: Span) -> usize {
        let [b0, b1, b2, b3] = imm.to_be_bytes();
        code.push(vec![op, (a & 0x0f) << 4, b0, b1, b2, b3], span)
    }

    fn prepare_addr(code: &mut CodeEmitter, base: u8, offset: i32, span: Span) -> (u8, u16) {
        if let Ok(off16) = i16::try_from(offset) {
            (base, off16.cast_unsigned())
        } else {
            Self::emit_f1_u32(code, 0x01, MOXIE_TMP, offset.cast_unsigned(), span);
            Self::emit_f1(code, 0x05, MOXIE_TMP, base, span);
            (MOXIE_TMP, 0)
        }
    }

    fn emit_alu_op(code: &mut CodeEmitter, op: u8, dst: u8, lhs: u8, rhs: u8, span: Span) {
        if dst == lhs {
            Self::emit_f1(code, op, dst, rhs, span);
        } else if dst == rhs {
            // Push rhs onto Moxie stack, copy lhs -> dst, pop rhs into lhs? No, preserve lhs:
            // push lhs, move lhs -> dst, op dst, rhs? Wait: if dst == rhs:
            // push rhs (onto $sp), mov dst, lhs, push lhs, pop $sp -> lhs (now lhs=old_rhs), op dst, lhs, pop lhs!
            // Simpler: use push $sp, rhs (0x06, sp, rhs); mov dst, lhs; push $sp, lhs;
            // pop $sp, lhs (wait: stack order!).
            Self::emit_f1(code, 0x06, MOXIE_SP, lhs, span); // push lhs
            Self::emit_f1(code, 0x06, MOXIE_SP, rhs, span); // push rhs
            Self::emit_f1(code, 0x02, dst, lhs, span); // dst = lhs
            Self::emit_f1(code, 0x07, MOXIE_SP, lhs, span); // lhs = old rhs
            Self::emit_f1(code, op, dst, lhs, span); // dst = old_lhs op old_rhs
            Self::emit_f1(code, 0x07, MOXIE_SP, lhs, span); // restore lhs
        } else {
            Self::emit_f1(code, 0x02, dst, lhs, span);
            Self::emit_f1(code, op, dst, rhs, span);
        }
    }
}

impl TargetEmitter for MoxieEmitter {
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
        Self::emit_f1_u32(code, 0x01, 14, alloc_size, span); // ldi.l $r12, alloc_size
        Self::emit_f1(code, 0x29, MOXIE_SP, 14, span); // sub $sp, $r12
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        Self::emit_f1(code, 0x04, 0, 0, span); // ret (restores $fp, $sp, $pc)
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_f1(code, 0x0f, 0, 0, span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit_f1(code, 0x35, 0, 0, span); // brk
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit Moxie immediate")]
        Self::emit_f1_u32(code, 0x01, dst, imm as u32, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit_f1(code, 0x02, dst, src, span);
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
            vec![0x01, (dst & 0x0f) << 4, 0, 0, 0, 0],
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
        let op = match size {
            MemSize::B1 => 0x36,               // ldo.b
            MemSize::B2 => 0x38,               // ldo.s
            MemSize::B4 | MemSize::B8 => 0x0c, // ldo.l
        };
        let (eff_base, off16) = Self::prepare_addr(code, base, offset, span);
        Self::emit_f1_u16(code, op, dst, eff_base, off16, span);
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
        let op = match size {
            MemSize::B1 => 0x37,               // sto.b
            MemSize::B2 => 0x39,               // sto.s
            MemSize::B4 | MemSize::B8 => 0x0d, // sto.l
        };
        let (eff_base, off16) = Self::prepare_addr(code, base, offset, span);
        Self::emit_f1_u16(code, op, eff_base, src, off16, span);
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
        let opc = match op {
            CoreAluOp::Add => 0x05,
            CoreAluOp::Sub => 0x29,
            CoreAluOp::And => 0x26,
            CoreAluOp::Or => 0x2b,
            CoreAluOp::Xor => 0x2e,
            CoreAluOp::Shl => 0x28,
            CoreAluOp::LShr => 0x27,
            CoreAluOp::AShr => 0x2d,
        };
        Self::emit_alu_op(code, opc, dst, lhs, rhs, span);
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
        let opc = match op {
            MulDivOp::Mul => 0x2f,
            MulDivOp::SDiv => 0x31,
            MulDivOp::UDiv => 0x32,
            MulDivOp::SRem => 0x33,
            MulDivOp::URem => 0x34,
        };
        Self::emit_alu_op(code, opc, dst, lhs, rhs, span);
        true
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
        let br_cond: u16 = match pred {
            CmpKind::Eq => 0,  // beq
            CmpKind::Slt => 2, // blt
            CmpKind::Ult => 4, // bltu
        };
        Self::emit_f1(code, 0x0e, lhs, rhs, span); // cmp lhs, rhs
        Self::emit_f1_u32(code, 0x01, dst, 1, span); // ldi.l dst, 1 (preserves cc)
        let br_word: u16 = 0xc000 | (br_cond << 10) | 1; // skip next 2-byte `dec`
        code.push(br_word.to_be_bytes().to_vec(), span);
        let dec_word: u16 = 0x9000 | (u16::from(dst) << 8) | 1; // dec dst, 1
        code.push(dec_word.to_be_bytes().to_vec(), span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit_f1_u32(code, 0x1a, 0, 0, span); // jmpa addr32
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        Self::emit_f1_u32(code, 0x01, MOXIE_TMP, 0, span);
        Self::emit_f1(code, 0x0e, cond, MOXIE_TMP, span); // cmp cond, 0
        let beq_skip: u16 = 0xc000 | 3; // beq +6 bytes (3 halfwords = skip 6-byte jmpa)
        code.push(beq_skip.to_be_bytes().to_vec(), span);
        self.emit_jump(code, span)
    }

    #[expect(clippy::indexing_slicing, reason = "Moxie jmpa is always 6 bytes")]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit Moxie code address")]
        let addr = self.base_addr.wrapping_add(target_offset) as u32;
        bytes[2..6].copy_from_slice(&addr.to_be_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((2, 4, RelocKind::Absolute32))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            vec![0x03, 0x00, 0, 0, 0, 0],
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
        Self::emit_f1(code, 0x19, target_reg, 0, span); // jsr target_reg
        Ok(())
    }
}

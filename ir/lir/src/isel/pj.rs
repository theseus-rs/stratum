//! picoJava (`pj`) instruction selection — 32-bit big-endian stack architecture with local-variable
//! frame slots `l0..l15` (`l14` FP, `l15` SP).

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

const FP: u8 = 14;
const SP: u8 = 15;
const R_PJ_DATA_DIR32_LO: u32 = 2;
const R_PJ_DATA_DIR32_HI: u32 = 3;

/// Emits machine code for a framed picoJava function.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        PjEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct PjEmitter {
    coder: AsmCoder,
}

impl PjEmitter {
    fn push_local(&mut self, em: &mut CodeEmitter, r: u8, span: Span) {
        self.coder
            .emit(em, "iload", &[AsmCoder::imm(i128::from(r))], span);
    }

    fn pop_local(&mut self, em: &mut CodeEmitter, r: u8, span: Span) {
        self.coder
            .emit(em, "istore", &[AsmCoder::imm(i128::from(r))], span);
    }

    fn push_imm32(&mut self, em: &mut CodeEmitter, val: u32, span: Span) {
        let lo = (val & 0xffff) as u16;
        let lo_signed = lo.cast_signed();
        self.coder
            .emit(em, "sipush", &[AsmCoder::imm(i128::from(lo_signed))], span);
        let hi = (val >> 16) as u16;
        let sign_ext_hi = if lo_signed < 0 { 0xffff } else { 0 };
        if hi != sign_ext_hi {
            self.coder
                .emit(em, "sethi", &[AsmCoder::imm(i128::from(hi))], span);
        }
    }

    fn push_addr(&mut self, em: &mut CodeEmitter, base: u8, offset: i32, span: Span) {
        self.push_local(em, base, span);
        if offset != 0 {
            self.push_imm32(em, offset.cast_unsigned(), span);
            self.coder.emit(em, "iadd", &[], span);
        }
    }

    fn push_sym(&mut self, em: &mut CodeEmitter, target: LirSymbolRef, addend: i64, span: Span) {
        self.coder.emit_fixup(
            em,
            "sipush",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 1,
                width: 2,
                target,
                kind: RelocKind::Other(R_PJ_DATA_DIR32_LO),
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        self.coder.emit_fixup(
            em,
            "sethi",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 1,
                width: 2,
                target,
                kind: RelocKind::Other(R_PJ_DATA_DIR32_HI),
                addend,
                pc_relative: Some(false),
            },
            span,
        );
    }
}

impl TargetEmitter for PjEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        4 // [FP+0] = saved FP (4B); caller stack args begin at [FP+4]
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        self.push_local(code, SP, span);
        self.push_imm32(code, 4, span);
        self.coder.emit(code, "isub", &[], span);
        self.pop_local(code, SP, span);
        self.push_local(code, FP, span);
        self.push_local(code, SP, span);
        self.coder.emit(code, "store_word", &[], span);
        self.emit_mov_reg(code, FP, SP, span);
        self.push_local(code, SP, span);
        self.push_imm32(code, alloc_size, span);
        self.coder.emit(code, "isub", &[], span);
        self.pop_local(code, SP, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_mov_reg(code, SP, FP, span);
        self.push_local(code, SP, span);
        self.coder.emit(code, "load_word", &[], span);
        self.pop_local(code, FP, span);
        self.push_local(code, SP, span);
        self.push_imm32(code, 4, span);
        self.coder.emit(code, "iadd", &[], span);
        self.pop_local(code, SP, span);
        self.push_local(code, 0, span);
        self.coder.emit(code, "ireturn", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "breakpoint", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit picoJava immediate")]
        let imm32 = imm as u32;
        self.push_imm32(code, imm32, span);
        self.pop_local(code, dst, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        self.push_local(code, src, span);
        self.pop_local(code, dst, span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        self.push_sym(code, target, addend, span);
        self.pop_local(code, dst, span);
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
        self.push_addr(code, base, offset, span);
        let mn = match size {
            MemSize::B1 => "load_ubyte",
            MemSize::B2 => "load_char",
            MemSize::B4 | MemSize::B8 => "load_word",
        };
        self.coder.emit(code, mn, &[], span);
        self.pop_local(code, dst, span);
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
        self.push_local(code, src, span);
        self.push_addr(code, base, offset, span);
        let mn = match size {
            MemSize::B1 => "store_byte",
            MemSize::B2 => "store_short",
            MemSize::B4 | MemSize::B8 => "store_word",
        };
        self.coder.emit(code, mn, &[], span);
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
        self.push_local(code, lhs, span);
        self.push_local(code, rhs, span);
        let mn = match op {
            CoreAluOp::Add => "iadd",
            CoreAluOp::Sub => "isub",
            CoreAluOp::And => "iand",
            CoreAluOp::Or => "ior",
            CoreAluOp::Xor => "ixor",
            CoreAluOp::Shl => "ishl",
            CoreAluOp::LShr => "iushr",
            CoreAluOp::AShr => "ishr",
        };
        self.coder.emit(code, mn, &[], span);
        self.pop_local(code, dst, span);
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
        let mn = match op {
            MulDivOp::Mul => "imul",
            MulDivOp::SDiv => "idiv",
            MulDivOp::SRem => "irem",
            MulDivOp::UDiv | MulDivOp::URem => return false,
        };
        self.push_local(code, lhs, span);
        self.push_local(code, rhs, span);
        self.coder.emit(code, mn, &[], span);
        self.pop_local(code, dst, span);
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
        self.push_local(code, lhs, span);
        self.push_local(code, rhs, span);
        // Skip `branch(3) + iconst_0(1) + goto(3)` = +7 bytes to `iconst_1`.
        match pred {
            CmpKind::Eq => self
                .coder
                .emit(code, "if_icmpeq", &[AsmCoder::imm(7)], span),
            CmpKind::Slt => self
                .coder
                .emit(code, "if_icmplt", &[AsmCoder::imm(7)], span),
            CmpKind::Ult => {
                self.coder.emit(code, "iucmp", &[], span);
                self.coder.emit(code, "iflt", &[AsmCoder::imm(7)], span)
            }
        };
        self.coder.emit(code, "iconst_0", &[], span);
        self.coder.emit(code, "goto", &[AsmCoder::imm(4)], span);
        self.coder.emit(code, "iconst_1", &[], span);
        self.pop_local(code, dst, span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "goto_w", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        self.push_local(code, cond, span);
        // Skip 5-byte `goto_w` (+8 from start of 3-byte `ifeq`) when cond == 0.
        self.coder.emit(code, "ifeq", &[AsmCoder::imm(8)], span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let disp = target_offset.wrapping_sub(inst_offset).cast_signed();
        self.coder.patch_branch_disp(bytes, i128::from(disp))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.push_sym(code, LirSymbolRef::Func(fid), 0, span);
        self.coder.emit(code, "call", &[], span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        self.push_local(code, target_reg, span);
        self.coder.emit(code, "call", &[], span);
        Ok(())
    }
}

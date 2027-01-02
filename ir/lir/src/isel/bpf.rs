//! `eBPF` (`bpfel`/`bpfeb`) 64-bit hardware instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::{Error, Result};
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirFuncId, LirFunction, LirModule};
use crate::target::LirTarget;
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        BpfEmitter {
            big_endian: module.target() == LirTarget::BpfEb,
        },
    )
}

struct BpfEmitter {
    big_endian: bool,
}

impl BpfEmitter {
    fn encode_insn(&self, opcode: u8, dst: u8, src: u8, off: i16, imm: i32) -> Vec<u8> {
        let mut out = [0_u8; 8];
        out[0] = opcode;
        if self.big_endian {
            out[1] = ((dst & 0x0f) << 4) | (src & 0x0f);
            out[2..4].copy_from_slice(&off.to_be_bytes());
            out[4..8].copy_from_slice(&imm.to_be_bytes());
        } else {
            out[1] = ((src & 0x0f) << 4) | (dst & 0x0f);
            out[2..4].copy_from_slice(&off.to_le_bytes());
            out[4..8].copy_from_slice(&imm.to_le_bytes());
        }
        out.to_vec()
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "eBPF instruction encoding fields"
    )]
    fn emit(
        &self,
        code: &mut CodeEmitter,
        op: u8,
        dst: u8,
        src: u8,
        off: i16,
        imm: i32,
        span: Span,
    ) -> usize {
        code.push(self.encode_insn(op, dst, src, off, imm), span)
    }

    #[expect(clippy::too_many_arguments, reason = "eBPF ALU instruction operands")]
    fn emit_alu_pair(
        &self,
        code: &mut CodeEmitter,
        alu_op: u8,
        alu_off: i16,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        if dst == lhs {
            self.emit(code, alu_op, dst, rhs, alu_off, 0, span);
        } else if dst == rhs {
            // Preserve rhs and lhs in the top-of-stack reserved slots `[r10 - 8]` and `[r10 - 16]`
            // (above all frames, since top-level entry initializes `r9 = r10 - 16`) so
            // non-commutative ops remain exact without clobbering `lhs` or any live stack slot.
            self.emit(code, 0x7b, 10, rhs, -8, 0, span);
            self.emit(code, 0xbf, dst, lhs, 0, 0, span);
            self.emit(code, 0x7b, 10, lhs, -16, 0, span);
            self.emit(code, 0x79, lhs, 10, -8, 0, span);
            self.emit(code, alu_op, dst, lhs, alu_off, 0, span);
            self.emit(code, 0x79, lhs, 10, -16, 0, span);
        } else {
            self.emit(code, 0xbf, dst, lhs, 0, 0, span);
            self.emit(code, alu_op, dst, rhs, alu_off, 0, span);
        }
    }
}

impl TargetEmitter for BpfEmitter {
    fn word_bytes(&self) -> u32 {
        8
    }

    fn fp_header_bytes(&self) -> u32 {
        0
    }

    fn saves_callee_regs(&self) -> bool {
        false
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // BpfVm auto-saves/restores r6..r9 on call/exit while r10 stays fixed at STACK_BASE+512.
        // Maintain r9 as software SP and r8 as FP. On top-level entry (`r9 == 0`), initialize
        // `r9 = r10 - 16`, permanently reserving `[r10 - 16 .. r10)` above all frames for
        // instruction-local emergency spills (`[r10 - 8]` and `[r10 - 16]`) in `emit_alu_pair`
        // and `emit_store` without consuming 16 bytes per recursive frame.
        self.emit(code, 0x55, 9, 0, 2, 0, span); // jne r9, 0, +2
        self.emit(code, 0xbf, 9, 10, 0, 0, span); // mov64 r9, r10
        self.emit(code, 0x17, 9, 0, 0, 16, span); // sub64 r9, 16
        self.emit(code, 0xbf, 8, 9, 0, 0, span); // mov64 r8 (fp), r9 (sp)
        #[expect(
            clippy::cast_possible_wrap,
            reason = "eBPF frame allocation fits in i32"
        )]
        self.emit(code, 0x17, 9, 0, 0, alloc_size as i32, span); // sub64 r9, alloc_size
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit(code, 0x95, 0, 0, 0, 0, span); // exit
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.emit(code, 0xbf, 0, 0, 0, 0, span); // mov64 r0, r0
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.emit(code, 0x95, 0, 0, 0, 0, span); // exit
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "eBPF immediate bit patterns"
        )]
        let s32 = imm as i32;
        #[expect(clippy::cast_sign_loss, reason = "sign-extension check")]
        if (i64::from(s32) as u64) == imm {
            self.emit(code, 0xb7, dst, 0, 0, s32, span); // mov64 dst, imm32
        } else {
            #[expect(clippy::cast_possible_truncation, reason = "split 64-bit LDDW")]
            let lo = imm as i32;
            let hi = (imm >> 32) as i32;
            let mut bytes = self.encode_insn(0x18, dst, 0, 0, lo);
            bytes.extend_from_slice(&self.encode_insn(0x00, 0, 0, 0, hi));
            code.push(bytes, span);
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        self.emit(code, 0xbf, dst, src, 0, 0, span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        let mut bytes = self.encode_insn(0x18, dst, 0, 0, 0);
        bytes.extend_from_slice(&self.encode_insn(0x00, 0, 0, 0, 0));
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 0,
                width: 8,
                target,
                kind: RelocKind::Other(1), // R_BPF_64_64 (16-byte split LDDW)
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
            MemSize::B1 => 0x71,
            MemSize::B2 => 0x69,
            MemSize::B4 => 0x61,
            MemSize::B8 => 0x79,
        };
        if let Ok(off16) = i16::try_from(offset) {
            self.emit(code, op, dst, base, off16, 0, span);
        } else {
            self.emit(code, 0xbf, dst, base, 0, 0, span); // mov64 dst, base
            self.emit(code, 0x07, dst, 0, 0, offset, span); // add64 dst, offset
            self.emit(code, op, dst, dst, 0, 0, span); // ldx dst, [dst + 0]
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
        let op = match size {
            MemSize::B1 => 0x73,
            MemSize::B2 => 0x6b,
            MemSize::B4 => 0x63,
            MemSize::B8 => 0x7b,
        };
        if let Ok(off16) = i16::try_from(offset) {
            self.emit(code, op, base, src, off16, 0, span);
        } else {
            // Preserve a scratch register distinct from `src` in the top-of-stack reserved slot
            // `[r10 - 8]` (above all frames), compute `tmp = base + offset`, and store `src`.
            let tmp = u8::from(src == 0);
            self.emit(code, 0x7b, 10, tmp, -8, 0, span); // stxdw [r10 - 8], tmp
            self.emit(code, 0xbf, tmp, base, 0, 0, span); // mov64 tmp, base
            self.emit(code, 0x07, tmp, 0, 0, offset, span); // add64 tmp, offset
            self.emit(code, op, tmp, src, 0, 0, span); // stx [tmp + 0], src
            self.emit(code, 0x79, tmp, 10, -8, 0, span); // ldxdw tmp, [r10 - 8]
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
        let opcode = match op {
            CoreAluOp::Add => 0x0f,
            CoreAluOp::Sub => 0x1f,
            CoreAluOp::And => 0x5f,
            CoreAluOp::Or => 0x4f,
            CoreAluOp::Xor => 0xaf,
            CoreAluOp::Shl => 0x6f,
            CoreAluOp::LShr => 0x7f,
            CoreAluOp::AShr => 0xcf,
        };
        self.emit_alu_pair(code, opcode, 0, dst, lhs, rhs, span);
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
        let (opcode, off) = match op {
            MulDivOp::Mul => (0x2f, 0),
            MulDivOp::UDiv => (0x3f, 0),
            MulDivOp::SDiv => (0x3f, 1),
            MulDivOp::URem => (0x9f, 0),
            MulDivOp::SRem => (0x9f, 1),
        };
        self.emit_alu_pair(code, opcode, off, dst, lhs, rhs, span);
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
        let jop = match pred {
            CmpKind::Eq => 0x1d,  // jeq reg
            CmpKind::Slt => 0xcd, // jslt reg
            CmpKind::Ult => 0xad, // jlt reg
        };
        self.emit(code, jop, lhs, rhs, 2, 0, span);
        self.emit(code, 0xb7, dst, 0, 0, 0, span);
        self.emit(code, 0x05, 0, 0, 1, 0, span);
        self.emit(code, 0xb7, dst, 0, 0, 1, span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.emit(code, 0x05, 0, 0, 0, 0, span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.emit(code, 0x55, cond, 0, 0, 0, span); // jne cond, 0, off
        (idx, off)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "eBPF instructions are always 8 bytes"
    )]
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let slots = checked_branch_disp("eBPF", inst_offset, target_offset, 8, 3, 16)?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked signed 16-bit BPF slot offset"
        )]
        let off16 = slots as i16;
        let enc = if self.big_endian {
            off16.to_be_bytes()
        } else {
            off16.to_le_bytes()
        };
        bytes[2..4].copy_from_slice(&enc);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            self.encode_insn(0x85, 0, 1, 0, 0),
            span,
            EmittedFixup {
                offset: 4,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(10), // R_BPF_64_32 PC-relative call
                addend: 0,
                pc_relative: Some(true),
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
            "eBPF does not support register-indirect function calls",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_diagnostics::FileId;

    #[test]
    fn out_of_range_load_and_store_offsets_materialize_32bit_add_without_clobbering_src() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = BpfEmitter { big_endian: false };

        // Out-of-range load emits `mov64 dst, base; add64 dst, offset; ldx dst, [dst + 0]`.
        let mut ld = CodeEmitter::new();
        em.emit_load(&mut ld, 2, 1, 40_000, MemSize::B4, sp);
        assert_eq!(ld.insts.len(), 3);

        // Out-of-range store with `src == 0` chooses `tmp = 1`, and `src != 0` chooses `tmp = 0`.
        for (src, expected_tmp) in [(0_u8, 1_u8), (2_u8, 0_u8)] {
            let mut st = CodeEmitter::new();
            em.emit_store(&mut st, src, 3, -40_000, MemSize::B8, sp);
            assert_eq!(st.insts.len(), 5);
            // First insn is `stxdw [r10 - 8], tmp`: opcode 0x7b, regs = (tmp << 4) | 10, off = -8.
            let first = st.insts.first().map_or(&[][..], |i| i.bytes.as_slice());
            assert_eq!(first.first().copied(), Some(0x7b));
            assert_eq!(first.get(1).copied(), Some((expected_tmp << 4) | 0x0a));
            assert_eq!(first.get(2..4), Some((-8_i16).to_le_bytes().as_slice()));
        }
    }

    #[test]
    fn patch_branch_rejects_overflow_and_misalignment() {
        let mut em = BpfEmitter { big_endian: false };
        let mut bytes = [0; 8];
        assert!(em.patch_branch(&mut bytes, 0, 8 + 0x4_0000, false).is_err());
        assert!(em.patch_branch(&mut bytes, 0, 12, false).is_err());
    }
}

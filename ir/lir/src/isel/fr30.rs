//! Fujitsu `FR30` (`fr30`) 32-bit big-endian RISC instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::Operand;
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        Fr30Emitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Fr30Emitter {
    coder: AsmCoder,
}

const FR30_TMP: u8 = 0;
const FR30_FP: u8 = 14;
const FR30_SP: u8 = 15;

impl Fr30Emitter {
    fn indirect(&mut self, base: u8) -> Operand {
        self.coder.mem_ind(base)
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if dst == src {
            self.emit_mov_imm(code, FR30_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(FR30_TMP);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "add", &[t, d], span);
        } else {
            self.emit_mov_imm(code, dst, i64::from(imm).cast_unsigned(), span);
            let s = self.coder.gpr(src);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "add", &[s, d], span);
        }
    }
}

impl TargetEmitter for Fr30Emitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        // Step SP by -4 first so storing RP at [SP+0] never uses FR30_TMP for address calculation.
        self.emit_add_imm(code, FR30_SP, FR30_SP, -4, span);
        let rp = self.coder.reg("rp");
        let t = self.coder.gpr(FR30_TMP);
        self.coder.emit(code, "mov", &[rp, t], span);
        self.emit_store(code, FR30_TMP, FR30_SP, 0, MemSize::B4, span);
        self.emit_add_imm(code, FR30_SP, FR30_SP, -4, span);
        self.emit_store(code, FR30_FP, FR30_SP, 0, MemSize::B4, span);
        self.emit_add_imm(code, FR30_FP, FR30_SP, 8, span);
        self.emit_add_imm(code, FR30_SP, FR30_FP, -alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, FR30_TMP, FR30_FP, -4, MemSize::B4, span);
        let t = self.coder.gpr(FR30_TMP);
        let rp = self.coder.reg("rp");
        self.coder.emit(code, "mov", &[t, rp], span);
        self.emit_load(code, FR30_TMP, FR30_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, FR30_SP, FR30_FP, span);
        self.emit_mov_reg(code, FR30_FP, FR30_TMP, span);
        self.coder.emit(code, "ret", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "int", &[AsmCoder::imm(0)], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit FR30 immediate")]
        let v = imm as u32;
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "ldi:32", &[AsmCoder::imm(i128::from(v)), d], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "mov", &[s, d], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // 6-byte `ldi:32 sym32, rd` with 32-bit BE absolute payload at offset 2.
        let d = self.coder.gpr(dst);
        self.coder.emit_fixup(
            code,
            "ldi:32",
            &[AsmCoder::imm(0), d],
            EmittedFixup {
                offset: 2,
                width: 4,
                target,
                kind: RelocKind::Absolute32,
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
        let mnem = match size {
            MemSize::B1 => "ldub",
            MemSize::B2 => "lduh",
            MemSize::B4 | MemSize::B8 => "ld",
        };
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, FR30_TMP, base, offset, span);
            FR30_TMP
        };
        let m = self.indirect(eff_base);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, mnem, &[m, d], span);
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
        let mnem = match size {
            MemSize::B1 => "stb",
            MemSize::B2 => "sth",
            MemSize::B4 | MemSize::B8 => "st",
        };
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, FR30_TMP, base, offset, span);
            FR30_TMP
        };
        let s = self.coder.gpr(src);
        let m = self.indirect(eff_base);
        self.coder.emit(code, mnem, &[s, m], span);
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
        let mnem = match op {
            CoreAluOp::Add => "add",
            CoreAluOp::Sub => "sub",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "eor",
            CoreAluOp::Shl => "lsl",
            CoreAluOp::LShr => "lsr",
            CoreAluOp::AShr => "asr",
        };
        let eff_rhs = if dst == rhs {
            self.emit_mov_reg(code, FR30_TMP, rhs, span);
            FR30_TMP
        } else {
            rhs
        };
        if dst != lhs {
            self.emit_mov_reg(code, dst, lhs, span);
        }
        let r = self.coder.gpr(eff_rhs);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, mnem, &[r, d], span);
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
        // FR30 `cmp rs, rd` sets flags for `rd - rs`.
        let r = self.coder.gpr(rhs);
        let l = self.coder.gpr(lhs);
        self.coder.emit(code, "cmp", &[r, l], span);
        self.emit_mov_imm(code, dst, 1, span);
        let br = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "bc",
        };
        // Skip 6-byte `ldi:32 0, dst`: total PC-relative offset from `br` (2B) + `ldi:32` (6B) = +8
        // (`be/asm/fr30` subtracts the architectural +2 bias to encode s8 = (8 - 2) / 2 = 3).
        self.coder.emit(code, br, &[AsmCoder::imm(8)], span);
        self.emit_mov_imm(code, dst, 0, span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // FR30 `bra` only has ±254 byte range; load full 32-bit target via `ldi:32` + `jmp @r0`
        // for unrestricted function sizes!
        let t = self.coder.gpr(FR30_TMP);
        let off = code.byte_offset;
        let idx = self
            .coder
            .emit(code, "ldi:32", &[AsmCoder::imm(0), t], span);
        let target_mem = self.indirect(FR30_TMP);
        self.coder.emit(code, "jmp", &[target_mem], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "cmp", &[AsmCoder::imm(0), c], span);
        // Skip 6B `ldi:32` + 2B `jmp` when cond == 0: total PC-relative offset from `beq`
        // (2B + 6B + 2B = +10; `be/asm/fr30` encodes s8 = (10 - 2) / 2 = 4).
        self.coder.emit(code, "beq", &[AsmCoder::imm(10)], span);
        let t = self.coder.gpr(FR30_TMP);
        let off = code.byte_offset;
        let idx = self
            .coder
            .emit(code, "ldi:32", &[AsmCoder::imm(0), t], span);
        let target_mem = self.indirect(FR30_TMP);
        self.coder.emit(code, "jmp", &[target_mem], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit FR30 target offset")]
        let addr = target_offset as u32;
        #[expect(clippy::indexing_slicing, reason = "ldi:32 instruction is 6 bytes")]
        bytes[2..6].copy_from_slice(&addr.to_be_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((2, 4, RelocKind::Absolute32))
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.emit_sym_addr(code, FR30_TMP, LirSymbolRef::Func(fid), 0, span);
        let m = self.indirect(FR30_TMP);
        self.coder.emit(code, "call", &[m], span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        let m = self.indirect(target_reg);
        self.coder.emit(code, "call", &[m], span);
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
        reason = "verifies exact encoded FR30 branch displacement bytes"
    )]
    fn cmp_and_branch_nz_encode_exact_fr30_branch_displacements() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Fr30Emitter {
            coder: AsmCoder::new(LirTarget::Fr30Elf, None),
        };

        // `emit_cmp`: `cmp` (2B), `ldi:32 1, r4` (6B), `br` (2B), `ldi:32 0, r4` (6B).
        // `br` sits at byte 8 and must land at byte 16 (PC + 2 + 2*s8 => s8 = 3).
        let mut cmp_code = CodeEmitter::new();
        em.emit_cmp(&mut cmp_code, CmpKind::Eq, 4, 5, 6, sp);
        assert_eq!(cmp_code.insts[2].bytes.len(), 2);
        assert_eq!(cmp_code.insts[2].bytes[0] & 0xf0, 0xe0);
        assert_eq!(cmp_code.insts[2].bytes[1], 3);
        let br_pc = cmp_code.insts[0].bytes.len() + cmp_code.insts[1].bytes.len();
        let target_pc = br_pc + 2 + 2 * usize::from(cmp_code.insts[2].bytes[1]);
        assert_eq!(target_pc as u64, cmp_code.byte_offset);

        // `emit_branch_nz`: `cmp #0, r4` (2B), `beq` (2B), `ldi:32 0, r0` (6B), `jmp @r0` (2B).
        // `beq` sits at byte 2 and must land at byte 12 (PC + 2 + 2*s8 => s8 = 4).
        let mut br_code = CodeEmitter::new();
        em.emit_branch_nz(&mut br_code, 4, sp);
        assert_eq!(br_code.insts[1].bytes.len(), 2);
        assert_eq!(br_code.insts[1].bytes[0], 0xe2);
        assert_eq!(br_code.insts[1].bytes[1], 4);
        let beq_pc = br_code.insts[0].bytes.len();
        let fallthrough_pc = beq_pc + 2 + 2 * usize::from(br_code.insts[1].bytes[1]);
        assert_eq!(fallthrough_pc as u64, br_code.byte_offset);
    }
}

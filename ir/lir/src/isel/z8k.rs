//! Zilog `Z8000` (`z8k`) 16-bit big-endian CISC instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_abs_branch_addr;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        Z8kEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Z8kEmitter {
    coder: AsmCoder,
}

const Z8K_TMP: u8 = 1;
const Z8K_FP: u8 = 14;
const Z8K_SP: u8 = 15;

impl Z8kEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if dst != src {
            self.emit_mov_reg(code, dst, src, span);
        }
        #[expect(clippy::cast_possible_truncation, reason = "16-bit Z8000 immediate")]
        let v = imm as i16;
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "add", &[d, AsmCoder::imm(i128::from(v))], span);
    }
}

impl TargetEmitter for Z8kEmitter {
    fn word_bytes(&self) -> u32 {
        2
    }

    fn fp_header_bytes(&self) -> u32 {
        0
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        4 // [FP+0] = saved FP (2B), [FP+2] = return address pushed by call (2B)
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(8);
        let sp = self.coder.mem_ind(Z8K_SP);
        let fp = self.coder.gpr(Z8K_FP);
        self.coder.emit(code, "push", &[sp, fp], span);
        self.emit_mov_reg(code, Z8K_FP, Z8K_SP, span);
        self.emit_add_imm(code, Z8K_SP, Z8K_SP, -alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_mov_reg(code, Z8K_SP, Z8K_FP, span);
        let fp = self.coder.gpr(Z8K_FP);
        let sp = self.coder.mem_ind(Z8K_SP);
        self.coder.emit(code, "pop", &[fp, sp], span);
        // Z8000 `ret` (`0x9e08`).
        code.push(vec![0x9e, 0x08], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        // Z8000 `halt` (`0x7a00`).
        code.push(vec![0x7a, 0x00], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "16-bit Z8000 immediate")]
        let v = imm as u16;
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "ld", &[d, AsmCoder::imm(i128::from(v))], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "ld", &[d, s], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // 4-byte `ld rD, #imm16` (`0x21, 0x0D, hi, lo`) with zeroed 16-bit BE payload at offset 2.
        let d = self.coder.gpr(dst);
        let mut bytes = self
            .coder
            .encode_into(code, "ld", &[d, AsmCoder::imm(0x1234)]);
        #[expect(
            clippy::indexing_slicing,
            reason = "4-byte Z8000 ld has imm16 at bytes[2..4]"
        )]
        bytes[2..4].fill(0);
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 2,
                width: 2,
                target,
                kind: RelocKind::Other(1), // R_Z8K_IMM16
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
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, Z8K_TMP, base, offset, span);
            Z8K_TMP
        };
        if size == MemSize::B1 {
            // Big-endian Z8000 byte load: clear r0, load byte [addr] into rl0 (byte reg 8), move to dst.
            let r0 = self.coder.gpr(0);
            self.coder.emit(code, "clr", &[r0], span);
            code.push(vec![0x20, ((eff_base & 0x0f) << 4) | 8], span); // ldb rl0, @rB
            self.emit_mov_reg(code, dst, 0, span);
        } else {
            // Z8000 indirect `ld rD, @rB` (`0x21, (b<<4)|d`).
            code.push(vec![0x21, ((eff_base & 0x0f) << 4) | (dst & 0x0f)], span);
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
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, Z8K_TMP, base, offset, span);
            Z8K_TMP
        };
        if size == MemSize::B1 {
            // Stage into r0 so low byte is in rl0 (byte reg 8), then `ldb @rB, rl0` (`0x2e`).
            self.emit_mov_reg(code, 0, src, span);
            code.push(vec![0x2e, ((eff_base & 0x0f) << 4) | 8], span);
        } else {
            // Z8000 indirect `ld @rB, rS` (`0x2f, (b<<4)|s`).
            code.push(vec![0x2f, ((eff_base & 0x0f) << 4) | (src & 0x0f)], span);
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
        let eff_rhs = if dst == rhs {
            self.emit_mov_reg(code, Z8K_TMP, rhs, span);
            Z8K_TMP
        } else {
            rhs
        };
        if dst != lhs {
            self.emit_mov_reg(code, dst, lhs, span);
        }
        let d = self.coder.gpr(dst);
        let r = self.coder.gpr(eff_rhs);
        match op {
            CoreAluOp::Add => {
                self.coder.emit(code, "add", &[d, r], span);
            }
            CoreAluOp::Sub => {
                self.coder.emit(code, "sub", &[d, r], span);
            }
            CoreAluOp::And => {
                self.coder.emit(code, "and", &[d, r], span);
            }
            CoreAluOp::Or => {
                self.coder.emit(code, "or", &[d, r], span);
            }
            CoreAluOp::Xor => {
                self.coder.emit(code, "xor", &[d, r], span);
            }
            CoreAluOp::Shl => {
                // Z8000 dynamic shift `sdl rD, rR`: word 1 `0xb3, (d<<4)|0x03`, word 2 `r, 0x00`
                // (`Rs` occupies bits 11:8 of word 2; bits 7:0 are ignored).
                code.push(vec![0xb3, ((dst & 0x0f) << 4) | 0x03], span);
                code.push_data(vec![eff_rhs & 0x0f, 0x00], span);
            }
            CoreAluOp::LShr | CoreAluOp::AShr => {
                // Negate shift count into `Z8K_TMP` (`ld tmp, rhs; neg tmp`), then `sdl`/`sda`.
                self.emit_mov_reg(code, Z8K_TMP, eff_rhs, span);
                let t = self.coder.gpr(Z8K_TMP);
                self.coder.emit(code, "neg", &[t], span);
                let sub = if op == CoreAluOp::LShr { 0x03_u8 } else { 0x0b };
                code.push(vec![0xb3, ((dst & 0x0f) << 4) | sub], span);
                code.push_data(vec![Z8K_TMP, 0x00], span);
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
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        self.coder.emit(code, "cp", &[l, r], span);
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "ldk", &[d.clone(), AsmCoder::imm(1)], span);
        // Z8000 `jr cc, +1` (`0xe0 | cc, disp8` word-scaled; skips 2-byte `clr dst`):
        // cc: EQ/Z = 0x06, LT = 0x01, ULT/C = 0x07.
        let cc: u8 = match pred {
            CmpKind::Eq => 0x06,
            CmpKind::Slt => 0x01,
            CmpKind::Ult => 0x07,
        };
        code.push(vec![0xe0 | cc, 1], span);
        self.coder.emit(code, "clr", &[d], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // Z8000 4-byte `jp t, addr16` (`0x5e, 0x08` + `hi, lo`).
        let off = code.byte_offset;
        code.push(vec![0x5e, 0x08], span);
        let idx = code.push_data(vec![0x00, 0x00], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "test", &[c], span);
        // `jr eq, +2` (skip 4-byte `jp` = 2 words when Z == 1).
        code.push(vec![0xe6, 2], span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let word = checked_abs_branch_addr("Z8000", target_offset, 1, 15)?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked 16-bit 2-byte-aligned Z8000 code address"
        )]
        let addr = (word << 1) as u16;
        bytes.copy_from_slice(&addr.to_be_bytes());
        Ok(())
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 2, RelocKind::Other(1))) // R_Z8K_IMM16 on 2-byte `jp` target slot
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // Z8000 `call addr16` (`0x5f, 0x00` + `hi, lo`).
        code.push(vec![0x5f, 0x00], span);
        code.push_data_with_fixup(
            vec![0x00, 0x00],
            span,
            EmittedFixup {
                offset: 0,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(1), // R_Z8K_IMM16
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
        // Z8000 `call @rT` (`0x1f, (t<<4)`).
        code.push(vec![0x1f, (target_reg & 0x0f) << 4], span);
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
        reason = "unit test verifies fixed 3-instruction Z8000 prologue"
    )]
    fn emit_prologue_subtracts_full_alloc_size_below_fp() {
        let mut emitter = Z8kEmitter {
            coder: AsmCoder::new(LirTarget::Z8kElf, None),
        };
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        assert_eq!(emitter.fp_header_bytes(), 0);
        let mut code = CodeEmitter::new();
        emitter.emit_prologue(&mut code, 16, sp);
        assert_eq!(code.insts.len(), 3);
        let sp_mem = emitter.coder.mem_ind(Z8K_SP);
        let fp_op = emitter.coder.gpr(Z8K_FP);
        let sp_op = emitter.coder.gpr(Z8K_SP);
        assert_eq!(
            code.insts[0].bytes,
            emitter.coder.encode("push", &[sp_mem, fp_op.clone()])
        );
        assert_eq!(
            code.insts[1].bytes,
            emitter.coder.encode("ld", &[fp_op, sp_op.clone()])
        );
        assert_eq!(
            code.insts[2].bytes,
            emitter.coder.encode("add", &[sp_op, AsmCoder::imm(-16)])
        );
    }

    #[test]
    #[expect(
        clippy::indexing_slicing,
        reason = "unit test inspects fixed Z8000 dynamic shift 2-word encodings"
    )]
    fn dynamic_shifts_place_count_register_in_bits_11_to_8() {
        let mut emitter = Z8kEmitter {
            coder: AsmCoder::new(LirTarget::Z8kElf, None),
        };
        let sp = Span::new(FileId::from_raw(0), 0, 0);

        let mut shl_code = CodeEmitter::new();
        emitter.emit_alu(&mut shl_code, CoreAluOp::Shl, 2, 2, 4, sp);
        assert_eq!(shl_code.insts[0].bytes, vec![0xb3, 0x23]);
        assert_eq!(shl_code.insts[1].bytes, vec![0x04, 0x00]);

        let mut lshr_code = CodeEmitter::new();
        emitter.emit_alu(&mut lshr_code, CoreAluOp::LShr, 2, 2, 4, sp);
        let n = lshr_code.insts.len();
        assert_eq!(lshr_code.insts[n - 2].bytes, vec![0xb3, 0x23]);
        assert_eq!(lshr_code.insts[n - 1].bytes, vec![Z8K_TMP, 0x00]);

        let mut ashr_code = CodeEmitter::new();
        emitter.emit_alu(&mut ashr_code, CoreAluOp::AShr, 2, 2, 4, sp);
        let m = ashr_code.insts.len();
        assert_eq!(ashr_code.insts[m - 2].bytes, vec![0xb3, 0x2b]);
        assert_eq!(ashr_code.insts[m - 1].bytes, vec![Z8K_TMP, 0x00]);
    }

    #[test]
    fn patch_branch_rejects_overflow_and_odd_target() {
        let mut em = Z8kEmitter {
            coder: AsmCoder::new(LirTarget::Z8kElf, None),
        };
        let mut buf = [0x00, 0x00];
        assert!(em.patch_branch(&mut buf, 0, 0xfffe, false).is_ok());
        assert_eq!(buf, [0xff, 0xfe]);
        assert!(em.patch_branch(&mut buf, 0, 0x1_0000, false).is_err());
        assert!(em.patch_branch(&mut buf, 0, 0x101, false).is_err());
    }
}

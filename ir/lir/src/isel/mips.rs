//! MIPS (`mips`/`mipsel`/`mips64`/`mips64el`) hardware instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::{checked_branch_disp, dec32, enc32, write32};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    let target = module.target();
    let is64 = target.ptr_bytes() == 8;
    let be = target.is_big_endian();
    emit_generic_function(module, func, MipsEmitter { is64, be })
}

struct MipsEmitter {
    is64: bool,
    be: bool,
}

const MIPS_AT: u8 = 1;
const MIPS_SP: u8 = 29;
const MIPS_FP: u8 = 30;
const MIPS_RA: u8 = 31;

impl MipsEmitter {
    fn r(rs: u8, rt: u8, rd: u8, shamt: u8, funct: u32) -> u32 {
        (u32::from(rs) << 21)
            | (u32::from(rt) << 16)
            | (u32::from(rd) << 11)
            | (u32::from(shamt) << 6)
            | funct
    }

    fn i(op: u32, rs: u8, rt: u8, imm: u16) -> u32 {
        (op << 26) | (u32::from(rs) << 21) | (u32::from(rt) << 16) | u32::from(imm)
    }

    fn emit(&self, code: &mut CodeEmitter, word: u32, span: Span) -> usize {
        code.push(enc32(word, self.be), span)
    }

    fn prepare_addr(
        &mut self,
        code: &mut CodeEmitter,
        base: u8,
        offset: i32,
        span: Span,
    ) -> (u8, u16) {
        if (-32768..=32767).contains(&offset) {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked in -32768..=32767"
            )]
            (base, offset as u16)
        } else {
            self.emit_mov_imm(code, MIPS_AT, i64::from(offset).cast_unsigned(), span);
            let add_fn = if self.is64 { 0x2d } else { 0x21 };
            self.emit(code, Self::r(base, MIPS_AT, MIPS_AT, 0, add_fn), span);
            (MIPS_AT, 0)
        }
    }
}

impl TargetEmitter for MipsEmitter {
    fn word_bytes(&self) -> u32 {
        if self.is64 { 8 } else { 4 }
    }

    fn fp_header_bytes(&self) -> u32 {
        self.word_bytes() * 2
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        let w = i32::try_from(self.word_bytes()).unwrap_or(4);
        let mem_sz = if self.is64 { MemSize::B8 } else { MemSize::B4 };
        if alloc <= 32767 {
            let addi = if self.is64 { 0x19 } else { 0x09 };
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked in 0..=32767"
            )]
            {
                self.emit(code, Self::i(addi, MIPS_SP, MIPS_SP, (-alloc) as u16), span);
                self.emit_store(code, MIPS_RA, MIPS_SP, alloc - w, mem_sz, span);
                self.emit_store(code, MIPS_FP, MIPS_SP, alloc - 2 * w, mem_sz, span);
                self.emit(code, Self::i(addi, MIPS_SP, MIPS_FP, alloc as u16), span);
            }
        } else {
            let add_fn = if self.is64 { 0x2d } else { 0x21 };
            self.emit_mov_imm(code, MIPS_AT, i64::from(-alloc).cast_unsigned(), span);
            self.emit(code, Self::r(MIPS_SP, MIPS_AT, MIPS_SP, 0, add_fn), span);
            self.emit_store(code, MIPS_RA, MIPS_SP, alloc - w, mem_sz, span);
            self.emit_store(code, MIPS_FP, MIPS_SP, alloc - 2 * w, mem_sz, span);
            self.emit_mov_imm(code, MIPS_AT, i64::from(alloc).cast_unsigned(), span);
            self.emit(code, Self::r(MIPS_SP, MIPS_AT, MIPS_FP, 0, add_fn), span);
        }
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        let ld = if self.is64 { 0x37 } else { 0x23 };
        let addu = if self.is64 { 0x2d } else { 0x21 };
        let w = i16::try_from(self.word_bytes()).unwrap_or(4);
        self.emit(
            code,
            Self::i(ld, MIPS_FP, MIPS_RA, (-w).cast_unsigned()),
            span,
        );
        self.emit(
            code,
            Self::i(ld, MIPS_FP, MIPS_AT, (-2 * w).cast_unsigned()),
            span,
        );
        self.emit(code, Self::r(MIPS_FP, 0, MIPS_SP, 0, addu), span);
        self.emit(code, Self::r(MIPS_AT, 0, MIPS_FP, 0, addu), span);
        self.emit(code, Self::r(MIPS_RA, 0, 0, 0, 0x08), span); // jr ra
        self.emit(code, 0, span); // delay-slot nop
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.emit(code, 0, span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.emit(code, 0x0000_000d, span); // break
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "low 32-bit MIPS immediate")]
        let lo32 = imm as u32;
        if !self.is64 || imm == i64::from(lo32.cast_signed()).cast_unsigned() {
            #[expect(clippy::cast_possible_truncation, reason = "split MIPS immediate")]
            let lo = lo32 as u16;
            let hi = (lo32 >> 16) as u16;
            self.emit(code, Self::i(0x0f, 0, dst, hi), span); // lui
            self.emit(code, Self::i(0x0d, dst, dst, lo), span); // ori
            return;
        }
        // Full 64-bit MIPS64 constant materialization: lui/ori + dsll 16/ori + dsll 16/ori.
        let w3 = (imm >> 48) as u16;
        #[expect(clippy::cast_possible_truncation, reason = "MIPS64 16-bit lane")]
        let w2 = (imm >> 32) as u16;
        #[expect(clippy::cast_possible_truncation, reason = "MIPS64 16-bit lane")]
        let w1 = (imm >> 16) as u16;
        #[expect(clippy::cast_possible_truncation, reason = "MIPS64 16-bit lane")]
        let w0 = imm as u16;
        self.emit(code, Self::i(0x0f, 0, dst, w3), span); // lui dst, w3
        self.emit(code, Self::i(0x0d, dst, dst, w2), span); // ori dst, dst, w2
        self.emit(code, Self::r(0, dst, dst, 16, 0x38), span); // dsll dst, dst, 16
        self.emit(code, Self::i(0x0d, dst, dst, w1), span); // ori dst, dst, w1
        self.emit(code, Self::r(0, dst, dst, 16, 0x38), span); // dsll dst, dst, 16
        self.emit(code, Self::i(0x0d, dst, dst, w0), span); // ori dst, dst, w0
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        self.emit(code, Self::r(src, 0, dst, 0, 0x25), span); // or dst, src, $zero
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        let addi = if self.is64 { 0x19 } else { 0x09 }; // daddiu (MIPS64) / addiu (MIPS32)
        code.push_with_fixup(
            enc32(Self::i(0x0f, 0, dst, 0), self.be),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(5), // R_MIPS_HI16
                addend: 0,
                pc_relative: Some(false),
            },
        );
        code.push_with_fixup(
            enc32(Self::i(addi, dst, dst, 0), self.be),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(6), // R_MIPS_LO16
                addend: 0,
                pc_relative: Some(false),
            },
        );
        if addend != 0 {
            self.emit_mov_imm(code, MIPS_AT, addend.cast_unsigned(), span);
            let add_fn = if self.is64 { 0x2d } else { 0x21 };
            self.emit(code, Self::r(dst, MIPS_AT, dst, 0, add_fn), span);
        }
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
            MemSize::B1 => 0x24,
            MemSize::B2 => 0x25,
            MemSize::B4 => {
                if self.is64 {
                    0x27 // lwu (zero-extending 32-bit load on MIPS64)
                } else {
                    0x23 // lw
                }
            }
            // `MemSize::B8` is only reachable on MIPS64 (`GenericIsel::emit_all` rejects `I64`/`F64`
            // on 32-bit MIPS via `validate_native_widths` and `verify_module` checks `MemSize`).
            MemSize::B8 => 0x37,
        };
        let (b, d) = self.prepare_addr(code, base, offset, span);
        self.emit(code, Self::i(op, b, dst, d), span);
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
            MemSize::B1 => 0x28,
            MemSize::B2 => 0x29,
            MemSize::B4 => 0x2b,
            // `MemSize::B8` is only reachable on MIPS64 (`GenericIsel::emit_all` rejects `I64`/`F64`
            // on 32-bit MIPS via `validate_native_widths` and `verify_module` checks `MemSize`).
            MemSize::B8 => 0x3f,
        };
        let (b, d) = self.prepare_addr(code, base, offset, span);
        self.emit(code, Self::i(op, b, src, d), span);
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
        let (a, b, f) = match op {
            CoreAluOp::Add => (lhs, rhs, if self.is64 { 0x2d } else { 0x21 }),
            CoreAluOp::Sub => (lhs, rhs, if self.is64 { 0x2f } else { 0x23 }),
            CoreAluOp::And => (lhs, rhs, 0x24),
            CoreAluOp::Or => (lhs, rhs, 0x25),
            CoreAluOp::Xor => (lhs, rhs, 0x26),
            CoreAluOp::Shl => (rhs, lhs, if self.is64 { 0x14 } else { 0x04 }), // sllv rd, rt, rs
            CoreAluOp::LShr => (rhs, lhs, if self.is64 { 0x16 } else { 0x06 }),
            CoreAluOp::AShr => (rhs, lhs, if self.is64 { 0x17 } else { 0x07 }),
        };
        self.emit(code, Self::r(a, b, dst, 0, f), span);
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
        let (funct, mv) = match op {
            MulDivOp::Mul => (if self.is64 { 0x1c } else { 0x18 }, 0x12),
            MulDivOp::SDiv => (if self.is64 { 0x1e } else { 0x1a }, 0x12),
            MulDivOp::UDiv => (if self.is64 { 0x1f } else { 0x1b }, 0x12),
            MulDivOp::SRem => (if self.is64 { 0x1e } else { 0x1a }, 0x10),
            MulDivOp::URem => (if self.is64 { 0x1f } else { 0x1b }, 0x10),
        };
        self.emit(code, Self::r(lhs, rhs, 0, 0, funct), span);
        self.emit(code, Self::r(0, 0, dst, 0, mv), span); // mflo / mfhi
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
        match pred {
            CmpKind::Eq => {
                self.emit(code, Self::r(lhs, rhs, MIPS_AT, 0, 0x26), span); // xor at, lhs, rhs
                self.emit(code, Self::i(0x0b, MIPS_AT, dst, 1), span); // sltiu dst, at, 1
            }
            CmpKind::Slt => {
                self.emit(code, Self::r(lhs, rhs, dst, 0, 0x2a), span); // slt
            }
            CmpKind::Ult => {
                self.emit(code, Self::r(lhs, rhs, dst, 0, 0x2b), span); // sltu
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.emit(code, Self::i(0x04, 0, 0, 0), span); // beq $zero, $zero, disp
        self.emit(code, 0, span); // delay slot
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.emit(code, Self::i(0x05, cond, 0, 0), span); // bne cond, $zero, disp
        self.emit(code, 0, span); // delay slot
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let disp = checked_branch_disp("MIPS", inst_offset, target_offset, 4, 2, 16)?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked signed 16-bit MIPS word displacement"
        )]
        let word = (dec32(bytes, self.be) & 0xffff_0000) | u32::from(disp.cast_unsigned() as u16);
        write32(bytes, word, self.be);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            enc32(0x0c00_0000, self.be),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(4), // R_MIPS_26
                addend: 0,
                pc_relative: Some(false),
            },
        );
        self.emit(code, 0, span);
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        self.emit(code, Self::r(target_reg, 0, MIPS_RA, 0, 0x09), span); // jalr ra, target_reg
        self.emit(code, 0, span);
        Ok(())
    }

    fn emit_load_hw_fpr(
        &mut self,
        code: &mut CodeEmitter,
        fpr: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) -> bool {
        let op = if size == MemSize::B8 { 0x35 } else { 0x31 }; // ldc1 / lwc1
        let (b, d) = self.prepare_addr(code, base, offset, span);
        self.emit(code, Self::i(op, b, fpr, d), span);
        true
    }

    fn emit_store_hw_fpr(
        &mut self,
        code: &mut CodeEmitter,
        fpr: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) -> bool {
        let op = if size == MemSize::B8 { 0x3d } else { 0x39 }; // sdc1 / swc1
        let (b, d) = self.prepare_addr(code, base, offset, span);
        self.emit(code, Self::i(op, b, fpr, d), span);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_branch_rejects_overflow() {
        let mut em = MipsEmitter {
            is64: false,
            be: true,
        };
        let mut bytes = [0x10, 0x00, 0x00, 0x00];
        assert!(em.patch_branch(&mut bytes, 0, 4 + 0x2_0000, false).is_err());
    }
}

//! `LoongArch` (`loongarch32`/`loongarch64`) hardware instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::{checked_branch_disp, dec32, write32};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    let is64 = module.target().ptr_bytes() == 8;
    emit_generic_function(module, func, LoongArchEmitter { is64 })
}

struct LoongArchEmitter {
    is64: bool,
}

const LA_RA: u8 = 1;
const LA_SP: u8 = 3;
const LA_TMP: u8 = 21;
const LA_FP: u8 = 22;

impl LoongArchEmitter {
    fn r3(base: u32, rd: u8, rj: u8, rk: u8) -> u32 {
        base | (u32::from(rk) << 10) | (u32::from(rj) << 5) | u32::from(rd)
    }

    fn r2i12(base: u32, rd: u8, rj: u8, imm: i32) -> u32 {
        #[expect(clippy::cast_sign_loss, reason = "12-bit LoongArch immediate")]
        let u = (imm as u32) & 0xfff;
        base | (u << 10) | (u32::from(rj) << 5) | u32::from(rd)
    }

    fn emit(code: &mut CodeEmitter, word: u32, span: Span) -> usize {
        code.push(word.to_le_bytes().to_vec(), span)
    }

    fn prepare_addr(
        &mut self,
        code: &mut CodeEmitter,
        base: u8,
        offset: i32,
        span: Span,
    ) -> (u8, i32) {
        if (-2048..=2047).contains(&offset) {
            (base, offset)
        } else {
            self.emit_mov_imm(code, LA_TMP, i64::from(offset).cast_unsigned(), span);
            let add_op = if self.is64 { 0x0010_8000 } else { 0x0010_0000 };
            Self::emit(code, Self::r3(add_op, LA_TMP, base, LA_TMP), span);
            (LA_TMP, 0)
        }
    }
}

impl TargetEmitter for LoongArchEmitter {
    fn word_bytes(&self) -> u32 {
        if self.is64 { 8 } else { 4 }
    }

    fn fp_header_bytes(&self) -> u32 {
        self.word_bytes() * 2
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let w = i32::try_from(self.word_bytes()).unwrap_or(4);
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        let mem_sz = if self.is64 { MemSize::B8 } else { MemSize::B4 };
        if alloc <= 2047 {
            let addi = if self.is64 { 0x02c0_0000 } else { 0x0280_0000 };
            Self::emit(code, Self::r2i12(addi, LA_SP, LA_SP, -alloc), span);
            self.emit_store(code, LA_RA, LA_SP, alloc - w, mem_sz, span);
            self.emit_store(code, LA_FP, LA_SP, alloc - 2 * w, mem_sz, span);
            Self::emit(code, Self::r2i12(addi, LA_FP, LA_SP, alloc), span);
        } else {
            let add_op = if self.is64 { 0x0010_8000 } else { 0x0010_0000 };
            self.emit_mov_imm(code, LA_TMP, i64::from(-alloc).cast_unsigned(), span);
            Self::emit(code, Self::r3(add_op, LA_SP, LA_SP, LA_TMP), span);
            self.emit_store(code, LA_RA, LA_SP, alloc - w, mem_sz, span);
            self.emit_store(code, LA_FP, LA_SP, alloc - 2 * w, mem_sz, span);
            self.emit_mov_imm(code, LA_TMP, i64::from(alloc).cast_unsigned(), span);
            Self::emit(code, Self::r3(add_op, LA_FP, LA_SP, LA_TMP), span);
        }
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        let ld = if self.is64 { 0x28c0_0000 } else { 0x2880_0000 };
        let w = i32::try_from(self.word_bytes()).unwrap_or(4);
        Self::emit(code, Self::r2i12(ld, LA_RA, LA_FP, -w), span);
        Self::emit(code, Self::r2i12(ld, LA_TMP, LA_FP, -2 * w), span);
        Self::emit(code, Self::r3(0x0015_0000, LA_SP, LA_FP, 0), span);
        Self::emit(code, Self::r3(0x0015_0000, LA_FP, LA_TMP, 0), span);
        Self::emit(code, 0x4c00_0020, span); // ret (jirl r0, r1, 0)
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, 0x0340_0000, span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        Self::emit(code, 0x002a_0000, span); // break 0
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "split LoongArch immediate")]
        let v = imm as u32;
        let hi20 = (v >> 12) & 0x000f_ffff;
        let lo12 = (v & 0xfff).cast_signed();
        Self::emit(code, 0x1400_0000 | (hi20 << 5) | u32::from(dst), span); // lu12i.w
        Self::emit(code, Self::r2i12(0x0380_0000, dst, dst, lo12), span); // ori
        if self.is64 && imm != i64::from(v.cast_signed()).cast_unsigned() {
            let b32_51 = ((imm >> 32) & 0x000f_ffff) as u32;
            let b52_63 = ((imm >> 52) & 0xfff) as i32;
            Self::emit(code, 0x1600_0000 | (b32_51 << 5) | u32::from(dst), span); // lu32i.d
            Self::emit(code, Self::r2i12(0x0300_0000, dst, dst, b52_63), span); // lu52i.d
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        Self::emit(code, Self::r3(0x0015_0000, dst, src, 0), span); // or dst, src, r0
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
            (0x1a00_0000 | u32::from(dst)).to_le_bytes().to_vec(), // pcalau12i dst, %pc_hi20(sym)
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(71), // R_LARCH_PCALA_HI20
                addend,
                pc_relative: Some(true),
            },
        );
        let addi = if self.is64 { 0x02c0_0000 } else { 0x0280_0000 };
        code.push_with_fixup(
            Self::r2i12(addi, dst, dst, 0).to_le_bytes().to_vec(), // addi.{d,w} dst, dst, %pc_lo12(sym)
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(72), // R_LARCH_PCALA_LO12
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
            MemSize::B1 => 0x2a00_0000,
            MemSize::B2 => 0x2a40_0000,
            MemSize::B4 => {
                if self.is64 {
                    0x2a80_0000 // ld.wu (zero-extending 32-bit load on LoongArch64)
                } else {
                    0x2880_0000 // ld.w
                }
            }
            // `MemSize::B8` is only reachable on LoongArch64 (`GenericIsel::emit_all` rejects
            // `I64`/`F64` on LoongArch32 via `validate_native_widths`).
            MemSize::B8 => 0x28c0_0000,
        };
        let (b, d) = self.prepare_addr(code, base, offset, span);
        Self::emit(code, Self::r2i12(op, dst, b, d), span);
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
            MemSize::B1 => 0x2900_0000,
            MemSize::B2 => 0x2940_0000,
            MemSize::B4 => 0x2980_0000,
            // `MemSize::B8` is only reachable on LoongArch64 (`GenericIsel::emit_all` rejects
            // `I64`/`F64` on LoongArch32 via `validate_native_widths`).
            MemSize::B8 => 0x29c0_0000,
        };
        let (b, d) = self.prepare_addr(code, base, offset, span);
        Self::emit(code, Self::r2i12(op, src, b, d), span);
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
        let base = match op {
            CoreAluOp::Add => {
                if self.is64 {
                    0x0010_8000
                } else {
                    0x0010_0000
                }
            }
            CoreAluOp::Sub => {
                if self.is64 {
                    0x0011_8000
                } else {
                    0x0011_0000
                }
            }
            CoreAluOp::And => 0x0014_8000,
            CoreAluOp::Or => 0x0015_0000,
            CoreAluOp::Xor => 0x0015_8000,
            CoreAluOp::Shl => {
                if self.is64 {
                    0x0018_8000 // sll.d
                } else {
                    0x0017_0000 // sll.w
                }
            }
            CoreAluOp::LShr => {
                if self.is64 {
                    0x0019_0000 // srl.d
                } else {
                    0x0017_8000 // srl.w
                }
            }
            CoreAluOp::AShr => {
                if self.is64 {
                    0x0019_8000 // sra.d
                } else {
                    0x0018_0000 // sra.w
                }
            }
        };
        Self::emit(code, Self::r3(base, dst, lhs, rhs), span);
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
        let base = match op {
            MulDivOp::Mul => {
                if self.is64 {
                    0x001d_8000
                } else {
                    0x001c_0000
                }
            }
            MulDivOp::SDiv => {
                if self.is64 {
                    0x0022_0000
                } else {
                    0x0020_0000
                }
            }
            MulDivOp::UDiv => {
                if self.is64 {
                    0x0023_0000
                } else {
                    0x0021_0000
                }
            }
            MulDivOp::SRem => {
                if self.is64 {
                    0x0022_8000
                } else {
                    0x0020_8000
                }
            }
            MulDivOp::URem => {
                if self.is64 {
                    0x0023_8000
                } else {
                    0x0021_8000
                }
            }
        };
        Self::emit(code, Self::r3(base, dst, lhs, rhs), span);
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
                Self::emit(code, Self::r3(0x0015_8000, LA_TMP, lhs, rhs), span); // xor
                Self::emit(code, Self::r2i12(0x0240_0000, dst, LA_TMP, 1), span); // sltui dst, tmp, 1
            }
            CmpKind::Slt => {
                Self::emit(code, Self::r3(0x0012_0000, dst, lhs, rhs), span); // slt
            }
            CmpKind::Ult => {
                Self::emit(code, Self::r3(0x0012_8000, dst, lhs, rhs), span); // sltu
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = Self::emit(code, 0x5000_0000, span); // b
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `beq cond, r0, +8` (offs16 = 2) skips `b target` when cond == 0 (extending range from ±128 KiB to ±128 MiB).
        Self::emit(code, 0x5800_0800 | (u32::from(cond) << 5), span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let u =
            checked_branch_disp("LoongArch", inst_offset, target_offset, 0, 2, 26)?.cast_unsigned();
        let w = dec32(bytes, false);
        let lo16 = u & 0xffff;
        let hi10 = (u >> 16) & 0x3ff;
        let patched = (w & 0xfc00_0000) | (lo16 << 10) | hi10;
        write32(bytes, patched, false);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            0x5400_0000_u32.to_le_bytes().to_vec(), // bl
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(66), // R_LARCH_B26
                addend: 0,
                pc_relative: Some(true),
            },
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        Self::emit(code, 0x4c00_0001 | (u32::from(target_reg) << 5), span); // jirl r1, target, 0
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
        let op = if size == MemSize::B8 {
            0x2b80_0000 // fld.d
        } else {
            0x2b00_0000 // fld.s
        };
        let (b, d) = self.prepare_addr(code, base, offset, span);
        Self::emit(code, Self::r2i12(op, fpr, b, d), span);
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
        let op = if size == MemSize::B8 {
            0x2bc0_0000 // fst.d
        } else {
            0x2b40_0000 // fst.s
        };
        let (b, d) = self.prepare_addr(code, base, offset, span);
        Self::emit(code, Self::r2i12(op, fpr, b, d), span);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_diagnostics::FileId;

    #[test]
    fn branch_relaxes_over_b26_and_rejects_overflow() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = LoongArchEmitter { is64: true };
        let mut code = CodeEmitter::new();
        let (idx, off) = em.emit_branch_nz(&mut code, 4, sp);
        #[expect(clippy::indexing_slicing, reason = "idx came from emit_jump")]
        {
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, off + 0x4_0000, true)
                    .is_ok()
            );
            assert!(
                em.patch_branch(&mut code.insts[idx].bytes, off, off + 0x0800_0000, true)
                    .is_err()
            );
        }
    }
}

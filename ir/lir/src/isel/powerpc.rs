//! `PowerPC` (`powerpc`/`powerpc64`/`powerpc64le`) hardware instruction emitter.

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
    emit_generic_function(module, func, PowerPcEmitter { is64, be })
}

struct PowerPcEmitter {
    is64: bool,
    be: bool,
}

const PPC_SP: u8 = 1;
const PPC_FP: u8 = 31;

impl PowerPcEmitter {
    fn d(op: u32, rt: u8, ra: u8, imm: u16) -> u32 {
        (op << 26) | (u32::from(rt) << 21) | (u32::from(ra) << 16) | u32::from(imm)
    }

    fn xo(rt: u8, ra: u8, rb: u8, ext: u32) -> u32 {
        (31 << 26)
            | (u32::from(rt) << 21)
            | (u32::from(ra) << 16)
            | (u32::from(rb) << 11)
            | (ext << 1)
    }

    fn sldi32(reg: u8) -> u32 {
        // rldicr reg, reg, 32, 31  (shift left doubleword by 32 bits)
        0x7800_07c6 | (u32::from(reg) << 21) | (u32::from(reg) << 16)
    }

    fn emit(&self, code: &mut CodeEmitter, word: u32, span: Span) -> usize {
        code.push(enc32(word, self.be), span)
    }
}

impl TargetEmitter for PowerPcEmitter {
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
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked in 0..=32767"
            )]
            {
                self.emit(code, 0x7c08_02a6, span); // mflr r0
                self.emit(code, Self::d(14, PPC_SP, PPC_SP, (-alloc) as u16), span);
                self.emit_store(code, 0, PPC_SP, alloc - w, mem_sz, span);
                self.emit_store(code, PPC_FP, PPC_SP, alloc - 2 * w, mem_sz, span);
                self.emit(code, Self::d(14, PPC_FP, PPC_SP, alloc as u16), span);
            }
        } else {
            // Save LR in r11 (scratch0, dead at prologue) so r0 stays free for indexed address offsets.
            self.emit(code, 0x7d68_02a6, span); // mflr r11
            self.emit_mov_imm(code, 0, i64::from(-alloc).cast_unsigned(), span);
            self.emit(code, Self::xo(PPC_SP, PPC_SP, 0, 266), span); // add r1, r1, r0
            self.emit_store(code, 11, PPC_SP, alloc - w, mem_sz, span);
            self.emit_store(code, PPC_FP, PPC_SP, alloc - 2 * w, mem_sz, span);
            self.emit_mov_imm(code, 0, i64::from(alloc).cast_unsigned(), span);
            self.emit(code, Self::xo(PPC_FP, PPC_SP, 0, 266), span); // add r31, r1, r0
        }
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        let ld = if self.is64 { 58 } else { 32 };
        let w = i16::try_from(self.word_bytes()).unwrap_or(4);
        self.emit(code, Self::d(ld, 0, PPC_FP, (-w).cast_unsigned()), span); // ld/lwz r0, -w(r31)
        self.emit(code, 0x7c08_03a6, span); // mtlr r0
        // Load saved FP into r0 BEFORE restoring SP so no frame word is ever read below SP.
        self.emit(code, Self::d(ld, 0, PPC_FP, (-2 * w).cast_unsigned()), span); // ld/lwz r0, -2*w(r31)
        self.emit(code, Self::xo(PPC_FP, PPC_SP, PPC_FP, 444), span); // mr r1, r31
        self.emit(code, Self::xo(0, PPC_FP, 0, 444), span); // mr r31, r0
        self.emit(code, 0x4e80_0020, span); // blr
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.emit(code, 0x6000_0000, span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.emit(code, 0x7fe0_0008, span); // trap
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "low 32-bit PowerPC immediate"
        )]
        let lo32 = imm as u32;
        if !self.is64 || imm == i64::from(lo32.cast_signed()).cast_unsigned() {
            #[expect(clippy::cast_possible_truncation, reason = "split PowerPC immediate")]
            let lo = lo32 as u16;
            let hi = (lo32 >> 16) as u16;
            self.emit(code, Self::d(15, dst, 0, hi), span); // lis dst, hi
            self.emit(code, Self::d(24, dst, dst, lo), span); // ori dst, dst, lo
            return;
        }
        // Full 64-bit PowerPC64 materialization: lis/ori + sldi 32 + oris/ori.
        let w3 = (imm >> 48) as u16;
        #[expect(clippy::cast_possible_truncation, reason = "PowerPC64 16-bit lane")]
        let w2 = (imm >> 32) as u16;
        #[expect(clippy::cast_possible_truncation, reason = "PowerPC64 16-bit lane")]
        let w1 = (imm >> 16) as u16;
        #[expect(clippy::cast_possible_truncation, reason = "PowerPC64 16-bit lane")]
        let w0 = imm as u16;
        self.emit(code, Self::d(15, dst, 0, w3), span); // lis dst, w3
        self.emit(code, Self::d(24, dst, dst, w2), span); // ori dst, dst, w2
        self.emit(code, Self::sldi32(dst), span); // rldicr dst, dst, 32, 31
        self.emit(code, Self::d(25, dst, dst, w1), span); // oris dst, dst, w1
        self.emit(code, Self::d(24, dst, dst, w0), span); // ori dst, dst, w0
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        self.emit(code, Self::xo(src, dst, src, 444), span); // mr dst, src (or dst, src, src)
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        let imm16_off = if self.be { 2 } else { 0 };
        if self.is64 {
            code.push_with_fixup(
                enc32(Self::d(15, dst, 0, 0), self.be), // lis dst, sym@highest
                span,
                EmittedFixup {
                    offset: imm16_off,
                    width: 2,
                    target,
                    kind: RelocKind::Other(41), // R_PPC64_ADDR16_HIGHEST
                    addend,
                    pc_relative: Some(false),
                },
            );
            code.push_with_fixup(
                enc32(Self::d(24, dst, dst, 0), self.be), // ori dst, dst, sym@higher
                span,
                EmittedFixup {
                    offset: imm16_off,
                    width: 2,
                    target,
                    kind: RelocKind::Other(39), // R_PPC64_ADDR16_HIGHER
                    addend,
                    pc_relative: Some(false),
                },
            );
            self.emit(code, Self::sldi32(dst), span); // rldicr dst, dst, 32, 31
            code.push_with_fixup(
                enc32(Self::d(25, dst, dst, 0), self.be), // oris dst, dst, sym@h
                span,
                EmittedFixup {
                    offset: imm16_off,
                    width: 2,
                    target,
                    kind: RelocKind::Other(5), // R_PPC64_ADDR16_HI
                    addend,
                    pc_relative: Some(false),
                },
            );
        } else {
            code.push_with_fixup(
                enc32(Self::d(15, dst, 0, 0), self.be), // lis dst, sym@h
                span,
                EmittedFixup {
                    offset: imm16_off,
                    width: 2,
                    target,
                    kind: RelocKind::Other(5), // R_PPC_ADDR16_HI
                    addend,
                    pc_relative: Some(false),
                },
            );
        }
        code.push_with_fixup(
            enc32(Self::d(24, dst, dst, 0), self.be), // ori dst, dst, sym@l
            span,
            EmittedFixup {
                offset: imm16_off,
                width: 2,
                target,
                kind: RelocKind::Other(4), // R_PPC_ADDR16_LO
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
        let (d_op, x_ext, need_align4) = match size {
            MemSize::B1 => (34, 87, false),  // lbz / lbzx
            MemSize::B2 => (40, 279, false), // lhz / lhzx
            MemSize::B4 => (32, 23, false),  // lwz / lwzx
            MemSize::B8 => (58, 21, true),   // ld / ldx
        };
        let fits_d =
            (-32768..=32767).contains(&offset) && (!need_align4 || offset.trailing_zeros() >= 2);
        if fits_d {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked 16-bit (and 4-byte aligned for DS-form) displacement"
            )]
            self.emit(code, Self::d(d_op, dst, base, offset as u16), span);
        } else {
            self.emit_mov_imm(code, 0, i64::from(offset).cast_unsigned(), span);
            self.emit(code, Self::xo(dst, base, 0, x_ext), span);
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
        let (d_op, x_ext, need_align4) = match size {
            MemSize::B1 => (38, 215, false), // stb / stbx
            MemSize::B2 => (44, 407, false), // sth / sthx
            MemSize::B4 => (36, 151, false), // stw / stwx
            MemSize::B8 => (62, 149, true),  // std / stdx
        };
        let fits_d =
            (-32768..=32767).contains(&offset) && (!need_align4 || offset.trailing_zeros() >= 2);
        if fits_d {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked 16-bit (and 4-byte aligned for DS-form) displacement"
            )]
            self.emit(code, Self::d(d_op, src, base, offset as u16), span);
        } else {
            self.emit_mov_imm(code, 0, i64::from(offset).cast_unsigned(), span);
            self.emit(code, Self::xo(src, base, 0, x_ext), span);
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
        let w = match op {
            CoreAluOp::Add => Self::xo(dst, lhs, rhs, 266),
            CoreAluOp::Sub => Self::xo(dst, rhs, lhs, 40), // subf dst, rhs, lhs => lhs - rhs
            CoreAluOp::And => Self::xo(lhs, dst, rhs, 28),
            CoreAluOp::Or => Self::xo(lhs, dst, rhs, 444),
            CoreAluOp::Xor => Self::xo(lhs, dst, rhs, 316),
            CoreAluOp::Shl => Self::xo(lhs, dst, rhs, if self.is64 { 27 } else { 24 }),
            CoreAluOp::LShr => Self::xo(lhs, dst, rhs, if self.is64 { 539 } else { 536 }),
            CoreAluOp::AShr => Self::xo(lhs, dst, rhs, if self.is64 { 794 } else { 792 }),
        };
        self.emit(code, w, span);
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
        match op {
            MulDivOp::Mul => {
                self.emit(
                    code,
                    Self::xo(dst, lhs, rhs, if self.is64 { 233 } else { 235 }),
                    span,
                );
            }
            MulDivOp::SDiv => {
                self.emit(
                    code,
                    Self::xo(dst, lhs, rhs, if self.is64 { 489 } else { 491 }),
                    span,
                );
            }
            MulDivOp::UDiv => {
                self.emit(
                    code,
                    Self::xo(dst, lhs, rhs, if self.is64 { 457 } else { 459 }),
                    span,
                );
            }
            MulDivOp::SRem | MulDivOp::URem => {
                let div_xo = match (op, self.is64) {
                    (MulDivOp::SRem, true) => 489,
                    (MulDivOp::SRem, false) => 491,
                    (MulDivOp::URem, true) => 457,
                    _ => 459,
                };
                self.emit(code, Self::xo(0, lhs, rhs, div_xo), span);
                self.emit(
                    code,
                    Self::xo(0, 0, rhs, if self.is64 { 233 } else { 235 }),
                    span,
                );
                self.emit(code, Self::xo(dst, 0, lhs, 40), span); // lhs - q*rhs
            }
        }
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
        let lbit: u32 = if self.is64 { 1 << 21 } else { 0 };
        let cmp_xo = if pred == CmpKind::Ult { 32 } else { 0 };
        let bi: u32 = if pred == CmpKind::Eq { 2 } else { 0 }; // CR0.EQ=2, CR0.LT=0
        self.emit(
            code,
            (31 << 26) | lbit | (u32::from(lhs) << 16) | (u32::from(rhs) << 11) | (cmp_xo << 1),
            span,
        );
        self.emit(code, Self::d(14, dst, 0, 1), span); // li dst, 1
        self.emit(code, (16 << 26) | (12 << 21) | (bi << 16) | 8, span); // bc 12, bi, +8
        self.emit(code, Self::d(14, dst, 0, 0), span); // li dst, 0
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.emit(code, 18 << 26, span); // b target
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let lbit: u32 = if self.is64 { 1 << 21 } else { 0 };
        self.emit(code, (11 << 26) | lbit | (u32::from(cond) << 16), span); // cmpi 0, cond, 0
        // `bc 12, 2, +8` (`beq +8`): skip `b target` when cond == 0 (extending range from ±32 KiB to ±32 MiB).
        self.emit(code, (16 << 26) | (12 << 21) | (2 << 16) | 8, span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let words = checked_branch_disp("PowerPC", inst_offset, target_offset, 0, 2, 24)?;
        let word = dec32(bytes, self.be);
        let patched = (word & 0xfc00_0003) | ((words.cast_unsigned() << 2) & 0x03ff_fffc);
        write32(bytes, patched, self.be);
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            enc32((18 << 26) | 1, self.be), // bl target
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(10), // R_PPC_REL24 / R_PPC64_REL24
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
        self.emit(code, 0x7c09_03a6 | (u32::from(target_reg) << 21), span); // mtctr target
        self.emit(code, 0x4e80_0421, span); // bctrl
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit test verifies fixed 6-word PowerPC epilogue instruction ordering"
)]
mod tests {
    use super::*;
    use crate::alloc_prelude::*;
    use stratum_diagnostics::FileId;

    #[test]
    fn epilogue_loads_saved_fp_before_restoring_sp() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        for (is64, be) in [(false, true), (true, true), (true, false)] {
            let mut em = PowerPcEmitter { is64, be };
            let mut code = CodeEmitter::new();
            em.emit_epilogue_ret(&mut code, 32, sp);
            assert_eq!(code.insts.len(), 6);
            let ld = if is64 { 58 } else { 32 };
            let w: i16 = if is64 { 8 } else { 4 };
            assert_eq!(
                dec32(&code.insts[0].bytes, be),
                PowerPcEmitter::d(ld, 0, PPC_FP, (-w).cast_unsigned()),
                "must load saved LR from [FP - w]"
            );
            assert_eq!(dec32(&code.insts[1].bytes, be), 0x7c08_03a6, "mtlr r0");
            assert_eq!(
                dec32(&code.insts[2].bytes, be),
                PowerPcEmitter::d(ld, 0, PPC_FP, (-2 * w).cast_unsigned()),
                "must load saved FP into r0 from [FP - 2*w] BEFORE restoring SP"
            );
            assert_eq!(
                dec32(&code.insts[3].bytes, be),
                PowerPcEmitter::xo(PPC_FP, PPC_SP, PPC_FP, 444),
                "mr r1, r31 (restore SP)"
            );
            assert_eq!(
                dec32(&code.insts[4].bytes, be),
                PowerPcEmitter::xo(0, PPC_FP, 0, 444),
                "mr r31, r0 (restore FP)"
            );
            assert_eq!(dec32(&code.insts[5].bytes, be), 0x4e80_0020, "blr");
        }
    }

    #[test]
    fn ppc64_emit_sym_addr_uses_standard_addr16_relocation_codes() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        for be in [true, false] {
            let mut em = PowerPcEmitter { is64: true, be };
            let mut code = CodeEmitter::new();
            em.emit_sym_addr(
                &mut code,
                3,
                LirSymbolRef::Func(LirFuncId::from_raw(0)),
                0,
                sp,
            );
            let relocs: Vec<RelocKind> = code
                .insts
                .iter()
                .flat_map(|i| i.fixups.iter().map(|f| f.kind))
                .collect();
            assert_eq!(
                relocs,
                vec![
                    RelocKind::Other(41), // R_PPC64_ADDR16_HIGHEST
                    RelocKind::Other(39), // R_PPC64_ADDR16_HIGHER
                    RelocKind::Other(5),  // R_PPC64_ADDR16_HI
                    RelocKind::Other(4),  // R_PPC64_ADDR16_LO
                ]
            );
        }
    }

    #[test]
    fn branch_nz_relaxes_over_b_disp26_and_rejects_overflow() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = PowerPcEmitter {
            is64: true,
            be: true,
        };
        let mut code = CodeEmitter::new();
        let (idx, off) = em.emit_branch_nz(&mut code, 4, sp);
        assert_eq!(code.insts.len(), 3);
        assert_eq!(
            dec32(&code.insts[1].bytes, true),
            (16 << 26) | (12 << 21) | (2 << 16) | 8,
            "beq +8 skips unconditional b"
        );
        // 64 KiB forward branch exceeds 14-bit bc (±32 KiB) but fits 26-bit b (±32 MiB).
        assert!(
            em.patch_branch(&mut code.insts[idx].bytes, off, off + 0x1_0000, true)
                .is_ok()
        );
        assert_eq!(dec32(&code.insts[idx].bytes, true), (18 << 26) | 0x1_0000);
        // Overflow (>±32 MiB) and misalignment must return Err(Error::Codegen).
        assert!(
            em.patch_branch(&mut code.insts[idx].bytes, off, off + 0x0200_0000, true)
                .is_err()
        );
        assert!(
            em.patch_branch(&mut code.insts[idx].bytes, off, off + 2, true)
                .is_err()
        );
    }
}

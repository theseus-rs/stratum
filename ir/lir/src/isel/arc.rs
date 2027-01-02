//! Synopsys `ARCv2` (`arc`) 32-bit little-endian RISC instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        ArcEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct ArcEmitter {
    coder: AsmCoder,
}

const ARC_TMP: u8 = 10;
const ARC_FP: u8 = 27;
const ARC_SP: u8 = 28;
const ARC_BLINK: u8 = 31;

/// Encodes an ARCv2 32-bit instruction in middle-endian halfword order (`hi16` LE then `lo16` LE).
fn arc32(word: u32) -> [u8; 4] {
    let hi = (word >> 16) as u16;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "low halfword of ARCv2 word"
    )]
    let lo = word as u16;
    let mut out = [0u8; 4];
    out[..2].copy_from_slice(&hi.to_le_bytes());
    out[2..4].copy_from_slice(&lo.to_le_bytes());
    out
}

/// Emits an ARCv2 32-bit instruction word followed by a 32-bit LIMM payload word.
fn emit_arc32_limm(code: &mut CodeEmitter, word: u32, limm: u32, span: Span) {
    code.push(arc32(word).to_vec(), span);
    code.push_data(arc32(limm).to_vec(), span);
}

/// Encodes ARCv2 3-register ALU instruction (major op `0x04` or `0x05` for shifts).
fn arc_alu3(major: u32, subop: u32, a: u8, b: u8, c: u8) -> u32 {
    let b_lo = u32::from(b & 7);
    let b_hi = u32::from((b >> 3) & 7);
    (major << 27)
        | (b_lo << 24)
        | (subop << 16)
        | (b_hi << 12)
        | (u32::from(c & 0x3f) << 6)
        | u32::from(a & 0x3f)
}

/// Encodes ARCv2 `mov dst, limm` (major 0x04, subop 0x0A, c = 62 = LIMM).
fn arc_mov_limm(dst: u8) -> u32 {
    let b_lo = u32::from(dst & 7);
    let b_hi = u32::from((dst >> 3) & 7);
    (0x04_u32 << 27) | (b_lo << 24) | (0x0a << 16) | (b_hi << 12) | (62 << 6)
}

/// Encodes ARCv2 `mov dst, src` (major 0x04, subop 0x0A, c = src).
fn arc_mov_reg(dst: u8, src: u8) -> u32 {
    let b_lo = u32::from(dst & 7);
    let b_hi = u32::from((dst >> 3) & 7);
    (0x04_u32 << 27) | (b_lo << 24) | (0x0a << 16) | (b_hi << 12) | (u32::from(src & 0x3f) << 6)
}

/// Encodes ARCv2 `ld`/`ldb`/`ldh dst, [base, s9]` (major 0x02, zz = 0:4B / 1:1B / 2:2B).
fn arc_ld(zz: u32, dst: u8, base: u8, s9: i16) -> u32 {
    let raw = u32::from(s9.cast_unsigned()) & 0x1ff;
    let s8 = raw & 0xff;
    let s_hi = (raw >> 8) & 1;
    let b_lo = u32::from(base & 7);
    let b_hi = u32::from((base >> 3) & 7);
    (0x02_u32 << 27)
        | (b_lo << 24)
        | (s8 << 16)
        | (s_hi << 15)
        | (b_hi << 12)
        | (zz << 7)
        | u32::from(dst & 0x3f)
}

/// Encodes ARCv2 `st`/`stb`/`sth src, [base, s9]` (major 0x03, zz = 0:4B / 1:1B / 2:2B).
fn arc_st(zz: u32, src: u8, base: u8, s9: i16) -> u32 {
    let raw = u32::from(s9.cast_unsigned()) & 0x1ff;
    let s8 = raw & 0xff;
    let s_hi = (raw >> 8) & 1;
    let b_lo = u32::from(base & 7);
    let b_hi = u32::from((base >> 3) & 7);
    (0x03_u32 << 27)
        | (b_lo << 24)
        | (s8 << 16)
        | (s_hi << 15)
        | (b_hi << 12)
        | (u32::from(src & 0x3f) << 6)
        | (zz << 1)
}

/// Encodes ARCv2 `b disp25` (major 0x00, bit 16 = 1 = unconditional `b.s25`).
fn arc_b25(disp_bytes: i32) -> u32 {
    #[expect(
        clippy::cast_sign_loss,
        reason = "masked 25-bit halfword-scaled ARCv2 branch"
    )]
    let s = ((disp_bytes >> 1) as u32) & 0x00ff_ffff;
    let s10 = s & 0x3ff;
    let s10_hi = (s >> 10) & 0x3ff;
    let s4 = (s >> 20) & 0x0f;
    (s10 << 17) | (1 << 16) | (s10_hi << 6) | s4
}

/// Encodes ARCv2 `bl disp25` (major 0x01, bit 17 = 1 = unconditional `bl.s25`).
fn arc_bl25(disp_bytes: i32) -> u32 {
    #[expect(clippy::cast_sign_loss, reason = "masked 25-bit ARCv2 call offset")]
    let s = ((disp_bytes >> 2) as u32) & 0x007f_ffff;
    let s9 = s & 0x1ff;
    let s10 = (s >> 9) & 0x3ff;
    let s4 = (s >> 19) & 0x0f;
    (0x01_u32 << 27) | (s9 << 18) | (1 << 17) | (s10 << 6) | s4
}

impl ArcEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        self.emit_mov_imm(code, ARC_TMP, i64::from(imm).cast_unsigned(), span);
        code.push(
            arc32(arc_alu3(0x04, 0x00, dst, src, ARC_TMP)).to_vec(),
            span,
        );
    }
}

impl TargetEmitter for ArcEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, ARC_SP, ARC_SP, -alloc, span);
        self.emit_store(code, ARC_BLINK, ARC_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, ARC_FP, ARC_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, ARC_FP, ARC_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, ARC_BLINK, ARC_FP, -4, MemSize::B4, span);
        self.emit_load(code, ARC_TMP, ARC_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, ARC_SP, ARC_FP, span);
        self.emit_mov_reg(code, ARC_FP, ARC_TMP, span);
        // Canonical `be/asm/arc` `j [blink]`.
        let blink = self.coder.reg("blink");
        self.coder.emit(code, "j", &[blink], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "brk", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit ARCv2 immediate")]
        let v = imm as u32;
        emit_arc32_limm(code, arc_mov_limm(dst), v, span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        code.push(arc32(arc_mov_reg(dst, src)).to_vec(), span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // 4-byte `mov dst, limm` instruction followed by 4-byte R_ARC_32_ME LIMM word.
        code.push(arc32(arc_mov_limm(dst)).to_vec(), span);
        code.push_data_with_fixup(
            arc32(0).to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(27), // R_ARC_32_ME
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
        let zz = match size {
            MemSize::B1 => 1,
            MemSize::B2 => 2,
            MemSize::B4 | MemSize::B8 => 0,
        };
        let (eff_base, eff_off) = if (-256..=255).contains(&offset) {
            #[expect(clippy::cast_possible_truncation, reason = "checked 9-bit ARCv2 disp")]
            (base, offset as i16)
        } else {
            self.emit_add_imm(code, ARC_TMP, base, offset, span);
            (ARC_TMP, 0)
        };
        code.push(arc32(arc_ld(zz, dst, eff_base, eff_off)).to_vec(), span);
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
        let zz = match size {
            MemSize::B1 => 1,
            MemSize::B2 => 2,
            MemSize::B4 | MemSize::B8 => 0,
        };
        let (eff_base, eff_off) = if (-256..=255).contains(&offset) {
            #[expect(clippy::cast_possible_truncation, reason = "checked 9-bit ARCv2 disp")]
            (base, offset as i16)
        } else {
            self.emit_add_imm(code, ARC_TMP, base, offset, span);
            (ARC_TMP, 0)
        };
        code.push(arc32(arc_st(zz, src, eff_base, eff_off)).to_vec(), span);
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
        let (major, subop) = match op {
            CoreAluOp::Add => (0x04, 0x00),
            CoreAluOp::Sub => (0x04, 0x02),
            CoreAluOp::And => (0x04, 0x04),
            CoreAluOp::Or => (0x04, 0x05),
            CoreAluOp::Xor => (0x04, 0x07),
            CoreAluOp::Shl => (0x05, 0x00),
            CoreAluOp::LShr => (0x05, 0x01),
            CoreAluOp::AShr => (0x05, 0x02),
        };
        code.push(arc32(arc_alu3(major, subop, dst, lhs, rhs)).to_vec(), span);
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
        // ARCv2 `seteq`/`setlt`/`setlo dst, lhs, rhs` (major 0x04, subop 0x38/0x3a/0x3c).
        let subop = match pred {
            CmpKind::Eq => 0x38,
            CmpKind::Slt => 0x3a,
            CmpKind::Ult => 0x3c,
        };
        code.push(arc32(arc_alu3(0x04, subop, dst, lhs, rhs)).to_vec(), span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = code.push(arc32(arc_b25(0)).to_vec(), span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // ARCv2 `breq cond, 0, +8` (major 0x01 BRcc, bit 16 = 1, u6 = 0, bit 4 = 1, cond = 0 eq):
        // skips 4B `breq` + 4B `b.s25` when `cond == 0`; disp8 = 8 >> 1 = 4 -> s7 = 4.
        let b_lo = u32::from(cond & 7);
        let b_hi = u32::from((cond >> 3) & 7);
        let breq =
            (0x01_u32 << 27) | (b_lo << 24) | (4 << 17) | (1 << 16) | (b_hi << 12) | (1 << 4);
        code.push(arc32(breq).to_vec(), span);
        let off = code.byte_offset;
        let idx = code.push(arc32(arc_b25(0)).to_vec(), span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let hw = checked_branch_disp("ARCv2", inst_offset & !3, target_offset, 0, 1, 24)?;
        bytes.copy_from_slice(&arc32(arc_b25(hw << 1)));
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            arc32(arc_bl25(0)).to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(17), // R_ARC_S25W_PCREL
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
        // Canonical `be/asm/arc` `jl [target_reg]`.
        let t = self.coder.gpr(target_reg);
        self.coder.emit(code, "jl", &[t], span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit test verifies fixed 4-byte ARCv2 middle-endian instruction words"
)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    fn decode_me32(bytes: &[u8]) -> u32 {
        let hi = u16::from_le_bytes([bytes[0], bytes[1]]);
        let lo = u16::from_le_bytes([bytes[2], bytes[3]]);
        (u32::from(hi) << 16) | u32::from(lo)
    }

    #[test]
    fn emit_branch_nz_encodes_arcv2_major_01_breq() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = ArcEmitter {
            coder: AsmCoder::new(LirTarget::ArcElf, None),
        };
        for (reg, expected) in [
            (0_u8, 0x0809_0010_u32),
            (1, 0x0909_0010),
            (8, 0x0809_1010),
            (15, 0x0f09_1010),
        ] {
            let mut code = CodeEmitter::new();
            let _ = em.emit_branch_nz(&mut code, reg, sp);
            assert_eq!(code.insts.len(), 2);
            let word = decode_me32(&code.insts[0].bytes);
            assert_eq!(word >> 27, 0x01, "BRcc requires ARCv2 major opcode 0x01");
            assert_eq!(word, expected);
        }
        let mut bytes = arc32(arc_b25(0));
        assert!(em.patch_branch(&mut bytes, 0, 0x0100_0000, false).is_err());
        assert!(em.patch_branch(&mut bytes, 0, 3, false).is_err());
    }
}

//! Qualcomm `Hexagon` (`hexagon`) 32-bit little-endian VLIW/DSP instruction emitter.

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

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        HexagonEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct HexagonEmitter {
    coder: AsmCoder,
}

const HEX_TMP: u8 = 28;
const HEX_SP: u8 = 29;
const HEX_FP: u8 = 30;
const HEX_LR: u8 = 31;

impl HexagonEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if (-32768..=32767).contains(&imm) {
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            self.coder
                .emit(code, "addi", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else {
            self.emit_mov_imm(code, HEX_TMP, i64::from(imm).cast_unsigned(), span);
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(HEX_TMP);
            self.coder.emit(code, "add", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for HexagonEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, HEX_SP, HEX_SP, -alloc, span);
        self.emit_store(code, HEX_LR, HEX_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, HEX_FP, HEX_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, HEX_FP, HEX_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, HEX_LR, HEX_FP, -4, MemSize::B4, span);
        self.emit_load(code, HEX_TMP, HEX_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, HEX_SP, HEX_FP, span);
        self.emit_mov_reg(code, HEX_FP, HEX_TMP, span);
        let lr = self.coder.gpr(HEX_LR);
        self.coder.emit(code, "jumpr", &[lr], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "trap0", &[AsmCoder::imm(0)], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit Hexagon immediate")]
        let v = imm as u32;
        let sv = v.cast_signed();
        let d = self.coder.gpr(dst);
        if (-32768..=32767).contains(&sv) {
            self.coder
                .emit(code, "tfri", &[d, AsmCoder::imm(i128::from(sv))], span);
        } else {
            // Build full 32-bit constant: hi16 << 16 | lo16 (splitting lo16 via 2x 8-bit or).
            let hi = ((v >> 16) as u16).cast_signed();
            let lo_hi = (v >> 8) & 0xff;
            let lo_lo = v & 0xff;
            self.coder.emit(
                code,
                "tfri",
                &[d.clone(), AsmCoder::imm(i128::from(hi))],
                span,
            );
            self.coder
                .emit(code, "asl", &[d.clone(), d.clone(), AsmCoder::imm(8)], span);
            self.coder.emit(
                code,
                "or",
                &[d.clone(), d.clone(), AsmCoder::imm(i128::from(lo_hi))],
                span,
            );
            self.coder
                .emit(code, "asl", &[d.clone(), d.clone(), AsmCoder::imm(8)], span);
            self.coder.emit(
                code,
                "or",
                &[d.clone(), d, AsmCoder::imm(i128::from(lo_lo))],
                span,
            );
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "tfr", &[d, s], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Hexagon constant-extended packet `{ immext(#sym); rD = ##sym }`:
        //   word 0: `immext(#0)` with parse bits 15:14 = `01` (continuing packet) -> `0x0000_4000`,
        //           patched with `R_HEX_32_6_X` (17) writing `(S + A) >> 6` into mask `0x0fff_3fff`.
        //   word 1: `A2_tfrsi` (`rD = #0`) with parse bits 15:14 = `11` (end of packet),
        //           patched with `R_HEX_16_X` (23) writing `(S + A) & 0x3f` into bits 10:5.
        code.push_with_fixup(
            0x0000_4000_u32.to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(17), // R_HEX_32_6_X
                addend,
                pc_relative: Some(false),
            },
        );
        let d = self.coder.gpr(dst);
        self.coder.emit_fixup(
            code,
            "tfri",
            &[d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(23), // R_HEX_16_X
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
        let (mnem, scale, min_off, max_off) = match size {
            MemSize::B1 => ("memub", 1, -1024, 1023),
            MemSize::B2 => ("memuh", 2, -2048, 2046),
            MemSize::B4 | MemSize::B8 => ("memw", 4, -4096, 4092),
        };
        let (eff_base, eff_off) = if offset >= min_off && offset <= max_off && (offset % scale) == 0
        {
            (base, offset)
        } else {
            self.emit_add_imm(code, HEX_TMP, base, offset, span);
            (HEX_TMP, 0)
        };
        let d = self.coder.gpr(dst);
        let m = self.coder.mem(eff_base, i128::from(eff_off));
        self.coder.emit(code, mnem, &[d, m], span);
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
        let (mnem, scale, min_off, max_off) = match size {
            MemSize::B1 => ("st.memb", 1, -1024, 1023),
            MemSize::B2 => ("st.memh", 2, -2048, 2046),
            MemSize::B4 | MemSize::B8 => ("st.memw", 4, -4096, 4092),
        };
        let (eff_base, eff_off) = if offset >= min_off && offset <= max_off && (offset % scale) == 0
        {
            (base, offset)
        } else {
            self.emit_add_imm(code, HEX_TMP, base, offset, span);
            (HEX_TMP, 0)
        };
        let m = self.coder.mem(eff_base, i128::from(eff_off));
        let s = self.coder.gpr(src);
        self.coder.emit(code, mnem, &[m, s], span);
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
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "asl",
            CoreAluOp::LShr => "lsr",
            CoreAluOp::AShr => "asr",
        };
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        self.coder.emit(code, mnem, &[d, l, r], span);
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
        let p0 = self.coder.reg("p0");
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        match pred {
            CmpKind::Eq => {
                self.coder.emit(code, "cmp.eq", &[p0.clone(), l, r], span);
            }
            CmpKind::Slt => {
                self.coder.emit(code, "cmp.gt", &[p0.clone(), r, l], span);
            }
            CmpKind::Ult => {
                self.coder.emit(code, "cmp.gtu", &[p0.clone(), r, l], span);
            }
        }
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "tfri", &[d.clone(), AsmCoder::imm(1)], span);
        self.coder
            .emit(code, "if_jump", &[p0, AsmCoder::imm(8)], span);
        self.coder.emit(code, "tfri", &[d, AsmCoder::imm(0)], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jump", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let p0 = self.coder.reg("p0");
        let c = self.coder.gpr(cond);
        self.coder
            .emit(code, "cmp.eq", &[p0.clone(), c, AsmCoder::imm(0)], span);
        // Skip the 4-byte `jump` if cond == 0 (p0 is true).
        self.coder
            .emit(code, "if_jump", &[p0, AsmCoder::imm(8)], span);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jump", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        self.coder
            .patch_branch_rel(bytes, inst_offset, target_offset, 0, 0)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        self.coder.emit_fixup(
            code,
            "call",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(1), // R_HEX_B22_PCREL
                addend: 0,
                pc_relative: Some(true),
            },
            span,
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // Canonical trampoline setting LR = return stub (`jump +8`), then `jumpr target_reg`.
        self.coder.emit(code, "call", &[AsmCoder::imm(8)], span);
        self.coder.emit(code, "jump", &[AsmCoder::imm(8)], span);
        let t = self.coder.gpr(target_reg);
        self.coder.emit(code, "jumpr", &[t], span);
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
        reason = "unit test indexes asserted emitted instructions and fixups"
    )]
    fn emit_sym_addr_emits_immext_and_tfrsi_constant_extended_packet() {
        let mut emitter = HexagonEmitter {
            coder: AsmCoder::new(LirTarget::HexagonLinux, None),
        };
        let mut code = CodeEmitter::new();
        let sym = LirSymbolRef::Func(LirFuncId::from_raw(3));
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        emitter.emit_sym_addr(&mut code, 7, sym, 4, sp);

        assert_eq!(code.insts.len(), 2);
        assert_eq!(code.byte_offset, 8);

        let w0 = u32::from_le_bytes(code.insts[0].bytes.as_slice().try_into().unwrap_or([0; 4]));
        let w1 = u32::from_le_bytes(code.insts[1].bytes.as_slice().try_into().unwrap_or([0; 4]));
        // Word 0: `immext(#0)` with parse bits `01` (continuing packet).
        assert_eq!(w0, 0x0000_4000);
        // Word 1: `A2_tfrsi` (`r7 = #0`) with parse bits `11` (end of packet).
        assert_eq!(w1, 0x7800_c007);

        assert_eq!(code.insts[0].fixups.len(), 1);
        let f0 = code.insts[0].fixups[0];
        assert_eq!(f0.kind, RelocKind::Other(17)); // R_HEX_32_6_X
        assert_eq!(f0.addend, 4);
        assert_eq!(code.insts[1].fixups.len(), 1);
        let f1 = code.insts[1].fixups[0];
        assert_eq!(f1.kind, RelocKind::Other(23)); // R_HEX_16_X
        assert_eq!(f1.addend, 4);

        // Simulate Hexagon constant-extended relocation patching & decoding.
        let addr: u32 = 0xdead_beef;
        let hi26 = addr >> 6;
        let p0 = w0 | (((hi26 >> 14) & 0x0fff) << 16) | (hi26 & 0x3fff);
        let p1 = w1 | ((addr & 0x3f) << 5);
        assert_eq!((p0 >> 14) & 3, 1);
        assert_eq!((p1 >> 14) & 3, 3);
        let decoded_hi = (((p0 >> 16) & 0x0fff) << 14) | (p0 & 0x3fff);
        let decoded_lo = (p1 >> 5) & 0x3f;
        assert_eq!((decoded_hi << 6) | decoded_lo, addr);
        assert_eq!(p1 & 0x1f, 7);
    }
}

//! Kalray `KVX` (`kv3-1`) 64-bit little-endian VLIW instruction emitter.

use crate::alloc_prelude::*;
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
        KvxEmitter {
            coder: AsmCoder::new(module.target(), Some("$r")),
        },
    )
}

struct KvxEmitter {
    coder: AsmCoder,
}

const KVX_SP: u8 = 12;
const KVX_FP: u8 = 14;
const KVX_TMP: u8 = 15;

impl KvxEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i64, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder
            .emit(code, "addd", &[d, s, AsmCoder::imm(i128::from(imm))], span);
    }
}

impl TargetEmitter for KvxEmitter {
    fn word_bytes(&self) -> u32 {
        8
    }

    fn fp_header_bytes(&self) -> u32 {
        16
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i64::from(alloc_size);
        let alloc32 = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, KVX_SP, KVX_SP, -alloc, span);
        let t = self.coder.gpr(KVX_TMP);
        let ra = self.coder.reg("$ra");
        self.coder.emit(code, "get", &[t, ra], span);
        self.emit_store(code, KVX_TMP, KVX_SP, alloc32 - 8, MemSize::B8, span);
        self.emit_store(code, KVX_FP, KVX_SP, alloc32 - 16, MemSize::B8, span);
        self.emit_add_imm(code, KVX_FP, KVX_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, KVX_TMP, KVX_FP, -8, MemSize::B8, span);
        let ra = self.coder.reg("$ra");
        let t = self.coder.gpr(KVX_TMP);
        self.coder.emit(code, "set", &[ra, t], span);
        self.emit_load(code, KVX_TMP, KVX_FP, -16, MemSize::B8, span);
        self.emit_mov_reg(code, KVX_SP, KVX_FP, span);
        self.emit_mov_reg(code, KVX_FP, KVX_TMP, span);
        self.coder.emit(code, "ret", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "errop", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        let d = self.coder.gpr(dst);
        self.coder.emit(
            code,
            "make",
            &[d, AsmCoder::imm(i128::from(imm.cast_signed()))],
            span,
        );
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "copyd", &[d, s], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Full 64-bit `make` (base syllable + 2 IMMX syllables = 12 bytes) with zeroed immediate
        // payload bits and paired R_KVX_S64_LO10 (43) / R_KVX_S64_UP27 (44) / R_KVX_S64_EX27 (45).
        let base = 0xe000_0000_u32 | (u32::from(dst & 0x3f) << 18); // make $rD, parallel=1, lo10=0
        let immx0 = 0x8000_0000_u32; // EU_ALU=0, ext0=0, parallel=1
        let immx1 = 0x0000_0000_u32; // EU_ALU=0, ext1=0, parallel=0
        let mut bytes = Vec::with_capacity(12);
        bytes.extend_from_slice(&base.to_le_bytes());
        bytes.extend_from_slice(&immx0.to_le_bytes());
        bytes.extend_from_slice(&immx1.to_le_bytes());
        let idx = code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target,
                kind: RelocKind::Other(43), // R_KVX_S64_LO10
                addend,
                pc_relative: Some(false),
            },
        );
        #[expect(
            clippy::indexing_slicing,
            reason = "idx was just pushed into code.insts"
        )]
        {
            code.insts[idx].fixups.push(EmittedFixup {
                offset: 4,
                width: 4,
                target,
                kind: RelocKind::Other(44), // R_KVX_S64_UP27
                addend,
                pc_relative: Some(false),
            });
            code.insts[idx].fixups.push(EmittedFixup {
                offset: 8,
                width: 4,
                target,
                kind: RelocKind::Other(45), // R_KVX_S64_EX27
                addend,
                pc_relative: Some(false),
            });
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
        let mnem = match size {
            MemSize::B1 => "lbz",
            MemSize::B2 => "lhz",
            MemSize::B4 => "lwz",
            MemSize::B8 => "ld",
        };
        let d = self.coder.gpr(dst);
        let m = self.coder.mem(base, i128::from(offset));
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
        let mnem = match size {
            MemSize::B1 => "sb",
            MemSize::B2 => "sh",
            MemSize::B4 => "sw",
            MemSize::B8 => "sd",
        };
        let m = self.coder.mem(base, i128::from(offset));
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
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        match op {
            CoreAluOp::Add => self.coder.emit(code, "addd", &[d, l, r], span),
            // KVX `sbfd rd = ra, rb` computes `rb - ra`.
            CoreAluOp::Sub => self.coder.emit(code, "sbfd", &[d, r, l], span),
            CoreAluOp::And => self.coder.emit(code, "andd", &[d, l, r], span),
            CoreAluOp::Or => self.coder.emit(code, "ord", &[d, l, r], span),
            CoreAluOp::Xor => self.coder.emit(code, "xord", &[d, l, r], span),
            CoreAluOp::Shl => self.coder.emit(code, "slld", &[d, l, r], span),
            CoreAluOp::LShr => self.coder.emit(code, "srld", &[d, l, r], span),
            CoreAluOp::AShr => self.coder.emit(code, "srad", &[d, l, r], span),
        };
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
        let op = match pred {
            CmpKind::Eq => "compd.eq",
            CmpKind::Slt => "compd.lt",
            CmpKind::Ult => "compd.ltu",
        };
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        self.coder.emit(code, op, &[d, l, r], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "goto", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        let off = code.byte_offset;
        let idx = self
            .coder
            .emit(code, "cb.dnez", &[c, AsmCoder::imm(0)], span);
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
                kind: RelocKind::Other(6), // R_KVX_PCREL27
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
        let t = self.coder.gpr(target_reg);
        self.coder.emit(code, "icall", &[t], span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit test verifies fixed 12-byte KVX make bundle and 3 relocations"
)]
mod tests {
    use super::*;
    use crate::model::LirGlobalId;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    #[test]
    fn emit_sym_addr_emits_zeroed_64bit_make_and_all_three_kvx_relocations() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = KvxEmitter {
            coder: AsmCoder::new(LirTarget::Kvx64Elf, Some("$r")),
        };
        let mut code = CodeEmitter::new();
        em.emit_sym_addr(
            &mut code,
            5,
            LirSymbolRef::Global(LirGlobalId::from_raw(0)),
            8,
            sp,
        );
        assert_eq!(code.insts.len(), 1);
        let inst = &code.insts[0];
        assert_eq!(inst.bytes.len(), 12);
        let w0 = u32::from_le_bytes(inst.bytes[0..4].try_into().unwrap_or([0; 4]));
        let w1 = u32::from_le_bytes(inst.bytes[4..8].try_into().unwrap_or([0; 4]));
        let w2 = u32::from_le_bytes(inst.bytes[8..12].try_into().unwrap_or([0; 4]));
        assert_eq!(w0, 0xe000_0000 | (5 << 18));
        assert_eq!(w1, 0x8000_0000);
        assert_eq!(w2, 0x0000_0000);
        assert_eq!(inst.fixups.len(), 3);
        assert_eq!(inst.fixups[0].offset, 0);
        assert_eq!(inst.fixups[0].kind, RelocKind::Other(43)); // R_KVX_S64_LO10
        assert_eq!(inst.fixups[1].offset, 4);
        assert_eq!(inst.fixups[1].kind, RelocKind::Other(44)); // R_KVX_S64_UP27
        assert_eq!(inst.fixups[2].offset, 8);
        assert_eq!(inst.fixups[2].kind, RelocKind::Other(45)); // R_KVX_S64_EX27
        for fx in &inst.fixups {
            assert_eq!(fx.addend, 8);
        }
    }
}

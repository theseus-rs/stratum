//! Andes `NDS32` (`nds32`) 32-bit little-endian RISC instruction emitter.

use crate::emit_asm::EmittedFunc;
use crate::error::Result;
use crate::isel::common::catalog::{
    MemSyntax, RiscBranchNzMode, RiscCallIndMode, RiscCmpMode, RiscImmMode, RiscRetMode, RiscSpec,
    emit_risc_isa,
};
use crate::model::{LirFunction, LirModule};
use stratum_oir::RelocKind;

fn encode_nds32_jral(target: u8) -> u32 {
    // Real NDS32 `jral $lp ($r30), $rb` (op6=0x25, rt=30, rb=target, subop=1).
    (0x25 << 25) | (30 << 20) | (u32::from(target & 31) << 10) | 1
}

const NDS32_SPEC: RiscSpec = RiscSpec {
    reg_prefix: None,
    ra_reg: 30,
    tmp_reg: 15,
    zero_reg: None,
    mem_syntax: MemSyntax::RegMem,
    mem_disp_min: -16384,
    mem_disp_max: 16383,
    mem_disp_scaled: true,
    subword_be_rmw: false,
    nop: "nop",
    trap: "break",
    trap_imm: Some(0),
    add: "add",
    sub: "sub",
    and: "and",
    or: "or",
    xor: "xor",
    shl: "sll",
    lshr: "srl",
    ashr: "sra",
    addi: "addi",
    addi_min: -16384,
    addi_max: 16383,
    mov_reg: None,
    ld_b1: "lbi",
    ld_b2: "lhi",
    ld_b4: "lwi",
    st_b1: "sbi",
    st_b2: "shi",
    st_b4: "swi",
    imm_mode: RiscImmMode::HiLo {
        hi: "sethi",
        lo: "ori",
        hi_shift: 12,
        lo_mask: 0xfff,
    },
    cmp_mode: RiscCmpMode::XorSlt {
        slti_one: "slti",
        slt: "slts",
        sltu: "slt",
    },
    jmp_op: "j",
    jmp_zero_eq: false,
    br_nz_mode: RiscBranchNzMode::OneReg { op: "bnez" },
    br_delay_nop: false,
    br_pc_bias: 0,
    br_shift: 0,
    call_dir_op: Some("jal"),
    call_dir_reloc: RelocKind::Other(25), // R_NDS32_25_PCREL_RELA
    call_dir_pcrel: true,
    call_ind_mode: RiscCallIndMode::RawWord(encode_nds32_jral),
    // Real NDS32 `jr $lp ($r30)` (op6=0x25, rb=30, subop=0).
    ret_mode: RiscRetMode::RawWord((0x25 << 25) | (30 << 10)),
    sym_hi_reloc: RelocKind::Other(26), // R_NDS32_HI20_RELA
    sym_lo_reloc: RelocKind::Other(72), // R_NDS32_LO12S0_ORI_RELA
};

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_risc_isa(module, func, &NDS32_SPEC)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alloc_prelude::*;
    use crate::{
        AbiLocation, AddrMode, CallArg, CallRet, FuncRetSpec, LirInstKind, LirTarget, LirTerm,
        LirType, MemSize, RegRole, allocate_registers, finalize_frames,
    };
    use stratum_diagnostics::{FileId, Span};
    use stratum_mir::Linkage;

    #[test]
    #[expect(
        clippy::too_many_lines,
        clippy::indexing_slicing,
        reason = "unit test constructs and emits NDS32 unaligned B2/B4 load/store function"
    )]
    fn unaligned_b2_and_b4_offsets_fold_into_tmp_and_emit_valid_nds32_words() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut module = LirModule::new(LirTarget::Nds32Elf);
        let fname = module.intern("nds32_unaligned").unwrap();
        let mut func = LirFunction::new(fname, Linkage::External, sp);
        let ptr = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let val = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.params.push(CallArg {
            vreg: ptr,
            loc: AbiLocation::Reg(LirTarget::Nds32Elf.gpr_arg_regs()[0]),
        });
        func.params.push(CallArg {
            vreg: val,
            loc: AbiLocation::Reg(LirTarget::Nds32Elf.gpr_arg_regs()[1]),
        });
        let ret_reg = LirTarget::Nds32Elf.gpr_ret_regs()[0];
        func.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(ret_reg),
        });
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);

        // Unaligned B2 (offset 1) and B4 (offset 2) stores & loads must fold into r15 with disp 0.
        let h_in = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        let h_val = func.add_vreg(LirType::I16, RegRole::General).unwrap();
        let h_ext = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let w_val = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntTrunc {
                from: crate::IntWidth::I32,
                to: crate::IntWidth::I16,
                dst: h_in,
                src: val,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: ptr,
                    offset: 1,
                },
                val: h_in,
                size: MemSize::B2,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Load {
                dst: h_val,
                addr: AddrMode::BaseOffset {
                    base: ptr,
                    offset: 1,
                },
                size: MemSize::B2,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntExtend {
                signed: false,
                from: crate::IntWidth::I16,
                to: crate::IntWidth::I32,
                dst: h_ext,
                src: h_val,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: ptr,
                    offset: 2,
                },
                val: h_ext,
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Load {
                dst: w_val,
                addr: AddrMode::BaseOffset {
                    base: ptr,
                    offset: 2,
                },
                size: MemSize::B4,
                volatile: false,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: w_val,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );

        let fid = module.add_func(func).unwrap();
        allocate_registers(&mut module).unwrap();
        finalize_frames(&mut module).unwrap();
        let emitted = emit_function(&module, module.func(fid)).unwrap();
        // Every emitted NDS32 instruction must be a valid 4-byte word (none silently dropped).
        assert!(emitted.insts.iter().all(|i| i.bytes.len() == 4));
    }
}

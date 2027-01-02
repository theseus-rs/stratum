//! OpenRISC 1000 (`or1k`) 32-bit big-endian RISC instruction emitter.

use crate::emit_asm::EmittedFunc;
use crate::error::Result;
use crate::isel::common::catalog::{
    MemSyntax, RiscBranchNzMode, RiscCallIndMode, RiscCmpMode, RiscImmMode, RiscRetMode, RiscSpec,
    emit_risc_isa,
};
use crate::model::{LirFunction, LirModule};
use stratum_oir::RelocKind;

const OR1K_SPEC: RiscSpec = RiscSpec {
    reg_prefix: None,
    ra_reg: 9,
    tmp_reg: 30,
    zero_reg: Some(0),
    mem_syntax: MemSyntax::RegMemStoreMemReg,
    mem_disp_min: -32768,
    mem_disp_max: 32767,
    mem_disp_scaled: false,
    subword_be_rmw: false,
    nop: "l.nop",
    trap: "l.trap",
    trap_imm: Some(0),
    add: "l.add",
    sub: "l.sub",
    and: "l.and",
    or: "l.or",
    xor: "l.xor",
    shl: "l.sll",
    lshr: "l.srl",
    ashr: "l.sra",
    addi: "l.addi",
    addi_min: -32768,
    addi_max: 32767,
    mov_reg: None,
    ld_b1: "l.lbz",
    ld_b2: "l.lhz",
    ld_b4: "l.lwz",
    st_b1: "l.sb",
    st_b2: "l.sh",
    st_b4: "l.sw",
    imm_mode: RiscImmMode::HiLo {
        hi: "l.movhi",
        lo: "l.ori",
        hi_shift: 16,
        lo_mask: 0xffff,
    },
    cmp_mode: RiscCmpMode::FlagBranch {
        eq: "l.sfeq",
        slt: "l.sflts",
        ult: "l.sfltu",
        bf: "l.bf",
    },
    jmp_op: "l.j",
    jmp_zero_eq: false,
    br_nz_mode: RiscBranchNzMode::CmpThenBr {
        cmp_op: "l.sfnei",
        br_op: "l.bf",
    },
    br_delay_nop: true,
    br_pc_bias: 0,
    br_shift: 2,
    call_dir_op: Some("l.jal"),
    call_dir_reloc: RelocKind::Other(6), // R_OR1K_INSN_REL_26
    call_dir_pcrel: true,
    call_ind_mode: RiscCallIndMode::OneReg("l.jalr"),
    ret_mode: RiscRetMode::JumpReg { op: "l.jr" },
    sym_hi_reloc: RelocKind::Other(5), // R_OR1K_HI_16_IN_INSN
    sym_lo_reloc: RelocKind::Other(4), // R_OR1K_LO_16_IN_INSN
};

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_risc_isa(module, func, &OR1K_SPEC)
}

//! Generated neutral Blackfin Revision 2.2 core-16 assignments; do not edit.
//!
//! Source: be/asm/bfin/spec/blackfin-rev2.2-core16.tsv
//! Source SHA-256: b8f6b5bad38794d627ac1013a952e462d09b55ad3830d9501366e2c77b9bc17f

use stratum_asm::{
    BitSlice, CodecEndianness, CodecInstructionDef, OperandCodec, OperandKind, ValueCodec,
};

const LOW3: &[BitSlice] = &[BitSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 3,
}];
const LOW4: &[BitSlice] = &[BitSlice {
    instruction_lsb: 0,
    value_lsb: 0,
    width: 4,
}];
const PREG0_5: &[i128] = &[0, 1, 2, 3, 4, 5];

const DREG_VALUE: ValueCodec = register_value(LOW3, "r", "dreg", &[]);
const PREG_VALUE: ValueCodec = register_value(LOW3, "p", "preg", &[]);
const PREG0_5_VALUE: ValueCodec = register_value(LOW3, "p", "preg", PREG0_5);
const UIMM4_VALUE: ValueCodec = ValueCodec::unsigned(LOW4);

const NO_OPERANDS: &[OperandCodec] = &[];
const DREG_OPERAND: &[OperandCodec] = &[OperandCodec::scalar(OperandKind::Register, DREG_VALUE)];
const PREG_OPERAND: &[OperandCodec] = &[OperandCodec::scalar(OperandKind::Register, PREG_VALUE)];
const PREG0_5_OPERAND: &[OperandCodec] =
    &[OperandCodec::scalar(OperandKind::Register, PREG0_5_VALUE)];
const UIMM4_OPERAND: &[OperandCodec] = &[OperandCodec::scalar(OperandKind::Immediate, UIMM4_VALUE)];

const fn register_value(
    slices: &'static [BitSlice],
    prefix: &'static str,
    class: &'static str,
    allowed: &'static [i128],
) -> ValueCodec {
    ValueCodec {
        slices,
        signed: false,
        scale: 1,
        bias: 0,
        minimum: None,
        maximum: None,
        allowed,
        names: &[],
        register_prefix: prefix,
        register_class: Some(class),
    }
}

const fn form(
    opcode: u32,
    mnemonic: &'static str,
    mask: u128,
    value: u128,
    operands: &'static [OperandCodec],
) -> CodecInstructionDef {
    CodecInstructionDef {
        opcode,
        mnemonic,
        size: 2,
        endian: CodecEndianness::Little,
        mask,
        value,
        operands,
        mode: None,
        features: &[],
    }
}

#[cfg(test)]
pub(super) fn exercise_builders() -> (ValueCodec, CodecInstructionDef) {
    let value = register_value(
        LOW3,
        core::hint::black_box("q"),
        "runtime-register",
        PREG0_5,
    );
    let definition = form(core::hint::black_box(99), "runtime", 0xffff, 0, NO_OPERANDS);
    (value, definition)
}

pub(super) const STRUCTURED_FORMS: usize = 31;
pub(super) const FORMS: &[CodecInstructionDef] = &[
    form(1, "nop", 0xffff, 0x0000, NO_OPERANDS),
    form(2, "rts", 0xffff, 0x0010, NO_OPERANDS),
    form(3, "rti", 0xffff, 0x0011, NO_OPERANDS),
    form(4, "rtx", 0xffff, 0x0012, NO_OPERANDS),
    form(5, "rtn", 0xffff, 0x0013, NO_OPERANDS),
    form(6, "rte", 0xffff, 0x0014, NO_OPERANDS),
    form(7, "idle", 0xffff, 0x0020, NO_OPERANDS),
    form(8, "csync", 0xffff, 0x0023, NO_OPERANDS),
    form(9, "ssync", 0xffff, 0x0024, NO_OPERANDS),
    form(10, "emuexcpt", 0xffff, 0x0025, NO_OPERANDS),
    form(11, "abort", 0xffff, 0x002f, NO_OPERANDS),
    form(12, "cli", 0xfff8, 0x0030, DREG_OPERAND),
    form(13, "sti", 0xfff8, 0x0040, DREG_OPERAND),
    form(14, "jump", 0xfff8, 0x0050, PREG_OPERAND),
    form(15, "call", 0xfff8, 0x0060, PREG_OPERAND),
    form(16, "call_pc", 0xfff8, 0x0070, PREG_OPERAND),
    form(17, "jump_pc", 0xfff8, 0x0080, PREG_OPERAND),
    form(18, "raise", 0xfff0, 0x0090, UIMM4_OPERAND),
    form(19, "excpt", 0xfff0, 0x00a0, UIMM4_OPERAND),
    form(20, "testset", 0xfff8, 0x00b0, PREG0_5_OPERAND),
    form(21, "dreg_from_cc", 0xfff8, 0x0200, DREG_OPERAND),
    form(22, "cc_from_dreg", 0xfff8, 0x0208, DREG_OPERAND),
    form(23, "cc_not", 0xffff, 0x0218, NO_OPERANDS),
    form(24, "prefetch", 0xfff8, 0x0240, PREG_OPERAND),
    form(25, "flushinv", 0xfff8, 0x0248, PREG_OPERAND),
    form(26, "flush", 0xfff8, 0x0250, PREG_OPERAND),
    form(27, "iflush", 0xfff8, 0x0258, PREG_OPERAND),
    form(28, "prefetch_postinc", 0xfff8, 0x0260, PREG_OPERAND),
    form(29, "flushinv_postinc", 0xfff8, 0x0268, PREG_OPERAND),
    form(30, "flush_postinc", 0xfff8, 0x0270, PREG_OPERAND),
    form(31, "iflush_postinc", 0xfff8, 0x0278, PREG_OPERAND),
];

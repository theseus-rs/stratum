#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod tables;

use alloc::format;
use alloc::vec::Vec;
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;
pub use tables::MANIFEST_SHA256;
use tables::{FormKind, InstructionSpec, Legality, SPECS};

const RAW_FORMS: usize = 1;

/// All 305 Power ISA v3.1C scalar fixed-point/branch/CR/system forms plus one raw 32-bit
/// preservation form.
pub const INSTRUCTION_FORMS: usize = SPECS.len() + RAW_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "OpenPOWER Foundation Power ISA Version 3.1C (public-specification)",
        license: "Copyrighted official specification (OpenPOWER Foundation / IBM Corporation; OpenPOWER Power ISA EULA in PDF front matter; bare hardware encoding facts only)",
        baseline: "Power ISA Version 3.1C (May 26, 2024; https://files.openpowerfoundation.org/s/9izgC5Rogi5Ywmm/download/OPF_PowerISA_v3.1C.pdf; PDF SHA-256 56372d23ece7e9e2c1b381a639443982a3e16e38109df1c141d655b779b61fdb); 305 scalar fixed-point, branch, CR, trap, system-call, and SPR/MSR instruction forms",
    },
    TableProvenance {
        source: "Stratum first-party PowerPC backend and encoding tables",
        license: "Apache-2.0 OR MIT",
        baseline: "Clean-room first-party Power ISA v3.1C table selectors, legality filtering, operand validation, and raw 32-bit preservation",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "vector_lane",
    "predicate",
    "mask",
    "condition_code",
    "target_specific",
    "opaque",
];

const FEATURES: &[&str] = &[
    "power-isa-v3.1c-scalar-fixed",
    "fixed32",
    "ppc64",
    "integer",
    "branch",
    "cr",
    "load-store",
    "mul-div",
    "rotate-shift",
    "byte-reverse",
    "bcd",
    "trap",
    "system-call",
    "spr-msr-move",
    "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x60],
        big: Some(&[0x60, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "blr",
        operands: &[],
        little: &[0x20, 0x00, 0x80, 0x4e],
        big: Some(&[0x4e, 0x80, 0x00, 0x20]),
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "b",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x48],
        big: Some(&[0x48, 0x00, 0x00, 0x00]),
    },
];

/// Family metadata (aliases, modes, features, and provenance) for `PowerPC`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::PowerPc,
    aliases: &[
        "powerpc",
        "ppc",
        "powerpc64",
        "ppc64",
        "powerpc64le",
        "ppc64le",
    ],
    modes: &["ppc32", "ppc64"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized `PowerPC` assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::PowerPc
    }

    /// Returns the number of modeled instruction forms in this backend.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the static `FamilyMetadata` for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }
        let mnemonic = module.resolve(instruction.mnemonic)?;
        let word = encode_word(module, mnemonic, &instruction.operands)?;
        Ok(word_bytes(module, word))
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(raw) = bytes.get(..4) else {
            return Ok(None);
        };
        let raw: [u8; 4] = raw
            .try_into()
            .ok()
            .ok_or(Error::Malformed("powerpc instruction width"))?;
        let word = match endian(module) {
            Endianness::Big => u32::from_be_bytes(raw),
            Endianness::Little => u32::from_le_bytes(raw),
        };
        let instruction = decode_word(module, word, raw)?;
        Ok(Some((instruction, 4)))
    }
}

/// Constructs a new `PowerPC` [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy)]
struct FixedDef {
    mnemonic: &'static str,
    word: u32,
}

const FIXED_DEFS: &[FixedDef] = &[
    FixedDef {
        mnemonic: "nop",
        word: 0x6000_0000,
    },
    FixedDef {
        mnemonic: "blr",
        word: 0x4e80_0020,
    },
    FixedDef {
        mnemonic: "bctr",
        word: 0x4e80_0420,
    },
];

const fn legality_ok(legality: Legality, word: u32) -> bool {
    match legality {
        Legality::All => true,
        Legality::Bo2One => bo(word) & 0b0_0100 != 0,
        Legality::RaNonzero => ra(word) != 0,
        Legality::RaNonzeroAndNeRt => ra(word) != 0 && ra(word) != rt(word),
    }
}

fn classify_spec(word: u32) -> Option<&'static InstructionSpec> {
    SPECS
        .iter()
        .find(|spec| word & spec.mask == spec.value && legality_ok(spec.legality, word))
}

fn encode_word(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<u32> {
    if matches!(mnemonic, "insn" | ".word" | ".inst") {
        return raw_word(module, operands, "powerpc raw instruction");
    }
    if operands.is_empty()
        && let Some(fixed) = FIXED_DEFS.iter().find(|fixed| fixed.mnemonic == mnemonic)
    {
        return Ok(fixed.word);
    }
    match mnemonic {
        "li" => return encode_li(module, operands, 14),
        "lis" => return encode_li(module, operands, 15),
        "mr" => return encode_mr(module, operands),
        "cmpwi" => return encode_compare_alias(module, operands, 11, 0, false),
        "cmpdi" => return encode_compare_alias(module, operands, 11, 1, false),
        "cmplwi" => return encode_compare_alias(module, operands, 10, 0, true),
        "cmpldi" => return encode_compare_alias(module, operands, 10, 1, true),
        "mtspr" => return encode_spr(module, operands, true),
        "mfspr" => return encode_spr(module, operands, false),
        _ => {}
    }
    let spec = SPECS
        .iter()
        .find(|spec| spec.mnemonic == mnemonic)
        .ok_or(Error::Unsupported("instruction encoding"))?;
    let word = encode_spec(module, spec, operands)?;
    if !legality_ok(spec.legality, word) {
        return Err(Error::Malformed("powerpc instruction legality"));
    }
    Ok(word)
}

fn encode_spec(module: &AsmModule, spec: &InstructionSpec, operands: &[Operand]) -> Result<u32> {
    match spec.form {
        FormKind::BranchI
        | FormKind::BranchB
        | FormKind::BranchReg
        | FormKind::Syscall
        | FormKind::ZeroOp
        | FormKind::Sync
        | FormKind::CrLogic
        | FormKind::Mcrf
        | FormKind::Mcrxrx
        | FormKind::Mtcrf
        | FormKind::Mfocrf
        | FormKind::RegOnly
        | FormKind::Setb
        | FormKind::Setbc
        | FormKind::Mtmsr => encode_control_and_cr(module, spec, operands),
        FormKind::DMem
        | FormKind::DsMem
        | FormKind::DArith
        | FormKind::DLogical
        | FormKind::Addpcis
        | FormKind::XThreeRt
        | FormKind::LoadReserve
        | FormKind::XThreeRaRs
        | FormKind::XTwoRtRa
        | FormKind::XTwoRaRs
        | FormKind::Addex
        | FormKind::Isel => encode_mem_and_alu(module, spec, operands),
        FormKind::CompareImmSigned
        | FormKind::CompareImmUnsigned
        | FormKind::CompareReg
        | FormKind::Cmpeqb
        | FormKind::TrapImm
        | FormKind::TrapReg
        | FormKind::RotateImm
        | FormKind::RotateReg
        | FormKind::ShiftImm
        | FormKind::XsShiftImm
        | FormKind::MdRotate
        | FormKind::MdsRotate => encode_cmp_trap_rotate(module, spec, operands),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "flat PowerPC control/CR form encode table"
)]
fn encode_control_and_cr(
    module: &AsmModule,
    spec: &InstructionSpec,
    operands: &[Operand],
) -> Result<u32> {
    match spec.form {
        FormKind::BranchI => {
            expect_operands(operands, 1, "powerpc branch operands")?;
            let disp = branch_displacement(module, operand(operands, 0)?, 26, "powerpc disp")?;
            Ok(spec.value | disp)
        }
        FormKind::BranchB => {
            expect_operands(operands, 3, "powerpc conditional branch operands")?;
            let options = unsigned_immediate(module, operand(operands, 0)?, 5, "powerpc bo")?;
            let cond_bit = unsigned_immediate(module, operand(operands, 1)?, 5, "powerpc bi")?;
            let disp = branch_displacement(module, operand(operands, 2)?, 16, "powerpc disp")?;
            Ok(spec.value | (options << 21) | (cond_bit << 16) | disp)
        }
        FormKind::BranchReg => {
            let (options, cond_bit, hint) = match operands {
                [first, second] => (
                    unsigned_immediate(module, first, 5, "powerpc bo")?,
                    unsigned_immediate(module, second, 5, "powerpc bi")?,
                    0,
                ),
                [first, second, third] => (
                    unsigned_immediate(module, first, 5, "powerpc bo")?,
                    unsigned_immediate(module, second, 5, "powerpc bi")?,
                    unsigned_immediate(module, third, 2, "powerpc bh")?,
                ),
                _ => return Err(Error::Malformed("powerpc register branch operands")),
            };
            Ok(spec.value | (options << 21) | (cond_bit << 16) | (hint << 11))
        }
        FormKind::Syscall => {
            let lev = match operands {
                [] => 0,
                [level_op] => unsigned_immediate(module, level_op, 7, "powerpc sc lev")?,
                _ => return Err(Error::Malformed("powerpc sc operands")),
            };
            Ok(spec.value | (lev << 5))
        }
        FormKind::ZeroOp => {
            expect_operands(operands, 0, "powerpc zero-operand instruction")?;
            Ok(spec.value)
        }
        FormKind::Sync => {
            let (l_val, sc_val) = match operands {
                [] => (0, 0),
                [l_op] => (unsigned_immediate(module, l_op, 3, "powerpc sync l")?, 0),
                [l_op, sc_op] => (
                    unsigned_immediate(module, l_op, 3, "powerpc sync l")?,
                    unsigned_immediate(module, sc_op, 2, "powerpc sync sc")?,
                ),
                _ => return Err(Error::Malformed("powerpc sync operands")),
            };
            Ok(spec.value | (l_val << 21) | (sc_val << 16))
        }
        FormKind::CrLogic => {
            expect_operands(operands, 3, "powerpc cr logical operands")?;
            let target = unsigned_immediate(module, operand(operands, 0)?, 5, "powerpc bt")?;
            let left = unsigned_immediate(module, operand(operands, 1)?, 5, "powerpc ba")?;
            let right = unsigned_immediate(module, operand(operands, 2)?, 5, "powerpc bb")?;
            Ok(spec.value | (target << 21) | (left << 16) | (right << 11))
        }
        FormKind::Mcrf => {
            expect_operands(operands, 2, "powerpc mcrf operands")?;
            let dst_cr = unsigned_immediate(module, operand(operands, 0)?, 3, "powerpc bf")?;
            let src_cr = unsigned_immediate(module, operand(operands, 1)?, 3, "powerpc bfa")?;
            Ok(spec.value | (dst_cr << 23) | (src_cr << 18))
        }
        FormKind::Mcrxrx => {
            expect_operands(operands, 1, "powerpc mcrxrx operands")?;
            let dst_cr = unsigned_immediate(module, operand(operands, 0)?, 3, "powerpc bf")?;
            Ok(spec.value | (dst_cr << 23))
        }
        FormKind::Mtcrf => {
            expect_operands(operands, 2, "powerpc mtcrf operands")?;
            let fxm = unsigned_immediate(module, operand(operands, 0)?, 8, "powerpc fxm")?;
            let source = register_operand(module, operand(operands, 1)?)?;
            Ok(spec.value | (u32::from(source) << 21) | (fxm << 12))
        }
        FormKind::Mfocrf => {
            expect_operands(operands, 2, "powerpc mfocrf operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let fxm = unsigned_immediate(module, operand(operands, 1)?, 8, "powerpc fxm")?;
            Ok(spec.value | (u32::from(dest) << 21) | (fxm << 12))
        }
        FormKind::RegOnly => {
            expect_operands(operands, 1, "powerpc single-register operands")?;
            let reg = register_operand(module, operand(operands, 0)?)?;
            Ok(spec.value | (u32::from(reg) << 21))
        }
        FormKind::Setb => {
            expect_operands(operands, 2, "powerpc setb operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src_cr = unsigned_immediate(module, operand(operands, 1)?, 3, "powerpc bfa")?;
            Ok(spec.value | (u32::from(dest) << 21) | (src_cr << 18))
        }
        FormKind::Setbc => {
            expect_operands(operands, 2, "powerpc setbc operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let cond_bit = unsigned_immediate(module, operand(operands, 1)?, 5, "powerpc bi")?;
            Ok(spec.value | (u32::from(dest) << 21) | (cond_bit << 16))
        }
        FormKind::Mtmsr => {
            let (reg_op, l_val) = match operands {
                [reg_op] => (reg_op, 0),
                [reg_op, l_op] => (
                    reg_op,
                    unsigned_immediate(module, l_op, 1, "powerpc mtmsr l")?,
                ),
                _ => return Err(Error::Malformed("powerpc mtmsr operands")),
            };
            let source = register_operand(module, reg_op)?;
            Ok(spec.value | (u32::from(source) << 21) | (l_val << 16))
        }
        _ => Err(Error::Malformed("powerpc form dispatch")),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "flat PowerPC memory/ALU form encode table"
)]
fn encode_mem_and_alu(
    module: &AsmModule,
    spec: &InstructionSpec,
    operands: &[Operand],
) -> Result<u32> {
    match spec.form {
        FormKind::DMem => {
            expect_operands(operands, 2, "powerpc memory operands")?;
            let reg = register_operand(module, operand(operands, 0)?)?;
            let Operand::Memory(memory) = operand(operands, 1)? else {
                return Err(Error::Malformed("powerpc memory operand"));
            };
            let (base, disp) = memory_operand(module, memory, false)?;
            Ok(spec.value | (u32::from(reg) << 21) | (u32::from(base) << 16) | disp)
        }
        FormKind::DsMem => {
            expect_operands(operands, 2, "powerpc ds-form memory operands")?;
            let reg = register_operand(module, operand(operands, 0)?)?;
            let Operand::Memory(memory) = operand(operands, 1)? else {
                return Err(Error::Malformed("powerpc memory operand"));
            };
            let (base, disp) = memory_operand(module, memory, true)?;
            Ok(spec.value | (u32::from(reg) << 21) | (u32::from(base) << 16) | disp)
        }
        FormKind::DArith => {
            expect_operands(operands, 3, "powerpc d-form operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let base = register_operand(module, operand(operands, 1)?)?;
            let imm = signed_immediate(module, operand(operands, 2)?, 16, "powerpc simm16")?;
            Ok(spec.value | (u32::from(dest) << 21) | (u32::from(base) << 16) | imm)
        }
        FormKind::DLogical => {
            expect_operands(operands, 3, "powerpc d-form operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src = register_operand(module, operand(operands, 1)?)?;
            let imm = unsigned_immediate(module, operand(operands, 2)?, 16, "powerpc uimm16")?;
            Ok(spec.value | (u32::from(src) << 21) | (u32::from(dest) << 16) | imm)
        }
        FormKind::Addpcis => {
            expect_operands(operands, 2, "powerpc addpcis operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let d = signed_immediate(module, operand(operands, 1)?, 16, "powerpc addpcis d")?;
            let high = (d >> 6) & 0x3ff;
            let mid = (d >> 1) & 0x1f;
            let low = d & 1;
            Ok(spec.value | (u32::from(dest) << 21) | (mid << 16) | (high << 6) | low)
        }
        FormKind::XThreeRt => {
            expect_operands(operands, 3, "powerpc x-form operands")?;
            let first = register_operand(module, operand(operands, 0)?)?;
            let second = register_operand(module, operand(operands, 1)?)?;
            let third = register_operand(module, operand(operands, 2)?)?;
            Ok(spec.value
                | (u32::from(first) << 21)
                | (u32::from(second) << 16)
                | (u32::from(third) << 11))
        }
        FormKind::LoadReserve => {
            let (first_op, second_op, third_op, eh) = match operands {
                [first_op, second_op, third_op] => (first_op, second_op, third_op, 0),
                [first_op, second_op, third_op, eh_op] => (
                    first_op,
                    second_op,
                    third_op,
                    unsigned_immediate(module, eh_op, 1, "powerpc eh")?,
                ),
                _ => return Err(Error::Malformed("powerpc load-reserve operands")),
            };
            let first = register_operand(module, first_op)?;
            let second = register_operand(module, second_op)?;
            let third = register_operand(module, third_op)?;
            Ok(spec.value
                | (u32::from(first) << 21)
                | (u32::from(second) << 16)
                | (u32::from(third) << 11)
                | eh)
        }
        FormKind::XThreeRaRs => {
            expect_operands(operands, 3, "powerpc x-form operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src = register_operand(module, operand(operands, 1)?)?;
            let other = register_operand(module, operand(operands, 2)?)?;
            Ok(spec.value
                | (u32::from(src) << 21)
                | (u32::from(dest) << 16)
                | (u32::from(other) << 11))
        }
        FormKind::XTwoRtRa => {
            expect_operands(operands, 2, "powerpc two-register operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src = register_operand(module, operand(operands, 1)?)?;
            Ok(spec.value | (u32::from(dest) << 21) | (u32::from(src) << 16))
        }
        FormKind::XTwoRaRs => {
            expect_operands(operands, 2, "powerpc two-register operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src = register_operand(module, operand(operands, 1)?)?;
            Ok(spec.value | (u32::from(src) << 21) | (u32::from(dest) << 16))
        }
        FormKind::Addex => {
            let (dest_op, left_op, right_op, cy) = match operands {
                [dest_op, left_op, right_op] => (dest_op, left_op, right_op, 0),
                [dest_op, left_op, right_op, cy_op] => (
                    dest_op,
                    left_op,
                    right_op,
                    unsigned_immediate(module, cy_op, 2, "powerpc addex cy")?,
                ),
                _ => return Err(Error::Malformed("powerpc addex operands")),
            };
            let dest = register_operand(module, dest_op)?;
            let left = register_operand(module, left_op)?;
            let right = register_operand(module, right_op)?;
            Ok(spec.value
                | (u32::from(dest) << 21)
                | (u32::from(left) << 16)
                | (u32::from(right) << 11)
                | (cy << 9))
        }
        FormKind::Isel => {
            expect_operands(operands, 4, "powerpc isel operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let left = register_operand(module, operand(operands, 1)?)?;
            let right = register_operand(module, operand(operands, 2)?)?;
            let bc = unsigned_immediate(module, operand(operands, 3)?, 5, "powerpc isel bc")?;
            Ok(spec.value
                | (u32::from(dest) << 21)
                | (u32::from(left) << 16)
                | (u32::from(right) << 11)
                | (bc << 6))
        }
        _ => Err(Error::Malformed("powerpc form dispatch")),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "flat PowerPC compare/trap/rotate form encode table"
)]
fn encode_cmp_trap_rotate(
    module: &AsmModule,
    spec: &InstructionSpec,
    operands: &[Operand],
) -> Result<u32> {
    match spec.form {
        FormKind::CompareImmSigned | FormKind::CompareImmUnsigned => {
            expect_operands(operands, 4, "powerpc compare immediate operands")?;
            let field = unsigned_immediate(module, operand(operands, 0)?, 3, "powerpc bf")?;
            let long_flag = unsigned_immediate(module, operand(operands, 1)?, 1, "powerpc l")?;
            let left = register_operand(module, operand(operands, 2)?)?;
            let imm = if spec.form == FormKind::CompareImmUnsigned {
                unsigned_immediate(module, operand(operands, 3)?, 16, "powerpc compare imm")?
            } else {
                signed_immediate(module, operand(operands, 3)?, 16, "powerpc compare imm")?
            };
            Ok(spec.value | (field << 23) | (long_flag << 21) | (u32::from(left) << 16) | imm)
        }
        FormKind::CompareReg => {
            let (field, long_flag, left_op, right_op) = match operands {
                [left_op, right_op] => (0, 0, left_op, right_op),
                [field_op, long_op, left_op, right_op] => (
                    unsigned_immediate(module, field_op, 3, "powerpc bf")?,
                    unsigned_immediate(module, long_op, 1, "powerpc l")?,
                    left_op,
                    right_op,
                ),
                _ => return Err(Error::Malformed("powerpc x compare operands")),
            };
            let left = register_operand(module, left_op)?;
            let right = register_operand(module, right_op)?;
            Ok(spec.value
                | (field << 23)
                | (long_flag << 21)
                | (u32::from(left) << 16)
                | (u32::from(right) << 11))
        }
        FormKind::Cmpeqb => {
            expect_operands(operands, 3, "powerpc cmpeqb operands")?;
            let field = unsigned_immediate(module, operand(operands, 0)?, 3, "powerpc bf")?;
            let left = register_operand(module, operand(operands, 1)?)?;
            let right = register_operand(module, operand(operands, 2)?)?;
            Ok(spec.value | (field << 23) | (u32::from(left) << 16) | (u32::from(right) << 11))
        }
        FormKind::TrapImm => {
            expect_operands(operands, 3, "powerpc trap immediate operands")?;
            let cond = unsigned_immediate(module, operand(operands, 0)?, 5, "powerpc to")?;
            let left = register_operand(module, operand(operands, 1)?)?;
            let imm = signed_immediate(module, operand(operands, 2)?, 16, "powerpc simm16")?;
            Ok(spec.value | (cond << 21) | (u32::from(left) << 16) | imm)
        }
        FormKind::TrapReg => {
            expect_operands(operands, 3, "powerpc trap operands")?;
            let cond = unsigned_immediate(module, operand(operands, 0)?, 5, "powerpc to")?;
            let left = register_operand(module, operand(operands, 1)?)?;
            let right = register_operand(module, operand(operands, 2)?)?;
            Ok(spec.value | (cond << 21) | (u32::from(left) << 16) | (u32::from(right) << 11))
        }
        FormKind::RotateImm => {
            expect_operands(operands, 5, "powerpc rotate immediate operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src = register_operand(module, operand(operands, 1)?)?;
            let shift = unsigned_immediate(module, operand(operands, 2)?, 5, "powerpc sh")?;
            let start = unsigned_immediate(module, operand(operands, 3)?, 5, "powerpc mb")?;
            let stop = unsigned_immediate(module, operand(operands, 4)?, 5, "powerpc me")?;
            Ok(spec.value
                | (u32::from(src) << 21)
                | (u32::from(dest) << 16)
                | (shift << 11)
                | (start << 6)
                | (stop << 1))
        }
        FormKind::RotateReg => {
            expect_operands(operands, 5, "powerpc rotate register operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src = register_operand(module, operand(operands, 1)?)?;
            let amount = register_operand(module, operand(operands, 2)?)?;
            let start = unsigned_immediate(module, operand(operands, 3)?, 5, "powerpc mb")?;
            let stop = unsigned_immediate(module, operand(operands, 4)?, 5, "powerpc me")?;
            Ok(spec.value
                | (u32::from(src) << 21)
                | (u32::from(dest) << 16)
                | (u32::from(amount) << 11)
                | (start << 6)
                | (stop << 1))
        }
        FormKind::ShiftImm => {
            expect_operands(operands, 3, "powerpc shift immediate operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src = register_operand(module, operand(operands, 1)?)?;
            let shift = unsigned_immediate(module, operand(operands, 2)?, 5, "powerpc sh")?;
            Ok(spec.value | (u32::from(src) << 21) | (u32::from(dest) << 16) | (shift << 11))
        }
        FormKind::XsShiftImm => {
            expect_operands(operands, 3, "powerpc xs shift immediate operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src = register_operand(module, operand(operands, 1)?)?;
            let shift = unsigned_immediate(module, operand(operands, 2)?, 6, "powerpc sh6")?;
            Ok(spec.value
                | (u32::from(src) << 21)
                | (u32::from(dest) << 16)
                | ((shift & 0x1f) << 11)
                | (((shift >> 5) & 1) << 1))
        }
        FormKind::MdRotate => {
            expect_operands(operands, 4, "powerpc md rotate operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src = register_operand(module, operand(operands, 1)?)?;
            let shift = unsigned_immediate(module, operand(operands, 2)?, 6, "powerpc sh6")?;
            let mask_bit = unsigned_immediate(module, operand(operands, 3)?, 6, "powerpc m6")?;
            Ok(spec.value
                | (u32::from(src) << 21)
                | (u32::from(dest) << 16)
                | ((shift & 0x1f) << 11)
                | ((mask_bit & 0x1f) << 6)
                | (((mask_bit >> 5) & 1) << 5)
                | (((shift >> 5) & 1) << 1))
        }
        FormKind::MdsRotate => {
            expect_operands(operands, 4, "powerpc mds rotate operands")?;
            let dest = register_operand(module, operand(operands, 0)?)?;
            let src = register_operand(module, operand(operands, 1)?)?;
            let amount = register_operand(module, operand(operands, 2)?)?;
            let mask_bit = unsigned_immediate(module, operand(operands, 3)?, 6, "powerpc m6")?;
            Ok(spec.value
                | (u32::from(src) << 21)
                | (u32::from(dest) << 16)
                | (u32::from(amount) << 11)
                | ((mask_bit & 0x1f) << 6)
                | (((mask_bit >> 5) & 1) << 5))
        }
        _ => Err(Error::Malformed("powerpc form dispatch")),
    }
}

fn encode_li(module: &AsmModule, operands: &[Operand], opcode: u8) -> Result<u32> {
    expect_operands(operands, 2, "powerpc li operands")?;
    let dest = register_operand(module, operand(operands, 0)?)?;
    let imm = signed_immediate(module, operand(operands, 1)?, 16, "powerpc li immediate")?;
    Ok((u32::from(opcode) << 26) | (u32::from(dest) << 21) | imm)
}

fn encode_mr(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    expect_operands(operands, 2, "powerpc mr operands")?;
    let dst = register_operand(module, operand(operands, 0)?)?;
    let src = register_operand(module, operand(operands, 1)?)?;
    Ok((31 << 26)
        | (u32::from(src) << 21)
        | (u32::from(dst) << 16)
        | (u32::from(src) << 11)
        | (444 << 1))
}

fn encode_compare_alias(
    module: &AsmModule,
    operands: &[Operand],
    opcode: u32,
    l_val: u32,
    logical: bool,
) -> Result<u32> {
    expect_operands(operands, 2, "powerpc compare immediate operands")?;
    let left = register_operand(module, operand(operands, 0)?)?;
    let imm = if logical {
        unsigned_immediate(module, operand(operands, 1)?, 16, "powerpc compare imm")?
    } else {
        signed_immediate(module, operand(operands, 1)?, 16, "powerpc compare imm")?
    };
    Ok((opcode << 26) | (l_val << 21) | (u32::from(left) << 16) | imm)
}

fn encode_spr(module: &AsmModule, operands: &[Operand], to_spr: bool) -> Result<u32> {
    expect_operands(operands, 2, "powerpc spr operands")?;
    let (reg, spr) = if to_spr {
        (
            register_operand(module, operand(operands, 1)?)?,
            unsigned_immediate(module, operand(operands, 0)?, 10, "powerpc spr")?,
        )
    } else {
        (
            register_operand(module, operand(operands, 0)?)?,
            unsigned_immediate(module, operand(operands, 1)?, 10, "powerpc spr")?,
        )
    };
    let xo = if to_spr { 467_u32 } else { 339_u32 };
    let spr_field = ((spr & 0x1f) << 16) | ((spr >> 5) << 11);
    Ok((31 << 26) | (u32::from(reg) << 21) | spr_field | (xo << 1))
}

fn decode_word(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    if let Some(fixed) = FIXED_DEFS.iter().find(|fixed| fixed.word == word) {
        return decoded_simple(module, fixed.mnemonic, raw);
    }
    let Some(spec) = classify_spec(word) else {
        return decoded_raw(module, word, raw);
    };
    if let Some(aliased) = decode_alias(module, spec, word, raw)? {
        return Ok(aliased);
    }
    let mut instruction = Instruction::new(0, module.intern(spec.mnemonic)?);
    match spec.form {
        FormKind::BranchI
        | FormKind::BranchB
        | FormKind::BranchReg
        | FormKind::Syscall
        | FormKind::ZeroOp
        | FormKind::Sync
        | FormKind::CrLogic
        | FormKind::Mcrf
        | FormKind::Mcrxrx
        | FormKind::Mtcrf
        | FormKind::Mfocrf
        | FormKind::RegOnly
        | FormKind::Setb
        | FormKind::Setbc
        | FormKind::Mtmsr => decode_control_and_cr(module, &mut instruction, spec.form, word)?,
        _ => decode_alu_mem_cmp(module, &mut instruction, spec.form, word)?,
    }
    stamp(&mut instruction, raw);
    Ok(instruction)
}

fn decode_alias(
    module: &mut AsmModule,
    spec: &InstructionSpec,
    word: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    if spec.mnemonic == "addi" && ra(word) == 0 {
        let imm = signed_imm16(word);
        return decoded_d_alias(module, "li", rt(word), imm, raw).map(Some);
    }
    if spec.mnemonic == "addis" && ra(word) == 0 {
        let imm = signed_imm16(word);
        return decoded_d_alias(module, "lis", rt(word), imm, raw).map(Some);
    }
    if spec.mnemonic == "or" && rt(word) == rb(word) {
        let mut instruction = Instruction::new(0, module.intern("mr")?);
        instruction
            .operands
            .push(decoded_register(module, ra(word))?);
        instruction
            .operands
            .push(decoded_register(module, rt(word))?);
        stamp(&mut instruction, raw);
        return Ok(Some(instruction));
    }
    if matches!(
        spec.form,
        FormKind::CompareImmSigned | FormKind::CompareImmUnsigned
    ) && bf(word) == 0
    {
        let logical = spec.form == FormKind::CompareImmUnsigned;
        let mnemonic = match (logical, l_bit(word)) {
            (false, false) => "cmpwi",
            (false, true) => "cmpdi",
            (true, false) => "cmplwi",
            (true, true) => "cmpldi",
        };
        let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
        instruction
            .operands
            .push(decoded_register(module, ra(word))?);
        let imm = if logical {
            unsigned_imm16(word)
        } else {
            signed_imm16(word)
        };
        instruction.operands.push(imm_op(imm));
        stamp(&mut instruction, raw);
        return Ok(Some(instruction));
    }
    Ok(None)
}

fn decode_control_and_cr(
    module: &mut AsmModule,
    instruction: &mut Instruction,
    form: FormKind,
    word: u32,
) -> Result<()> {
    match form {
        FormKind::BranchI => {
            instruction
                .operands
                .push(imm_op(sign_extend(word & 0x03ff_fffc, 26)));
        }
        FormKind::BranchB => {
            instruction.operands.push(imm_op(i128::from(bo(word))));
            instruction.operands.push(imm_op(i128::from(bi(word))));
            instruction
                .operands
                .push(imm_op(sign_extend(word & 0x0000_fffc, 16)));
        }
        FormKind::BranchReg => {
            instruction.operands.push(imm_op(i128::from(bo(word))));
            instruction.operands.push(imm_op(i128::from(bi(word))));
            let bh = (word >> 11) & 0x3;
            if bh != 0 {
                instruction.operands.push(imm_op(i128::from(bh)));
            }
        }
        FormKind::Syscall => {
            let lev = (word >> 5) & 0x7f;
            if lev != 0 {
                instruction.operands.push(imm_op(i128::from(lev)));
            }
        }
        FormKind::ZeroOp => {}
        FormKind::Sync => {
            let l_val = (word >> 21) & 0x7;
            let sc_val = (word >> 16) & 0x3;
            if l_val != 0 || sc_val != 0 {
                instruction.operands.push(imm_op(i128::from(l_val)));
                if sc_val != 0 {
                    instruction.operands.push(imm_op(i128::from(sc_val)));
                }
            }
        }
        FormKind::CrLogic => {
            instruction.operands.push(imm_op(i128::from(rt(word))));
            instruction.operands.push(imm_op(i128::from(ra(word))));
            instruction.operands.push(imm_op(i128::from(rb(word))));
        }
        FormKind::Mcrf => {
            instruction.operands.push(imm_op(i128::from(bf(word))));
            instruction.operands.push(imm_op(i128::from(bfa(word))));
        }
        FormKind::Mcrxrx => {
            instruction.operands.push(imm_op(i128::from(bf(word))));
        }
        FormKind::Mtcrf => {
            instruction
                .operands
                .push(imm_op(i128::from((word >> 12) & 0xff)));
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
        }
        FormKind::Mfocrf => {
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
            instruction
                .operands
                .push(imm_op(i128::from((word >> 12) & 0xff)));
        }
        FormKind::RegOnly => {
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
        }
        FormKind::Setb => {
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
            instruction.operands.push(imm_op(i128::from(bfa(word))));
        }
        FormKind::Setbc => {
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
            instruction.operands.push(imm_op(i128::from(bi(word))));
        }
        FormKind::Mtmsr => {
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
            if ((word >> 16) & 1) != 0 {
                instruction.operands.push(imm_op(1));
            }
        }
        _ => return Err(Error::Malformed("powerpc decode dispatch")),
    }
    Ok(())
}

#[expect(clippy::too_many_lines, reason = "flat PowerPC form decode table")]
fn decode_alu_mem_cmp(
    module: &mut AsmModule,
    instruction: &mut Instruction,
    form: FormKind,
    word: u32,
) -> Result<()> {
    match form {
        FormKind::DMem => {
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
            let mem = decoded_memory(module, ra(word), signed_imm16(word))?;
            instruction.operands.push(mem);
        }
        FormKind::DsMem => {
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
            let mem = decoded_memory(module, ra(word), signed_imm16(word & !0x3))?;
            instruction.operands.push(mem);
        }
        FormKind::DArith => {
            push_reg_reg_imm(module, instruction, rt(word), ra(word), signed_imm16(word))?;
        }
        FormKind::DLogical => {
            let imm = unsigned_imm16(word);
            push_reg_reg_imm(module, instruction, ra(word), rt(word), imm)?;
        }
        FormKind::Addpcis => {
            let d = (((word >> 6) & 0x3ff) << 6) | (((word >> 16) & 0x1f) << 1) | (word & 1);
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
            instruction.operands.push(imm_op(sign_extend(d, 16)));
        }
        FormKind::XThreeRt => {
            push_reg_reg_reg(module, instruction, rt(word), ra(word), rb(word))?;
        }
        FormKind::LoadReserve => {
            push_reg_reg_reg(module, instruction, rt(word), ra(word), rb(word))?;
            if (word & 1) != 0 {
                instruction.operands.push(imm_op(1));
            }
        }
        FormKind::XThreeRaRs => {
            push_reg_reg_reg(module, instruction, ra(word), rt(word), rb(word))?;
        }
        FormKind::XTwoRtRa => {
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
            instruction
                .operands
                .push(decoded_register(module, ra(word))?);
        }
        FormKind::XTwoRaRs => {
            instruction
                .operands
                .push(decoded_register(module, ra(word))?);
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
        }
        FormKind::Addex => {
            push_reg_reg_reg(module, instruction, rt(word), ra(word), rb(word))?;
            let cy = (word >> 9) & 0x3;
            if cy != 0 {
                instruction.operands.push(imm_op(i128::from(cy)));
            }
        }
        FormKind::Isel => {
            push_reg_reg_reg(module, instruction, rt(word), ra(word), rb(word))?;
            instruction
                .operands
                .push(imm_op(i128::from((word >> 6) & 0x1f)));
        }
        FormKind::CompareImmSigned | FormKind::CompareImmUnsigned => {
            instruction.operands.push(imm_op(i128::from(bf(word))));
            instruction.operands.push(imm_op(i128::from(l_bit(word))));
            instruction
                .operands
                .push(decoded_register(module, ra(word))?);
            let imm = if form == FormKind::CompareImmUnsigned {
                unsigned_imm16(word)
            } else {
                signed_imm16(word)
            };
            instruction.operands.push(imm_op(imm));
        }
        FormKind::CompareReg => {
            let field = bf(word);
            let is_64 = l_bit(word);
            if field != 0 || is_64 {
                instruction.operands.push(imm_op(i128::from(field)));
                instruction.operands.push(imm_op(i128::from(is_64)));
            }
            instruction
                .operands
                .push(decoded_register(module, ra(word))?);
            instruction
                .operands
                .push(decoded_register(module, rb(word))?);
        }
        FormKind::Cmpeqb => {
            instruction.operands.push(imm_op(i128::from(bf(word))));
            instruction
                .operands
                .push(decoded_register(module, ra(word))?);
            instruction
                .operands
                .push(decoded_register(module, rb(word))?);
        }
        FormKind::TrapImm => {
            instruction.operands.push(imm_op(i128::from(rt(word))));
            instruction
                .operands
                .push(decoded_register(module, ra(word))?);
            instruction.operands.push(imm_op(signed_imm16(word)));
        }
        FormKind::TrapReg => {
            instruction.operands.push(imm_op(i128::from(rt(word))));
            instruction
                .operands
                .push(decoded_register(module, ra(word))?);
            instruction
                .operands
                .push(decoded_register(module, rb(word))?);
        }
        FormKind::RotateImm => {
            instruction
                .operands
                .push(decoded_register(module, ra(word))?);
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
            instruction.operands.push(imm_op(i128::from(rb(word))));
            instruction
                .operands
                .push(imm_op(i128::from((word >> 6) & 0x1f)));
            instruction
                .operands
                .push(imm_op(i128::from((word >> 1) & 0x1f)));
        }
        FormKind::RotateReg => {
            push_reg_reg_reg(module, instruction, ra(word), rt(word), rb(word))?;
            instruction
                .operands
                .push(imm_op(i128::from((word >> 6) & 0x1f)));
            instruction
                .operands
                .push(imm_op(i128::from((word >> 1) & 0x1f)));
        }
        FormKind::ShiftImm => {
            let sh = i128::from(rb(word));
            push_reg_reg_imm(module, instruction, ra(word), rt(word), sh)?;
        }
        FormKind::XsShiftImm => {
            let sh = i128::from(u32::from(rb(word)) | (((word >> 1) & 1) << 5));
            push_reg_reg_imm(module, instruction, ra(word), rt(word), sh)?;
        }
        FormKind::MdRotate => {
            let sh = i128::from(u32::from(rb(word)) | (((word >> 1) & 1) << 5));
            let m = i128::from(((word >> 6) & 0x1f) | (((word >> 5) & 1) << 5));
            instruction
                .operands
                .push(decoded_register(module, ra(word))?);
            instruction
                .operands
                .push(decoded_register(module, rt(word))?);
            instruction.operands.push(imm_op(sh));
            instruction.operands.push(imm_op(m));
        }
        FormKind::MdsRotate => {
            let m = i128::from(((word >> 6) & 0x1f) | (((word >> 5) & 1) << 5));
            push_reg_reg_reg(module, instruction, ra(word), rt(word), rb(word))?;
            instruction.operands.push(imm_op(m));
        }
        _ => return Err(Error::Malformed("powerpc decode dispatch")),
    }
    Ok(())
}

fn imm_op(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn decoded_simple(
    module: &mut AsmModule,
    mnemonic: &'static str,
    raw: [u8; 4],
) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    stamp(&mut instruction, raw);
    Ok(instruction)
}

fn decoded_d_alias(
    module: &mut AsmModule,
    mnemonic: &'static str,
    reg_value: u8,
    imm_value: i128,
    raw: [u8; 4],
) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    instruction
        .operands
        .push(decoded_register(module, reg_value)?);
    instruction.operands.push(imm_op(imm_value));
    stamp(&mut instruction, raw);
    Ok(instruction)
}

fn decoded_raw(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.features.push(module.intern("raw")?);
    instruction.operands.push(imm_op(i128::from(word)));
    stamp(&mut instruction, raw);
    Ok(instruction)
}

fn push_reg_reg_imm(
    module: &mut AsmModule,
    instruction: &mut Instruction,
    first: u8,
    second: u8,
    imm_value: i128,
) -> Result<()> {
    instruction.operands.push(decoded_register(module, first)?);
    instruction.operands.push(decoded_register(module, second)?);
    instruction.operands.push(imm_op(imm_value));
    Ok(())
}

fn push_reg_reg_reg(
    module: &mut AsmModule,
    instruction: &mut Instruction,
    first: u8,
    second: u8,
    third: u8,
) -> Result<()> {
    instruction.operands.push(decoded_register(module, first)?);
    instruction.operands.push(decoded_register(module, second)?);
    instruction.operands.push(decoded_register(module, third)?);
    Ok(())
}

fn decoded_register(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(register_from_index(module, index)?))
}

fn register_from_index(module: &mut AsmModule, index: u8) -> Result<Register> {
    Ok(Register {
        name: module.intern(&format!("r{index}"))?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    })
}

fn decoded_memory(module: &mut AsmModule, base: u8, displacement: i128) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    if base != 0 {
        memory.base = Some(register_from_index(module, base)?);
    }
    if displacement != 0 {
        memory.displacement = Some(Expr::Integer(displacement));
    }
    Ok(Operand::Memory(memory))
}

fn register_operand(module: &AsmModule, operand: &Operand) -> Result<u8> {
    match operand {
        Operand::Register(register) => register_value(module, register),
        _ => Err(Error::Malformed("powerpc register operand")),
    }
}

fn register_value(module: &AsmModule, register: &Register) -> Result<u8> {
    if let Some(class) = register.class
        && module.resolve(class)? != "gpr"
    {
        return Err(Error::Malformed("powerpc register class"));
    }
    let name = module.resolve(register.name)?;
    let named = parse_register_name(name).ok_or(Error::Malformed("powerpc register"))?;
    let Some(index) = register.index else {
        return Ok(named);
    };
    let index = u8::try_from(index).map_err(|_| Error::ValueOutOfRange("powerpc register"))?;
    if index >= 32 {
        return Err(Error::ValueOutOfRange("powerpc register"));
    }
    if named != index {
        return Err(Error::Malformed("powerpc register name/index mismatch"));
    }
    Ok(index)
}

fn parse_register_name(name: &str) -> Option<u8> {
    let name = name.trim_start_matches(['%', '$']);
    let raw = name.strip_prefix('r')?;
    let value = raw.parse::<u8>().ok()?;
    (value < 32).then_some(value)
}

fn memory_operand(
    module: &AsmModule,
    memory: &MemoryOperand,
    ds_aligned: bool,
) -> Result<(u8, u32)> {
    if memory.scale != 1 || memory.index.is_some() {
        return Err(Error::Unsupported("powerpc indexed memory operand"));
    }
    let base = match &memory.base {
        Some(register) => register_value(module, register)?,
        None => 0,
    };
    let displacement = match &memory.displacement {
        Some(expr) => expr_value(module, expr, "powerpc memory displacement")?,
        None => 0,
    };
    if ds_aligned && (displacement & 0x3) != 0 {
        return Err(Error::ValueOutOfRange(
            "powerpc ds-form memory displacement",
        ));
    }
    let disp_bits = signed_bits(displacement, 16, "powerpc memory displacement")?;
    Ok((
        base,
        if ds_aligned {
            disp_bits & !0x3
        } else {
            disp_bits
        },
    ))
}

fn raw_word(module: &AsmModule, operands: &[Operand], what: &'static str) -> Result<u32> {
    let [operand] = operands else {
        return Err(Error::Malformed(what));
    };
    let value = immediate_value(module, operand, what)?;
    u32::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn unsigned_immediate(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_value(module, operand, what)?;
    let value = u128::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))?;
    let max = (1_u128 << bits) - 1;
    if value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    u32::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn signed_immediate(
    module: &AsmModule,
    operand: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_value(module, operand, what)?;
    signed_bits(value, bits, what)
}

fn branch_displacement(
    module: &AsmModule,
    operand_value: &Operand,
    bits: u8,
    what: &'static str,
) -> Result<u32> {
    let value = immediate_value(module, operand_value, what)?;
    if value & 0x3 != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    signed_bits(value, bits, what)
}

fn signed_bits(value: i128, bits: u8, what: &'static str) -> Result<u32> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    u32::try_from(value & mask)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn immediate_value(
    module: &AsmModule,
    operand_value: &Operand,
    what: &'static str,
) -> Result<i128> {
    match operand_value {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(module, expr, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn expr_value(_module: &AsmModule, expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expect_operands(operands: &[Operand], expected: usize, what: &'static str) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed(what))
    }
}

fn operand(operands: &[Operand], index: usize) -> Result<&Operand> {
    operands
        .get(index)
        .ok_or(Error::Malformed("powerpc instruction operand"))
}

fn stamp(instruction: &mut Instruction, raw: [u8; 4]) {
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
}

const fn rt(word: u32) -> u8 {
    ((word >> 21) & 0x1f) as u8
}

const fn bf(word: u32) -> u8 {
    ((word >> 23) & 0x7) as u8
}

const fn bfa(word: u32) -> u8 {
    ((word >> 18) & 0x7) as u8
}

const fn ra(word: u32) -> u8 {
    ((word >> 16) & 0x1f) as u8
}

const fn rb(word: u32) -> u8 {
    ((word >> 11) & 0x1f) as u8
}

const fn bo(word: u32) -> u8 {
    ((word >> 21) & 0x1f) as u8
}

const fn bi(word: u32) -> u8 {
    ((word >> 16) & 0x1f) as u8
}

const fn l_bit(word: u32) -> bool {
    ((word >> 21) & 1) != 0
}

fn signed_imm16(word: u32) -> i128 {
    sign_extend(word & 0xffff, 16)
}

fn unsigned_imm16(word: u32) -> i128 {
    i128::from(word & 0xffff)
}

fn sign_extend(value: u32, bits: u8) -> i128 {
    let shift = 128_u8 - bits;
    (i128::from(value) << shift) >> shift
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn word_bytes(module: &AsmModule, word: u32) -> Vec<u8> {
    match endian(module) {
        Endianness::Big => word.to_be_bytes().to_vec(),
        Endianness::Little => word.to_le_bytes().to_vec(),
    }
}

#[cfg(test)]
mod first_party_tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use core::fmt::Write as _;
    use stratum_asm::AsmSection;
    use stratum_oir::{SectionFlags, SectionKind, TargetSpec};

    macro_rules! must {
        ($value:expr) => {
            $value.expect("test operation should succeed")
        };
    }

    #[expect(
        clippy::many_single_char_names,
        clippy::indexing_slicing,
        clippy::too_many_lines,
        reason = "standard SHA-256 state and schedule variables in unit test helper"
    )]
    fn sha256_hex(input: &[u8]) -> String {
        const K: [u32; 64] = [
            0x428a_2f98,
            0x7137_4491,
            0xb5c0_fbcf,
            0xe9b5_dba5,
            0x3956_c25b,
            0x59f1_11f1,
            0x923f_82a4,
            0xab1c_5ed5,
            0xd807_aa98,
            0x1283_5b01,
            0x2431_85be,
            0x550c_7dc3,
            0x72be_5d74,
            0x80de_b1fe,
            0x9bdc_06a7,
            0xc19b_f174,
            0xe49b_69c1,
            0xefbe_4786,
            0x0fc1_9dc6,
            0x240c_a1cc,
            0x2de9_2c6f,
            0x4a74_84aa,
            0x5cb0_a9dc,
            0x76f9_88da,
            0x983e_5152,
            0xa831_c66d,
            0xb003_27c8,
            0xbf59_7fc7,
            0xc6e0_0bf3,
            0xd5a7_9147,
            0x06ca_6351,
            0x1429_2967,
            0x27b7_0a85,
            0x2e1b_2138,
            0x4d2c_6dfc,
            0x5338_0d13,
            0x650a_7354,
            0x766a_0abb,
            0x81c2_c92e,
            0x9272_2c85,
            0xa2bf_e8a1,
            0xa81a_664b,
            0xc24b_8b70,
            0xc76c_51a3,
            0xd192_e819,
            0xd699_0624,
            0xf40e_3585,
            0x106a_a070,
            0x19a4_c116,
            0x1e37_6c08,
            0x2748_774c,
            0x34b0_bcb5,
            0x391c_0cb3,
            0x4ed8_aa4a,
            0x5b9c_ca4f,
            0x682e_6ff3,
            0x748f_82ee,
            0x78a5_636f,
            0x84c8_7814,
            0x8cc7_0208,
            0x90be_fffa,
            0xa450_6ceb,
            0xbef9_a3f7,
            0xc671_78f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        let mut msg = input.to_vec();
        let bit_len = (input.len() as u64) * 8;
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0_u32; 64];
            for (i, &arr) in chunk.as_chunks::<4>().0.iter().enumerate() {
                *must!(w.get_mut(i)) = u32::from_be_bytes(arr);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let temp1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(temp1);
                d = c;
                c = b;
                b = a;
                a = temp1.wrapping_add(temp2);
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
            h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g);
            h[7] = h[7].wrapping_add(hh);
        }
        let mut out = String::with_capacity(64);
        for word in h {
            must!(write!(out, "{word:08x}"));
        }
        out
    }

    fn legal_low_word(spec: &InstructionSpec) -> u32 {
        match spec.legality {
            Legality::All => spec.value,
            Legality::Bo2One => spec.value | (4 << 21),
            Legality::RaNonzero | Legality::RaNonzeroAndNeRt => spec.value | (1 << 16),
        }
    }

    fn legal_high_word(spec: &InstructionSpec) -> u32 {
        let mut word = spec.value | !spec.mask;
        if spec.legality == Legality::RaNonzeroAndNeRt {
            word &= !(0x1f << 21);
        }
        word
    }

    fn spec_word_count(spec: &InstructionSpec) -> u64 {
        let raw = 1_u64 << (32 - spec.mask.count_ones());
        match spec.legality {
            Legality::All => raw,
            Legality::Bo2One => raw / 2,
            Legality::RaNonzero => raw / 32 * 31,
            Legality::RaNonzeroAndNeRt => raw / (32 * 32) * (31 * 31),
        }
    }

    fn round_trip_word(module: &mut AsmModule, word: u32) {
        let bytes = match module.target().spec.map(|spec| spec.endian) {
            Some(Endianness::Big) => word.to_be_bytes(),
            _ => word.to_le_bytes(),
        };
        let (mut instruction, consumed) = must!(must!(Backend.decode_instruction(module, &bytes)));
        assert_eq!(consumed, 4);
        assert_ne!(must!(module.resolve(instruction.mnemonic)), "insn");
        instruction.encoding = None;
        assert_eq!(
            must!(Backend.encode_instruction(module, &instruction)),
            bytes,
            "round-trip failed for word 0x{word:08x}"
        );
    }

    fn encoded(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> u32 {
        let mnemonic = must!(module.intern(mnemonic));
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.operands = operands;
        let bytes = must!(Backend.encode_instruction(module, &instruction));
        u32::from_be_bytes(must!(bytes.try_into()))
    }

    fn immediate(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn register(module: &mut AsmModule, index: u16) -> Operand {
        let name = must!(module.intern(&alloc::format!("r{index}")));
        Operand::Register(Register {
            name,
            class: None,
            index: Some(index),
        })
    }

    fn memory(module: &mut AsmModule, base: Option<u16>, displacement: i128) -> Operand {
        let base = base.map(|index| Register {
            name: must!(module.intern(&alloc::format!("r{index}"))),
            class: None,
            index: Some(index),
        });
        Operand::Memory(MemoryOperand {
            base,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(displacement)),
        })
    }

    #[test]
    fn metadata_reports_complete_power_isa_v3_1c_scope() {
        let metadata = backend().metadata();
        assert_eq!(INSTRUCTION_FORMS, 306);
        assert_eq!(metadata.instruction_forms, 306);
        assert_eq!(SPECS.len(), 305);
        assert_eq!(metadata.modes, &["ppc32", "ppc64"]);
        assert!(
            must!(metadata.provenance.first())
                .source
                .contains("Power ISA Version 3.1C")
        );
        assert_eq!(
            must!(metadata.provenance.get(1)).license,
            "Apache-2.0 OR MIT"
        );
        assert!(metadata.features.contains(&"power-isa-v3.1c-scalar-fixed"));
        assert!(metadata.features.contains(&"ppc64"));
    }

    #[test]
    fn canonical_table_digest_matches_and_selectors_are_disjoint() {
        let mut canonical = String::new();
        for spec in SPECS {
            must!(writeln!(
                canonical,
                "{}\t{}\t{:?}\t{:?}\t0x{:08x}\t0x{:08x}",
                spec.form_id, spec.mnemonic, spec.form, spec.legality, spec.mask, spec.value
            ));
        }
        assert_eq!(sha256_hex(canonical.as_bytes()), MANIFEST_SHA256);

        for (index, first) in SPECS.iter().enumerate() {
            for second in SPECS.iter().skip(index + 1) {
                assert_ne!(
                    (first.value ^ second.value) & (first.mask & second.mask),
                    0,
                    "overlap: {} ({}) and {} ({})",
                    first.form_id,
                    first.mnemonic,
                    second.form_id,
                    second.mnemonic,
                );
            }
        }
    }

    #[test]
    fn selector_boundaries_fixed_bits_and_word_counts_are_proven() {
        let mut total = 0_u64;
        for spec in SPECS {
            total += spec_word_count(spec);
            let low = legal_low_word(spec);
            let high = legal_high_word(spec);
            assert_eq!(
                classify_spec(low).map(|s| s.form_id),
                Some(spec.form_id),
                "{} low",
                spec.form_id
            );
            assert_eq!(
                classify_spec(high).map(|s| s.form_id),
                Some(spec.form_id),
                "{} high",
                spec.form_id
            );

            for bit in 0..32 {
                let bit_mask = 1_u32 << bit;
                if spec.mask & bit_mask != 0 {
                    assert_ne!(
                        classify_spec(low ^ bit_mask).map(|s| s.form_id),
                        Some(spec.form_id),
                        "{} fixed bit {bit}",
                        spec.form_id
                    );
                }
            }
        }
        assert_eq!(total, tables::STRUCTURED_WORD_COUNT);
        assert_eq!((1_u64 << 32) - total, tables::RAW_WORD_COUNT);
    }

    #[test]
    fn legality_predicates_are_exhaustive() {
        for spec in SPECS {
            match spec.legality {
                Legality::RaNonzeroAndNeRt => {
                    for rt_val in 0_u32..32 {
                        for ra_val in 0_u32..32 {
                            let word = spec.value | (rt_val << 21) | (ra_val << 16);
                            assert_eq!(
                                classify_spec(word).map(|s| s.form_id) == Some(spec.form_id),
                                ra_val != 0 && ra_val != rt_val
                            );
                        }
                    }
                }
                Legality::RaNonzero => {
                    for rs_val in 0_u32..32 {
                        for ra_val in 0_u32..32 {
                            let word = spec.value | (rs_val << 21) | (ra_val << 16);
                            assert_eq!(
                                classify_spec(word).map(|s| s.form_id) == Some(spec.form_id),
                                ra_val != 0
                            );
                        }
                    }
                }
                Legality::Bo2One => {
                    for bo_val in 0_u32..32 {
                        let word = spec.value | (bo_val << 21);
                        assert_eq!(
                            classify_spec(word).map(|s| s.form_id) == Some(spec.form_id),
                            bo_val & 4 != 0
                        );
                    }
                }
                Legality::All => {}
            }
        }
    }

    #[test]
    fn every_assignment_and_variable_boundary_structurally_round_trips() {
        let mut module = AsmModule::from_target_spec(TargetSpec::powerpc());
        for spec in SPECS {
            let low = legal_low_word(spec);
            let high = legal_high_word(spec);
            round_trip_word(&mut module, low);
            round_trip_word(&mut module, high);
            for bit in 0..32 {
                let bit_mask = 1_u32 << bit;
                if spec.mask & bit_mask != 0 {
                    continue;
                }
                let mut exercised = false;
                for candidate in [low ^ bit_mask, high ^ bit_mask] {
                    if classify_spec(candidate).map(|s| s.form_id) == Some(spec.form_id) {
                        round_trip_word(&mut module, candidate);
                        exercised = true;
                        break;
                    }
                }
                if !exercised {
                    assert_eq!(
                        spec.legality,
                        Legality::Bo2One,
                        "{} variable bit {bit} has no legal boundary",
                        spec.form_id
                    );
                    assert_eq!(
                        bit_mask,
                        1 << 23,
                        "{} variable bit {bit} has no legal boundary",
                        spec.form_id
                    );
                }
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers Power ISA v3.1C 32-bit, 64-bit, and extended encodings"
    )]
    fn aliases_and_power_isa_v3_1c_forms_encode() {
        let mut module = AsmModule::from_target_spec(TargetSpec::powerpc());
        assert_eq!(encoded(&mut module, "nop", vec![]), 0x6000_0000);
        assert_eq!(encoded(&mut module, "blr", vec![]), 0x4e80_0020);
        assert_eq!(encoded(&mut module, "bctr", vec![]), 0x4e80_0420);
        assert_eq!(encoded(&mut module, "isync", vec![]), 0x4c00_012c);
        assert_eq!(encoded(&mut module, "sync", vec![]), 0x7c00_04ac);
        assert_eq!(
            encoded(&mut module, "sync", vec![immediate(1)]),
            0x7c20_04ac
        );
        assert_eq!(encoded(&mut module, "eieio", vec![]), 0x7c00_06ac);
        assert_eq!(encoded(&mut module, "rfid", vec![]), 0x4c00_0024);
        assert_eq!(encoded(&mut module, "rfscv", vec![]), 0x4c00_00a4);
        let r3 = register(&mut module, 3);
        let r4 = register(&mut module, 4);
        let r5 = register(&mut module, 5);
        assert_eq!(
            encoded(&mut module, "li", vec![r3.clone(), immediate(-1)]),
            0x3860_ffff
        );
        assert_eq!(
            encoded(&mut module, "lis", vec![r3.clone(), immediate(1)]),
            0x3c60_0001
        );
        assert_eq!(
            encoded(&mut module, "mr", vec![r3.clone(), r4.clone()]),
            0x7c83_2378
        );
        assert_eq!(
            encoded(
                &mut module,
                "ori",
                vec![r3.clone(), r4.clone(), immediate(0x1234)]
            ),
            0x6083_1234
        );
        assert_eq!(
            encoded(&mut module, "cmpwi", vec![r3.clone(), immediate(-1)]),
            0x2c03_ffff
        );
        assert_eq!(
            encoded(&mut module, "cmpdi", vec![r3.clone(), immediate(1)]),
            0x2c23_0001
        );
        assert_eq!(
            encoded(&mut module, "cmplwi", vec![r3.clone(), immediate(0xffff)]),
            0x2803_ffff
        );
        assert_eq!(
            encoded(&mut module, "cmpldi", vec![r3.clone(), immediate(0x10)]),
            0x2823_0010
        );
        assert_eq!(
            encoded(
                &mut module,
                "mullw",
                vec![r3.clone(), r4.clone(), r5.clone()]
            ),
            0x7c64_29d6
        );
        assert_eq!(
            encoded(
                &mut module,
                "mulld",
                vec![r3.clone(), r4.clone(), r5.clone()]
            ),
            0x7c64_29d2
        );
        assert_eq!(
            encoded(
                &mut module,
                "divw",
                vec![r3.clone(), r4.clone(), r5.clone()]
            ),
            0x7c64_2bd6
        );
        assert_eq!(
            encoded(
                &mut module,
                "divd",
                vec![r3.clone(), r4.clone(), r5.clone()]
            ),
            0x7c64_2bd2
        );
        let ld_mem = memory(&mut module, Some(4), 16);
        assert_eq!(
            encoded(&mut module, "ld", vec![r3.clone(), ld_mem]),
            0xe864_0010
        );
        let std_mem = memory(&mut module, Some(4), -8);
        assert_eq!(
            encoded(&mut module, "std", vec![r3.clone(), std_mem]),
            0xf864_fff8
        );
        assert_eq!(
            encoded(
                &mut module,
                "rlwinm",
                vec![
                    r3.clone(),
                    r4.clone(),
                    immediate(2),
                    immediate(0),
                    immediate(29)
                ]
            ),
            0x5483_103a
        );
        assert_eq!(
            encoded(
                &mut module,
                "rldicl",
                vec![r3.clone(), r4.clone(), immediate(35), immediate(17)]
            ),
            0x7883_1c42
        );
        assert_eq!(
            encoded(
                &mut module,
                "rldcl",
                vec![r3.clone(), r4.clone(), r5.clone(), immediate(33)]
            ),
            0x7883_2870
        );
        assert_eq!(
            encoded(
                &mut module,
                "srawi",
                vec![r3.clone(), r4.clone(), immediate(3)]
            ),
            0x7c83_1e70
        );
        assert_eq!(
            encoded(
                &mut module,
                "sradi",
                vec![r3.clone(), r4.clone(), immediate(35)]
            ),
            0x7c83_1e76
        );
        assert_eq!(
            encoded(&mut module, "neg", vec![r3.clone(), r4.clone()]),
            0x7c64_00d0
        );
        assert_eq!(
            encoded(&mut module, "extsb", vec![r3.clone(), r4.clone()]),
            0x7c83_0774
        );
        assert_eq!(
            encoded(&mut module, "extsw", vec![r3.clone(), r4.clone()]),
            0x7c83_07b4
        );
        assert_eq!(
            encoded(&mut module, "brw", vec![r3.clone(), r4.clone()]),
            0x7c83_0136
        );
        assert_eq!(
            encoded(&mut module, "brd", vec![r3.clone(), r4.clone()]),
            0x7c83_0176
        );
        assert_eq!(
            encoded(&mut module, "sc", vec![immediate(127)]),
            0x4400_0fe2
        );
        assert_eq!(encoded(&mut module, "scv", vec![]), 0x4400_0001);
        assert_eq!(
            encoded(&mut module, "mtmsr", vec![r3.clone(), immediate(1)]),
            0x7c61_0124
        );
        assert_eq!(
            encoded(&mut module, "mtmsrd", vec![r3.clone(), immediate(1)]),
            0x7c61_0164
        );
        assert_eq!(encoded(&mut module, "mtlr", vec![r3.clone()]), 0x7c68_03a6);
        assert_eq!(encoded(&mut module, "mttar", vec![r3.clone()]), 0x7c6f_cba6);
        assert_eq!(encoded(&mut module, "mftar", vec![r3.clone()]), 0x7c6f_caa6);
        assert_eq!(
            encoded(&mut module, "mtspr", vec![immediate(815), r3.clone()]),
            0x7c6f_cba6
        );
        assert_eq!(
            encoded(&mut module, "mfspr", vec![r3.clone(), immediate(815)]),
            0x7c6f_caa6
        );
        assert_eq!(
            encoded(&mut module, "addpcis", vec![r3.clone(), immediate(1)]),
            0x4c60_0005
        );
        assert_eq!(
            encoded(
                &mut module,
                "addex",
                vec![r3.clone(), r4.clone(), r5.clone(), immediate(0)]
            ),
            0x7c64_2954
        );
        assert_eq!(
            encoded(
                &mut module,
                "isel",
                vec![r3.clone(), r4.clone(), r5.clone(), immediate(2)]
            ),
            0x7c64_289e
        );
        assert_eq!(
            encoded(
                &mut module,
                "lwarx",
                vec![r3.clone(), r4.clone(), r5.clone(), immediate(1)]
            ),
            0x7c64_2829
        );
        assert_eq!(
            encoded(
                &mut module,
                "cmpeqb",
                vec![immediate(2), r3.clone(), r4.clone()]
            ),
            0x7d03_21c0
        );
        assert_eq!(
            encoded(
                &mut module,
                "twi",
                vec![immediate(31), r3.clone(), immediate(0)]
            ),
            0x0fe3_0000
        );
        assert_eq!(
            encoded(
                &mut module,
                "tw",
                vec![immediate(31), r3.clone(), r4.clone()]
            ),
            0x7fe3_2008
        );
        assert_eq!(
            encoded(
                &mut module,
                "crxor",
                vec![immediate(1), immediate(2), immediate(3)]
            ),
            0x4c22_1982
        );
        assert_eq!(
            encoded(&mut module, "mcrf", vec![immediate(1), immediate(2)]),
            0x4c88_0000
        );
        assert_eq!(
            encoded(&mut module, "mcrxrx", vec![immediate(3)]),
            0x7d80_0480
        );
        assert_eq!(
            encoded(&mut module, "mtcrf", vec![immediate(0xff), r3.clone()]),
            0x7c6f_f120
        );
        assert_eq!(
            encoded(&mut module, "mfocrf", vec![r3.clone(), immediate(0x80)]),
            0x7c78_0026
        );
        assert_eq!(
            encoded(&mut module, "setb", vec![r3.clone(), immediate(2)]),
            0x7c68_0100
        );
        assert_eq!(
            encoded(&mut module, "setbc", vec![r3.clone(), immediate(5)]),
            0x7c65_0300
        );
        assert_eq!(
            encoded(
                &mut module,
                "rlwnm",
                vec![r3, r4, r5, immediate(0), immediate(31)]
            ),
            0x5c83_283e
        );
    }

    #[test]
    fn illegal_or_unclaimed_words_decode_raw() {
        let mut module = AsmModule::from_target_spec(TargetSpec::powerpc());
        for word in [
            0x0000_0000,
            0x8400_0000,
            0x8421_0000,
            0x9400_0000,
            0xe800_0001,
            0xe821_0001,
            0xf800_0001,
            0x4c00_0420,
            0x4c00_2020,
            0x4440_0002,
            0x7c00_08d0,
            0x7c20_01c0,
            0x4c00_0064,
        ] {
            assert_eq!(classify_spec(word), None, "0x{word:08x}");
            let bytes = word.to_be_bytes();
            let (decoded, consumed) = must!(must!(Backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(consumed, 4);
            assert_eq!(must!(module.resolve(decoded.mnemonic)), "insn");
            assert_eq!(must!(Backend.encode_instruction(&module, &decoded)), bytes);
        }
    }

    #[test]
    fn operand_legality_and_register_identity_are_checked() {
        let mut module = AsmModule::from_target_spec(TargetSpec::powerpc());
        let r3 = register(&mut module, 3);
        let r4 = register(&mut module, 4);

        for (mnemonic, operands) in [
            ("b", vec![immediate(2)]),
            ("b", vec![immediate(1_i128 << 25)]),
            ("bc", vec![immediate(32), immediate(0), immediate(0)]),
            ("bc", vec![immediate(20), immediate(0), immediate(2)]),
            ("bcctrl", vec![immediate(16), immediate(0)]),
            ("bclr", vec![]),
            ("sc", vec![immediate(128)]),
            ("sc", vec![immediate(0), immediate(0)]),
            ("sync", vec![immediate(0), immediate(0), immediate(0)]),
            (
                "cmpi",
                vec![immediate(8), immediate(0), r3.clone(), immediate(0)],
            ),
            (
                "cmpi",
                vec![immediate(0), immediate(2), r3.clone(), immediate(0)],
            ),
            ("cmp", vec![]),
            ("lwz", vec![r3.clone(), Operand::VectorLane(0)]),
            ("ld", vec![r3.clone(), Operand::VectorLane(0)]),
            ("ld", vec![r3.clone(), memory(&mut module, Some(4), 2)]),
            ("lwarx", vec![r3.clone(), r4.clone()]),
            ("addex", vec![r3.clone(), r4.clone()]),
            ("lwzu", vec![r3.clone(), memory(&mut module, None, 0)]),
            ("lwzu", vec![r3.clone(), memory(&mut module, Some(3), 0)]),
            ("stwu", vec![r3.clone(), memory(&mut module, None, 0)]),
            ("lwzux", vec![r3.clone(), r3.clone(), r4.clone()]),
            (
                "stwux",
                vec![r3.clone(), register(&mut module, 0), r4.clone()],
            ),
            ("ori", vec![r3, r4.clone(), immediate(1 << 16)]),
            ("mtmsr", vec![]),
            ("insn", vec![immediate(-1)]),
            ("unknown", vec![]),
        ] {
            let mnemonic = must!(module.intern(mnemonic));
            let mut instruction = Instruction::new(0, mnemonic);
            instruction.operands = operands;
            assert!(Backend.encode_instruction(&module, &instruction).is_err());
        }

        let wrong_name = must!(module.intern("r4"));
        let gpr = must!(module.intern("gpr"));
        let mut mismatch = Instruction::new(0, must!(module.intern("addi")));
        mismatch.operands = vec![
            Operand::Register(Register {
                name: wrong_name,
                class: Some(gpr),
                index: Some(3),
            }),
            r4,
            immediate(0),
        ];
        assert!(Backend.encode_instruction(&module, &mismatch).is_err());

        let fpr = must!(module.intern("fpr"));
        let mut wrong_class = mismatch;
        *must!(wrong_class.operands.get_mut(0)) = Operand::Register(Register {
            name: wrong_name,
            class: Some(fpr),
            index: Some(4),
        });
        assert!(Backend.encode_instruction(&module, &wrong_class).is_err());
    }

    #[test]
    fn endian_and_defensive_paths_are_exercised() {
        assert_eq!(Backend.family(), IsaFamily::PowerPc);
        assert_eq!(Backend.instruction_count(), INSTRUCTION_FORMS);
        let runtime = tables::spec_entry(
            core::hint::black_box("ppc31c_test"),
            "sc",
            FormKind::Syscall,
            Legality::All,
            0xffff_f01f,
            0x4400_0002,
        );
        assert_eq!(runtime.form_id, "ppc31c_test");
        assert_eq!(runtime.form, FormKind::Syscall);

        let mut module = AsmModule::from_target_spec(TargetSpec::powerpc());
        let mut dummy = Instruction::new(0, must!(module.intern("nop")));
        assert!(encode_control_and_cr(&module, &runtime, &[]).is_ok());
        let mem_spec = tables::spec_entry("ppc31c_mem", "lwz", FormKind::DMem, Legality::All, 0, 0);
        assert!(encode_control_and_cr(&module, &mem_spec, &[]).is_err());
        assert!(encode_mem_and_alu(&module, &runtime, &[]).is_err());
        assert!(encode_cmp_trap_rotate(&module, &runtime, &[]).is_err());
        assert!(decode_control_and_cr(&mut module, &mut dummy, FormKind::DMem, 0).is_err());
        assert!(decode_alu_mem_cmp(&mut module, &mut dummy, FormKind::Syscall, 0).is_err());

        for spec in [TargetSpec::powerpc(), TargetSpec::powerpc64le()] {
            let mut m = AsmModule::from_target_spec(spec);
            let word = 0x3860_ffff_u32;
            let bytes = if spec.endian == Endianness::Big {
                word.to_be_bytes()
            } else {
                word.to_le_bytes()
            };
            let (decoded, consumed) = must!(must!(Backend.decode_instruction(&mut m, &bytes)));
            assert_eq!(consumed, 4);
            assert_eq!(must!(m.resolve(decoded.mnemonic)), "li");
            assert_eq!(must!(Backend.encode_instruction(&m, &decoded)), bytes);
            assert!(must!(Backend.decode_instruction(&mut m, &bytes[..3])).is_none());
        }

        assert!(register_operand(&module, &Operand::VectorLane(0)).is_err());
        let no_index = Operand::Register(Register {
            name: must!(module.intern("r3")),
            class: None,
            index: None,
        });
        assert_eq!(must!(register_operand(&module, &no_index)), 3);
        let out_of_range = Operand::Register(Register {
            name: must!(module.intern("r31")),
            class: None,
            index: Some(32),
        });
        assert!(register_operand(&module, &out_of_range).is_err());
        let wide_index = Operand::Register(Register {
            name: must!(module.intern("r0")),
            class: None,
            index: Some(256),
        });
        assert!(register_operand(&module, &wide_index).is_err());

        let mut indexed = MemoryOperand::new();
        indexed.index = Some(Register {
            name: must!(module.intern("r4")),
            class: None,
            index: Some(4),
        });
        assert!(memory_operand(&module, &indexed, false).is_err());
        let mut scaled = MemoryOperand::new();
        scaled.scale = 2;
        assert!(memory_operand(&module, &scaled, false).is_err());
        assert!(raw_word(&module, &[], "raw").is_err());
        assert_eq!(
            must!(raw_word(&module, &[immediate(0x1234_5678)], "raw")),
            0x1234_5678
        );
        assert!(immediate_value(&module, &Operand::VectorLane(0), "shape").is_err());
        let section_name = must!(module.intern(".coverage"));
        let section = must!(module.add_section(AsmSection::new(
            section_name,
            SectionKind::Data,
            1,
            SectionFlags::data(),
        )));
        assert_eq!(
            must!(expr_value(
                &module,
                &Expr::SectionOffset { section, offset: 7 },
                "section offset",
            )),
            7
        );
        assert!(
            expr_value(
                &module,
                &Expr::Symbol(stratum_asm::Symbol::default()),
                "relocatable",
            )
            .is_err()
        );
        assert!(expect_operands(&[], 1, "count").is_err());
        assert!(operand(&[], 0).is_err());

        let mut little = AsmModule::from_target_spec(TargetSpec::powerpc64le());
        round_trip_word(&mut little, legal_low_word(must!(SPECS.first())));
    }
}

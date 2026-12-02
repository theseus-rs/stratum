#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::vec::Vec;
}

mod codec;
mod tables;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, TableProvenance, TargetBackend,
};

pub use tables::{
    B4CONST, B4CONSTU, INSTRUCTION_FORMS, INSTRUCTIONS, RAW_FORMS, SPECIAL_REGISTERS,
    STRUCTURED_FORMS, USER_REGISTERS,
};

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum Independent Two-Team Clean-Room Xtensa Specification (docs/provenance/cleanroom/xtensa.toml; be/asm/xtensa/AUDIT.md)",
        license: "cleanroom-black-box (neutral facts only; see docs/provenance/cleanroom/xtensa.toml and be/asm/xtensa/AUDIT.md)",
        baseline: "2026-12-04; verified against xtensa-linux-gnu-as 2.47.20260726 black-box oracle",
    },
    TableProvenance {
        source: "Stratum first-party Xtensa backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; cleanroom-black-box",
    },
];

/// Public metadata for the Xtensa assembly backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Xtensa,
    aliases: &["xtensa", "xtensa-linux-gnu", "xtensa-elf"],
    modes: &["xtensa32"],
    features: &[
        "core",
        "density",
        "windowed",
        "loop",
        "boolean",
        "fpu",
        "sext",
        "clamps",
        "cache",
        "debug",
        "interrupt",
        "raw",
    ],
    operand_kinds: &["register", "immediate", "branch", "raw"],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Xtensa clean-room assembly backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backend;

impl Backend {
    /// Creates a new Xtensa backend handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the ISA family served by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Xtensa
    }

    /// Returns the total number of supported instruction forms (structured + raw).
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns static metadata for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

/// Returns the default Xtensa [`Backend`].
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        codec::encode_instruction(module, instruction)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        codec::decode_instruction(module, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tables::{FORMS, FieldCodec, OperandSpec, RegClass};
    use alloc::{format, vec};
    use stratum_asm::{AsmBridge, AsmTarget, BinaryOp, Expr, ObjectLowering, Operand, Register};
    use stratum_oir::{
        Architecture, BinaryFormat, Endianness, ObjectModule, PtrWidth, Section, SectionFlags,
        SectionKind, TargetSpec,
    };

    fn make_reg(
        module: &mut AsmModule,
        name: &str,
        class: Option<&str>,
        index: Option<u16>,
    ) -> Operand {
        let name_sym = module.intern(name).unwrap();
        let class_sym = class.map(|c| module.intern(c).unwrap());
        Operand::Register(Register {
            name: name_sym,
            class: class_sym,
            index,
        })
    }

    #[test]
    fn metadata_and_table_counts_align() {
        assert_eq!(STRUCTURED_FORMS, 197);
        assert_eq!(RAW_FORMS, 3);
        assert_eq!(INSTRUCTION_FORMS, 200);
        assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
        assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
        assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend().family(), IsaFamily::Xtensa);
        assert_eq!(backend().metadata(), METADATA);
    }

    #[test]
    fn all_197_structured_forms_round_trip() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Xtensa));
        let be = backend();

        for form in FORMS {
            let mut ops = Vec::new();
            for (idx, spec) in form.operands.iter().enumerate() {
                match spec {
                    OperandSpec::Reg { class, .. } => {
                        let (prefix, cls, num) = match class {
                            RegClass::Ar => ("a", "ar", u16::try_from(2 + idx).unwrap()),
                            RegClass::Fr => ("f", "fr", u16::try_from(2 + idx).unwrap()),
                            RegClass::Br => {
                                let n = if matches!(form.mnemonic, "all4" | "any4") && idx == 1 {
                                    4
                                } else if matches!(form.mnemonic, "all8" | "any8") && idx == 1 {
                                    8
                                } else {
                                    u16::try_from(1 + idx).unwrap()
                                };
                                ("b", "br", n)
                            }
                        };
                        ops.push(make_reg(
                            &mut module,
                            &format!("{prefix}{num}"),
                            Some(cls),
                            Some(num),
                        ));
                    }
                    OperandSpec::Imm {
                        codec,
                        min,
                        is_branch,
                        ..
                    } => {
                        let val = match codec {
                            FieldCodec::B4Const => 5,
                            FieldCodec::B4ConstU => 32768,
                            FieldCodec::SlliShift => 7,
                            FieldCodec::AddiN => -1,
                            FieldCodec::MoviN => -12,
                            FieldCodec::L32rOffset => -16,
                            _ => *min,
                        };
                        let expr = Expr::Integer(i128::from(val));
                        ops.push(if *is_branch {
                            Operand::Expression(expr)
                        } else {
                            Operand::Immediate(expr)
                        });
                    }
                }
            }

            let mnem = module.intern(form.mnemonic).unwrap();
            let mut insn = Instruction::new(form.opcode, mnem);
            insn.operands = ops.clone();
            let bytes = be.encode_instruction(&module, &insn).unwrap();
            assert_eq!(
                bytes.len(),
                usize::from(form.size),
                "form {}",
                form.mnemonic
            );

            let (mut decoded, consumed) =
                be.decode_instruction(&mut module, &bytes).unwrap().unwrap();
            assert_eq!(consumed, usize::from(form.size), "form {}", form.mnemonic);
            assert_eq!(module.resolve(decoded.mnemonic).unwrap(), form.mnemonic);
            assert!(decoded.encoding.as_ref().unwrap().canonical);
            assert_eq!(decoded.operands, ops, "form {}", form.mnemonic);

            decoded.encoding = None;
            let reencoded = be.encode_instruction(&module, &decoded).unwrap();
            assert_eq!(reencoded, bytes, "form {}", form.mnemonic);
        }
    }

    #[test]
    fn raw_fallback_preserves_unassigned_patterns_and_tails() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Xtensa));
        let be = backend();

        // op0 = 0x4 (unassigned 24-bit space) -> insn24
        let raw24 = [0x14_u8, 0x22, 0x33];
        let (mut d24, len24) = be.decode_instruction(&mut module, &raw24).unwrap().unwrap();
        assert_eq!(len24, 3);
        assert_eq!(module.resolve(d24.mnemonic).unwrap(), "insn24");
        assert!(!d24.encoding.as_ref().unwrap().canonical);
        d24.encoding = None;
        assert_eq!(be.encode_instruction(&module, &d24).unwrap(), raw24);

        // op0 = 0xE (unassigned 16-bit space) -> insn16
        let raw16 = [0x1e_u8, 0x22];
        let (mut d16, len16) = be.decode_instruction(&mut module, &raw16).unwrap().unwrap();
        assert_eq!(len16, 2);
        assert_eq!(module.resolve(d16.mnemonic).unwrap(), "insn16");
        d16.encoding = None;
        assert_eq!(be.encode_instruction(&module, &d16).unwrap(), raw16);

        // Truncated 1-byte tail -> insn8
        let raw8 = [0x00_u8];
        let (mut d8, len8) = be.decode_instruction(&mut module, &raw8).unwrap().unwrap();
        assert_eq!(len8, 1);
        assert_eq!(module.resolve(d8.mnemonic).unwrap(), "insn8");
        d8.encoding = None;
        assert_eq!(be.encode_instruction(&module, &d8).unwrap(), raw8);

        assert!(be.decode_instruction(&mut module, &[]).unwrap().is_none());
    }

    #[test]
    fn sp_alias_and_special_constraints_work() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Xtensa));
        let be = backend();

        // mov.n sp, a2 => 0x021d => [0x1d, 0x02]
        let movn = module.intern("mov.n").unwrap();
        let mut insn = Instruction::new(0, movn);
        insn.operands = vec![
            make_reg(&mut module, "sp", None, None),
            make_reg(&mut module, "a2", None, None),
        ];
        assert_eq!(be.encode_instruction(&module, &insn).unwrap(), [0x1d, 0x02]);

        // addmi a2, a3, -32768 => [0x22, 0xd3, 0x80]
        let addmi = module.intern("addmi").unwrap();
        let mut insn = Instruction::new(0, addmi);
        insn.operands = vec![
            make_reg(&mut module, "a2", None, None),
            make_reg(&mut module, "a3", None, None),
            Operand::Immediate(Expr::Integer(-32768)),
        ];
        assert_eq!(
            be.encode_instruction(&module, &insn).unwrap(),
            [0x22, 0xd3, 0x80]
        );

        // addi.n rejects 0, accepts -1
        let addin = module.intern("addi.n").unwrap();
        let mut bad_addin = Instruction::new(0, addin);
        bad_addin.operands = vec![
            make_reg(&mut module, "a2", None, None),
            make_reg(&mut module, "a3", None, None),
            Operand::Immediate(Expr::Integer(0)),
        ];
        assert!(be.encode_instruction(&module, &bad_addin).is_err());

        // extui rejects shift + mask > 32
        let extui = module.intern("extui").unwrap();
        let mut bad_extui = Instruction::new(0, extui);
        bad_extui.operands = vec![
            make_reg(&mut module, "a2", None, None),
            make_reg(&mut module, "a3", None, None),
            Operand::Immediate(Expr::Integer(31)),
            Operand::Immediate(Expr::Integer(16)),
        ];
        assert!(be.encode_instruction(&module, &bad_extui).is_err());

        // all4 rejects b1, accepts b4
        let all4 = module.intern("all4").unwrap();
        let mut bad_all4 = Instruction::new(0, all4);
        bad_all4.operands = vec![
            make_reg(&mut module, "b0", Some("br"), Some(0)),
            make_reg(&mut module, "b1", Some("br"), Some(1)),
        ];
        assert!(be.encode_instruction(&module, &bad_all4).is_err());
    }

    #[test]
    fn big_and_little_endian_object_lowering_preserve_fetch_bytes() {
        for endian in [Endianness::Little, Endianness::Big] {
            let mut obj = ObjectModule::new(
                BinaryFormat::Elf,
                TargetSpec::new(Architecture::Xtensa, endian, PtrWidth::W32),
            );
            let text_name = obj.intern(".text").unwrap();
            obj.add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                size: 5,
                data: vec![0xf0, 0x20, 0x00, 0x3d, 0xf0],
            })
            .unwrap();

            let bridge = ObjectLowering::new(backend());
            let raised = bridge.raise_from_oir(&obj).unwrap();
            let raised_sec = raised.sections().next().unwrap().1;
            assert_eq!(raised_sec.items.len(), 2);

            let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
            let lowered_sec = lowered.sections().next().unwrap().1;
            assert_eq!(lowered_sec.data, [0xf0, 0x20, 0x00, 0x3d, 0xf0]);
        }
    }

    #[test]
    fn table_invariants_and_edge_closures() {
        for form in FORMS {
            assert!(matches!(form.size, 2 | 3));
            let mut used = form.mask;
            for spec in form.operands {
                let slices = match spec {
                    OperandSpec::Reg { slices, .. } => {
                        let mut reg_mask = 0_u32;
                        for s in *slices {
                            reg_mask |= ((1_u32 << s.width) - 1) << s.value_lsb;
                        }
                        assert!(reg_mask <= 0x0f);
                        *slices
                    }
                    OperandSpec::Imm {
                        slices,
                        scale,
                        min,
                        max,
                        ..
                    } => {
                        assert!(*scale > 0);
                        assert!(*min <= *max);
                        *slices
                    }
                };
                for s in slices {
                    let bit_mask = ((1_u32 << s.width) - 1) << s.instruction_lsb;
                    assert_eq!(used & bit_mask, 0);
                    used |= bit_mask;
                }
            }
        }

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Xtensa));
        let be = backend();

        let mut insn16_oob = Instruction::new(0, module.intern("insn16").unwrap());
        insn16_oob.operands = vec![Operand::Immediate(Expr::Integer(0x1_0000))];
        assert!(be.encode_instruction(&module, &insn16_oob).is_err());

        let mut insn8_oob = Instruction::new(0, module.intern("insn8").unwrap());
        insn8_oob.operands = vec![Operand::Immediate(Expr::Integer(0x100))];
        assert!(be.encode_instruction(&module, &insn8_oob).is_err());

        let mut movi_oob = Instruction::new(0, module.intern("movi").unwrap());
        movi_oob.operands = vec![
            make_reg(&mut module, "a2", Some("ar"), Some(2)),
            Operand::Immediate(Expr::Integer(i128::from(i32::MAX) + 1)),
        ];
        assert!(be.encode_instruction(&module, &movi_oob).is_err());

        let mut rsr_sar = Instruction::new(0, module.intern("rsr").unwrap());
        rsr_sar.operands = vec![
            make_reg(&mut module, "a2", Some("ar"), Some(2)),
            make_reg(&mut module, "sar", None, None),
        ];
        assert!(be.encode_instruction(&module, &rsr_sar).is_ok());

        let mut left_shift = Instruction::new(0, module.intern("addi").unwrap());
        left_shift.operands = vec![
            make_reg(&mut module, "a2", Some("ar"), Some(2)),
            make_reg(&mut module, "a3", Some("ar"), Some(3)),
            Operand::Immediate(Expr::binary(
                BinaryOp::Shl,
                Expr::Integer(1),
                Expr::Integer(2),
            )),
        ];
        assert!(be.encode_instruction(&module, &left_shift).is_ok());

        let mut right_shift = Instruction::new(0, module.intern("addi").unwrap());
        right_shift.operands = vec![
            make_reg(&mut module, "a2", Some("ar"), Some(2)),
            make_reg(&mut module, "a3", Some("ar"), Some(3)),
            Operand::Immediate(Expr::binary(
                BinaryOp::Shr,
                Expr::Integer(8),
                Expr::Integer(1),
            )),
        ];
        assert!(be.encode_instruction(&module, &right_shift).is_ok());
    }
}

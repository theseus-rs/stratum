//! Shared target-backend metadata and static seed-table helpers.

use crate::alloc_prelude::Vec;
use crate::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, IsaFamily, Operand, Result,
    TargetBackend,
};
use stratum_oir::Endianness;

/// Provenance policy for checked-in target data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TableProvenance {
    /// Human-readable source name.
    pub source: &'static str,
    /// Human-readable rights and derivation basis.
    ///
    /// The field name is retained for API compatibility. A public manual may
    /// retain its publisher's copyright; this value must not imply that the
    /// manual itself is distributed under Stratum's Apache-2.0 OR MIT license.
    pub license: &'static str,
    /// Baseline version or policy key.
    pub baseline: &'static str,
}

/// Public metadata for a Stratum ISA family table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FamilyMetadata {
    /// ISA family.
    pub family: IsaFamily,
    /// Accepted target aliases.
    pub aliases: &'static [&'static str],
    /// Target modes modeled under this family.
    pub modes: &'static [&'static str],
    /// Normalized feature names known by the seed table.
    pub features: &'static [&'static str],
    /// Canonical operand grammar kinds.
    pub operand_kinds: &'static [&'static str],
    /// Target data provenance.
    pub provenance: &'static [TableProvenance],
    /// Number of instruction forms in the checked-in table.
    pub instruction_forms: usize,
}

/// Operand shape used by checked-in target instruction metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperandKind {
    /// Register operand.
    Register,
    /// Immediate expression operand.
    Immediate,
    /// Non-immediate expression operand.
    Expression,
    /// Memory operand.
    Memory,
    /// Vector lane selector.
    VectorLane,
    /// Predicate operand.
    Predicate,
    /// Mask operand.
    Mask,
    /// Condition-code operand.
    ConditionCode,
    /// Target-specific operand kind.
    TargetSpecific(&'static str),
    /// Opaque operand.
    Opaque,
}

impl OperandKind {
    pub(crate) fn matches(self, module: &AsmModule, operand: &Operand) -> Result<bool> {
        let matched = match (self, operand) {
            (Self::Register, Operand::Register(_))
            | (Self::Immediate, Operand::Immediate(_))
            | (Self::Expression, Operand::Expression(_))
            | (Self::Memory, Operand::Memory(_))
            | (Self::VectorLane, Operand::VectorLane(_))
            | (Self::Predicate, Operand::Predicate(_))
            | (Self::Mask, Operand::Mask(_))
            | (Self::ConditionCode, Operand::ConditionCode(_))
            | (Self::Opaque, Operand::Opaque(_)) => true,
            (Self::TargetSpecific(expected), Operand::TargetSpecific { kind, .. }) => {
                module.resolve(*kind)? == expected
            }
            _ => false,
        };
        Ok(matched)
    }
}

/// A static seed-table instruction definition.
#[derive(Debug, Clone, Copy)]
pub struct StaticInstructionDef {
    /// Opcode id from generated per-ISA tables.
    pub opcode: u32,
    /// Canonical mnemonic.
    pub mnemonic: &'static str,
    /// Expected operand shapes.
    pub operands: &'static [OperandKind],
    /// Little-endian or endian-neutral encoding bytes.
    pub little: &'static [u8],
    /// Big-endian encoding bytes when different from `little`.
    pub big: Option<&'static [u8]>,
}

impl StaticInstructionDef {
    fn validate_operands(self, module: &AsmModule, operands: &[Operand]) -> Result<()> {
        if operands.len() != self.operands.len() {
            return Err(Error::Unsupported("instruction operand form"));
        }
        for (actual, expected) in operands.iter().zip(self.operands) {
            if !expected.matches(module, actual)? {
                return Err(Error::Unsupported("instruction operand form"));
            }
        }
        Ok(())
    }
}

/// A checked-in static seed-table [`TargetBackend`].
///
/// Encodes and decodes fixed instruction byte sequences defined in a slice of
/// [`StaticInstructionDef`] entries, selecting little- or big-endian bytes from the module's
/// [`AsmTarget`](crate::AsmTarget).
#[derive(Debug, Clone, Copy)]
pub struct StaticTargetBackend {
    family: IsaFamily,
    metadata: FamilyMetadata,
    instructions: &'static [StaticInstructionDef],
}

impl StaticTargetBackend {
    /// Creates a static seed-table backend.
    #[must_use]
    pub const fn new(
        family: IsaFamily,
        metadata: FamilyMetadata,
        instructions: &'static [StaticInstructionDef],
    ) -> Self {
        Self {
            family,
            metadata,
            instructions,
        }
    }

    /// Returns the target family this backend serves.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        self.family
    }

    /// Returns the number of smoke instruction definitions available for this backend.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        self.instructions.len()
    }

    /// Returns static metadata for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        self.metadata
    }

    fn bytes_for(def: &StaticInstructionDef, module: &AsmModule) -> &'static [u8] {
        match module.target().spec.map(|spec| spec.endian) {
            Some(Endianness::Big) => def.big.unwrap_or(def.little),
            _ => def.little,
        }
    }
}

impl TargetBackend for StaticTargetBackend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        let mnemonic = module.resolve(instruction.mnemonic)?;
        let Some(def) = self.instructions.iter().find(|def| {
            def.mnemonic == mnemonic
                && (def.opcode == instruction.opcode || instruction.opcode == 0)
        }) else {
            return Err(Error::Unsupported("instruction encoding"));
        };
        (*def).validate_operands(module, &instruction.operands)?;
        let encoding = Self::bytes_for(def, module);
        if encoding.is_empty() {
            return Err(Error::Malformed("empty static instruction encoding"));
        }
        Ok(encoding.to_vec())
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        for def in self.instructions {
            let encoding = Self::bytes_for(def, module);
            if encoding.is_empty() {
                return Err(Error::Malformed("empty static instruction encoding"));
            }
            if bytes.starts_with(encoding) && def.operands.is_empty() {
                let mnemonic = module.intern(def.mnemonic)?;
                let mut instruction = Instruction::new(def.opcode, mnemonic);
                instruction.encoding = Some(InstructionEncoding {
                    bytes: encoding.to_vec(),
                    canonical: true,
                });
                return Ok(Some((instruction, encoding.len())));
            }
        }
        Ok(None)
    }
}

/// Architecture-neutral one-byte transport backend.
///
/// This backend deliberately interprets no ISA encoding facts. It gives a target family a
/// lossless machine-code transport surface while a provenance-compatible architectural table is
/// unavailable: every byte decodes as `insn8 <0..255>`, consumes exactly one byte, and can be
/// re-encoded without cached bytes. The one-byte boundary is a transport convention rather than
/// an architectural instruction-length claim.
#[derive(Debug, Clone, Copy)]
pub struct RawByteTargetBackend {
    family: IsaFamily,
    metadata: FamilyMetadata,
}

impl RawByteTargetBackend {
    /// Creates a one-byte transport backend for `family`.
    #[must_use]
    pub const fn new(family: IsaFamily, metadata: FamilyMetadata) -> Self {
        Self { family, metadata }
    }

    /// Returns the target family this backend serves.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        self.family
    }

    /// Returns the declared public form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        self.metadata.instruction_forms
    }

    /// Returns the backend's static metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        self.metadata
    }

    fn raw_mnemonic(mnemonic: &str) -> bool {
        ["insn8", "insn", ".byte", ".inst"]
            .iter()
            .any(|candidate| mnemonic.eq_ignore_ascii_case(candidate))
    }

    fn raw_value(operand: &Operand) -> Result<u8> {
        let value = match operand {
            Operand::Immediate(Expr::Integer(value))
            | Operand::Expression(Expr::Integer(value)) => *value,
            Operand::Immediate(_) | Operand::Expression(_) => {
                return Err(Error::Unsupported("raw-byte symbolic expression"));
            }
            _ => return Err(Error::Malformed("raw-byte operand")),
        };
        u8::try_from(value).map_err(|_| Error::ValueOutOfRange("raw byte"))
    }
}

impl TargetBackend for RawByteTargetBackend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        if let Some(encoding) = &instruction.encoding {
            if encoding.bytes.len() == 1 {
                return Ok(encoding.bytes.clone());
            }
            return Err(Error::Malformed("raw-byte transport width"));
        }
        if !Self::raw_mnemonic(module.resolve(instruction.mnemonic)?) {
            return Err(Error::Unsupported(
                "raw-byte transport instruction mnemonic",
            ));
        }
        let [operand] = instruction.operands.as_slice() else {
            return Err(Error::Malformed("raw-byte operand count"));
        };
        Ok(Vec::from([Self::raw_value(operand)?]))
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(value) = bytes.first().copied() else {
            return Ok(None);
        };
        let mut instruction = Instruction::new(0, module.intern("insn8")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(value))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: Vec::from([value]),
            canonical: false,
        });
        Ok(Some((instruction, 1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alloc_prelude::{Vec, vec};
    use crate::{AsmModule, AsmTarget, Expr, MemoryOperand, Register};
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    const PROVENANCE: &[TableProvenance] = &[TableProvenance {
        source: "test",
        license: "test",
        baseline: "test",
    }];

    const METADATA: FamilyMetadata = FamilyMetadata {
        family: IsaFamily::Other(1),
        aliases: &["test"],
        modes: &["mode"],
        features: &["feature"],
        operand_kinds: &["all"],
        provenance: PROVENANCE,
        instruction_forms: 2,
    };

    const INSTRUCTIONS: &[StaticInstructionDef] = &[
        StaticInstructionDef {
            opcode: 1,
            mnemonic: "nop",
            operands: &[],
            little: &[0x01],
            big: Some(&[0x02]),
        },
        StaticInstructionDef {
            opcode: 2,
            mnemonic: "all",
            operands: &[
                OperandKind::Register,
                OperandKind::Immediate,
                OperandKind::Expression,
                OperandKind::Memory,
                OperandKind::VectorLane,
                OperandKind::Predicate,
                OperandKind::Mask,
                OperandKind::ConditionCode,
                OperandKind::TargetSpecific("pair"),
                OperandKind::Opaque,
            ],
            little: &[0x10, 0x11],
            big: None,
        },
    ];

    fn backend() -> StaticTargetBackend {
        StaticTargetBackend::new(IsaFamily::Other(1), METADATA, INSTRUCTIONS)
    }

    fn raw_byte_backend() -> RawByteTargetBackend {
        let mut metadata = METADATA;
        metadata.instruction_forms = 1;
        RawByteTargetBackend::new(IsaFamily::Other(1), metadata)
    }

    #[test]
    fn metadata_is_reported() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::Other(1));
        assert_eq!(backend.instruction_count(), 2);
        assert_eq!(backend.metadata(), METADATA);
    }

    #[test]
    fn static_backend_rejects_empty_selected_encodings() {
        static EMPTY_LITTLE: [StaticInstructionDef; 1] = [StaticInstructionDef {
            opcode: 7,
            mnemonic: "empty",
            operands: &[],
            little: &[],
            big: None,
        }];
        static EMPTY_BIG: [StaticInstructionDef; 1] = [StaticInstructionDef {
            opcode: 8,
            mnemonic: "empty-big",
            operands: &[],
            little: &[1],
            big: Some(&[]),
        }];

        let little_backend = StaticTargetBackend::new(IsaFamily::Other(1), METADATA, &EMPTY_LITTLE);
        let mut little = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let mnemonic = little.intern("empty").unwrap();
        assert!(
            little_backend
                .encode_instruction(&little, &Instruction::new(7, mnemonic))
                .is_err()
        );
        assert!(
            little_backend
                .decode_instruction(&mut little, &[1])
                .is_err()
        );

        let big_backend = StaticTargetBackend::new(IsaFamily::Other(1), METADATA, &EMPTY_BIG);
        let mut big = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Other(1),
            Endianness::Big,
            PtrWidth::W32,
        ));
        let mnemonic = big.intern("empty-big").unwrap();
        assert!(
            big_backend
                .encode_instruction(&big, &Instruction::new(8, mnemonic))
                .is_err()
        );
        assert!(big_backend.decode_instruction(&mut big, &[1]).is_err());
    }

    #[test]
    fn raw_byte_transport_exhaustively_round_trips_without_cached_bytes() {
        let backend = raw_byte_backend();
        assert_eq!(backend.family(), IsaFamily::Other(1));
        assert_eq!(backend.instruction_count(), 1);
        assert_eq!(backend.metadata().instruction_forms, 1);
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        for value in 0_u8..=u8::MAX {
            let (mut instruction, consumed) = backend
                .decode_instruction(&mut module, &[value, value.wrapping_add(1)])
                .unwrap()
                .unwrap();
            assert_eq!(consumed, 1);
            assert_eq!(module.resolve(instruction.mnemonic).unwrap(), "insn8");
            assert!(!instruction.encoding.as_ref().unwrap().canonical);
            instruction.encoding = None;
            assert_eq!(
                backend.encode_instruction(&module, &instruction).unwrap(),
                [value]
            );
        }
        assert!(
            backend
                .decode_instruction(&mut module, &[])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn raw_byte_transport_validates_spelling_operand_and_cached_width() {
        let backend = raw_byte_backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        for mnemonic in ["insn8", "insn", ".byte", ".inst", "INSN8"] {
            let mut instruction = Instruction::new(0, module.intern(mnemonic).unwrap());
            instruction
                .operands
                .push(Operand::Expression(Expr::Integer(0xa5)));
            assert_eq!(
                backend.encode_instruction(&module, &instruction).unwrap(),
                [0xa5]
            );
        }

        let mut invalid = Instruction::new(0, module.intern("insn8").unwrap());
        assert!(backend.encode_instruction(&module, &invalid).is_err());
        invalid
            .operands
            .push(Operand::Immediate(Expr::Integer(256)));
        assert!(backend.encode_instruction(&module, &invalid).is_err());
        invalid.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2],
            canonical: false,
        });
        assert!(backend.encode_instruction(&module, &invalid).is_err());
        invalid.encoding = Some(InstructionEncoding {
            bytes: vec![1],
            canonical: false,
        });
        assert_eq!(backend.encode_instruction(&module, &invalid).unwrap(), [1]);

        let symbolic = module.intern("symbolic").unwrap();
        let mut invalid = Instruction::new(0, module.intern("insn8").unwrap());
        invalid
            .operands
            .push(Operand::Immediate(Expr::Symbol(symbolic)));
        assert!(matches!(
            backend.encode_instruction(&module, &invalid),
            Err(Error::Unsupported("raw-byte symbolic expression"))
        ));
        invalid.operands.clear();
        invalid.operands.push(Operand::Register(Register {
            name: module.intern("r0").unwrap(),
            class: None,
            index: Some(0),
        }));
        assert!(matches!(
            backend.encode_instruction(&module, &invalid),
            Err(Error::Malformed("raw-byte operand"))
        ));

        let unknown = Instruction::new(0, module.intern("nop").unwrap());
        assert!(matches!(
            backend.encode_instruction(&module, &unknown),
            Err(Error::Unsupported(
                "raw-byte transport instruction mnemonic"
            ))
        ));
    }

    #[test]
    fn static_backend_validates_operands_and_endianness() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Other(1),
            Endianness::Little,
            PtrWidth::W32,
        ));
        let all = module.intern("all").unwrap();
        let pair = module.intern("pair").unwrap();
        let pred = module.intern("pred").unwrap();
        let mask = module.intern("mask").unwrap();
        let cc = module.intern("eq").unwrap();
        let opaque = module.intern("raw").unwrap();
        let reg = Register {
            name: module.intern("r0").unwrap(),
            class: None,
            index: Some(0),
        };
        let mut instruction = Instruction::new(2, all);
        instruction.operands = vec![
            Operand::Register(reg),
            Operand::Immediate(Expr::Integer(1)),
            Operand::Expression(Expr::Integer(2)),
            Operand::Memory(MemoryOperand::new()),
            Operand::VectorLane(3),
            Operand::Predicate(pred),
            Operand::Mask(mask),
            Operand::ConditionCode(cc),
            Operand::TargetSpecific {
                kind: pair,
                fields: Vec::new(),
            },
            Operand::Opaque(opaque),
        ];
        assert_eq!(
            backend.encode_instruction(&module, &instruction).unwrap(),
            [0x10, 0x11]
        );
        assert!(
            backend
                .decode_instruction(&mut module, &[0x10, 0x11])
                .unwrap()
                .is_none()
        );

        let mut wrong_kind = instruction.clone();
        *wrong_kind.operands.first_mut().unwrap() = Operand::Immediate(Expr::Integer(1));
        assert!(backend.encode_instruction(&module, &wrong_kind).is_err());

        instruction.operands.pop();
        assert!(backend.encode_instruction(&module, &instruction).is_err());
        let bad = Instruction::new(99, module.intern("missing").unwrap());
        assert!(backend.encode_instruction(&module, &bad).is_err());
        let wrong_opcode = Instruction::new(99, module.intern("nop").unwrap());
        assert!(backend.encode_instruction(&module, &wrong_opcode).is_err());

        let mut big_module = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Other(1),
            Endianness::Big,
            PtrWidth::W32,
        ));
        let nop = big_module.intern("nop").unwrap();
        assert_eq!(
            backend
                .encode_instruction(&big_module, &Instruction::new(1, nop))
                .unwrap(),
            [0x02]
        );
        let (decoded, len) = backend
            .decode_instruction(&mut big_module, &[0x02, 0xff])
            .unwrap()
            .unwrap();
        assert_eq!(len, 1);
        assert_eq!(big_module.resolve(decoded.mnemonic).unwrap(), "nop");
        assert!(
            backend
                .decode_instruction(&mut big_module, &[0xff])
                .unwrap()
                .is_none()
        );

        let mut no_spec = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let nop = no_spec.intern("nop").unwrap();
        assert_eq!(
            backend
                .encode_instruction(&no_spec, &Instruction::new(1, nop))
                .unwrap(),
            [0x01]
        );
    }
}

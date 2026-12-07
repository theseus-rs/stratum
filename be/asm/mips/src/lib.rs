#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod codec;
mod table;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, TableProvenance, TargetBackend,
};

pub use table::INSTRUCTIONS;

/// SHA-256 digest of the neutral clean-room MIPS specification (`docs/provenance/cleanroom/mips.toml`).
pub const MANIFEST_SHA256: &str =
    "95f093d5f5a589b8e4488c73609e921bac47faa12ac360de467a88bb35c9524b";

/// Total number of MIPS32/MIPS64 instruction forms exported in [`INSTRUCTIONS`].
pub const INSTRUCTION_FORMS: usize = INSTRUCTIONS.len();

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum Independent Two-Team Clean-Room MIPS32/MIPS64 Specification (docs/provenance/cleanroom/mips.toml; see be/asm/mips/AUDIT.md)",
        license: "Neutral architectural facts only (cleanroom-black-box; no third-party manual or source text)",
        baseline: "cleanroom-black-box; be/asm/mips/AUDIT.md; mips.toml SHA-256: 95f093d5f5a589b8e4488c73609e921bac47faa12ac360de467a88bb35c9524b",
    },
    TableProvenance {
        source: "Stratum first-party MIPS backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Stratum first-party Rust implementation (be/asm/mips/AUDIT.md; mips.toml SHA-256: 95f093d5f5a589b8e4488c73609e921bac47faa12ac360de467a88bb35c9524b)",
    },
];

/// Public target metadata for the Stratum MIPS backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Mips,
    aliases: &["mips", "mipsel", "mips64", "mips64el"],
    modes: &["mips32", "mips64"],
    features: &[
        "mips1", "mips2", "mips3", "mips4", "mips32", "mips32r2", "mips64", "mips64r2", "raw",
    ],
    operand_kinds: &["register", "immediate", "branch", "memory"],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// MIPS32/MIPS64 assembly encoder and decoder backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

/// Constructs the MIPS [`Backend`].
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl Backend {
    /// Returns [`IsaFamily::Mips`].
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Mips
    }

    /// Returns the number of instruction forms exposed by this backend.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns static metadata describing the MIPS backend and its provenance.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        codec::encode_instruction_at(module, instruction, 0)
    }

    fn encode_instruction_at(
        &self,
        module: &AsmModule,
        instruction: &Instruction,
        address: u64,
    ) -> Result<Vec<u8>> {
        codec::encode_instruction_at(module, instruction, address)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        codec::decode_instruction_at(module, bytes, 0)
    }

    fn decode_instruction_at(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
        address: u64,
    ) -> Result<Option<(Instruction, usize)>> {
        codec::decode_instruction_at(module, bytes, address)
    }
}

#[cfg(test)]
mod tests {
    use super::{INSTRUCTION_FORMS, backend};
    use alloc::vec;
    use stratum_asm::{
        AsmModule, BinaryOp, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::TargetSpec;

    fn mk_reg(module: &mut AsmModule, name: &str, class: &str, index: Option<u16>) -> Operand {
        Operand::Register(Register {
            name: module.intern(name).unwrap(),
            class: Some(module.intern(class).unwrap()),
            index,
        })
    }

    #[test]
    fn backend_methods_encode_decode_and_expressions() {
        let b = backend();
        assert_eq!(b.family(), IsaFamily::Mips);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::Mips);

        let mut module = AsmModule::from_target_spec(TargetSpec::mips());

        let addi = module.intern("addi").unwrap();
        let mut insn = Instruction::new(0, addi);
        let shift_expr = Expr::binary(
            BinaryOp::Add,
            Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(2)),
            Expr::binary(BinaryOp::Shr, Expr::Integer(16), Expr::Integer(2)),
        );
        insn.operands = vec![
            mk_reg(&mut module, "$t0", "gpr", None),
            mk_reg(&mut module, "$5", "gpr", None),
            Operand::Expression(shift_expr),
        ];
        assert_eq!(
            b.encode_instruction(&module, &insn).unwrap(),
            0x20a8_0008_u32.to_be_bytes()
        );

        let lw = module.intern("lw").unwrap();
        let base = Register {
            name: module.intern("$5").unwrap(),
            class: Some(module.intern("gpr").unwrap()),
            index: None,
        };
        let mut mem_insn = Instruction::new(0, lw);
        mem_insn.operands = vec![
            mk_reg(&mut module, "$4", "gpr", None),
            Operand::Memory(MemoryOperand {
                base: Some(base),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(4)),
            }),
        ];
        let encoded = b.encode_instruction_at(&module, &mem_insn, 0x1000).unwrap();
        assert_eq!(encoded, 0x8ca4_0004_u32.to_be_bytes());
        let (_, len1) = b
            .decode_instruction(&mut module, &encoded)
            .unwrap()
            .unwrap();
        let (_, len2) = b
            .decode_instruction_at(&mut module, &encoded, 0x1000)
            .unwrap()
            .unwrap();
        assert_eq!(len1, 4);
        assert_eq!(len2, 4);
    }

    #[test]
    fn raw_branch_jump_and_register_parsers() {
        let b = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::mips());

        let raw_mnem = module.intern("insn").unwrap();
        let mut raw = Instruction::new(0, raw_mnem);
        raw.operands = vec![Operand::Immediate(Expr::Integer(i128::from(u32::MAX) + 1))];
        assert!(b.encode_instruction(&module, &raw).is_err());
        raw.operands = vec![Operand::Immediate(Expr::Integer(i128::from(i32::MIN) - 1))];
        assert!(b.encode_instruction(&module, &raw).is_err());

        let beq = module.intern("beq").unwrap();
        let mut br = Instruction::new(0, beq);
        br.operands = vec![
            mk_reg(&mut module, "$4", "gpr", None),
            mk_reg(&mut module, "$5", "gpr", None),
            Operand::Immediate(Expr::Integer(0x20_0000)),
        ];
        assert!(b.encode_instruction(&module, &br).is_err());

        let j = module.intern("j").unwrap();
        let mut jmp = Instruction::new(0, j);
        jmp.operands = vec![Operand::Immediate(Expr::Integer(1_i128 << 66))];
        assert!(b.encode_instruction(&module, &jmp).is_err());

        let mfhi = module.intern("mfhi").unwrap();
        let mut gpr = Instruction::new(0, mfhi);
        gpr.operands = vec![mk_reg(&mut module, "$t0", "gpr", Some(8))];
        assert_eq!(
            b.encode_instruction(&module, &gpr).unwrap(),
            0x0000_4010_u32.to_be_bytes()
        );

        let mov_s = module.intern("mov.s").unwrap();
        let mut fp = Instruction::new(0, mov_s);
        fp.operands = vec![
            mk_reg(&mut module, "$f2", "fpr", Some(2)),
            mk_reg(&mut module, "$f4", "fpr", None),
        ];
        assert_eq!(
            b.encode_instruction(&module, &fp).unwrap(),
            0x4600_2086_u32.to_be_bytes()
        );

        let bc1f = module.intern("bc1f").unwrap();
        let mut fcc = Instruction::new(0, bc1f);
        fcc.operands = vec![
            mk_reg(&mut module, "$FCC1", "fcc", Some(1)),
            Operand::Immediate(Expr::Integer(8)),
        ];
        assert_eq!(
            b.encode_instruction(&module, &fcc).unwrap(),
            0x4504_0001_u32.to_be_bytes()
        );
        fcc.operands = vec![
            mk_reg(&mut module, "$bad", "fcc", None),
            Operand::Immediate(Expr::Integer(8)),
        ];
        assert!(b.encode_instruction(&module, &fcc).is_err());

        let mfc0 = module.intern("mfc0").unwrap();
        let mut cp0 = Instruction::new(0, mfc0);
        cp0.operands = vec![
            mk_reg(&mut module, "$4", "gpr", None),
            mk_reg(&mut module, "$bad", "cp0", None),
        ];
        assert!(b.encode_instruction(&module, &cp0).is_err());
    }
}

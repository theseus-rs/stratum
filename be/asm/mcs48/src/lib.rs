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

/// Number of structured MCS-48 instruction forms in [`INSTRUCTIONS`].
pub const INSTRUCTION_FORMS: usize = INSTRUCTIONS.len();

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum clean-room black-box MCS-48 specification (docs/provenance/cleanroom/mcs48.toml; be/asm/mcs48/AUDIT.md)",
        license: "cleanroom-black-box (neutral facts only; architectural copyrights remain with Intel Corporation)",
        baseline: "2026-12-04; cleanroom-black-box (asl -cpu 8048 + ucsim_i8048)",
    },
    TableProvenance {
        source: "Stratum first-party MCS-48 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; Stratum Apache-2.0 OR MIT",
    },
];

/// Static metadata for the Intel MCS-48 (8048 / 8039) assembly backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Mcs48,
    aliases: &["mcs48", "8048", "8039", "i8048"],
    modes: &["mcs48"],
    features: &["base"],
    operand_kinds: &["register", "immediate", "branch", "memory", "modifier"],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Intel MCS-48 (8048 / 8039) assembly backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backend;

impl Backend {
    /// Returns the canonical ISA family served by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Mcs48
    }

    /// Returns the number of structured instruction forms in this backend.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns static family metadata for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

/// Returns the singleton [`Backend`] handle for `stratum_asm_mcs48`.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        codec::encode_instruction(module, instruction, None)
    }

    fn encode_instruction_at(
        &self,
        module: &AsmModule,
        instruction: &Instruction,
        address: u64,
    ) -> Result<Vec<u8>> {
        codec::encode_instruction(module, instruction, Some(address))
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
    use alloc::string::String;
    use alloc::vec;
    use stratum_asm::{AsmTarget, Expr, MemoryOperand, Operand, Register};

    #[expect(clippy::expect_used, reason = "test helper should fail loudly")]
    fn must<T, E: core::fmt::Debug>(result: core::result::Result<T, E>) -> T {
        result.expect("mcs48 test operation should succeed")
    }

    #[expect(clippy::expect_used, reason = "test helper should fail loudly")]
    fn some<T>(option: Option<T>) -> T {
        option.expect("mcs48 decode should produce an instruction")
    }

    fn reg(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: must(module.intern(name)),
            class: None,
            index: None,
        }
    }

    fn mem_base(module: &mut AsmModule, name: &str) -> MemoryOperand {
        let mut mem = MemoryOperand::new();
        mem.base = Some(reg(module, name));
        mem
    }

    fn encode_err(b: Backend, module: &AsmModule, insn: &Instruction) -> Option<String> {
        b.encode_instruction(module, insn)
            .err()
            .map(|err| alloc::format!("{err}"))
    }

    fn encode_at_err(
        b: Backend,
        module: &AsmModule,
        insn: &Instruction,
        address: u64,
    ) -> Option<String> {
        b.encode_instruction_at(module, insn, address)
            .err()
            .map(|err| alloc::format!("{err}"))
    }

    #[test]
    fn backend_metadata_matches_spec() {
        let b = backend();
        assert_eq!(b.family(), IsaFamily::Mcs48);
        assert_eq!(b.instruction_count(), 100);
        assert_eq!(INSTRUCTION_FORMS, 100);
        assert_eq!(METADATA.instruction_forms, 100);
        assert_eq!(b.metadata(), METADATA);
    }

    #[test]
    fn exhaustive_256_opcode_round_trip() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));

        for opcode in 0_u8..=u8::MAX {
            let bytes = [opcode, 0x5a];
            let (mut insn, len) = some(must(b.decode_instruction(&mut module, &bytes)));
            assert!(matches!(len, 1 | 2));
            insn.encoding = None;
            let out = must(b.encode_instruction(&module, &insn));
            assert_eq!(
                bytes.get(..len),
                Some(out.as_slice()),
                "mismatch for {opcode:#04x}"
            );
        }
    }

    #[test]
    fn truncated_two_byte_prefix_preserves_raw_byte() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));
        // 0x23 is 2-byte `mov a, #imm8`; with only 1 byte it preserves as `insn 0x23`.
        let (mut insn, len) = some(must(b.decode_instruction(&mut module, &[0x23])));
        assert_eq!(len, 1);
        assert_eq!(must(module.resolve(insn.mnemonic)), "insn");
        assert_eq!(insn.encoding.as_ref().map(|e| e.canonical), Some(false));
        insn.encoding = None;
        assert_eq!(must(b.encode_instruction(&module, &insn)), vec![0x23]);
        assert_eq!(must(b.decode_instruction(&mut module, &[])), None);
    }

    #[test]
    fn raw_byte_mnemonics_and_validation() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));

        for (name, expected) in [
            ("insn8", 0x11_u8),
            ("insn", 0x22),
            (".byte", 0x33),
            (".inst", 0x44),
        ] {
            let sym = must(module.intern(name));
            let mut insn = Instruction::new(0, sym);
            insn.operands = vec![Operand::Immediate(Expr::Integer(i128::from(expected)))];
            assert_eq!(must(b.encode_instruction(&module, &insn)), vec![expected]);
        }

        let insn_sym = must(module.intern("insn"));
        let mut bad_opcode = Instruction::new(1, insn_sym);
        bad_opcode.operands = vec![Operand::Immediate(Expr::Integer(0x12))];
        assert_eq!(
            encode_err(b, &module, &bad_opcode).as_deref(),
            Some("unsupported: instruction encoding")
        );

        let empty_raw = Instruction::new(0, insn_sym);
        assert_eq!(
            encode_err(b, &module, &empty_raw).as_deref(),
            Some("malformed assembly: raw-byte operand count")
        );

        let mut oob_raw = Instruction::new(0, insn_sym);
        oob_raw.operands = vec![Operand::Immediate(Expr::Integer(256))];
        assert_eq!(
            encode_err(b, &module, &oob_raw).as_deref(),
            Some("value out of range: raw byte")
        );

        let label = must(module.intern("sym"));
        let mut sym_raw = Instruction::new(0, insn_sym);
        sym_raw.operands = vec![Operand::Immediate(Expr::Symbol(label))];
        assert_eq!(
            encode_err(b, &module, &sym_raw).as_deref(),
            Some("unsupported: raw byte")
        );
    }

    #[test]
    fn jb_alias_and_canonical_encode_equivalently() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));

        for bit in 0_u8..=7 {
            let alias = alloc::format!("jb{bit}");
            let sa = must(module.intern(&alias));
            let sc = must(module.intern("jb"));

            let mut insn_alias = Instruction::new(0, sa);
            insn_alias.operands = vec![Operand::Expression(Expr::Integer(0x42))];

            let mut insn_canon = Instruction::new(0, sc);
            insn_canon.operands = vec![
                Operand::Immediate(Expr::Integer(i128::from(bit))),
                Operand::Expression(Expr::Integer(0x42)),
            ];

            let expected = vec![0x12 | (bit << 5), 0x42];
            assert_eq!(must(b.encode_instruction(&module, &insn_alias)), expected);
            assert_eq!(must(b.encode_instruction(&module, &insn_canon)), expected);
        }

        let jb3 = must(module.intern("jb3"));
        let mut explicit_opcode = Instruction::new(100, jb3);
        explicit_opcode.operands = vec![Operand::Expression(Expr::Integer(0x42))];
        assert_eq!(
            must(b.encode_instruction(&module, &explicit_opcode)),
            vec![0x72, 0x42]
        );

        let mut wrong_opcode = Instruction::new(1, jb3);
        wrong_opcode.operands = vec![Operand::Expression(Expr::Integer(0x42))];
        assert_eq!(
            encode_err(b, &module, &wrong_opcode).as_deref(),
            Some("unsupported: instruction encoding")
        );

        let wrong_arity = Instruction::new(0, jb3);
        assert_eq!(
            encode_err(b, &module, &wrong_arity).as_deref(),
            Some("unsupported: instruction operand form")
        );

        let jb8 = must(module.intern("jb8"));
        let mut bad_bit = Instruction::new(0, jb8);
        bad_bit.operands = vec![Operand::Expression(Expr::Integer(0x42))];
        assert_eq!(
            encode_err(b, &module, &bad_bit).as_deref(),
            Some("unsupported: instruction encoding")
        );
    }

    #[test]
    fn encode_instruction_at_handles_intrapage_full_address() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));
        let jz = must(module.intern("jz"));

        let mut insn = Instruction::new(0, jz);
        insn.operands = vec![Operand::Expression(Expr::Integer(0x14d))];
        assert_eq!(
            must(b.encode_instruction_at(&module, &insn, 0x100)),
            vec![0xc6, 0x4d]
        );
        assert_eq!(
            encode_at_err(b, &module, &insn, 0x200).as_deref(),
            Some("value out of range: intra-page branch target")
        );
        assert_eq!(
            encode_err(b, &module, &insn).as_deref(),
            Some("value out of range: intra-page branch target")
        );

        let mut neg = Instruction::new(0, jz);
        neg.operands = vec![Operand::Expression(Expr::Integer(-1))];
        assert_eq!(
            encode_at_err(b, &module, &neg, 0x100).as_deref(),
            Some("value out of range: intra-page branch target")
        );

        let mut too_high = Instruction::new(0, jz);
        too_high.operands = vec![Operand::Expression(Expr::Integer(0x1000))];
        assert_eq!(
            encode_at_err(b, &module, &too_high, 0x100).as_deref(),
            Some("value out of range: intra-page branch target")
        );
    }

    #[test]
    fn modifiers_registers_and_expander_ports_validation() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));

        let en = must(module.intern("en"));
        let i_sym = must(module.intern("i"));
        for operand in [
            Operand::Opaque(i_sym),
            Operand::Predicate(i_sym),
            Operand::Mask(i_sym),
            Operand::ConditionCode(i_sym),
        ] {
            let mut insn = Instruction::new(0, en);
            insn.operands = vec![operand];
            assert_eq!(must(b.encode_instruction(&module, &insn)), vec![0x05]);
        }

        let mut en_imm = Instruction::new(0, en);
        en_imm.operands = vec![Operand::Immediate(Expr::Integer(0))];
        assert_eq!(
            encode_err(b, &module, &en_imm).as_deref(),
            Some("unsupported: instruction operand form")
        );

        let mut en_bad_name = Instruction::new(0, en);
        en_bad_name.operands = vec![Operand::Register(reg(&mut module, "bogus"))];
        assert_eq!(
            encode_err(b, &module, &en_bad_name).as_deref(),
            Some("unsupported: instruction operand form")
        );

        let inc = must(module.intern("inc"));
        let mut inc_r3 = Instruction::new(0, inc);
        inc_r3.operands = vec![Operand::Register(reg(&mut module, "r3"))];
        assert_eq!(must(b.encode_instruction(&module, &inc_r3)), vec![0x1b]);

        let mut r3_mismatch = reg(&mut module, "r3");
        r3_mismatch.index = Some(4);
        let djnz = must(module.intern("djnz"));
        let mut djnz_mismatch = Instruction::new(0, djnz);
        djnz_mismatch.operands = vec![
            Operand::Register(r3_mismatch),
            Operand::Expression(Expr::Integer(0x10)),
        ];
        assert_eq!(
            encode_err(b, &module, &djnz_mismatch).as_deref(),
            Some("malformed assembly: register index mismatch")
        );

        let mut djnz_port = Instruction::new(0, djnz);
        djnz_port.operands = vec![
            Operand::Register(reg(&mut module, "p1")),
            Operand::Expression(Expr::Integer(0x10)),
        ];
        assert_eq!(
            encode_err(b, &module, &djnz_port).as_deref(),
            Some("unsupported: instruction operand form")
        );

        let mut djnz_bad_gpr = Instruction::new(0, djnz);
        djnz_bad_gpr.operands = vec![
            Operand::Register(reg(&mut module, "r8")),
            Operand::Expression(Expr::Integer(0x10)),
        ];
        assert_eq!(
            encode_err(b, &module, &djnz_bad_gpr).as_deref(),
            Some("unsupported: instruction operand form")
        );

        let orld = must(module.intern("orld"));
        let a_reg = reg(&mut module, "a");
        for bad_port in [
            Operand::Immediate(Expr::Integer(0)),
            Operand::Register(reg(&mut module, "bus")),
            Operand::Register(reg(&mut module, "r4")),
            Operand::Register(reg(&mut module, "p1")),
        ] {
            let mut insn = Instruction::new(0, orld);
            insn.operands = vec![bad_port, Operand::Register(a_reg)];
            assert_eq!(
                encode_err(b, &module, &insn).as_deref(),
                Some("unsupported: instruction operand form")
            );
        }
    }

    #[test]
    fn indirect_register_and_accumulator_validation() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));
        let inc = must(module.intern("inc"));
        let a_reg = reg(&mut module, "a");

        let mut indexed = mem_base(&mut module, "r0");
        indexed.index = Some(reg(&mut module, "r1"));
        let mut inc_indexed = Instruction::new(0, inc);
        inc_indexed.operands = vec![Operand::Memory(indexed)];
        assert_eq!(
            encode_err(b, &module, &inc_indexed).as_deref(),
            Some("unsupported: instruction operand form")
        );

        let mut zero_disp = mem_base(&mut module, "r0");
        zero_disp.displacement = Some(Expr::Integer(0));
        let mut inc_zero_disp = Instruction::new(0, inc);
        inc_zero_disp.operands = vec![Operand::Memory(zero_disp)];
        assert_eq!(
            must(b.encode_instruction(&module, &inc_zero_disp)),
            vec![0x10]
        );

        let mut inc_no_base = Instruction::new(0, inc);
        inc_no_base.operands = vec![Operand::Memory(MemoryOperand::new())];
        assert_eq!(
            encode_err(b, &module, &inc_no_base).as_deref(),
            Some("unsupported: instruction operand form")
        );

        let mut inc_at_r0 = Instruction::new(0, inc);
        inc_at_r0.operands = vec![Operand::Memory(mem_base(&mut module, "@r0"))];
        assert_eq!(must(b.encode_instruction(&module, &inc_at_r0)), vec![0x10]);

        let mut inc_at_r1 = Instruction::new(0, inc);
        inc_at_r1.operands = vec![Operand::Memory(mem_base(&mut module, "@r1"))];
        assert_eq!(must(b.encode_instruction(&module, &inc_at_r1)), vec![0x11]);

        let mut inc_bad_ind = Instruction::new(0, inc);
        inc_bad_ind.operands = vec![Operand::Memory(mem_base(&mut module, "r2"))];
        assert_eq!(
            encode_err(b, &module, &inc_bad_ind).as_deref(),
            Some("unsupported: instruction operand form")
        );

        let mut mismatch_base = reg(&mut module, "r0");
        mismatch_base.index = Some(1);
        let mut ind_mismatch = MemoryOperand::new();
        ind_mismatch.base = Some(mismatch_base);
        let mut inc_ind_mismatch = Instruction::new(11, inc);
        inc_ind_mismatch.operands = vec![Operand::Memory(ind_mismatch)];
        assert_eq!(
            encode_err(b, &module, &inc_ind_mismatch).as_deref(),
            Some("malformed assembly: indirect register index mismatch")
        );

        let jmpp = must(module.intern("jmpp"));
        let mut jmpp_at_a = Instruction::new(0, jmpp);
        jmpp_at_a.operands = vec![Operand::Memory(mem_base(&mut module, "@a"))];
        assert_eq!(must(b.encode_instruction(&module, &jmpp_at_a)), vec![0xb3]);

        for bad_op in [
            Operand::Register(a_reg),
            Operand::Memory(MemoryOperand::new()),
            Operand::Memory(mem_base(&mut module, "r0")),
        ] {
            let mut insn = Instruction::new(0, jmpp);
            insn.operands = vec![bad_op];
            assert_eq!(
                encode_err(b, &module, &insn).as_deref(),
                Some("unsupported: instruction operand form")
            );
        }
    }

    #[test]
    fn rejects_invalid_operands_and_out_of_range_values() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mcs48));

        let add = must(module.intern("add"));
        let a = reg(&mut module, "a");
        let jmp = must(module.intern("jmp"));
        let mov = must(module.intern("mov"));
        let jb = must(module.intern("jb"));
        let nop = must(module.intern("nop"));
        let bogus = must(module.intern("bogus"));
        let sym = must(module.intern("target"));

        let unknown = Instruction::new(0, bogus);
        assert_eq!(
            encode_err(b, &module, &unknown).as_deref(),
            Some("unsupported: instruction encoding")
        );

        let mut nop_extra = Instruction::new(0, nop);
        nop_extra.operands = vec![Operand::Immediate(Expr::Integer(0))];
        assert_eq!(
            encode_err(b, &module, &nop_extra).as_deref(),
            Some("unsupported: instruction operand form")
        );

        let mut bad_imm = Instruction::new(0, add);
        bad_imm.operands = vec![Operand::Register(a), Operand::Immediate(Expr::Integer(256))];
        assert_eq!(
            encode_err(b, &module, &bad_imm).as_deref(),
            Some("value out of range: imm8")
        );

        let mut sym_imm = Instruction::new(0, add);
        sym_imm.operands = vec![Operand::Register(a), Operand::Immediate(Expr::Symbol(sym))];
        assert_eq!(
            encode_err(b, &module, &sym_imm).as_deref(),
            Some("unsupported: symbolic immediate")
        );

        let mut bad_jmp_neg = Instruction::new(0, jmp);
        bad_jmp_neg.operands = vec![Operand::Expression(Expr::Integer(-1))];
        assert_eq!(
            encode_err(b, &module, &bad_jmp_neg).as_deref(),
            Some("value out of range: 11-bit branch target")
        );

        let mut bad_jmp = Instruction::new(0, jmp);
        bad_jmp.operands = vec![Operand::Expression(Expr::Integer(0x800))];
        assert_eq!(
            encode_err(b, &module, &bad_jmp).as_deref(),
            Some("value out of range: 11-bit branch target")
        );

        let mut bad_jb_neg = Instruction::new(0, jb);
        bad_jb_neg.operands = vec![
            Operand::Immediate(Expr::Integer(-1)),
            Operand::Expression(Expr::Integer(0x10)),
        ];
        assert_eq!(
            encode_err(b, &module, &bad_jb_neg).as_deref(),
            Some("value out of range: bit selector")
        );

        let mut bad_jb_high = Instruction::new(0, jb);
        bad_jb_high.operands = vec![
            Operand::Immediate(Expr::Integer(8)),
            Operand::Expression(Expr::Integer(0x10)),
        ];
        assert_eq!(
            encode_err(b, &module, &bad_jb_high).as_deref(),
            Some("value out of range: bit selector")
        );

        let mut bad_mem = Instruction::new(0, mov);
        let mut mem = mem_base(&mut module, "r0");
        mem.displacement = Some(Expr::Integer(1));
        bad_mem.operands = vec![Operand::Register(a), Operand::Memory(mem)];
        assert_eq!(
            encode_err(b, &module, &bad_mem).as_deref(),
            Some("unsupported: instruction operand form")
        );
    }
}

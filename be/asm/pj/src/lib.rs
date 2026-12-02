#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate self as stratum_asm_pj;
#[cfg(test)]
extern crate std;

mod codec;
mod tables;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, TableProvenance, TargetBackend,
};

pub use tables::{INSTRUCTION_FORMS, INSTRUCTIONS};

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Two-team clean-room black-box picoJava specification (docs/provenance/cleanroom/pj.toml, audited in be/asm/pj/AUDIT.md)",
        license: "cleanroom-black-box neutral facts only (no third-party source or manual text)",
        baseline: "cleanroom-black-box (pj-elf-as 2.47.20260726)",
    },
    TableProvenance {
        source: "Stratum first-party Rust encoder/decoder implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "stratum_asm_pj 0.1.0",
    },
];

/// Static metadata describing the picoJava (`pj`) target backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Pj,
    aliases: &["pj", "picojava"],
    modes: &["pj"],
    features: &[
        "base",
        "quick",
        "picojava",
        "extended",
        "synthetic-operandized",
        "wide",
        "switch",
        "raw",
    ],
    operand_kinds: &["immediate", "branch", "expression", "raw"],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Clean-room picoJava (`pj`) [`TargetBackend`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Backend;

/// Returns the picoJava target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl Backend {
    /// Returns the ISA family handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Pj
    }

    /// Returns the number of instruction forms exposed by this backend.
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
    use super::*;
    use alloc::vec;
    use stratum_asm::{AsmTarget, Expr, Operand};
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn new_module(endian: Endianness) -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::new(Architecture::Pj, endian, PtrWidth::W32))
    }

    fn encode_mnem(module: &mut AsmModule, mnem: &str, imm_vals: &[i128]) -> Result<Vec<u8>> {
        let sym = module.intern(mnem)?;
        let mut insn = Instruction::new(0, sym);
        insn.operands = imm_vals
            .iter()
            .map(|&v| Operand::Immediate(Expr::Integer(v)))
            .collect();
        backend().encode_instruction(module, &insn)
    }

    #[test]
    fn metadata_and_table_consistency() {
        let b = backend();
        assert_eq!(b.family(), IsaFamily::Pj);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata(), METADATA);
        assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
        assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
        const { assert!(INSTRUCTION_FORMS >= 343) };
    }

    #[test]
    fn primary_and_extended_roundtrip() {
        let mut m = new_module(Endianness::Big);
        let b = backend();

        assert_eq!(encode_mnem(&mut m, "nop", &[]).unwrap(), [0x00]);
        assert_eq!(encode_mnem(&mut m, "bipush", &[-1]).unwrap(), [0x10, 0xff]);
        assert_eq!(
            encode_mnem(&mut m, "sipush", &[0x1234]).unwrap(),
            [0x11, 0x12, 0x34]
        );
        assert_eq!(
            encode_mnem(&mut m, "iinc", &[2, -1]).unwrap(),
            [0x84, 0x02, 0xff]
        );
        assert_eq!(
            encode_mnem(&mut m, "goto_w", &[0x1234_5678]).unwrap(),
            [0xc8, 0x12, 0x34, 0x56, 0x78]
        );
        assert_eq!(
            encode_mnem(&mut m, "jsr_w", &[-4]).unwrap(),
            [0xc9, 0xff, 0xff, 0xff, 0xfc]
        );
        assert_eq!(
            encode_mnem(&mut m, "invokeinterface", &[0x1234, 5]).unwrap(),
            [0xb9, 0x12, 0x34, 0x05, 0x00]
        );
        assert_eq!(
            encode_mnem(&mut m, "load_ubyte", &[]).unwrap(),
            [0xff, 0x00]
        );
        assert_eq!(
            encode_mnem(&mut m, "write_global3", &[]).unwrap(),
            [0xff, 0x7d]
        );
        assert_eq!(
            encode_mnem(&mut m, "breakpoint", &[]).unwrap(),
            [0xca, 0x00, 0x00]
        );

        let stream = [
            0x00, 0x10, 0xfe, 0x11, 0xab, 0xcd, 0x84, 0x03, 0xfb, 0xc8, 0x00, 0x00, 0x01, 0x00,
            0xb9, 0x01, 0x02, 0x04, 0x00, 0xff, 0x00, 0xff, 0x7d, 0xca, 0x00, 0x00,
        ];
        let mut rest = stream.as_slice();
        while !rest.is_empty() {
            let (mut decoded, used) = b.decode_instruction(&mut m, rest).unwrap().unwrap();
            decoded.encoding = None;
            let reencoded = b.encode_instruction(&m, &decoded).unwrap();
            let (chunk, next) = rest.split_at(used);
            assert_eq!(reencoded.as_slice(), chunk);
            rest = next;
        }
    }

    #[test]
    fn big_endian_immediates_even_under_little_endian_target() {
        let mut m = new_module(Endianness::Little);
        assert_eq!(
            encode_mnem(&mut m, "sipush", &[0x1234]).unwrap(),
            [0x11, 0x12, 0x34]
        );
        assert_eq!(
            encode_mnem(&mut m, "goto_w", &[0x0102_0304]).unwrap(),
            [0xc8, 0x01, 0x02, 0x03, 0x04]
        );
    }

    #[test]
    fn dual_zero_pad_and_operandized_forms_roundtrip() {
        let mut m = new_module(Endianness::Big);
        let b = backend();

        assert_eq!(encode_mnem(&mut m, "ldc", &[]).unwrap(), [0x12, 0x00]);
        assert_eq!(encode_mnem(&mut m, "ldc", &[0x42]).unwrap(), [0x12, 0x42]);
        assert_eq!(
            encode_mnem(&mut m, "multianewarray", &[]).unwrap(),
            [0xc5, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode_mnem(&mut m, "multianewarray", &[0x1234, 3]).unwrap(),
            [0xc5, 0x12, 0x34, 0x03]
        );

        let (dec_zero, len0) = b
            .decode_instruction(&mut m, &[0x12, 0x00])
            .unwrap()
            .unwrap();
        assert_eq!(len0, 2);
        assert_eq!(dec_zero.operands, []);

        let (dec_op, len1) = b
            .decode_instruction(&mut m, &[0x12, 0x42])
            .unwrap()
            .unwrap();
        assert_eq!(len1, 2);
        assert_eq!(
            dec_op.operands,
            vec![Operand::Immediate(Expr::Integer(0x42))]
        );
    }

    #[test]
    fn wide_and_ipush_and_switches() {
        let mut m = new_module(Endianness::Big);
        let b = backend();

        assert_eq!(encode_mnem(&mut m, "wide", &[]).unwrap(), [0xc4]);
        assert_eq!(
            encode_mnem(&mut m, "wide", &[0x15, 0x0123]).unwrap(),
            [0xc4, 0x15, 0x01, 0x23]
        );
        assert_eq!(
            encode_mnem(&mut m, "wide", &[0x84, 0x0102, -300]).unwrap(),
            [0xc4, 0x84, 0x01, 0x02, 0xfe, 0xd4]
        );
        assert_eq!(
            encode_mnem(&mut m, "ipush", &[0x1234_5678]).unwrap(),
            [0x11, 0x56, 0x78, 0xed, 0x12, 0x34]
        );

        let ts_sym = m.intern("tableswitch").unwrap();
        let mut ts = Instruction::new(0, ts_sym);
        ts.operands = [16, 1, 2, 8, 12]
            .into_iter()
            .map(|v| Operand::Immediate(Expr::Integer(v)))
            .collect();
        let bytes_at_1 = b.encode_instruction_at(&m, &ts, 1).unwrap();
        // addr 1 -> opcode at 1, pad = 2 bytes (2,3), aligned at 4
        assert_eq!(bytes_at_1.len(), 1 + 2 + 20);
        let (dec_ts, used) = b
            .decode_instruction_at(&mut m, &bytes_at_1, 1)
            .unwrap()
            .unwrap();
        assert_eq!(used, bytes_at_1.len());
        assert_eq!(dec_ts.opcode, 0xaa);
        assert_eq!(dec_ts.operands.len(), 5);

        let ls_sym = m.intern("lookupswitch").unwrap();
        let mut ls = Instruction::new(0, ls_sym);
        ls.operands = [20, 1, 42, 12]
            .into_iter()
            .map(|v| Operand::Immediate(Expr::Integer(v)))
            .collect();
        let ls_bytes = b.encode_instruction_at(&m, &ls, 3).unwrap();
        // addr 3 -> opcode at 3, pad = 0 bytes, aligned at 4
        assert_eq!(ls_bytes.len(), 1 + 16);
        let (lookup_decoded, used_ls) = b
            .decode_instruction_at(&mut m, &ls_bytes, 3)
            .unwrap()
            .unwrap();
        assert_eq!(used_ls, ls_bytes.len());
        assert_eq!(lookup_decoded.operands.len(), 4);
    }

    #[test]
    fn unassigned_and_raw_byte_handling() {
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Pj));
        let b = backend();

        assert!(b.decode_instruction(&mut m, &[]).unwrap().is_none());
        for raw_case in [
            &[0xba][..],
            &[0xff][..],
            &[0xff, 0x08][..],
            &[0x10][..],
            &[0xca, 0x00, 0x01][..],
            &[0xb9, 0x00, 0x01, 0x02, 0x01][..],
        ] {
            let (mut raw_insn, used) = b.decode_instruction(&mut m, raw_case).unwrap().unwrap();
            assert_eq!(used, 1);
            assert_eq!(m.resolve(raw_insn.mnemonic).unwrap(), "insn8");
            assert!(!raw_insn.encoding.as_ref().unwrap().canonical);
            raw_insn.encoding = None;
            assert_eq!(
                b.encode_instruction(&m, &raw_insn).unwrap(),
                [raw_case.first().copied().unwrap()]
            );
        }
        assert_eq!(encode_mnem(&mut m, "insn8", &[0xba]).unwrap(), [0xba]);
        assert_eq!(
            encode_mnem(&mut m, "insn", &[0xff80]).unwrap(),
            [0xff, 0x80]
        );
        assert_eq!(encode_mnem(&mut m, ".byte", &[0xfe]).unwrap(), [0xfe]);
        assert_eq!(encode_mnem(&mut m, "return0", &[]).unwrap(), [0xff, 0x0d]);
        assert_eq!(encode_mnem(&mut m, "iucmp", &[]).unwrap(), [0xff, 0x15]);
        assert_eq!(encode_mnem(&mut m, "return1", &[]).unwrap(), [0xff, 0x1d]);
        assert_eq!(encode_mnem(&mut m, "return2", &[]).unwrap(), [0xff, 0x2d]);
        assert_eq!(
            encode_mnem(&mut m, "get_current_class", &[]).unwrap(),
            [0xff, 0x37]
        );
    }

    #[test]
    fn object_lowering_roundtrips_raw_extended_and_tableswitch() {
        use stratum_asm::{AsmBridge, AsmItem, ObjectLowering};
        use stratum_oir::{BinaryFormat, ObjectModule, Section, SectionFlags, SectionKind};

        let mut mod_enc = AsmModule::from_target_spec(TargetSpec::pj());
        let raw = mod_enc.intern("insn").unwrap();
        let mut raw_insn = Instruction::new(0, raw);
        raw_insn
            .operands
            .push(Operand::Immediate(Expr::Integer(0xff80)));
        assert_eq!(
            backend().encode_instruction(&mod_enc, &raw_insn).unwrap(),
            [0xff, 0x80]
        );

        let target = TargetSpec::pj();
        let mut object = ObjectModule::new(BinaryFormat::Elf, target);
        let text_name = object.intern(".text").unwrap();
        let payload = vec![0x00, 0x10, 0xe7, 0xff, 0x00, 0xff, 0x80];
        let payload_len = u64::try_from(payload.len()).unwrap();
        object
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: payload.clone(),
                size: payload_len,
            })
            .unwrap();

        let data_name = object.intern(".rodata").unwrap();
        object
            .add_section(Section {
                name: data_name,
                kind: SectionKind::ReadOnlyData,
                address: 0,
                align: 1,
                flags: SectionFlags::read_only(),
                data: vec![0xaa, 0xbb],
                size: 2,
            })
            .unwrap();

        let bridge = ObjectLowering::new(backend());
        let raised = bridge.raise_from_oir(&object).unwrap();
        let flattened: Vec<u8> = raised
            .items()
            .filter_map(|(_, item)| match item {
                AsmItem::Instruction(insn) => Some(insn.encoding.as_ref().unwrap().bytes.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(flattened, payload);

        let relowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        let text_sec = relowered
            .sections()
            .find(|(_, s)| s.kind == SectionKind::Text)
            .unwrap()
            .1;
        assert_eq!(text_sec.data, payload);

        let ts_mnem = mod_enc.intern("tableswitch").unwrap();
        let mut ts = Instruction::new(0xaa, ts_mnem);
        ts.operands = [0, 0, 0, 0]
            .into_iter()
            .map(|v| Operand::Immediate(Expr::Integer(v)))
            .collect();
        for (addr, expected_len) in (0_u64..4).zip([20_usize, 19, 18, 17]) {
            let bytes = backend()
                .encode_instruction_at(&mod_enc, &ts, addr)
                .unwrap();
            assert_eq!(bytes.len(), expected_len);
            let (mut decoded, used) = backend()
                .decode_instruction_at(&mut mod_enc, &bytes, addr)
                .unwrap()
                .unwrap();
            assert_eq!(used, expected_len);
            decoded.encoding = None;
            assert_eq!(decoded, ts);
        }
    }
}

#[cfg(test)]
#[path = "../tests/codec.rs"]
mod codec_suite;

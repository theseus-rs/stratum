#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod codec;
mod tables;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, StaticInstructionDef,
    TableProvenance, TargetBackend,
};

/// Default C-SKY V2 ELF `e_flags` value (`EF_CSKY_V2` ABI / processor flags).
pub const DEFAULT_ELF_FLAGS: u32 = 0x2100_001F;

/// Total number of instruction forms exposed by this backend (258 structured + 8 raw).
pub const INSTRUCTION_FORMS: usize = tables::STRUCTURED_FORMS + tables::RAW_FORMS;

/// Static instruction metadata table for C-SKY V2.
pub const INSTRUCTIONS: &[StaticInstructionDef] = tables::INSTRUCTIONS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "C-SKY V2 two-team clean-room black-box specification (docs/provenance/cleanroom/csky.toml; be/asm/csky/AUDIT.md)",
        license: "cleanroom-black-box neutral facts only (no third-party source or manual prose; see be/asm/csky/AUDIT.md)",
        baseline: "2026-12-04; cleanroom-black-box (verified against csky-elf-as 2.47)",
    },
    TableProvenance {
        source: "Stratum first-party clean-room C-SKY V2 encoder/decoder implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; cleanroom-black-box",
    },
];

/// Static metadata describing the `csky` target backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Csky,
    aliases: &[
        "csky", "cskyv2", "ck801", "ck802", "ck810", "ck860", "ck860f",
    ],
    modes: &[
        "cskyv2", "ck800", "ck801", "ck802", "ck810", "ck860", "ck860f",
    ],
    features: &["ck801", "ck802", "ck810", "ck860", "ck860f", "raw"],
    operand_kinds: &["register", "immediate", "branch", "memory"],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Clean-room C-SKY V2 target backend implementing [`TargetBackend`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

/// Returns a [`Backend`] instance for C-SKY V2.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl Backend {
    /// Returns the canonical ISA family (`IsaFamily::Csky`).
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Csky
    }

    /// Returns the number of instruction forms supported by this backend.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns static family metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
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

/// Parses a C-SKY general-purpose register name or ABI alias (`r0`..`r31`, `a0`..`a3`,
/// `l0`..`l5`, `t0`..`t1`, `sp`, `lr`, `fp`, `gb`, `tls`).
#[must_use]
pub fn parse_gpr_name(name: &str) -> Option<u8> {
    if name.eq_ignore_ascii_case("a0") {
        return Some(0);
    }
    if name.eq_ignore_ascii_case("a1") {
        return Some(1);
    }
    if name.eq_ignore_ascii_case("a2") {
        return Some(2);
    }
    if name.eq_ignore_ascii_case("a3") {
        return Some(3);
    }
    if name.eq_ignore_ascii_case("l0") {
        return Some(4);
    }
    if name.eq_ignore_ascii_case("l1") {
        return Some(5);
    }
    if name.eq_ignore_ascii_case("l2") {
        return Some(6);
    }
    if name.eq_ignore_ascii_case("l3") {
        return Some(7);
    }
    if name.eq_ignore_ascii_case("l4") {
        return Some(8);
    }
    if name.eq_ignore_ascii_case("l5") {
        return Some(9);
    }
    if name.eq_ignore_ascii_case("t0") {
        return Some(12);
    }
    if name.eq_ignore_ascii_case("t1") {
        return Some(13);
    }
    if name.eq_ignore_ascii_case("sp") {
        return Some(14);
    }
    if name.eq_ignore_ascii_case("lr") {
        return Some(15);
    }
    if name.eq_ignore_ascii_case("fp") {
        return Some(23);
    }
    if name.eq_ignore_ascii_case("gb") {
        return Some(28);
    }
    if name.eq_ignore_ascii_case("tls") {
        return Some(31);
    }

    let rest = name.strip_prefix('r').or_else(|| name.strip_prefix('R'))?;
    parse_reg_num_0_to_31(rest)
}

/// Parses a C-SKY floating-point register name (`vr0`..`vr31` or `fr0`..`fr31`).
#[must_use]
pub fn parse_fpr_name(name: &str) -> Option<u8> {
    let rest = name
        .strip_prefix("vr")
        .or_else(|| name.strip_prefix("VR"))
        .or_else(|| name.strip_prefix("Vr"))
        .or_else(|| name.strip_prefix("vR"))
        .or_else(|| name.strip_prefix("fr"))
        .or_else(|| name.strip_prefix("FR"))
        .or_else(|| name.strip_prefix("Fr"))
        .or_else(|| name.strip_prefix("fR"))?;
    parse_reg_num_0_to_31(rest)
}

/// Parses a C-SKY control register name or alias (`cr0`..`cr31`, `psr`, `vbr`, `epsr`, `fpsr`,
/// `epc`, `gcr`, `gsr`, `cpid`, `ccr`, `capr`, `pacr`, `prsr`).
#[must_use]
pub fn parse_cr_name(name: &str) -> Option<u8> {
    if name.eq_ignore_ascii_case("psr") {
        return Some(0);
    }
    if name.eq_ignore_ascii_case("vbr") {
        return Some(1);
    }
    if name.eq_ignore_ascii_case("epsr") {
        return Some(2);
    }
    if name.eq_ignore_ascii_case("fpsr") {
        return Some(3);
    }
    if name.eq_ignore_ascii_case("epc") {
        return Some(4);
    }
    if name.eq_ignore_ascii_case("gcr") {
        return Some(11);
    }
    if name.eq_ignore_ascii_case("gsr") {
        return Some(12);
    }
    if name.eq_ignore_ascii_case("cpid") {
        return Some(13);
    }
    if name.eq_ignore_ascii_case("ccr") {
        return Some(18);
    }
    if name.eq_ignore_ascii_case("capr") {
        return Some(19);
    }
    if name.eq_ignore_ascii_case("pacr") {
        return Some(20);
    }
    if name.eq_ignore_ascii_case("prsr") {
        return Some(21);
    }

    let rest = name
        .strip_prefix("cr")
        .or_else(|| name.strip_prefix("CR"))
        .or_else(|| name.strip_prefix("Cr"))
        .or_else(|| name.strip_prefix("cR"))?;
    parse_reg_num_0_to_31(rest)
}

fn parse_reg_num_0_to_31(rest: &str) -> Option<u8> {
    if rest.is_empty() || rest.len() > 2 {
        return None;
    }
    if rest.len() == 2 && rest.starts_with('0') {
        return None;
    }
    let num: u8 = rest.parse().ok()?;
    (num < 32).then_some(num)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use stratum_asm::{AsmTarget, Expr, MemoryOperand, Operand, Register};
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    #[test]
    fn register_parsers_match_csky_conventions() {
        assert_eq!(parse_gpr_name("r0"), Some(0));
        assert_eq!(parse_gpr_name("R31"), Some(31));
        assert_eq!(parse_gpr_name("a0"), Some(0));
        assert_eq!(parse_gpr_name("l5"), Some(9));
        assert_eq!(parse_gpr_name("sp"), Some(14));
        assert_eq!(parse_gpr_name("lr"), Some(15));
        assert_eq!(parse_gpr_name("fp"), Some(23));
        assert_eq!(parse_gpr_name("gb"), Some(28));
        assert_eq!(parse_gpr_name("tls"), Some(31));
        assert_eq!(parse_gpr_name("r00"), None);
        assert_eq!(parse_gpr_name("r32"), None);

        assert_eq!(parse_fpr_name("vr0"), Some(0));
        assert_eq!(parse_fpr_name("FR31"), Some(31));
        assert_eq!(parse_fpr_name("Fr1"), Some(1));
        assert_eq!(parse_fpr_name("fR2"), Some(2));
        assert_eq!(parse_fpr_name("vr32"), None);

        assert_eq!(parse_cr_name("cr0"), Some(0));
        assert_eq!(parse_cr_name("CR1"), Some(1));
        assert_eq!(parse_cr_name("Cr2"), Some(2));
        assert_eq!(parse_cr_name("cR3"), Some(3));
        assert_eq!(parse_cr_name("psr"), Some(0));
        assert_eq!(parse_cr_name("prsr"), Some(21));
    }

    #[test]
    fn halfword_stream_encode_decode_roundtrip_little_and_big() {
        let be_backend = backend();
        assert_eq!(be_backend.family(), IsaFamily::Csky);
        assert_eq!(be_backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be_backend.metadata().family, IsaFamily::Csky);
        assert_eq!(DEFAULT_ELF_FLAGS, 0x2100_001F);

        for endian in [Endianness::Little, Endianness::Big] {
            let mut module = AsmModule::from_target_spec(TargetSpec::new(
                Architecture::Csky,
                endian,
                PtrWidth::W32,
            ));

            // 16-bit nop16 -> 0x6c03
            let nop16 = Instruction::new(0, module.intern("nop16").unwrap());
            let bytes16 = be_backend.encode_instruction(&module, &nop16).unwrap();
            let expected16 = match endian {
                Endianness::Little => vec![0x03, 0x6c],
                Endianness::Big => vec![0x6c, 0x03],
            };
            assert_eq!(bytes16, expected16);
            let (dec16, len16) = be_backend
                .decode_instruction(&mut module, &bytes16)
                .unwrap()
                .unwrap();
            assert_eq!(len16, 2);
            assert_eq!(module.resolve(dec16.mnemonic).unwrap(), "nop16");

            // 32-bit ins32 r2, r3, 7, 4 -> 0xc443_5c64
            let mut ins32 = Instruction::new(0, module.intern("ins32").unwrap());
            let r2 = Register {
                name: module.intern("r2").unwrap(),
                class: None,
                index: Some(2),
            };
            let r3 = Register {
                name: module.intern("r3").unwrap(),
                class: None,
                index: Some(3),
            };
            ins32.operands = vec![
                Operand::Register(r2),
                Operand::Register(r3),
                Operand::Immediate(Expr::Integer(7)),
                Operand::Immediate(Expr::Integer(4)),
            ];
            let bytes32 = be_backend.encode_instruction(&module, &ins32).unwrap();
            let expected32 = match endian {
                Endianness::Little => vec![0x43, 0xc4, 0x64, 0x5c],
                Endianness::Big => vec![0xc4, 0x43, 0x5c, 0x64],
            };
            assert_eq!(bytes32, expected32);
            let (mut dec32, len32) = be_backend
                .decode_instruction(&mut module, &bytes32)
                .unwrap()
                .unwrap();
            assert_eq!(len32, 4);
            assert_eq!(module.resolve(dec32.mnemonic).unwrap(), "ins32");
            dec32.encoding = None;
            assert_eq!(
                be_backend.encode_instruction(&module, &dec32).unwrap(),
                bytes32
            );
        }
    }

    #[test]
    fn one_hot_shift_and_memory_operand_roundtrip() {
        let be_backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));
        let mut ldr = Instruction::new(0, module.intern("ldr32.w").unwrap());
        let r0 = Register {
            name: module.intern("r0").unwrap(),
            class: None,
            index: Some(0),
        };
        let r1 = Register {
            name: module.intern("r1").unwrap(),
            class: None,
            index: Some(1),
        };
        let r2 = Register {
            name: module.intern("r2").unwrap(),
            class: None,
            index: Some(2),
        };
        ldr.operands = vec![
            Operand::Register(r0),
            Operand::Memory(MemoryOperand {
                base: Some(r1),
                index: Some(r2),
                scale: 4,
                displacement: None,
            }),
        ];
        let bytes = be_backend.encode_instruction(&module, &ldr).unwrap();
        assert_eq!(bytes, vec![0x41, 0xd0, 0x80, 0x08]);

        let (mut dec, len) = be_backend
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(len, 4);
        assert_eq!(module.resolve(dec.mnemonic).unwrap(), "ldr32.w");
        dec.encoding = None;
        assert_eq!(be_backend.encode_instruction(&module, &dec).unwrap(), bytes);
    }

    #[test]
    fn raw_preservation_roundtrips() {
        let be_backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));

        // Unknown 32-bit pattern (top 2 bits = 0b11) -> insn32
        let unknown32 = [0x00, 0xff, 0xaa, 0x55];
        let (mut dec32, len32) = be_backend
            .decode_instruction(&mut module, &unknown32)
            .unwrap()
            .unwrap();
        assert_eq!(len32, 4);
        assert_eq!(module.resolve(dec32.mnemonic).unwrap(), "insn32");
        dec32.encoding = None;
        assert_eq!(
            be_backend.encode_instruction(&module, &dec32).unwrap(),
            unknown32
        );

        // Trailing single byte -> insn8
        let (mut dec8, len8) = be_backend
            .decode_instruction(&mut module, &[0x7f])
            .unwrap()
            .unwrap();
        assert_eq!(len8, 1);
        assert_eq!(module.resolve(dec8.mnemonic).unwrap(), "insn8");
        dec8.encoding = None;
        assert_eq!(
            be_backend.encode_instruction(&module, &dec8).unwrap(),
            [0x7f]
        );
    }

    #[test]
    fn unit_branch_sp_fpr_cr_and_raw_range_paths() {
        let be = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Csky));

        // Branch encode + decode (exercises total_slice_width and sign_extend)
        let mut br = Instruction::new(0, module.intern("br16").unwrap());
        br.operands = vec![Operand::Expression(Expr::Integer(-12))];
        let br_bytes = be.encode_instruction(&module, &br).unwrap();
        let (br_dec, br_len) = be
            .decode_instruction(&mut module, &br_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(br_len, 2);
        assert_eq!(
            br_dec.operands,
            vec![Operand::Expression(Expr::Integer(-12))]
        );

        // SP form (exercises is_sp_reg)
        let sp = Register {
            name: module.intern("sp").unwrap(),
            class: None,
            index: Some(14),
        };
        let mut addi_sp = Instruction::new(0, module.intern("addi16").unwrap());
        addi_sp.operands = vec![Operand::Register(sp), Operand::Immediate(Expr::Integer(8))];
        assert_eq!(be.encode_instruction(&module, &addi_sp).unwrap().len(), 2);

        // FPR and CR decode (exercises fpr_canonical_name and cr_canonical_name)
        let vr0 = Register {
            name: module.intern("vr0").unwrap(),
            class: None,
            index: Some(0),
        };
        let mut fadds = Instruction::new(0, module.intern("fadds").unwrap());
        fadds.operands = vec![
            Operand::Register(vr0),
            Operand::Register(vr0),
            Operand::Register(vr0),
        ];
        let fadds_bytes = be.encode_instruction(&module, &fadds).unwrap();
        let (fadds_dec, _) = be
            .decode_instruction(&mut module, &fadds_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(module.resolve(fadds_dec.mnemonic).unwrap(), "fadds");

        let r0 = Register {
            name: module.intern("r0").unwrap(),
            class: None,
            index: Some(0),
        };
        let cr0 = Register {
            name: module.intern("cr0").unwrap(),
            class: None,
            index: Some(0),
        };
        let mut mfcr = Instruction::new(0, module.intern("mfcr32").unwrap());
        mfcr.operands = vec![Operand::Register(r0), Operand::Register(cr0)];
        let mfcr_bytes = be.encode_instruction(&module, &mfcr).unwrap();
        let (mfcr_dec, _) = be
            .decode_instruction(&mut module, &mfcr_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(module.resolve(mfcr_dec.mnemonic).unwrap(), "mfcr32");

        // Register index overflow (exercises u8::try_from closure in register_number)
        let bad_reg = Register {
            name: module.intern("").unwrap(),
            class: None,
            index: Some(300),
        };
        let mut jmp = Instruction::new(0, module.intern("jmp16").unwrap());
        jmp.operands = vec![Operand::Register(bad_reg)];
        assert!(be.encode_instruction(&module, &jmp).is_err());

        // Raw out-of-range values (exercises all 5 try_from closures in encode_raw)
        for (mn, val) in [
            ("insn8", 256_i128),
            ("insn16", 65_536),
            ("insn32", 1_i128 << 32),
            (".word", 1_i128 << 32),
            ("insn", -1),
        ] {
            let mut raw = Instruction::new(0, module.intern(mn).unwrap());
            raw.operands = vec![Operand::Immediate(Expr::Integer(val))];
            assert!(be.encode_instruction(&module, &raw).is_err());
        }
    }
}

//! Byte-identity tests: the writer must reproduce GNU `as` 2.47 exactly for each fixture.
//!
//! The reference `.o` files were produced offline with `x86_64-linux-gnu-as` and checked in.
//! No assembler runs here. These live in-crate (rather than under `tests/`) so the whole crate
//! is instrumented in a single test binary, which keeps coverage data consistent
//! under the LTO-enabled `release-tests` profile.

#![cfg(test)]

use crate::alloc_prelude::*;
use crate::write_elf;
use stratum_asm::AsmTarget;
use stratum_gas_directives::{
    EncodedInstruction, InstructionEncoder, InstructionFixup, assemble, assemble_with,
};
use stratum_gas_layout::{DefaultSizer, lay_out};
use stratum_oir::RelocKind;
use stratum_oir::TargetSpec;

struct X86Encoder;

impl InstructionEncoder for X86Encoder {
    fn encode(&self, mnemonic: &str, operands: &str) -> Option<Vec<u8>> {
        stratum_gas_x86::encode(mnemonic, operands).ok()
    }

    fn encode_with_fixups(&self, mnemonic: &str, operands: &str) -> Option<EncodedInstruction> {
        let encoded = stratum_gas_x86::encode_with_relocs(mnemonic, operands).ok()?;
        let fixups = encoded
            .relocations
            .into_iter()
            .map(|reloc| InstructionFixup {
                offset: u64::try_from(reloc.offset).unwrap_or(u64::MAX),
                width: 4,
                symbol: reloc.symbol,
                kind: match reloc.kind {
                    stratum_gas_x86::RelocKind::Pc32 => RelocKind::Relative32,
                    stratum_gas_x86::RelocKind::Plt32 => RelocKind::PltRelative,
                    target_kind => RelocKind::Other(target_kind.elf_type()),
                },
                addend: reloc.addend,
                explicit_addend: Some(true),
            })
            .collect();
        Some(EncodedInstruction {
            bytes: encoded.bytes,
            fixups,
        })
    }
}

macro_rules! fixture {
    ($test:ident, $stem:literal) => {
        #[test]
        fn $test() {
            let source = include_str!(concat!(
                "../../../../fixtures/gas/x86_64-linux-gnu/emit/",
                $stem,
                ".s"
            ));
            let reference: &[u8] = include_bytes!(concat!(
                "../../../../fixtures/gas/x86_64-linux-gnu/emit/",
                $stem,
                ".o"
            ));
            let result = assemble(source, AsmTarget::from_spec(TargetSpec::x86_64()));
            assert!(!result.has_errors(), "assembly produced errors");
            let layout = lay_out(&result.module, &DefaultSizer).unwrap();
            let produced = write_elf(&result.module, &layout).unwrap();
            assert_eq!(
                produced.as_slice(),
                reference,
                concat!($stem, ": byte mismatch vs GNU as reference")
            );
        }
    };
}

fixture!(data_basic, "data_basic");
fixture!(empty, "empty");
fixture!(symbols, "symbols");
fixture!(attributes, "attributes");
fixture!(align, "align");
fixture!(multi_section, "multi_section");

macro_rules! encoded_fixture {
    ($test:ident, $stem:literal) => {
        #[test]
        fn $test() {
            let source = include_str!(concat!(
                "../../../../fixtures/gas/x86_64-linux-gnu/emit/",
                $stem,
                ".s"
            ));
            let reference: &[u8] = include_bytes!(concat!(
                "../../../../fixtures/gas/x86_64-linux-gnu/emit/",
                $stem,
                ".o"
            ));
            let result = assemble_with(
                source,
                AsmTarget::from_spec(TargetSpec::x86_64()),
                &X86Encoder,
            );
            assert!(!result.has_errors(), "assembly produced errors");
            let layout = lay_out(&result.module, &DefaultSizer).unwrap();
            let produced = write_elf(&result.module, &layout).unwrap();
            assert_eq!(
                produced.as_slice(),
                reference,
                concat!($stem, ": byte mismatch vs GNU as reference")
            );
        }
    };
}

encoded_fixture!(text_program, "text_program");
encoded_fixture!(call_program, "call_program");
encoded_fixture!(symbol_suffixes, "symbol_suffixes");

#[test]
fn x86_encoder_adapter_maps_pc32_and_plain_bytes() {
    let adapter = X86Encoder;
    assert_eq!(adapter.encode("nop", ""), Some(vec![0x90]));
    let encoded = adapter.encode_with_fixups("mov", "sym(%rip),%rax").unwrap();
    assert_eq!(encoded.bytes, vec![0x48, 0x8b, 0x05, 0, 0, 0, 0]);
    assert_eq!(encoded.fixups.first().unwrap().kind, RelocKind::Relative32);

    let absolute = adapter
        .encode_with_fixups("movq", "sym(%rbx),%rax")
        .unwrap();
    assert_eq!(absolute.fixups.first().unwrap().kind, RelocKind::Other(11));
    assert!(adapter.encode_with_fixups("not_a_real_insn", "").is_none());
}

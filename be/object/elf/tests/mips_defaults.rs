//! Direct-OIR MIPS ABI-default regression tests.

use stratum_elf::{ElfFile, read, write};
use stratum_oir::{BinaryFormat, ObjectModule, TargetSpec};

#[test]
fn concrete_mips32_defaults_to_the_o32_elf_abi() {
    let object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::mips());

    let bytes = write(&object).unwrap();
    assert_eq!(ElfFile::parse(&bytes).unwrap().header.flags, 0x1000);

    let reparsed = read(&bytes).unwrap();
    assert_eq!(reparsed.elf().unwrap().header_flags, 0x1000);
    assert_eq!(write(&reparsed).unwrap(), bytes);
}

//! Check symbolic operands all the way through layout and native ELF emission.

use stratum_asm::AsmTarget;
use stratum_elf::ElfFile;
use stratum_gas::{Options, assemble};
use stratum_oir::TargetSpec;

// Expected tuples: section offset, ELF relocation number, field width, explicit addend.
fn check(target: TargetSpec, source: &str, expected: &[(u64, u32, u8, i64)]) -> Result<(), String> {
    let result = assemble(source, AsmTarget::from_spec(target), &Options::new());
    if result.has_errors() {
        return Err(format!("{target:?}: {:?}", result.diagnostics));
    }
    let bytes = stratum_gas_emit::write_elf(&result.module, &result.layout)
        .map_err(|error| format!("{error:?}"))?;
    let elf = ElfFile::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    let ext = elf
        .symbols
        .iter()
        .find(|s| s.name.as_deref() == Some(b"ext"))
        .ok_or("missing external symbol")?;
    if ext.index == 0
        || elf.relocations.len() != expected.len()
        || result.module.fixup_count() != expected.len()
    {
        return Err(format!(
            "{target:?}: unexpected relocation table: {:?}",
            elf.relocations
        ));
    }
    for ((reloc, (id, fixup)), &record) in elf
        .relocations
        .iter()
        .zip(result.module.fixups())
        .zip(expected)
    {
        if result.module.fixup_explicit_addend(id) != Some(true)
            || reloc.symbol != u64::from(ext.index)
            || (
                reloc.offset,
                reloc.relocation_type.raw(),
                fixup.width,
                reloc.addend,
            ) != (record.0, record.1, record.2, Some(record.3))
        {
            return Err(format!(
                "{target:?}: expected {record:?} against ext, got {reloc:?}, {fixup:?}"
            ));
        }
    }
    Ok(())
}

#[test]
fn avr_external_relocations() -> Result<(), String> {
    check(
        TargetSpec::avr(),
        ".arch avr5
.text
    rjmp ext+2
    breq ext
    call ext
    lds r16,ext
    sts ext,r17
    ldi r16,lo8(ext)
    ldi r17,hi8(ext)
    ldi r18,pm_lo8(ext)
",
        &[
            (0, 3, 2, 2),
            (2, 2, 2, 0),
            (4, 18, 4, 0),
            (10, 4, 2, 0),
            (14, 4, 2, 0),
            (16, 6, 2, 0),
            (18, 7, 2, 0),
            (20, 12, 2, 0),
        ],
    )
}

#[test]
fn powerpc_external_relocations() -> Result<(), String> {
    check(
        TargetSpec::powerpc(),
        ".text
    lis 3,ext@ha
    addi 3,3,ext@l
    bl ext+4
    beq ext
    b ext
    bl ext@plt
",
        &[
            (2, 6, 2, 0),
            (6, 4, 2, 0),
            (8, 10, 4, 4),
            (12, 11, 4, 0),
            (16, 10, 4, 0),
            (20, 18, 4, 0),
        ],
    )
}

#[test]
fn powerpc64le_external_relocations() -> Result<(), String> {
    check(
        TargetSpec::powerpc64le(),
        ".text
    lis 3,ext@highest
    ori 3,3,ext@higher
    addis 3,2,ext@toc@ha
    ld 3,ext@toc@l(3)
    bl ext
",
        &[
            (0, 41, 2, 0),
            (4, 39, 2, 0),
            (8, 50, 2, 0),
            (12, 64, 2, 0),
            (16, 10, 4, 0),
        ],
    )
}

#[test]
fn sparc64_external_relocations() -> Result<(), String> {
    check(
        TargetSpec::sparc64(),
        ".text
    sethi %hi(ext+4),%g1
    or %g1,%lo(ext+4),%g1
    set ext,%o0
    call ext
    call ext@plt
    bne ext
    be,pt %xcc,ext
    brz %g1,ext
    bne,a,pn %icc,ext
",
        &[
            (0, 9, 4, 4),
            (4, 12, 4, 4),
            (8, 9, 4, 0),
            (12, 12, 4, 0),
            (16, 7, 4, 0),
            (20, 18, 4, 0),
            (24, 8, 4, 0),
            (28, 41, 4, 0),
            (32, 40, 4, 0),
            (36, 41, 4, 0),
        ],
    )
}

#[test]
fn s390x_external_relocations() -> Result<(), String> {
    check(
        TargetSpec::s390x(),
        ".text
    j ext
    bras %r14,ext@PLT
    jg ext
    brasl %r14,ext@PLT
    larl %r1,ext@GOTENT
    l %r1,ext(%r12)
    lg %r1,ext@GOT(%r12)
    lg %r1,ext(%r12)
    cgrje %r1,%r2,ext
",
        &[
            (2, 17, 2, 2),
            (6, 18, 2, 2),
            (10, 19, 4, 2),
            (16, 20, 4, 2),
            (22, 26, 4, 2),
            (28, 2, 2, 0),
            (32, 58, 4, 0),
            (38, 57, 4, 0),
            (44, 17, 2, 2),
        ],
    )
}

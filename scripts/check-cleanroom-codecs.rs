// Included by check-cleanroom-codecs.py in a temporary rustc --test crate.
use stratum_asm::{AsmModule, Operand, TargetBackend};
use stratum_oir::{Endianness, TargetSpec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Fixed,
    Register,
    Branch,
    Immediate,
}

fn check(
    backend: &dyn TargetBackend,
    mut spec: TargetSpec,
    endian: Endianness,
    mode: &str,
    feature: &str,
    address: u64,
    bytes: &[u8],
    expected: &[&str],
    field: Field,
    shift: u32,
    samples: u32,
) {
    eprintln!(
        "{expected:?}: {bytes:02x?} ({} bytes, {endian:?}, mode={mode:?}, feature={feature:?}, address={address})",
        bytes.len()
    );
    spec.endian = endian;
    let mut module = AsmModule::from_target_spec(spec);
    if !mode.is_empty() {
        let symbol = module.intern(mode).unwrap();
        module.target_mut().mode = Some(symbol);
    }
    if !feature.is_empty() {
        let symbol = module.intern(feature).unwrap();
        module.target_mut().add_feature(symbol);
    }
    let mut input = bytes.to_vec();
    let mut failures = std::collections::BTreeMap::new();
    for value in 0..samples {
        if field != Field::Fixed {
            let bits = value << shift;
            for (i, byte) in input.iter_mut().enumerate() {
                let offset = if endian == Endianness::Little {
                    i
                } else {
                    bytes.len() - 1 - i
                };
                *byte = bytes[i] | (bits >> (8 * offset)) as u8;
            }
        }
        if let Err((kind, detail)) =
            check_input(backend, &mut module, address, &input, expected, field)
        {
            let count = failures.entry(kind).or_insert(0);
            if *count == 0 {
                eprintln!("{kind}: {input:02x?}: {detail}");
            }
            *count += 1;
        }
    }
    assert!(
        samples > 0 && failures.is_empty(),
        "{failures:?} in {samples} inputs"
    );
}

fn check_input(
    backend: &dyn TargetBackend,
    module: &mut AsmModule,
    address: u64,
    bytes: &[u8],
    expected: &[&str],
    field: Field,
) -> Result<(), (&'static str, String)> {
    let (mut instruction, consumed) = backend
        .decode_instruction_at(module, bytes, address)
        .map_err(|err| ("decode", format!("{err:?}")))?
        .ok_or_else(|| ("decode", format!("no decode for {expected:?}")))?;
    let name = module.resolve(instruction.mnemonic).unwrap();
    if consumed != bytes.len() {
        return Err(("length", format!("{name}: consumed {consumed} bytes")));
    }
    // Report byte loss before spelling differences, including for possible aliases.
    if field != Field::Fixed
        && !instruction
            .encoding
            .as_ref()
            .is_some_and(|e| e.canonical && e.bytes == bytes)
    {
        return Err((
            "noncanonical",
            format!("{name}: {:?}", instruction.encoding),
        ));
    }
    instruction.encoding = None;
    let encoded = backend
        .encode_instruction_at(module, &instruction, address)
        .map_err(|err| ("encode", format!("{name}: {err:?}")))?;
    if encoded != bytes {
        return Err(("bytes", format!("{name}: re-encoded as {encoded:02x?}")));
    }
    if !expected.iter().any(|s| name.eq_ignore_ascii_case(s)) {
        return Err(("mnemonic", format!("expected {expected:?}, got {name}")));
    }
    // The field labels establish operand kinds, not register numbering,
    // displacement signedness, scale, or the origin of a branch target.
    match (field, instruction.operands.as_slice()) {
        (Field::Fixed, [])
        | (Field::Register, [Operand::Register(_)])
        | (Field::Immediate, [Operand::Immediate(_)])
        | (Field::Branch, [Operand::Expression(_) | Operand::Immediate(_)]) => Ok(()),
        (_, operands) => Err((
            "operands",
            format!("{name}: expected {field:?}, got {operands:?}"),
        )),
    }
}

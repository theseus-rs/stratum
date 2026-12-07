//! Integration tests (`macro_character_constants`) for `stratum_gas`.

use stratum_asm::{AsmBridge, AsmTarget, ObjectLowering};
use stratum_asm_targets::backend_for_family;
use stratum_gas::{Options, assemble};
use stratum_oir::{BinaryFormat, TargetSpec};

fn must<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| std::process::abort())
}

fn some<T>(value: Option<T>) -> T {
    value.unwrap_or_else(|| std::process::abort())
}

fn text_bytes(source: &str) -> Vec<u8> {
    let target = AsmTarget::from_spec(TargetSpec::x86_64());
    let result = assemble(source, target, &Options::new());
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let object = must(
        ObjectLowering::new(backend_for_family(result.module.target().family))
            .lower_to_oir(&result.module, BinaryFormat::Elf),
    );
    let (_, text) = some(
        object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".text")),
    );
    text.data.clone()
}

#[test]
fn macro_parameters_do_not_expand_inside_apostrophe_constants() {
    assert_eq!(
        text_bytes(".macro m c\n.byte '\\c\n.endm\n.text\nm x\n"),
        [b'c']
    );
    assert_eq!(
        text_bytes(".text\n.irpc c,xy\n.byte '\\c\n.endr\n"),
        [b'c', b'c']
    );
}

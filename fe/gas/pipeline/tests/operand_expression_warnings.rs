//! Integration tests (`operand_expression_warnings`) for `stratum_gas`.

use stratum_asm::{AsmItem, AsmTarget, DataValue, Expr};
use stratum_diagnostics::Severity;
use stratum_gas::{Options, PipelineResult, assemble};
use stratum_oir::TargetSpec;

fn instruction_bytes(result: &PipelineResult) -> Vec<u8> {
    result
        .module
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Instruction(instruction) => instruction.encoding.as_ref(),
            _ => None,
        })
        .flat_map(|encoding| encoding.bytes.iter().copied())
        .collect()
}

fn warning_messages(result: &PipelineResult) -> Vec<&str> {
    result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity() == Severity::Warning)
        .map(stratum_diagnostics::Diagnostic::message)
        .collect()
}

fn integer_data(result: &PipelineResult) -> Vec<i128> {
    result
        .module
        .items()
        .filter_map(|(_, item)| match item {
            AsmItem::Data(data) => Some(data),
            _ => None,
        })
        .flat_map(|data| &data.values)
        .filter_map(|value| match value {
            DataValue::Integer {
                value: Expr::Integer(value),
                ..
            } => Some(*value),
            _ => None,
        })
        .collect()
}

#[test]
fn x86_instruction_expression_matches_gnu_bytes_and_warning() {
    let result = assemble(
        ".text\nmovl $(7/0), %eax\n",
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(instruction_bytes(&result), [0xb8, 7, 0, 0, 0]);
    assert_eq!(warning_messages(&result), ["division by zero"]);
}

#[test]
fn aarch64_hash_immediate_matches_gnu_bytes_and_warning() {
    let result = assemble(
        ".text\nmov x0, #(7/0)\n",
        AsmTarget::from_spec(TargetSpec::aarch64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(instruction_bytes(&result), [0xe0, 0x00, 0x80, 0xd2]);
    assert_eq!(warning_messages(&result), ["division by zero"]);
}

#[test]
fn conditional_directive_and_instruction_warnings_are_not_duplicated() {
    let source = concat!(
        ".if 7/0\n",
        ".endif\n",
        ".data\n.long 7/0\n",
        ".text\nmovl $(7/0), %eax\n",
    );
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(warning_messages(&result), ["division by zero"; 3]);
}

#[test]
fn rept_warning_preserves_gnu_count_and_original_expression_span() {
    let source = ".data\n.rept 1/0\n.byte 7\n.endr\n";
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(integer_data(&result), [7]);
    assert_eq!(warning_messages(&result), ["division by zero"]);
    let warning = result
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.severity() == Severity::Warning)
        .unwrap();
    let label = warning.labels().first().unwrap();
    assert_eq!(
        label.span.start(),
        u32::try_from(source.find("1/0").unwrap()).unwrap()
    );
    assert_eq!(label.span.end(), label.span.start() + 3);
}

#[test]
fn altmacro_percent_warning_is_reported_once_with_recovered_value() {
    let source = concat!(
        ".data\n",
        ".altmacro\n",
        ".macro emit value\n.byte \\value\n.endm\n",
        "emit %9%0\n",
    );
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(integer_data(&result), [0]);
    assert_eq!(warning_messages(&result), ["remainder by zero"]);
}

#[test]
fn rept_rejects_unconsumed_expression_tokens() {
    let result = assemble(
        ".rept 1 junk\nnop\n.endr\n",
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(result.has_errors());
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic
            .message()
            .contains("could not evaluate expression")
    }));
}

#[test]
fn recognized_invalid_x86_forms_warn_but_unknown_mnemonics_do_not() {
    let source = concat!(
        ".text\n",
        "movl $(7/0), %rax\n",
        "addl $(7/0)\n",
        "pushb $(7/0)\n",
        "not_real $(7/0)\n",
    );
    let result = assemble(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(result.has_errors());
    assert_eq!(warning_messages(&result), ["division by zero"; 3]);
    assert_eq!(
        result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity() == Severity::Warning)
            .filter_map(|diagnostic| diagnostic.labels().first())
            .map(|label| label.span.start())
            .collect::<Vec<_>>(),
        [
            u32::try_from(source.find("movl").unwrap_or_default()).unwrap_or(u32::MAX),
            u32::try_from(source.find("addl").unwrap_or_default()).unwrap_or(u32::MAX),
            u32::try_from(source.find("pushb").unwrap_or_default()).unwrap_or(u32::MAX),
        ]
    );
}

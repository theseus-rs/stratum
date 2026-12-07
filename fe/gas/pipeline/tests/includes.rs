//! Integration tests (`includes`) for `stratum_gas`.

extern crate alloc;

use alloc::collections::BTreeMap;
use stratum_asm::{AsmBridge, AsmTarget, ObjectLowering};
use stratum_asm_targets::backend_for_family;
use stratum_gas::{IncludeFile, Options, PipelineResult, assemble_with_includes};
use stratum_oir::{BinaryFormat, TargetSpec};

#[expect(
    clippy::print_stderr,
    reason = "integration test failure diagnostic before abort"
)]
fn missing(message: &str) -> ! {
    eprintln!("{message}");
    std::process::abort()
}

fn assemble_with_files(source: &str, files: &[(&str, &str)], calls: &mut usize) -> PipelineResult {
    let files = files
        .iter()
        .map(|(name, source)| (String::from(*name), String::from(*source)))
        .collect::<BTreeMap<_, _>>();
    let mut loader = |name: &str, max_bytes: usize| {
        *calls += 1;
        let source = files
            .get(name)
            .cloned()
            .ok_or_else(|| format!("cannot open included file {name}"))?;
        if source.len() > max_bytes {
            return Err(String::from("included source exceeds resource limit"));
        }
        Ok(IncludeFile::new(name, name, source))
    };
    assemble_with_includes(
        source,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
        &mut loader,
    )
}

fn data_bytes(result: &PipelineResult) -> Vec<u8> {
    let Ok(object) = ObjectLowering::new(backend_for_family(result.module.target().family))
        .lower_to_oir(&result.module, BinaryFormat::Elf)
    else {
        return Vec::new();
    };
    object
        .sections()
        .find(|(_, section)| object.resolve(section.name).ok() == Some(".data"))
        .map_or_else(Vec::new, |(_, section)| section.data.clone())
}

#[test]
fn macro_generated_include_is_a_source_order_macro_state_barrier() {
    let source = concat!(
        ".data\n",
        ".macro after\n.byte 1\n.endm\n",
        ".macro outer\n",
        ".incl\\()ude \"body.s\"\n",
        "after\n",
        ".endm\n",
        "outer\n",
    );
    let child = concat!(".purgem after\n", ".macro after\n.byte 7\n.endm\n",);
    let mut calls = 0;
    let result = assemble_with_files(source, &[("body.s", child)], &mut calls);
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(calls, 1);
    assert_eq!(data_bytes(&result), [7]);
}

#[test]
fn included_source_shares_macros_in_both_directions_and_nests() {
    let source = concat!(
        ".data\n",
        ".macro root value\n.byte \\value\n.endm\n",
        ".include \"child.s\"\n",
        "child_macro\n",
        ".byte 1\n",
    );
    let child = concat!(
        "root 3\n",
        ".include \"nested.s\"\n",
        ".macro child_macro\n.byte 4\n.endm\n",
    );
    let mut calls = 0;
    let result = assemble_with_files(
        source,
        &[("child.s", child), ("nested.s", ".byte 2\n")],
        &mut calls,
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    assert_eq!(calls, 2);
    assert_eq!(data_bytes(&result), [3, 2, 4, 1]);
    assert_eq!(result.included_sources.len(), 2);
}

#[test]
fn inactive_include_performs_no_load_and_cycles_are_bounded() {
    let mut calls = 0;
    let inactive = assemble_with_files(
        ".data\n.if 0\n.include \"missing.s\"\n.endif\n.byte 1\n",
        &[],
        &mut calls,
    );
    assert!(!inactive.has_errors(), "{:?}", inactive.diagnostics);
    assert_eq!(calls, 0);
    assert_eq!(data_bytes(&inactive), [1]);

    let mut cycle_calls = 0;
    let cycle = assemble_with_files(
        ".include \"a.s\"\n",
        &[("a.s", ".include \"b.s\"\n"), ("b.s", ".include \"a.s\"\n")],
        &mut cycle_calls,
    );
    assert!(cycle.has_errors());
    assert_eq!(cycle_calls, 3);
    assert!(
        cycle
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message().contains("cyclic .include"))
    );
}

#[test]
fn diagnostics_from_included_source_keep_the_child_file_id() {
    let mut calls = 0;
    let result = assemble_with_files(
        ".data\n.include \"child.s\"\n",
        &[("child.s", ".byte 1\n.bogus_from_child\n")],
        &mut calls,
    );
    assert!(result.has_errors());
    assert_eq!(calls, 1);
    let Some(child) = result.included_sources.first() else {
        missing("expected one included source");
    };
    assert_eq!(child.name, "child.s");
    let label = result
        .diagnostics
        .iter()
        .flat_map(stratum_gas::Diagnostic::labels)
        .find(|label| label.span.file() == child.file);
    let Some(label) = label else {
        missing("expected a child-file diagnostic label");
    };
    assert_eq!(label.span.file(), child.file);
    assert!(label.span.start() >= 8);
}

#[test]
fn failed_macro_generated_include_points_at_the_invocation() {
    let source = concat!(
        ".macro load\n",
        ".incl\\()ude \"missing.s\"\n",
        ".endm\n",
        ".data\n",
        "load\n",
    );
    let mut calls = 0;
    let result = assemble_with_files(source, &[], &mut calls);
    assert!(result.has_errors());
    assert_eq!(calls, 1);
    let diagnostic = result
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.message().contains("cannot open included file"));
    let Some(diagnostic) = diagnostic else {
        missing("expected a failed-include diagnostic");
    };
    let Some(label) = diagnostic.labels().first() else {
        missing("expected a failed-include diagnostic label");
    };
    let invocation = source
        .rfind("load\n")
        .and_then(|offset| u32::try_from(offset).ok())
        .unwrap_or(u32::MAX);
    assert_eq!(label.span.file().raw(), 0);
    assert!(
        (invocation..=invocation + 4).contains(&label.span.start()),
        "expected invocation at {invocation}, got {:?}",
        label.span
    );
}

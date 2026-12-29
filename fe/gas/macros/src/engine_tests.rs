use super::*;
use crate::alloc_prelude::*;

fn run(src: &str) -> String {
    expand(src).unwrap()
}

fn err(src: &str) -> ErrorKind {
    expand(src).unwrap_err().kind()
}

#[test]
fn passthrough_is_verbatim() {
    assert_eq!(run("mov r0, r1\n.byte 1"), "mov r0, r1\n.byte 1\n");
    assert_eq!(run("# a comment\n1234"), "# a comment\n1234\n");
    assert_eq!(run(""), "");
}

#[test]
fn simple_macro_expands() {
    let src = ".macro inc reg\nadd \\reg, 1\n.endm\ninc r0";
    assert_eq!(run(src), "add r0, 1\n");
}

#[test]
fn recovering_expansion_returns_successful_prefix_with_matching_state() {
    let mut engine = Macros::new();
    engine.expand(".macro tick\n.byte \\@\n.endm").unwrap();
    let (output, error) =
        engine.expand_with_syntax_recovering("tick; tick unexpected\n", default_macro_syntax());
    assert_eq!(output, ".byte 0\n");
    assert_eq!(error.unwrap().kind(), ErrorKind::TooManyArguments);
    assert_eq!(engine.expand("tick").unwrap(), ".byte 1\n");
}

#[test]
fn observed_recursive_expansion_blocks_inactive_macro_side_effects() {
    let mut engine = Macros::new();
    engine
        .expand(concat!(
            ".macro tick\n",
            ".byte \\@\n",
            ".endm\n",
            ".macro outer\n",
            ".if 0\n",
            ".macro hidden\n",
            ".byte 9\n",
            ".endm\n",
            "tick\n",
            ".endif\n",
            ".endm\n",
        ))
        .unwrap();

    let mut active = true;
    let mut observe = |statement: &str| {
        match statement.trim() {
            ".if 0" => active = false,
            ".endif" => active = true,
            _ => {}
        }
        active
    };
    let (output, error) = engine.expand_with_syntax_recovering_observed(
        "outer",
        default_macro_syntax(),
        &mut observe,
    );
    assert!(error.is_none());
    assert!(output.contains(".macro hidden\n"));
    assert!(output.contains("tick\n"));

    // The inactive definition did not leak, and the inactive invocation did not consume `\@`.
    assert!(engine.expand(".macro hidden\n.byte 2\n.endm").is_ok());
    assert_eq!(engine.expand("tick").unwrap(), ".byte 1\n");
}

#[test]
fn observed_active_macro_actions_still_execute() {
    let mut engine = Macros::new();
    engine
        .expand(".macro outer\n.macro generated\n.byte 4\n.endm\n.endm")
        .unwrap();
    let mut calls = 0_usize;
    let mut active = |_: &str| {
        calls = calls.saturating_add(1);
        true
    };
    let (output, error) =
        engine.expand_with_syntax_recovering_observed("outer", default_macro_syntax(), &mut active);
    assert_eq!(output, "");
    assert!(error.is_none());
    assert!(calls >= 1);
    assert_eq!(engine.expand("generated").unwrap(), ".byte 4\n");
}

#[test]
fn injected_source_preserves_a_top_level_label_prefix() {
    let mut engine = Macros::new();
    let mut active = |_: &str| true;
    let mut inject = |statement: &str, _parent_origin: u32| {
        statement.contains("include").then(|| InjectedSource {
            source: String::from(".byte 7\n"),
            origin: 41,
        })
    };
    let (expanded, error) = engine.expand_with_syntax_recovering_injected(
        "label: include\n",
        default_macro_syntax(),
        3,
        &mut active,
        &mut inject,
    );
    assert!(error.is_none());
    assert_eq!(expanded.text, "label:\n.byte 7\n");
    assert_eq!(expanded.warnings, []);
    assert_eq!(
        expanded.origins,
        [
            ExpansionOriginRun {
                output_end: "label:\n".len(),
                origin: 3,
            },
            ExpansionOriginRun {
                output_end: "label:\n.byte 7\n".len(),
                origin: 41,
            },
        ]
    );
}

#[test]
fn injected_exitm_stops_the_owning_macro() {
    let mut engine = Macros::new();
    engine
        .expand(".macro outer\ninclude\n.byte 9\n.endm")
        .unwrap();
    let mut active = |_: &str| true;
    let mut inject = |statement: &str, _parent_origin: u32| {
        statement.trim().eq("include").then(|| InjectedSource {
            source: String::from(".exitm\n"),
            origin: 7,
        })
    };
    let (expanded, error) = engine.expand_with_syntax_recovering_injected(
        "outer\n",
        default_macro_syntax(),
        0,
        &mut active,
        &mut inject,
    );
    assert!(error.is_none());
    assert_eq!(expanded.text, "");
    assert_eq!(expanded.origins, []);
}

#[test]
fn injected_source_errors_propagate_to_the_recovering_boundary() {
    let mut engine = Macros::new();
    let mut active = |_: &str| true;
    let mut inject = |_: &str, _parent_origin: u32| {
        Some(InjectedSource {
            source: String::from(".endm\n"),
            origin: 9,
        })
    };
    let (expanded, error) = engine.expand_with_syntax_recovering_injected(
        "include\n",
        default_macro_syntax(),
        0,
        &mut active,
        &mut inject,
    );
    assert_eq!(expanded.text, "");
    assert_eq!(error.unwrap().kind(), ErrorKind::EndmWithoutMacro);
}

#[test]
fn observed_inactive_output_remains_resource_bounded() {
    let mut engine = Macros::new();
    engine
        .expand(concat!(
            ".macro tick\n",
            ".byte \\@\n",
            ".endm\n",
            ".macro outer\n",
            ".if 0\n",
            "tick\n",
            ".endif\n",
            ".endm\n",
        ))
        .unwrap();
    engine.remaining = ExpansionLimits {
        iterations: 1,
        output_bytes: 6,
    };
    let mut active = true;
    let mut inactive = |statement: &str| {
        match statement.trim() {
            ".if 0" => active = false,
            ".endif" => active = true,
            _ => {}
        }
        active
    };
    assert!(!inactive(".if 0"));
    assert!(inactive(".endif"));
    let (_, error) = engine.expand_with_syntax_recovering_observed(
        "outer",
        default_macro_syntax(),
        &mut inactive,
    );
    assert_eq!(
        error.map(|error| error.kind()),
        Some(ErrorKind::ExpansionLimit)
    );
    assert_eq!(engine.counter, 1);
}

#[test]
fn block_comments_are_whitespace_in_macro_headers_and_invocations() {
    let source = concat!(
        ".macro /* before name */ emit /* before first\n",
        "continued */ first, /* before second */ second=9\n",
        ".byte \\first, \\second\n",
        ".endm\n",
        "emit /* before value */ 7, /* before default override\n",
        "continued */ 8\n",
    );
    assert_eq!(run(source), ".byte 7, 8\n");

    let quoted = concat!(
        ".macro quote value\n",
        ".ascii \"\\value\"\n",
        ".endm\n",
        "quote \"/* string text */\"\n",
    );
    assert_eq!(run(quoted), ".ascii \"/* string text */\"\n");
}

#[test]
fn block_comments_are_whitespace_in_varargs_and_purgem_operands() {
    let source = concat!(
        ".macro show values:vararg\n",
        "[\\values]\n",
        ".endm\n",
        "show one,/* between values */two\n",
        ".purgem /* before name\n",
        "continued */ show\n",
        "show three\n",
    );
    let expanded = run(source);
    assert!(expanded.starts_with("[one,"));
    assert!(expanded.contains("two]\n"));
    assert!(!expanded.contains("between values"));
    assert!(expanded.ends_with("show three\n"));
}

#[test]
fn leading_block_comments_preserve_text_and_expose_macro_directives() {
    let source = concat!(
        "/* same-line opener */ .macro emit value\n",
        ".byte \\value\n",
        "/* multi-line closer\n",
        "still closer */ .endm\n",
        "/* invocation */ emit 7\n",
        "/* ordinary */ nop\n",
    );
    assert_eq!(
        run(source),
        concat!(
            "/* same-line opener */ \n",
            "/* invocation */ \n",
            ".byte 7\n",
            "/* ordinary */ nop\n",
        )
    );

    let labelled = concat!(
        "/* before label */ definition: .macro labelled\n",
        ".byte 9\n",
        ".endm\n",
        "/* invocation */ callsite: labelled\n",
    );
    assert_eq!(
        run(labelled),
        concat!(
            "/* before label */ definition:\n",
            "/* invocation */ callsite:\n",
            ".byte 9\n",
        )
    );
}

#[test]
fn leading_same_line_and_multiline_comments_expose_every_repeat_directive() {
    let source = concat!(
        "/* rept opener */ .rept 1\n",
        ".byte 1\n",
        "/* rept closer */ .endr\n",
        "/* irp opener\ncontinued */ .irp value,2\n",
        ".byte \\value\n",
        "/* irp closer\ncontinued */ .endr\n",
        "/* irpc opener */ .irpc value,3\n",
        ".byte '\\value\n",
        "/* irpc closer */ .endr\n",
    );
    assert_eq!(
        run(source),
        concat!(
            "/* rept opener */ \n",
            ".byte 1\n",
            "/* irp opener\ncontinued */ \n",
            ".byte 2\n",
            "/* irpc opener */ \n",
            ".byte '\\value\n",
        )
    );
}

#[test]
fn target_syntax_controls_macro_comments_and_expressions() {
    let arm = Syntax {
        comment_chars: "@",
        line_comment_chars: "#",
        ..Syntax::gnu_default()
    };
    let arm_source = ".macro emit value @ definition comment\n.long \\value\n.endm\nemit #1 @ invocation comment\n.rept 2 @ repeat comment\n.byte 7\n.endr\n";
    assert_eq!(
        expand_with_syntax(arm_source, arm).unwrap(),
        ".long #1\n.byte 7\n.byte 7\n"
    );

    let aarch64 = Syntax {
        comment_chars: "",
        line_comment_chars: "#",
        slash_slash_comments: true,
        ..Syntax::gnu_default()
    };
    let source = ".macro emit value // definition comment\n.byte \\value\n.endm\nemit 3 // invocation comment\n.rept 2 // repeat comment\n.byte 9\n.endr\n";
    assert_eq!(
        expand_with_syntax(source, aarch64).unwrap(),
        ".byte 3\n.byte 9\n.byte 9\n"
    );
}

#[test]
fn seeded_target_comments_and_separators_drive_macro_expansion() {
    for (syntax, source, expected) in [
        (
            Syntax {
                statement_separators: ";`",
                slash_slash_comments: true,
                ..Syntax::gnu_default()
            },
            ".macro emit\n.byte 1 # body\n.endm\nemit // invoke\n.byte 2`.byte 3;.byte 4\n",
            ".byte 1 # body\n.byte 2\n.byte 3\n.byte 4\n",
        ),
        (
            Syntax {
                comment_chars: "",
                line_comment_chars: "#",
                statement_separators: ";{}",
                slash_slash_comments: true,
                ..Syntax::gnu_default()
            },
            ".macro emit\n.byte 1 // body\n.endm\nemit // invoke\n.byte 2{.byte 3}.byte 4\n",
            ".byte 1 // body\n.byte 2\n.byte 3\n.byte 4\n",
        ),
        (
            Syntax {
                comment_chars: ";",
                line_comment_chars: "#",
                statement_separators: "",
                symbol_start_chars: "$",
                symbol_continue_chars: "$",
                ..Syntax::gnu_default()
            },
            ".macro emit\n.byte 1 ; body\n.endm\nemit ; invoke\n.byte 2 ; not a separator\n",
            ".byte 1 ; body\n.byte 2 ; not a separator\n",
        ),
        (
            Syntax {
                comment_chars: "#/",
                line_comment_chars: "#/",
                ..Syntax::gnu_default()
            },
            ".macro emit\n.byte 1 / body\n.endm\nemit / invoke\n.byte 2;.byte 3 # tail\n",
            ".byte 1 / body\n.byte 2\n.byte 3 # tail\n",
        ),
        (
            Syntax {
                comment_chars: "!/",
                line_comment_chars: "/!#",
                ..Syntax::gnu_default()
            },
            ".macro emit\n.byte 1 ! body\n.endm\nemit / invoke\n.byte 2;.byte 3 ! tail\n",
            ".byte 1 ! body\n.byte 2\n.byte 3 ! tail\n",
        ),
        (
            Syntax {
                comment_chars: "%!",
                line_comment_chars: "*#",
                ..Syntax::gnu_default()
            },
            ".macro emit value\n.byte \\value % body\n.endm\nemit #2a ! invoke\n.byte 2;.byte 3 % tail\n",
            ".byte #2a % body\n.byte 2\n.byte 3 % tail\n",
        ),
    ] {
        assert_eq!(expand_with_syntax(source, syntax).unwrap(), expected);
    }
}

#[test]
fn macro_with_default_required_vararg() {
    let src = ".macro sum from=0, to=0\n.long \\from\n.long \\to\n.endm\nsum to=6";
    assert_eq!(run(src), ".long 0\n.long 6\n");

    let src = ".macro sum a, b\n.long \\a\n.long \\b\n.endm\nsum 9,17";
    assert_eq!(run(src), ".long 9\n.long 17\n");
    let src = ".macro sum a, b\n.long \\a\n.long \\b\n.endm\nsum b=17, a=9";
    assert_eq!(run(src), ".long 9\n.long 17\n");

    let src = ".macro show first, rest:vararg\n.byte \\first\n.byte \\rest\n.endm\nshow 1, 2, 3, 4";
    assert_eq!(run(src), ".byte 1\n.byte 2, 3, 4\n");
}

#[test]
fn macro_header_accepts_grouped_defaults() {
    let src =
        ".macro m a=(1, 2), b=\"x y\", c=<p,q>, d=[r,s]\n[\\a]\n[\\b]\n[\\c]\n[\\d]\n.endm\nm";
    assert_eq!(run(src), "[(1, 2)]\n[\"x y\"]\n[<p,q>]\n[[r,s]]\n");
}

#[test]
fn macro_header_reports_empty_and_malformed_params() {
    assert_eq!(err(".macro m , a\n.endm"), ErrorKind::InvalidMacroHeader);
    assert_eq!(err(".macro m a,,b\n.endm"), ErrorKind::InvalidMacroHeader);
    assert_eq!(err(".macro m a,\n.endm"), ErrorKind::InvalidMacroHeader);
    assert_eq!(err(".macro m 1bad\n.endm"), ErrorKind::InvalidMacroHeader);
    assert_eq!(err(".macro m a?\n.endm"), ErrorKind::InvalidMacroHeader);
    assert_eq!(err(".macro m a:\n.endm"), ErrorKind::InvalidMacroHeader);
    assert_eq!(err(".macro m a=(1,2\n.endm"), ErrorKind::UnterminatedQuote);
}

#[test]
fn at_counter_increments_per_expansion() {
    let src = ".macro lbl\n.long \\@\n.endm\nlbl\nlbl";
    assert_eq!(run(src), ".long 0\n.long 1\n");
}

#[test]
fn empty_separator_abuts_text() {
    let src = ".macro op base length\n\\base\\().\\length\n.endm\nop store l";
    assert_eq!(run(src), "store.l\n");
}

#[test]
fn iteration_counter_literal_in_macro() {
    let src = ".macro keep\nx\\+\n.endm\nkeep";
    assert_eq!(run(src), "x\\+\n");
}

#[test]
fn exitm_stops_macro_body() {
    let src = ".macro m\n.byte 1\n.exitm\n.byte 2\n.endm\nm";
    assert_eq!(run(src), ".byte 1\n");
}

#[test]
fn exitm_propagates_out_of_nested_block() {
    let src = ".macro m\n.rept 3\n.byte \\+\n.exitm\n.endr\n.byte 9\n.endm\nm";
    assert_eq!(run(src), ".byte 0\n");
}

#[test]
fn exitm_propagates_out_of_irp() {
    let src = ".macro m\n.irp v,1,2,3\n.byte \\v\n.exitm\n.endr\n.byte 9\n.endm\nm";
    assert_eq!(run(src), ".byte 1\n");

    let src = ".macro m\n.irpc v,abc\n.byte '\\v\n.exitm\n.endr\n.byte 9\n.endm\nm";
    assert_eq!(run(src), ".byte '\\v\n");
}

#[test]
fn irp_propagates_header_and_iteration_errors() {
    assert_eq!(err(".irp value,[\n.endr"), ErrorKind::UnterminatedQuote);

    for source in [
        concat!(
            ".macro required value:req\n",
            ".byte \\value\n",
            ".endm\n",
            ".irpc char,ab\n",
            "required\n",
            ".endr",
        ),
        concat!(
            ".macro required value:req\n",
            ".byte \\value\n",
            ".endm\n",
            ".irp value,1,2\n",
            "required\n",
            ".endr",
        ),
    ] {
        assert_eq!(err(source), ErrorKind::MissingRequiredArgument);
    }
}

#[test]
fn observed_top_level_label_prefix_is_reported() {
    let mut engine = Macros::new();
    engine.expand(".macro emit\n.byte 1\n.endm").unwrap();
    let mut observed = Vec::new();
    let mut record_activity = |statement: &str| {
        observed.push(statement.to_string());
        true
    };
    let (output, error) = engine.expand_with_syntax_recovering_observed(
        "label: emit",
        default_macro_syntax(),
        &mut record_activity,
    );

    assert!(error.is_none());
    assert_eq!(output, "label:\n.byte 1\n");
    assert_eq!(observed, ["label:".to_string(), ".byte 1".to_string()]);
}

#[test]
fn omitted_optional_parameter_is_empty() {
    let src = ".macro m a\n[\\a]\n.endm\nm";
    assert_eq!(run(src), "[]\n");
}

#[test]
fn required_parameter_rejects_empty_argument() {
    let src = ".macro m a:req\n\\a\n.endm\nm ,";
    assert_eq!(err(src), ErrorKind::MissingRequiredArgument);
}

#[test]
fn purgem_allows_redefinition() {
    let src = ".macro m\nfirst\n.endm\n.purgem m\n.macro m\nsecond\n.endm\nm";
    assert_eq!(run(src), "second\n");
}

#[test]
fn purgem_of_undefined_is_noop() {
    assert_eq!(run(".purgem nope\nx"), "x\n");
}

#[test]
fn generated_macro_definitions_share_a_persistent_storage_budget() {
    let seed = ".rept 2\n.macro generated\\+\nbody\\+\n.endm\n.endr";
    let mut probe = Macros::new();
    probe.expand(seed).unwrap();
    let two_definitions = probe.definition_bytes;
    assert_eq!(probe.defined.len(), 2);

    let mut bounded = Macros::new();
    bounded.definition_limit = two_definitions;
    let attack = ".rept 1000000\n.macro generated\\+\nbody\\+\n.endm\n.endr";
    let error = bounded.expand(attack).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    assert_eq!(bounded.defined.len(), 2);
    assert_eq!(bounded.definition_bytes, two_definitions);
}

#[test]
fn definition_storage_accepts_exact_boundary_and_fails_transactionally_below_it() {
    let source = ".macro exact first=one, second:req, rest:vararg\nfirst\nsecond\n.endm";
    let mut probe = Macros::new();
    probe.expand(source).unwrap();
    let exact = probe.definition_bytes;
    assert!(exact > size_of::<Macro>());

    let mut accepted = Macros::new();
    accepted.definition_limit = exact;
    accepted.expand(source).unwrap();
    assert_eq!(accepted.definition_bytes, exact);
    assert_eq!(accepted.defined.len(), 1);

    let mut rejected = Macros::new();
    rejected.definition_limit = exact - 1;
    let error = rejected.expand(source).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    assert!(rejected.defined.is_empty());
    assert_eq!(rejected.definition_bytes, 0);
}

#[test]
fn formal_budget_rejects_oversized_lists_before_materialization() {
    let one_formal = size_of::<Param>() + size_of::<usize>() + 1;
    let mut budget = DefinitionParseBudget::new(one_formal * 2);
    let error = parse_header_budgeted("m a,a,a,a,a", &mut budget).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    assert_eq!(budget.inspected_formals, 2);
    assert_eq!(budget.materialized_formals, 0);
}

#[test]
fn materialization_failure_is_propagated_after_validation() {
    let mut budget = DefinitionParseBudget::new(usize::MAX);
    budget.materialization_limit = 0;
    let error = parse_header_budgeted("m value", &mut budget).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    assert_eq!(budget.inspected_formals, 1);
    assert_eq!(budget.materialized_formals, 0);
}

#[test]
fn macro_body_reservation_failure_propagates_after_capture() {
    let mut engine = Macros::new();
    engine.body_reserve_override = Some(usize::MAX);
    let error = engine.expand(".macro m\nnop\n.endm").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    assert!(engine.defined.is_empty());
}

#[test]
fn binding_metadata_and_retained_capacity_limits_are_enforced() {
    let definition = ".macro m value\n.byte \\value\n.endm";

    let mut metadata_limited = Macros::new();
    metadata_limited.expand(definition).unwrap();
    metadata_limited.live_temporary_limit = 0;
    assert_eq!(
        metadata_limited.expand("m 1").unwrap_err().kind(),
        ErrorKind::ExpansionLimit
    );

    let mut retained_limited = Macros::new();
    retained_limited.expand(definition).unwrap();
    retained_limited.live_temporary_limit = 100;
    retained_limited.retained_binding_capacity_override = Some(1_000);
    assert_eq!(
        retained_limited.expand("m 1").unwrap_err().kind(),
        ErrorKind::ExpansionLimit
    );

    let mut retained_overflow = Macros::new();
    retained_overflow.expand(definition).unwrap();
    retained_overflow.live_temporary_limit = 100;
    retained_overflow.retained_binding_capacity_override = Some(usize::MAX);
    assert_eq!(
        retained_overflow.expand("m 1").unwrap_err().kind(),
        ErrorKind::ExpansionLimit
    );
}

#[test]
fn public_expansion_rejects_an_oversized_formal_attack_transactionally() {
    const FORMALS: usize = 50_000;
    let one_formal = size_of::<Param>() + size_of::<usize>() + 1;
    let fixed = definition_fixed_storage("crowded".len(), 0, &[]).unwrap();
    let mut engine = Macros::new();
    engine.definition_limit = fixed + one_formal * 2;

    let mut source = String::from(".macro crowded ");
    for index in 0..FORMALS {
        if index != 0 {
            source.push(',');
        }
        source.push('a');
    }
    source.push_str("\n.endm");

    let error = engine.expand(&source).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    assert!(engine.defined.is_empty());
    assert_eq!(engine.definition_bytes, 0);
}

#[test]
fn formal_budget_accepts_the_exact_retained_boundary() {
    let exact = (size_of::<Param>() + size_of::<usize>() + 1)
        + (size_of::<Param>() + size_of::<usize>() + 1 + 7);
    let mut budget = DefinitionParseBudget::new(exact);
    let (_, params) = parse_header_budgeted("m a,b=default", &mut budget).unwrap();
    assert_eq!(params.len(), 2);
    assert_eq!(budget.remaining, 0);
    assert_eq!(budget.inspected_formals, 2);
    assert_eq!(budget.materialized_formals, 2);
}

#[test]
fn purgem_refunds_definition_storage_for_redefinition() {
    let first = ".macro a\nbody\n.endm";
    let mut probe = Macros::new();
    probe.expand(first).unwrap();
    let one_definition = probe.definition_bytes;

    let mut engine = Macros::new();
    engine.definition_limit = one_definition;
    engine.expand(first).unwrap();
    let duplicate = engine.expand(".macro b\nbody\n.endm").unwrap_err();
    assert_eq!(duplicate.kind(), ErrorKind::ExpansionLimit);
    assert_eq!(engine.definition_bytes, one_definition);
    assert!(engine.find("a").is_some());
    assert!(engine.find("b").is_none());

    engine.expand(".purgem a\n.macro b\nbody\n.endm").unwrap();
    assert_eq!(engine.definition_bytes, one_definition);
    assert!(engine.find("a").is_none());
    assert!(engine.find("b").is_some());
    engine.expand(".purgem missing").unwrap();
    assert_eq!(engine.definition_bytes, one_definition);
}

#[test]
fn active_self_purge_keeps_definition_storage_charged_until_return() {
    const TAIL_BYTES: usize = 1024 * 1024;
    let tail = "x".repeat(TAIL_BYTES);
    let mut source =
        String::from(".macro rotating\n.purgem rotating\n.macro rotating\n.exitm\n.ascii \"");
    source.push_str(&tail);
    source.push_str("\"\n.endm\n.exitm\n.endm\n");

    let mut engine = Macros::new();
    engine.expand(&source).unwrap();
    engine.definition_limit = engine.definition_bytes;
    let error = engine.expand("rotating").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    assert_eq!(engine.definition_bytes, 0);
    assert!(engine.retired_definitions.is_empty());
    assert!(engine.find("rotating").is_none());

    engine.expand(".macro replacement\nnop\n.endm").unwrap();
    assert!(engine.find("replacement").is_some());
}

#[test]
fn generated_definition_index_scales_and_purgem_remains_accounted() {
    const COUNT: usize = 20_000;
    let mut engine = Macros::new();
    engine
        .expand(&format!(".rept {COUNT}\n.macro generated\\+\n.endm\n.endr"))
        .unwrap();
    assert_eq!(engine.defined.len(), COUNT);
    assert!(engine.find("generated0").is_some());
    assert!(engine.find("generated19999").is_some());

    engine
        .expand(&format!(".rept {COUNT}\n.purgem generated\\+\n.endr"))
        .unwrap();
    assert!(engine.defined.is_empty());
    assert_eq!(engine.definition_bytes, 0);
}

#[test]
fn huge_formal_lists_use_the_sorted_keyword_index() {
    use core::fmt::Write as _;

    const COUNT: usize = 10_000;
    let mut source = String::from(".macro indexed ");
    for index in 0..COUNT {
        if index != 0 {
            source.push(',');
        }
        assert!(write!(source, "p{index}").is_ok());
    }
    source.push_str("\n[\\p9999]\n.endm\nindexed p9999=found");

    let mut engine = Macros::new();
    assert_eq!(engine.expand(&source).unwrap(), "[found]\n");
    let definition = engine.find("indexed").unwrap();
    assert_eq!(definition.param_index.len(), COUNT);
    assert_eq!(parameter_index(definition, "p0"), Some(0));
    assert_eq!(parameter_index(definition, "p9999"), Some(9_999));
    assert_eq!(parameter_index(definition, "missing"), None);

    let attack = ".rept 1000000\nindexed p9999=found\n.endr";
    let error = engine.expand(attack).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
}

#[test]
fn many_parameter_body_substitutions_use_the_sorted_index() {
    use core::fmt::Write as _;

    const COUNT: usize = 10_000;
    let mut source = String::from(".macro substitute ");
    let mut expected = String::new();
    for index in 0..COUNT {
        if index != 0 {
            source.push(',');
            expected.push(',');
        }
        assert!(write!(source, "p{index}").is_ok());
        assert!(write!(expected, "v{index}").is_ok());
    }
    source.push('\n');
    for index in 0..COUNT {
        if index != 0 {
            source.push(',');
        }
        assert!(write!(source, "\\p{index}").is_ok());
    }
    source.push_str("\n.endm\nsubstitute ");
    for index in 0..COUNT {
        if index != 0 {
            source.push(',');
        }
        assert!(write!(source, "v{index}").is_ok());
    }
    expected.push('\n');

    let mut engine = Macros::new();
    assert_eq!(engine.expand(&source).unwrap(), expected);
}

#[test]
fn recursive_large_body_invocations_share_definition_storage_and_exit_early() {
    #[cfg(not(target_has_atomic = "ptr"))]
    use alloc::rc::Rc as Arc;
    #[cfg(target_has_atomic = "ptr")]
    use alloc::sync::Arc;

    const UNREACHED_BYTES: usize = 2 * 1024 * 1024;
    let unreachable = "x".repeat(UNREACHED_BYTES);
    let mut definition = String::from(
        ".macro recursive count\n.rept \\count\nrecursive 0\n.exitm\n.endr\n.exitm\n.ascii \"",
    );
    definition.push_str(&unreachable);
    definition.push_str("\"\n.endm\n");

    let mut engine = Macros::new();
    engine.expand(&definition).unwrap();
    let handle = engine.defined.get("recursive").cloned().unwrap();
    assert_eq!(Arc::strong_count(&handle), 2);
    assert!(handle.body.iter().map(String::len).sum::<usize>() >= UNREACHED_BYTES);
    assert_eq!(engine.expand("recursive 1").unwrap(), "");
    assert_eq!(Arc::strong_count(&handle), 2);
}

#[test]
fn recursive_large_default_bindings_share_the_live_temporary_budget() {
    const DEFAULT_BYTES: usize = 2 * 1024 * 1024;
    let default = "x".repeat(DEFAULT_BYTES);
    let mut definition = String::from(".macro bounded count=0,unused=");
    definition.push_str(&default);
    definition.push_str("\n.rept \\count\nbounded 0\n.exitm\n.endr\n.exitm\n.endm\n");

    let mut engine = Macros::new();
    engine.expand(&definition).unwrap();
    engine.live_temporary_limit = DEFAULT_BYTES.saturating_add(1_024);
    let error = engine.expand("bounded 1").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);

    engine.live_temporary_limit = DEFAULT_BYTES.saturating_mul(2).saturating_add(8_192);
    assert_eq!(engine.expand("bounded 1").unwrap(), "");
}

#[test]
fn invocation_binding_work_accepts_the_exact_boundary() {
    const HEADER: &str = " 1,2";
    const PARAMS: usize = 2;
    let lookup_depth = usize::try_from(PARAMS.bit_width())
        .unwrap_or(usize::MAX)
        .saturating_add(1);
    let entry_work = crate::args::RAW_ARG_STORAGE_WORK + lookup_depth;
    let exact = HEADER.len() + PARAMS * 2 + entry_work * PARAMS;

    let mut engine = Macros::new();
    engine
        .expand(".macro exact a,b\n.byte \\a,\\b\n.endm")
        .unwrap();
    engine.binding_work_remaining = exact;
    assert_eq!(engine.expand("exact 1,2").unwrap(), ".byte 1,2\n");
    assert_eq!(engine.binding_work_remaining, 0);
}

#[test]
fn rejected_argument_scans_debit_the_persistent_budget() {
    const HEADER: &str = " 1,2";
    const PARAMS: usize = 2;
    let lookup_depth = usize::try_from(PARAMS.bit_width())
        .unwrap_or(usize::MAX)
        .saturating_add(1);
    let entry_work = crate::args::RAW_ARG_STORAGE_WORK + lookup_depth;
    let exact = HEADER.len() + PARAMS * 2 + entry_work * PARAMS;

    let mut engine = Macros::new();
    engine
        .expand(".macro exact a,b\n.byte \\a,\\b\n.endm")
        .unwrap();
    engine.binding_work_remaining = exact - 1;
    let error = engine.expand("exact 1,2").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    let after_first_failure = engine.binding_work_remaining;
    assert!(after_first_failure < exact - 1);

    let retry = engine.expand("exact 1,2").unwrap_err();
    assert_eq!(retry.kind(), ErrorKind::ExpansionLimit);
    assert!(engine.binding_work_remaining < after_first_failure);
}

#[test]
fn comma_heavy_invocations_exhaust_work_before_materializing_every_argument() {
    const COMMA_COUNT: usize = 256 * 1024;
    let mut source = String::from(".macro empty\n.endm\nempty ");
    source.extend(core::iter::repeat_n(',', COMMA_COUNT));

    let mut engine = Macros::new();
    let error = engine.expand(&source).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    assert!(
        engine.binding_work_remaining < crate::args::RAW_ARG_STORAGE_WORK + 1,
        "scanner should stop at the first entry that cannot be charged"
    );
}

#[test]
fn nested_macro_invocations() {
    let src =
        ".macro inner x\n.long \\x\n.endm\n.macro outer y\ninner \\y\ninner \\y\n.endm\nouter 5";
    assert_eq!(run(src), ".long 5\n.long 5\n");
}

#[test]
fn irp_iterates_values() {
    let src = ".irp r,1,2,3\nmov \\r\n.endr";
    assert_eq!(run(src), "mov 1\nmov 2\nmov 3\n");
}

#[test]
fn irp_with_no_values_runs_once_empty() {
    let src = ".irp r\nx\\r\n.endr";
    assert_eq!(run(src), "x\n");
}

#[test]
fn irpc_iterates_characters() {
    let src = ".irpc c,abc\n.byte '\\c\n.endr";
    assert_eq!(run(src), ".byte '\\c\n.byte '\\c\n.byte '\\c\n");
}

#[test]
fn irpc_with_no_string_runs_once_empty() {
    let src = ".irpc c\nz\\c\n.endr";
    assert_eq!(run(src), "z\n");
}

#[test]
fn rept_repeats_and_counts() {
    assert_eq!(run(".rept 3\nnop\n.endr"), "nop\nnop\nnop\n");
    assert_eq!(run(".rept 2\n.byte \\+\n.endr"), ".byte 0\n.byte 1\n");
    assert_eq!(run(".rept 0\nnop\n.endr\nx"), "x\n");
    assert_eq!(Macros::new().expand(".rept -2\nnop\n.endr").unwrap_err().kind(), ErrorKind::ExpansionLimit);
    assert_eq!(run(".rept 1 + 2\nq\n.endr"), "q\nq\nq\n");
}

#[test]
fn rept_warning_preserves_gnu_value_and_source_range() {
    let mut engine = Macros::new();
    let mut active = |_: &str| true;
    let mut inject = |_: &str, _: u32| None;
    let source = ".rept 1/0 # recovered count\n.byte 7\n.endr";
    let (expanded, error) = engine.expand_with_syntax_recovering_injected(
        source,
        default_macro_syntax(),
        17,
        &mut active,
        &mut inject,
    );
    assert!(error.is_none());
    assert_eq!(expanded.text, ".byte 7\n");
    assert_eq!(
        expanded.warnings,
        [MacroWarning {
            kind: EvalWarning::DivideByZero,
            origin: 17,
            start: u32::try_from(source.find("1/0").unwrap()).unwrap(),
            end: u32::try_from(source.find("1/0").unwrap() + 3).unwrap(),
        }]
    );
}

#[test]
fn rept_rejects_trailing_expression_tokens_but_accepts_comments() {
    assert_eq!(
        err(".rept 1 junk\nnop\n.endr"),
        ErrorKind::InvalidExpression
    );
    assert_eq!(run(".rept 1 # comment\nnop\n.endr"), "nop\n");
}

#[test]
fn rept_rejects_unbounded_source_counts_before_iteration() {
    let error = expand(".rept 18446744073709551615\nnop\n.endr").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    assert_eq!(error.to_string(), "macro expansion exceeds resource limit");
}

#[test]
fn nested_iterations_share_one_cumulative_budget() {
    let mut engine = Macros::new();
    let error = engine
        .expand_with_limits(
            ".rept 2\n.rept 2\nnop\n.endr\n.endr",
            default_macro_syntax(),
            ExpansionLimits {
                iterations: 5,
                output_bytes: 64,
            },
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
}

#[test]
fn irp_and_irpc_check_iteration_budget_before_materializing_values() {
    for source in [
        ".irp value,1,2,3\n.byte \\value\n.endr",
        ".irpc value,abcdef\n.byte '\\value\n.endr",
    ] {
        let error = Macros::new()
            .expand_with_limits(
                source,
                default_macro_syntax(),
                ExpansionLimits {
                    iterations: 2,
                    output_bytes: 64,
                },
            )
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ExpansionLimit, "{source}");
    }
}

#[test]
fn nested_output_shares_one_cumulative_byte_budget() {
    let source = ".rept 2\nabc\n.endr";
    let limits = ExpansionLimits {
        iterations: 2,
        output_bytes: 8,
    };
    assert_eq!(
        Macros::new()
            .expand_with_limits(source, default_macro_syntax(), limits)
            .unwrap(),
        "abc\nabc\n"
    );

    let error = Macros::new()
        .expand_with_limits(
            source,
            default_macro_syntax(),
            ExpansionLimits {
                output_bytes: 7,
                ..limits
            },
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
}

#[test]
fn nested_single_iteration_bodies_share_one_live_temporary_budget() {
    let depth = 64;
    let mut source = ".rept 1\n".repeat(depth);
    source.push_str(&".byte 0\n".repeat(2_000));
    source.push_str(&".endr\n".repeat(depth));

    let mut engine = Macros::new();
    engine.live_temporary_limit = 64 * 1024;
    let error = engine.expand(&source).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
    assert_eq!(error.to_string(), "macro expansion exceeds resource limit");

    // The budget is live rather than cumulative: completed ordinary nesting releases its
    // temporary body storage, and a later expansion gets the full allowance again.
    engine.live_temporary_limit = LIVE_TEMPORARY_LIMIT;
    assert_eq!(
        engine
            .expand(".rept 1\n.rept 1\nnop\n.endr\n.endr")
            .unwrap(),
        "nop\n"
    );
    assert_eq!(engine.expand(".rept 1\nnop\n.endr").unwrap(), "nop\n");
}

#[test]
fn rewritten_body_checks_live_metadata_before_its_payload_boundary() {
    let metadata = size_of::<String>();

    let mut below_metadata = Macros::new();
    below_metadata.live_temporary_limit = metadata - 1;
    assert_eq!(
        below_metadata
            .expand(".rept 1\nnop\n.endr")
            .unwrap_err()
            .kind(),
        ErrorKind::ExpansionLimit
    );

    let mut below_payload = Macros::new();
    below_payload.live_temporary_limit = metadata + "nop".len() - 1;
    assert_eq!(
        below_payload
            .expand(".rept 1\nnop\n.endr")
            .unwrap_err()
            .kind(),
        ErrorKind::ExpansionLimit
    );

    let mut exact = Macros::new();
    exact.live_temporary_limit = metadata + "nop".len();
    assert_eq!(exact.expand(".rept 1\nnop\n.endr").unwrap(), "nop\n");
}

#[test]
fn recursive_substitution_is_bounded_during_construction() {
    let source = ".macro grow value\ngrow \\value\\value\n.endm\ngrow x";
    let error = Macros::new()
        .expand_with_limits(
            source,
            default_macro_syntax(),
            ExpansionLimits {
                iterations: 1,
                output_bytes: 32,
            },
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
}

#[test]
fn expanded_body_has_one_aggregate_construction_budget() {
    let source = ".macro outer value\n.macro inner\n\\value\n.endm\n.endm\nouter abc";
    assert_eq!(
        Macros::new()
            .expand_with_limits(
                source,
                default_macro_syntax(),
                ExpansionLimits {
                    iterations: 1,
                    output_bytes: 20,
                },
            )
            .unwrap(),
        ""
    );
    let error = Macros::new()
        .expand_with_limits(
            source,
            default_macro_syntax(),
            ExpansionLimits {
                iterations: 1,
                output_bytes: 19,
            },
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
}

#[test]
fn rept_inside_macro() {
    let src = ".macro fill n\n.rept 2\n.long \\n\n.endr\n.endm\nfill 7";
    assert_eq!(run(src), ".long 7\n.long 7\n");
}

#[test]
fn nested_iteration() {
    let src = ".irp a,1,2\n.irp b,x,y\n\\a\\b\n.endr\n.endr";
    assert_eq!(run(src), "1x\n1y\n2x\n2y\n");
}

#[test]
fn nested_mixed_iteration_reprocesses_to_fixed_point() {
    let src = ".macro emit v\n[\\v]\n.endm\n.rept 2\n.irpc c,ab\nemit \\+\\c\n.endr\n.endr";
    assert_eq!(run(src), "[0a]\n[0b]\n[1a]\n[1b]\n");
}

#[test]
fn purgem_and_redefine_inside_expansion_affect_following_output() {
    let src = ".macro old\nold\n.endm\n.macro swap\n.purgem old\n.macro old\nnew\n.endm\nold\n.endm\nswap\nold";
    assert_eq!(run(src), "new\nnew\n");
}

#[test]
fn altmacro_percent_expression() {
    let src = ".altmacro\n.macro p v\n.long \\v\n.endm\np %2+3\n.noaltmacro";
    assert_eq!(run(src), ".long 5\n");
}

#[test]
fn altmacro_percent_warnings_are_retained_for_invocations_and_irp() {
    let mut engine = Macros::new();
    let mut active = |_: &str| true;
    let mut inject = |_: &str, _: u32| None;
    let source = concat!(
        ".altmacro\n",
        ".macro p v\n.long \\v\n.endm\n",
        "p %7/0\n",
        ".irp v,%9%0\n.byte \\v\n.endr\n",
    );
    let (expanded, error) = engine.expand_with_syntax_recovering_injected(
        source,
        default_macro_syntax(),
        23,
        &mut active,
        &mut inject,
    );
    assert!(error.is_none());
    assert_eq!(expanded.text, ".long 7\n.byte 0\n");
    assert_eq!(expanded.warnings.len(), 2);
    assert_eq!(
        expanded.warnings.first().map(|warning| warning.kind),
        Some(EvalWarning::DivideByZero)
    );
    assert_eq!(
        expanded.warnings.get(1).map(|warning| warning.kind),
        Some(EvalWarning::RemainderByZero)
    );
    for warning in expanded.warnings {
        assert_eq!(warning.origin, 23);
        assert!(warning.start < warning.end);
        assert_eq!(
            source.get(warning.start as usize..warning.end as usize),
            Some(if warning.kind == EvalWarning::DivideByZero {
                "7/0"
            } else {
                "9%0"
            })
        );
    }
}

#[test]
fn macro_warning_storage_is_bounded_and_reports_allocation_failure() {
    let mut warnings = Vec::new();
    assert_eq!(
        reserve_macro_warnings(&mut warnings, usize::MAX)
            .unwrap_err()
            .kind(),
        ErrorKind::ExpansionLimit
    );

    let mut engine = Macros::new();
    engine.warning_slots = 0;
    let error = engine.expand(".rept 1/0 + 2/0\nnop\n.endr").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExpansionLimit);

    let mut invocation = Macros::new();
    invocation
        .expand(".altmacro\n.macro emit value\n.byte \\value\n.endm")
        .unwrap();
    invocation.warning_slots = 0;
    assert_eq!(
        invocation.expand("emit %1/0").unwrap_err().kind(),
        ErrorKind::ExpansionLimit
    );

    let mut iteration = Macros::new();
    iteration.warning_slots = 0;
    assert_eq!(
        iteration
            .expand(".altmacro\n.irp value,%1/0\n.byte \\value\n.endr")
            .unwrap_err()
            .kind(),
        ErrorKind::ExpansionLimit
    );
}

#[test]
fn warning_helpers_cover_missing_and_saturated_source_locations() {
    let mut cursor = 1;
    assert_eq!(statement_source_start(None, &mut cursor, "x"), 0);
    assert_eq!(statement_source_start(Some("abc"), &mut cursor, "z"), 0);
    assert_eq!(statement_source_start(Some("abc"), &mut cursor, "bc"), 1);
    assert_eq!(cursor, 3);
    assert_eq!(
        macro_expression_bounds("  1/0  # tail", default_macro_syntax()),
        (2, 5)
    );

    let mut expansion = Expansion::new(ExpansionLimits::DEFAULT, 0, 1);
    expansion
        .warn(EvalWarning::DivideByZero, 9, usize::MAX, 0)
        .unwrap();
    assert_eq!(
        expansion.warnings,
        [MacroWarning {
            kind: EvalWarning::DivideByZero,
            origin: 9,
            start: u32::MAX,
            end: u32::MAX,
        }]
    );
}

#[test]
fn altmacro_angle_quoting() {
    let src = ".altmacro\n.macro p a\n.ascii \"\\a\"\n.endm\np <hello, world>";
    assert_eq!(run(src), ".ascii \"hello, world\"\n");
}

#[test]
fn altmacro_bare_name_and_ampersand() {
    let src = ".altmacro\n.macro lab l\nl&:\n.endm\nlab foo";
    assert_eq!(run(src), "foo:\n");
}

#[test]
fn label_prefix_is_preserved_on_invocation() {
    let src = ".macro m\nnop\n.endm\nlbl: m";
    assert_eq!(run(src), "lbl:\nnop\n");
}

#[test]
fn label_prefix_is_preserved_on_directive() {
    let src = "foo: .rept 2\nnop\n.endr";
    assert_eq!(run(src), "foo:\nnop\nnop\n");
}

#[test]
fn directives_are_case_insensitive() {
    let src = ".MACRO m\n.long 1\n.ENDM\nm";
    assert_eq!(run(src), ".long 1\n");
}

#[test]
fn engine_state_persists_across_calls() {
    let mut engine = Macros::new();
    let _ = engine.expand(".macro m\n.long \\@\n.endm\nm").unwrap();
    assert_eq!(engine.expand("m").unwrap(), ".long 1\n");
}

#[test]
fn resource_budgets_persist_across_incremental_calls() {
    let mut iterations = Macros::new();
    let first = iterations
        .expand_with_limits(
            ".rept 2\nx\n.endr",
            default_macro_syntax(),
            ExpansionLimits {
                iterations: 3,
                output_bytes: 64,
            },
        )
        .unwrap();
    assert_eq!(first, "x\nx\n");
    assert_eq!(
        iterations.expand(".rept 2\nx\n.endr").unwrap_err().kind(),
        ErrorKind::ExpansionLimit
    );

    let mut output = Macros::new();
    assert_eq!(
        output
            .expand_with_limits(
                "ab",
                default_macro_syntax(),
                ExpansionLimits {
                    iterations: 1,
                    output_bytes: 6,
                },
            )
            .unwrap(),
        "ab\n"
    );
    assert_eq!(output.expand("cd").unwrap(), "cd\n");
    assert_eq!(
        output.expand("x").unwrap_err().kind(),
        ErrorKind::ExpansionLimit
    );
}

#[test]
fn default_engine_matches_new() {
    let a = Macros::new();
    let b = Macros::default();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

#[test]
fn macro_engine_remains_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Macros>();
}

#[test]
fn error_paths() {
    assert_eq!(err(".exitm"), ErrorKind::ExitmOutsideMacro);
    assert_eq!(err(".endm"), ErrorKind::EndmWithoutMacro);
    assert_eq!(err(".endr"), ErrorKind::EndrWithoutBlock);
    assert_eq!(err(".macro m\nx"), ErrorKind::UnterminatedMacro);
    assert_eq!(err(".rept 2\nx"), ErrorKind::UnterminatedBlock);
    assert_eq!(
        err(".macro m\na\n.endm\n.macro m\nb\n.endm"),
        ErrorKind::DuplicateMacro
    );
    assert_eq!(err(".macro\n.endm"), ErrorKind::MissingMacroName);
    assert_eq!(err(".macro m a:bad\n.endm"), ErrorKind::InvalidMacroHeader);
    assert_eq!(err(".purgem"), ErrorKind::MissingPurgemName);
    assert_eq!(err(".rept foo\n.endr"), ErrorKind::InvalidExpression);
    assert_eq!(
        err(".macro m a:req\n\\a\n.endm\nm"),
        ErrorKind::MissingRequiredArgument
    );
    assert_eq!(
        err(".macro m a\n\\a\n.endm\nm b=1"),
        ErrorKind::UnknownKeywordArgument
    );
    assert_eq!(
        err(".macro m a\n\\a\n.endm\nm 1 2"),
        ErrorKind::TooManyArguments
    );
    assert_eq!(err(".macro a\na\n.endm\na"), ErrorKind::RecursionLimit);

    let mut impossible = Vec::<u8>::new();
    let reserve_error = impossible.try_reserve(usize::MAX).unwrap_err();
    assert_eq!(
        expansion_limit_from_reserve(reserve_error).kind(),
        ErrorKind::ExpansionLimit
    );

    let duplicate_params = vec![
        Param {
            name: "same".to_string(),
            default: None,
            required: false,
            vararg: false,
        },
        Param {
            name: "same".to_string(),
            default: None,
            required: false,
            vararg: false,
        },
    ];
    assert_eq!(build_parameter_index(&duplicate_params).unwrap(), [0, 1]);
}

#[test]
fn nested_macro_definition_inside_capture() {
    let src = ".macro outer\n.macro inner\nz\n.endm\ninner\n.endm\nouter";
    assert_eq!(run(src), "z\n");
}

#[test]
fn parse_param_branches() {
    assert!(parse_param_at("a", 0).is_ok());
    assert!(parse_param_at("a=1", 0).is_ok());
    assert!(parse_param_at("a:req", 0).unwrap().0.required);
    assert!(parse_param_at("a:vararg", 0).unwrap().0.vararg);
    assert_eq!(
        parse_param_at("=1", 0).unwrap_err().kind(),
        ErrorKind::InvalidMacroHeader
    );
    assert_eq!(
        parse_param_at(":req", 0).unwrap_err().kind(),
        ErrorKind::InvalidMacroHeader
    );
}

#[test]
fn parse_header_preserves_default_text_until_clear_separator() {
    let (name, params) = parse_header("m a=left right, b:req c:vararg").unwrap();
    assert_eq!(name, "m");
    assert_eq!(params.len(), 3);
    assert_eq!(
        params.first().and_then(|p| p.default.as_deref()),
        Some("left right")
    );
    assert!(params.get(1).is_some_and(|p| p.required));
    assert!(params.get(2).is_some_and(|p| p.vararg));

    let (_, params) = parse_header("m a=1 b").unwrap();
    assert_eq!(params.len(), 2);
    assert_eq!(params.first().and_then(|p| p.default.as_deref()), Some("1"));

    let (_, params) = parse_header("m a=\"x\\\"y\" b=\"x\"\"y\"").unwrap();
    assert_eq!(
        params.first().and_then(|p| p.default.as_deref()),
        Some("\"x\\\"y\"")
    );
    assert_eq!(
        params.get(1).and_then(|p| p.default.as_deref()),
        Some("\"x\"\"y\"")
    );
}

#[test]
fn starts_param_classifier_edges() {
    assert!(starts_param("a b", 0));
    assert!(starts_param("a=1", 0));
    assert!(!starts_param("a,b", 0));
    assert!(!starts_param("?a", 0));
    assert!(!starts_param("a?", 0));
}

#[test]
fn parse_header_collects_params() {
    let (name, params) = parse_header("m a, b:vararg").unwrap();
    assert_eq!(name, "m");
    assert_eq!(params.len(), 2);
}

#[test]
fn first_token_and_directive_kind_edges() {
    assert_eq!(first_token("  , "), None);
    assert_eq!(first_token(" foo bar"), Some("foo"));
    assert_eq!(directive_kind("notadir"), None);
    assert_eq!(directive_kind(".rept"), Some(Dir::Rept));
}

#[test]
fn iteration_count_helper() {
    let args = scan("s,a,b", false).unwrap();
    assert_eq!(iteration_count(&args, false), 2);
    let args = scan("s,xy", false).unwrap();
    assert_eq!(iteration_count(&args, true), 2);
    let args = scan("s", false).unwrap();
    assert_eq!(iteration_count(&args, false), 1);
    assert_eq!(iteration_count(&args, true), 1);
}

#[test]
fn capture_reports_unterminated() {
    let mut work = CAPTURE_WORK_LIMIT;
    let stmts = vec![".macro m".to_string(), "x".into()];
    assert_eq!(
        capture_end(
            &stmts,
            1,
            BlockKind::Macro,
            default_macro_syntax(),
            &mut work,
        )
        .unwrap_err()
        .kind(),
        ErrorKind::UnterminatedMacro
    );
    let mut work = CAPTURE_WORK_LIMIT;
    let stmts = vec![".rept 2".to_string(), "x".into()];
    assert_eq!(
        capture_end(
            &stmts,
            1,
            BlockKind::Rept,
            default_macro_syntax(),
            &mut work,
        )
        .unwrap_err()
        .kind(),
        ErrorKind::UnterminatedBlock
    );
}

#[test]
fn balanced_capture_work_has_an_exact_cumulative_boundary() {
    let source = ".rept 1\nnop\n.endr";
    let required = "nop".len() + 1 + ".endr".len() + 1;

    let mut exact = Macros::new();
    exact.capture_work_remaining = required;
    assert_eq!(exact.expand(source).unwrap(), "nop\n");
    assert_eq!(exact.capture_work_remaining, 0);

    let mut short = Macros::new();
    short.capture_work_remaining = required - 1;
    assert_eq!(
        short.expand(source).unwrap_err().kind(),
        ErrorKind::ExpansionLimit
    );
}

#[test]
fn temporary_budget_warning_overflow_and_default_edge_cases() {
    let mut expansion = Expansion::new(ExpansionLimits::DEFAULT, 4, 0);
    assert_eq!(
        expansion.retain_live_temporary(8).unwrap_err().kind(),
        ErrorKind::ExpansionLimit
    );

    // Trailing backslash at EOF inside a quoted default value.
    assert_eq!(
        read_default("\"abc\\", 0).unwrap_err().kind(),
        ErrorKind::UnterminatedQuote
    );
    // Unmatched closing delimiter when delimiter stack does not match.
    assert_eq!(read_default(")", 0).unwrap(), (")", 1));

    // Multiple warnings in a single invocation or .irp header when warning_slots == 0
    // keep the first ExpansionLimit error without overwriting it.
    let mut engine = Macros::new();
    engine
        .expand(".altmacro\n.macro pair a, b\n.byte \\a, \\b\n.endm")
        .unwrap();
    let mac = engine.find("pair").unwrap();
    let mut observer = None;
    let mut injector = None;
    let mut exp_inv = Expansion::new(ExpansionLimits::DEFAULT, 1024, 0);
    let mut engine_inv = engine.clone();
    assert_eq!(
        engine_inv
            .invoke(
                mac,
                "%(1/0), %(2/0)",
                0,
                0,
                0,
                &mut exp_inv,
                &mut observer,
                &mut injector,
            )
            .unwrap_err()
            .kind(),
        ErrorKind::ExpansionLimit
    );

    let mut exp_irp = Expansion::new(ExpansionLimits::DEFAULT, 1024, 0);
    let body = vec![String::from(".byte \\x")];
    assert_eq!(
        engine
            .expand_irp(
                "x, %(1/0), %(2/0)",
                &body,
                false,
                false,
                0,
                0,
                0,
                &mut exp_irp,
                &mut observer,
                &mut injector,
            )
            .unwrap_err()
            .kind(),
        ErrorKind::ExpansionLimit
    );

    // Overflow checks in definition_fixed_storage still report ExpansionLimit.
    assert_eq!(
        definition_fixed_storage(usize::MAX, 0, &[])
            .unwrap_err()
            .kind(),
        ErrorKind::ExpansionLimit
    );
}

#[test]
fn recovering_resolved_expansion_binds_required_params_and_symbols() {
    let mut engine = Macros::new();
    let source = ".macro emit v:req\n.byte \\v\n.endm\n.rept count\nemit 7\n.endr\n";
    let (expanded, error) = engine.expand_with_syntax_recovering_resolved(
        source,
        Syntax::gnu_default(),
        0,
        &mut |_| true,
        &mut |_, _| None,
        &|name| (name == "count").then_some(2),
    );
    assert!(error.is_none());
    assert_eq!(expanded.text, ".byte 7\n.byte 7\n");
}

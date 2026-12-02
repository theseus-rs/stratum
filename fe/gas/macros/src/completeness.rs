//! Incremental recognition of complete GAS macro and repeat blocks.
//!
//! This module deliberately tracks only block structure. It does not parse headers, evaluate
//! repeat counts, expand input, or mutate a [`crate::Macros`] instance.

use stratum_gas_lexer::Syntax;

use crate::error::{Error, ErrorKind, Result};
use crate::text::{split_leading_with_syntax, split_statements_with_syntax};

/// Whether all macro/repeat captures and spanning block comments observed so far are closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockCompleteness {
    /// No macro/repeat capture or spanning block comment is currently open.
    Complete,
    /// A macro/repeat capture or spanning block comment still needs its matching closer.
    Incomplete,
}

impl BlockCompleteness {
    /// Returns `true` when no capture or spanning block comment is currently open.
    #[must_use]
    pub const fn is_complete(self) -> bool {
        matches!(self, Self::Complete)
    }
}

/// Incrementally tracks whether GAS macro/repeat input forms a complete capture.
///
/// The tracker mirrors the macro engine's capture rules. A `.macro` capture nests only other
/// `.macro` directives and closes only on `.endm`. A repeat-family capture nests `.rept`, `.irp`,
/// and `.irpc` directives and closes only on `.endr`. Directives from the other family are plain
/// body text while a capture is active.
///
/// This type retains only the active block kind, its nesting depth, and whether a block comment
/// spans the current chunk boundary. It neither retains source text nor changes any definitions
/// held by [`crate::Macros`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacroBlockTracker {
    active: Option<ActiveBlock>,
    in_block_comment: bool,
}

impl MacroBlockTracker {
    /// Creates an empty tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: None,
            in_block_comment: false,
        }
    }

    /// Returns the completeness of all chunks observed so far.
    #[must_use]
    pub const fn completeness(&self) -> BlockCompleteness {
        if self.active.is_none() && !self.in_block_comment {
            BlockCompleteness::Complete
        } else {
            BlockCompleteness::Incomplete
        }
    }

    /// Observes one source chunk using the target's lexical policy.
    ///
    /// Each chunk is split into statements once. Multiple statements separated by target-valid
    /// semicolons are handled in order, so a chunk may close one capture and open another.
    ///
    /// # Errors
    ///
    /// A block comment spanning chunks is incomplete until its closing `*/`; this ensures callers
    /// buffer enough lexical context before asking the macro engine to expand the source.
    ///
    /// Returns [`ErrorKind::ExpansionLimit`] if the nesting depth cannot be represented.
    pub fn observe_chunk(&mut self, source: &str, syntax: Syntax) -> Result<BlockCompleteness> {
        let block_comment_at_end = block_comment_state_after(
            source,
            syntax,
            self.in_block_comment && syntax.block_comments,
        );
        let mut continued = alloc::string::String::new();
        let parse_source = if self.in_block_comment && syntax.block_comments {
            reserve_continuation(&mut continued, source.len())?;
            continued.push_str("/*");
            continued.push_str(source);
            continued.as_str()
        } else {
            source
        };
        for statement in split_statements_with_syntax(parse_source, syntax) {
            if let Some(mnemonic) = split_leading_with_syntax(&statement, syntax).mnemonic {
                self.observe_mnemonic(mnemonic)?;
            }
        }
        self.in_block_comment = block_comment_at_end;
        Ok(self.completeness())
    }

    fn observe_mnemonic(&mut self, mnemonic: &str) -> Result<()> {
        let Some(mut active) = self.active else {
            if let Some(kind) = BlockKind::from_opener(mnemonic) {
                self.active = Some(ActiveBlock { kind, depth: 0 });
            }
            return Ok(());
        };

        if active.kind.is_closer(mnemonic) {
            if active.depth == 0 {
                self.active = None;
            } else {
                active.depth -= 1;
                self.active = Some(active);
            }
        } else if active.kind.is_opener(mnemonic) {
            active.depth = active
                .depth
                .checked_add(1)
                .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
            self.active = Some(active);
        }
        Ok(())
    }
}

fn reserve_continuation(continued: &mut alloc::string::String, source_len: usize) -> Result<()> {
    let Some(capacity) = source_len.checked_add(2) else {
        return Err(Error::new(ErrorKind::ExpansionLimit));
    };
    if continued.try_reserve_exact(capacity).is_err() {
        return Err(Error::new(ErrorKind::ExpansionLimit));
    }
    Ok(())
}

/// Determines whether `source` ends inside a block comment without retaining comment text.
///
/// This mirrors the statement splitter's string, character, line-comment, and target-comment
/// rules closely enough to ensure that comment delimiters within those constructs remain data.
fn block_comment_state_after(source: &str, syntax: Syntax, mut in_block: bool) -> bool {
    if !syntax.block_comments {
        return false;
    }
    let mut index = 0;
    let mut state = LexicalState::Normal;
    // The statement splitter clears this flag when it sees the opening `/*` and does not restore
    // it for newlines inside the comment, so a continued comment must resume with the same state.
    let mut at_line_start = !in_block;
    while let Some(ch) = crate::text::char_at(source, index) {
        if in_block {
            if ch == '*' && crate::text::char_at(source, index.saturating_add(1)) == Some('/') {
                index = index.saturating_add(2);
                in_block = false;
            } else {
                index = index.saturating_add(ch.len_utf8());
            }
            continue;
        }

        match state {
            LexicalState::String => {
                if ch == '\\' {
                    if let Some(next) =
                        crate::text::char_at(source, index.saturating_add(ch.len_utf8()))
                    {
                        index = index
                            .saturating_add(ch.len_utf8())
                            .saturating_add(next.len_utf8());
                        continue;
                    }
                } else if ch == '"' {
                    state = LexicalState::Normal;
                }
            }
            LexicalState::LineComment => {
                if ch == '\n' {
                    state = LexicalState::Normal;
                    at_line_start = true;
                }
            }
            LexicalState::Normal => {
                if ch == '\n' || syntax.is_statement_separator(ch) {
                    at_line_start = ch == '\n';
                    index = index.saturating_add(ch.len_utf8());
                    continue;
                }
                if ch == '"' {
                    state = LexicalState::String;
                } else if ch == '\'' {
                    index = gas_character_end(source, index);
                    at_line_start = false;
                    continue;
                } else if ch == '/'
                    && crate::text::char_at(source, index.saturating_add(1)) == Some('*')
                {
                    index = index.saturating_add(2);
                    in_block = true;
                    at_line_start = false;
                    continue;
                } else if (syntax.slash_slash_comments
                    && ch == '/'
                    && crate::text::char_at(source, index.saturating_add(1)) == Some('/'))
                    || syntax.is_comment_char(ch, at_line_start)
                {
                    state = LexicalState::LineComment;
                }
                if !ch.is_whitespace() {
                    at_line_start = false;
                }
            }
        }
        index = index.saturating_add(ch.len_utf8());
    }
    in_block
}

/// Returns the offset after one GAS apostrophe character constant.
fn gas_character_end(source: &str, start: usize) -> usize {
    let mut index = start.saturating_add(1);
    loop {
        let rest = source.get(index..).unwrap_or("");
        if rest.starts_with("\\\r\n") {
            index = index.saturating_add(3);
        } else if rest.starts_with("\\\n") {
            index = index.saturating_add(2);
        } else {
            break;
        }
    }

    let Some(ch) = crate::text::char_at(source, index) else {
        return index;
    };
    if ch == '\\' {
        index = index.saturating_add(1);
        let Some(escape) = crate::text::char_at(source, index) else {
            return index;
        };
        index = index.saturating_add(escape.len_utf8());
        if matches!(escape, '0'..='7') {
            for _ in 0..2 {
                let Some(digit) = crate::text::char_at(source, index) else {
                    break;
                };
                if !matches!(digit, '0'..='7') {
                    break;
                }
                index = index.saturating_add(digit.len_utf8());
            }
        } else if matches!(escape, 'x' | 'X') {
            while let Some(digit) = crate::text::char_at(source, index) {
                if !digit.is_ascii_hexdigit() {
                    break;
                }
                index = index.saturating_add(digit.len_utf8());
            }
        }
    } else {
        index = index.saturating_add(ch.len_utf8());
    }
    if crate::text::char_at(source, index) == Some('\'') {
        index = index.saturating_add(1);
    }
    index
}

#[derive(Clone, Copy)]
enum LexicalState {
    Normal,
    String,
    LineComment,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActiveBlock {
    kind: BlockKind,
    depth: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockKind {
    Macro,
    Repeat,
}

impl BlockKind {
    fn from_opener(mnemonic: &str) -> Option<Self> {
        if mnemonic.eq_ignore_ascii_case(".macro") {
            Some(Self::Macro)
        } else if is_repeat_opener(mnemonic) {
            Some(Self::Repeat)
        } else {
            None
        }
    }

    fn is_opener(self, mnemonic: &str) -> bool {
        match self {
            Self::Macro => mnemonic.eq_ignore_ascii_case(".macro"),
            Self::Repeat => is_repeat_opener(mnemonic),
        }
    }

    fn is_closer(self, mnemonic: &str) -> bool {
        match self {
            Self::Macro => mnemonic.eq_ignore_ascii_case(".endm"),
            Self::Repeat => mnemonic.eq_ignore_ascii_case(".endr"),
        }
    }
}

fn is_repeat_opener(mnemonic: &str) -> bool {
    [".rept", ".irp", ".irpc"]
        .iter()
        .any(|name| mnemonic.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syntax() -> Syntax {
        Syntax {
            slash_slash_comments: true,
            ..Syntax::gnu_default()
        }
    }

    #[test]
    fn new_and_default_trackers_are_complete() {
        let tracker = MacroBlockTracker::new();
        assert_eq!(tracker, MacroBlockTracker::default());
        assert_eq!(tracker.completeness(), BlockCompleteness::Complete);
        assert!(tracker.completeness().is_complete());
        assert!(!BlockCompleteness::Incomplete.is_complete());
    }

    #[test]
    fn macro_nesting_is_incremental_and_case_insensitive() {
        let mut tracker = MacroBlockTracker::new();
        assert_eq!(
            tracker
                .observe_chunk("label: .MaCrO outer\n.MACRO inner\n", syntax())
                .unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker.observe_chunk(".eNdM\n", syntax()).unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker.observe_chunk(".ENDM\n", syntax()).unwrap(),
            BlockCompleteness::Complete
        );
    }

    #[test]
    fn every_repeat_opener_nests_in_repeat_captures() {
        for nested in [".rept 1", ".irp value,1", ".irpc char,a"] {
            let mut tracker = MacroBlockTracker::new();
            let chunk = alloc::format!(".rept 1; {nested}; .endr");
            assert_eq!(
                tracker.observe_chunk(&chunk, syntax()).unwrap(),
                BlockCompleteness::Incomplete,
                "nested opener: {nested}"
            );
            assert_eq!(
                tracker.observe_chunk(".endr", syntax()).unwrap(),
                BlockCompleteness::Complete,
                "nested opener: {nested}"
            );
        }
    }

    #[test]
    fn cross_kind_directives_are_ignored_inside_capture() {
        let mut tracker = MacroBlockTracker::new();
        assert_eq!(
            tracker
                .observe_chunk(".macro m; .rept 1; .endr", syntax())
                .unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker.observe_chunk(".endm", syntax()).unwrap(),
            BlockCompleteness::Complete
        );

        assert_eq!(
            tracker
                .observe_chunk(".irp x,1; .macro m; .endm", syntax())
                .unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker.observe_chunk(".endr", syntax()).unwrap(),
            BlockCompleteness::Complete
        );
    }

    #[test]
    fn multiple_semicolon_statements_close_and_reopen_captures() {
        let mut tracker = MacroBlockTracker::new();
        assert_eq!(
            tracker
                .observe_chunk(".macro first; .endm; .irpc c,xy", syntax())
                .unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker
                .observe_chunk(".endr; .macro second; .endm", syntax())
                .unwrap(),
            BlockCompleteness::Complete
        );
    }

    #[test]
    fn target_comments_and_quoted_text_do_not_open_blocks() {
        let arm_syntax = Syntax {
            comment_chars: "@",
            line_comment_chars: "#",
            ..Syntax::gnu_default()
        };
        let mut tracker = MacroBlockTracker::new();
        assert_eq!(
            tracker
                .observe_chunk(
                    "# .macro hidden; .endm\n/* .rept 1; .endr */\n.ascii \".macro x; .endm\"\n@ .irp x,1; .endr\n",
                    arm_syntax,
                )
                .unwrap(),
            BlockCompleteness::Complete
        );
        assert_eq!(
            tracker
                .observe_chunk("label: .macro visible @ .endm; ignored", arm_syntax)
                .unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker.observe_chunk(".endm", arm_syntax).unwrap(),
            BlockCompleteness::Complete
        );
    }

    #[test]
    fn character_constants_hide_separators_and_comment_markers() {
        let mut tracker = MacroBlockTracker::new();
        assert_eq!(
            tracker
                .observe_chunk(".byte ';; .macro visible", syntax())
                .unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker
                .observe_chunk(".byte '#; .byte '\\073; .endm", syntax())
                .unwrap(),
            BlockCompleteness::Complete
        );
    }

    #[test]
    fn lexical_state_handles_truncated_strings_and_character_escapes() {
        assert!(!block_comment_state_after("\"\\", syntax(), false));
        assert!(!block_comment_state_after("\"\\x", syntax(), false));
        let no_blocks = Syntax {
            block_comments: false,
            ..syntax()
        };
        assert!(!block_comment_state_after("/*", no_blocks, false));

        let mut continued = alloc::string::String::new();
        assert_eq!(
            reserve_continuation(&mut continued, usize::MAX)
                .unwrap_err()
                .kind(),
            ErrorKind::ExpansionLimit
        );
        assert_eq!(
            reserve_continuation(&mut continued, usize::MAX - 2)
                .unwrap_err()
                .kind(),
            ErrorKind::ExpansionLimit
        );

        for (text, expected) in [
            ("'\\\r\nx'", 6),
            ("'\\\nx'", 5),
            ("'", 1),
            ("'\\", 2),
            ("'\\1", 3),
            ("'\\18", 3),
            ("'\\123'", 6),
            ("'\\xg", 3),
            ("'\\x2f", 5),
            ("'\\x2f'", 6),
            ("'\\q'", 4),
            ("'a'", 3),
        ] {
            assert_eq!(gas_character_end(text, 0), expected, "text: {text:?}");
        }
    }

    #[test]
    fn stray_and_cross_kind_closers_do_not_change_completeness() {
        let mut tracker = MacroBlockTracker::new();
        assert_eq!(
            tracker
                .observe_chunk(".endm; .endr; nop", syntax())
                .unwrap(),
            BlockCompleteness::Complete
        );
        tracker.observe_chunk(".macro m", syntax()).unwrap();
        assert_eq!(
            tracker.observe_chunk(".endr", syntax()).unwrap(),
            BlockCompleteness::Incomplete
        );
        tracker.observe_chunk(".endm", syntax()).unwrap();
        tracker.observe_chunk(".rept 1", syntax()).unwrap();
        assert_eq!(
            tracker.observe_chunk(".endm", syntax()).unwrap(),
            BlockCompleteness::Incomplete
        );
    }

    #[test]
    fn nesting_depth_uses_checked_arithmetic() {
        let mut tracker = MacroBlockTracker {
            active: Some(ActiveBlock {
                kind: BlockKind::Repeat,
                depth: u32::MAX,
            }),
            in_block_comment: false,
        };
        let error = tracker.observe_chunk(".irp value,1", syntax()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
        assert_eq!(tracker.active.unwrap().depth, u32::MAX);
    }

    #[test]
    fn multiline_block_comments_hide_macro_and_repeat_directives() {
        let mut tracker = MacroBlockTracker::new();
        assert_eq!(
            tracker.observe_chunk("/* opening\n", syntax()).unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker
                .observe_chunk(".macro hidden; .rept 1; .endr; .endm\n", syntax())
                .unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker
                .observe_chunk("*/\n.macro visible\n", syntax())
                .unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker.observe_chunk(".endm\n", syntax()).unwrap(),
            BlockCompleteness::Complete
        );
    }

    #[test]
    fn multiline_comments_cannot_close_active_captures() {
        for (open, hidden_close, close) in [
            (".macro m\n", ".endm; .endr\n", ".endm\n"),
            (".rept 1\n", ".endr; .endm\n", ".endr\n"),
        ] {
            let mut tracker = MacroBlockTracker::new();
            tracker.observe_chunk(open, syntax()).unwrap();
            tracker.observe_chunk("/*\n", syntax()).unwrap();
            assert_eq!(
                tracker.observe_chunk(hidden_close, syntax()).unwrap(),
                BlockCompleteness::Incomplete
            );
            assert_eq!(
                tracker
                    .observe_chunk(&alloc::format!("*/\n{close}"), syntax())
                    .unwrap(),
                BlockCompleteness::Complete
            );
        }
    }

    #[test]
    fn strings_characters_and_line_comments_do_not_start_block_comments() {
        let mut tracker = MacroBlockTracker::new();
        for chunk in [
            ".ascii \"/* not a comment\"\n",
            ".byte '/; .byte '\\x2f; .byte '\\057\n",
            "// /* not a comment\n",
            "# /* not a comment\n",
        ] {
            assert_eq!(
                tracker.observe_chunk(chunk, syntax()).unwrap(),
                BlockCompleteness::Complete,
                "chunk: {chunk:?}"
            );
        }
        assert_eq!(
            tracker.observe_chunk(".macro visible\n", syntax()).unwrap(),
            BlockCompleteness::Incomplete
        );
    }

    #[test]
    fn multiple_comments_and_target_policy_update_state_without_retaining_text() {
        let mut tracker = MacroBlockTracker::new();
        assert_eq!(
            tracker
                .observe_chunk("/* one */ nop; /* two\n", syntax())
                .unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker.observe_chunk(".macro hidden\n", syntax()).unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            tracker
                .observe_chunk("*/; .macro visible\n", syntax())
                .unwrap(),
            BlockCompleteness::Incomplete
        );

        let no_blocks = Syntax {
            block_comments: false,
            ..syntax()
        };
        let mut disabled = MacroBlockTracker::new();
        disabled.observe_chunk("/*\n", no_blocks).unwrap();
        assert_eq!(
            disabled
                .observe_chunk(".macro visible\n", no_blocks)
                .unwrap(),
            BlockCompleteness::Incomplete
        );

        // Toggle block comments off while currently inside a block comment,
        // scan a star inside a block comment, and scan a lone slash when // comments are enabled.
        let mut toggled = MacroBlockTracker::new();
        assert_eq!(
            toggled.observe_chunk("/* open\n", syntax()).unwrap(),
            BlockCompleteness::Incomplete
        );
        assert_eq!(
            toggled.observe_chunk("*/\n", no_blocks).unwrap(),
            BlockCompleteness::Complete
        );
        let mut slash_syntax = syntax();
        slash_syntax.slash_slash_comments = true;
        assert_eq!(
            toggled
                .observe_chunk("/* a * b */ a / b\n", slash_syntax)
                .unwrap(),
            BlockCompleteness::Complete
        );
    }
}

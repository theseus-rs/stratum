//! Per-target lexical policy.
//!
//! GAS configures its lexer per target in `gas/config/tc-*.c` through tables such as
//! `comment_chars`, `line_comment_chars`, and `line_separator_chars`. [`Syntax`] captures the
//! subset of that policy the lexer needs, so a single scanner can serve every ISA family.

/// The lexical policy used to scan a source file.
///
/// Construct the common ELF default with [`Syntax::gnu_default`], then adjust individual
/// fields, or build one directly. All fields are public so target backends can describe their
/// own conventions without a builder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syntax {
    /// Characters that begin a comment running to end of line, anywhere on the line
    /// (for example `#` on most ELF targets).
    pub comment_chars: &'static str,
    /// Characters that begin a comment only when they are the first non-blank character on a
    /// line (for example `#` cpp markers, or `*` on some targets).
    pub line_comment_chars: &'static str,
    /// Characters that separate statements within a single physical line (for example `;`).
    pub statement_separators: &'static str,
    /// Additional characters that may begin a symbol name.
    ///
    /// GNU's common syntax includes `$`; targets may add characters such as MMIX's `:` and
    /// begin-only `@`, or remove `$` while retaining it as a continuation character.
    pub symbol_start_chars: &'static str,
    /// Additional characters that may continue a symbol name.
    pub symbol_continue_chars: &'static str,
    /// Whether `/* ... */` block comments are recognized.
    pub block_comments: bool,
    /// Whether `//` begins a line comment.
    pub slash_slash_comments: bool,
}

impl Syntax {
    /// The common GNU ELF default: `#` line comments, `;` statement separators, and
    /// `/* ... */` block comments, with GNU's common `$` symbol character enabled.
    #[must_use]
    pub const fn gnu_default() -> Self {
        Self {
            comment_chars: "#",
            line_comment_chars: "#",
            statement_separators: ";",
            symbol_start_chars: "$",
            symbol_continue_chars: "$",
            block_comments: true,
            slash_slash_comments: false,
        }
    }

    /// Returns `true` if `ch` begins a comment that runs to end of line, given whether the
    /// scanner is positioned at the first non-blank character of the line.
    #[must_use]
    pub fn is_comment_char(&self, ch: char, at_line_start: bool) -> bool {
        self.comment_chars.contains(ch) || (at_line_start && self.line_comment_chars.contains(ch))
    }

    /// Returns `true` if `ch` separates statements within a line.
    #[must_use]
    pub fn is_statement_separator(&self, ch: char) -> bool {
        self.statement_separators.contains(ch)
    }

    /// Returns `true` if `ch` may begin a symbol name.
    #[must_use]
    pub fn is_symbol_start(&self, ch: char) -> bool {
        !ch.is_ascii()
            || ch.is_ascii_alphabetic()
            || ch == '_'
            || ch == '.'
            || self.symbol_start_chars.contains(ch)
    }

    /// Returns `true` if `ch` may continue a symbol name.
    #[must_use]
    pub fn is_symbol_continue(&self, ch: char) -> bool {
        !ch.is_ascii()
            || ch.is_ascii_alphanumeric()
            || ch == '_'
            || ch == '.'
            || self.symbol_continue_chars.contains(ch)
    }
}

impl Default for Syntax {
    fn default() -> Self {
        Self::gnu_default()
    }
}

#[cfg(test)]
mod tests {
    use super::Syntax;

    #[test]
    fn default_matches_gnu_default() {
        assert_eq!(Syntax::default(), Syntax::gnu_default());
    }

    #[test]
    fn comment_classification_respects_line_start() {
        let mut syntax = Syntax::gnu_default();
        syntax.comment_chars = "!";
        syntax.line_comment_chars = "*";
        assert!(syntax.is_comment_char('!', false));
        assert!(syntax.is_comment_char('!', true));
        assert!(!syntax.is_comment_char('*', false));
        assert!(syntax.is_comment_char('*', true));
        assert!(!syntax.is_comment_char('#', true));
    }

    #[test]
    fn separators_and_symbol_classes() {
        let syntax = Syntax::gnu_default();
        assert!(syntax.is_statement_separator(';'));
        assert!(!syntax.is_statement_separator(','));

        assert!(syntax.is_symbol_start('a'));
        assert!(syntax.is_symbol_start('_'));
        assert!(syntax.is_symbol_start('.'));
        assert!(syntax.is_symbol_start('$'));
        assert!(syntax.is_symbol_start('é'));
        assert!(!syntax.is_symbol_start('1'));
        assert!(syntax.is_symbol_continue('1'));
        assert!(syntax.is_symbol_continue('é'));
        assert!(!syntax.is_symbol_continue('-'));
    }

    #[test]
    fn symbol_start_and_continue_classes_are_independent() {
        let syntax = Syntax {
            symbol_start_chars: "$@",
            symbol_continue_chars: "$:",
            ..Syntax::gnu_default()
        };
        assert!(syntax.is_symbol_start('$'));
        assert!(syntax.is_symbol_start('@'));
        assert!(syntax.is_symbol_continue('$'));
        assert!(!syntax.is_symbol_continue('@'));
        assert!(!syntax.is_symbol_start(':'));
        assert!(syntax.is_symbol_continue(':'));
    }
}

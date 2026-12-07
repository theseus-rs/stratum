//! Parameter substitution within macro and iteration bodies.
//!
//! [`Subst`] rewrites a single body statement, replacing `\param`, `\@`, `\+`, `\()`, and — in
//! altmacro mode — bare parameter references and the `&` separator. It performs no source
//! indexing: the statement is walked at checked UTF-8 byte boundaries.

use crate::error::expansion_limit_from_reserve;
use crate::text::{char_at, gas_character_end, ident_end, is_ident_start};
use crate::{Error, ErrorKind, Result};
use alloc::string::{String, ToString};

/// A substitution context for one expansion level.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Subst<'a> {
    /// Parameter bindings in formal declaration order, mapping name to substituted value.
    pub params: &'a [(String, String)],
    /// Name-sorted indices into `params` for ordinary macro invocations.
    ///
    /// Iteration substitutions have at most one binding and use the trivial lookup path.
    pub parameter_index: Option<&'a [usize]>,
    /// The value substituted for `\@` (the macro expansion counter).
    pub at: u64,
    /// The value substituted for `\+` (the iteration counter), if this level defines one.
    pub plus: Option<u64>,
    /// Whether altmacro bare-name substitution and `&` deletion are active.
    pub altmacro: bool,
}

impl Subst<'_> {
    /// Looks up a parameter value by name.
    fn lookup(&self, name: &str) -> Option<&str> {
        if let Some(indices) = self.parameter_index {
            let position = indices.partition_point(|index| {
                self.params
                    .get(*index)
                    .is_some_and(|(key, _)| key.as_str() < name)
            });
            let index = *indices.get(position)?;
            return self
                .params
                .get(index)
                .filter(|(key, _)| key == name)
                .map(|(_, value)| value.as_str());
        }
        self.params
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Returns `text` with all substitutions applied, rejecting a result larger than `limit`.
    ///
    /// The exact byte length is checked before allocating. This matters for recursive macros: a
    /// parameter can double at each expansion level, so checking only after constructing the
    /// complete statement would permit an allocation much larger than the engine's output budget.
    pub(crate) fn apply(&self, text: &str, limit: usize) -> Result<String> {
        let output_len = self.output_len(text, limit)?;
        let mut out = String::new();
        out.try_reserve_exact(output_len)
            .map_err(expansion_limit_from_reserve)?;
        let mut i = 0;
        let mut in_string = false;
        while let Some(c) = char_at(text, i) {
            if c == '\'' && !in_string {
                let end = gas_character_end(text, i);
                out.push_str(text.get(i..end).unwrap_or("'"));
                i = end;
                continue;
            }
            if c == '\\' {
                i = self.backslash(text, i, &mut out);
                continue;
            }
            if c == '"' {
                if in_string && char_at(text, i + 1) == Some('"') {
                    out.push(c);
                    out.push(c);
                    i += 2;
                    continue;
                }
                in_string = !in_string;
                out.push(c);
                i += 1;
                continue;
            }
            if self.altmacro && !in_string {
                if c == '&' {
                    i += 1;
                    continue;
                }
                if is_ident_start(c) {
                    i = self.bare_ident(text, i, &mut out);
                    continue;
                }
            }
            out.push(c);
            i += c.len_utf8();
        }
        debug_assert_eq!(out.len(), output_len);
        Ok(out)
    }

    /// Computes the exact substituted byte length without materializing the result.
    fn output_len(&self, text: &str, limit: usize) -> Result<usize> {
        let mut length = 0usize;
        let mut i = 0;
        let mut in_string = false;
        while let Some(c) = char_at(text, i) {
            let (bytes, next) = if c == '\'' && !in_string {
                let end = gas_character_end(text, i);
                (end.saturating_sub(i), end)
            } else if c == '\\' {
                self.backslash_len(text, i)
            } else if c == '"' {
                if in_string && char_at(text, i + 1) == Some('"') {
                    (2, i + 2)
                } else {
                    in_string = !in_string;
                    (1, i + 1)
                }
            } else if self.altmacro && !in_string {
                if c == '&' {
                    (0, i + 1)
                } else if is_ident_start(c) {
                    self.bare_ident_len(text, i)
                } else {
                    (c.len_utf8(), i + c.len_utf8())
                }
            } else {
                (c.len_utf8(), i + c.len_utf8())
            };
            length = length
                .checked_add(bytes)
                .filter(|total| *total <= limit)
                .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
            i = next;
        }
        Ok(length)
    }

    /// Handles a `\`-prefixed sequence starting at `i`; returns the next index.
    fn backslash(&self, text: &str, i: usize, out: &mut String) -> usize {
        match char_at(text, i + 1) {
            None => {
                out.push('\\');
                i + 1
            }
            Some('@') => {
                out.push_str(&self.at.to_string());
                i + 2
            }
            Some('+') => {
                match self.plus {
                    Some(value) => out.push_str(&value.to_string()),
                    None => out.push_str("\\+"),
                }
                i + 2
            }
            Some('(') if char_at(text, i + 2) == Some(')') => i + 3,
            Some(n) if is_ident_start(n) => {
                let end = ident_end(text, i + 1);
                let name = text.get(i + 1..end).unwrap_or("");
                if let Some(value) = self.lookup(name) {
                    out.push_str(value);
                } else {
                    out.push('\\');
                    out.push_str(name);
                }
                end
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
                i + 1 + other.len_utf8()
            }
        }
    }

    /// Computes the emitted byte length and next index for a backslash sequence.
    fn backslash_len(&self, text: &str, i: usize) -> (usize, usize) {
        match char_at(text, i + 1) {
            None => (1, i + 1),
            Some('@') => (decimal_len(self.at), i + 2),
            Some('+') => (self.plus.map_or(2, decimal_len), i + 2),
            Some('(') if char_at(text, i + 2) == Some(')') => (0, i + 3),
            Some(n) if is_ident_start(n) => {
                let end = ident_end(text, i + 1);
                let name = text.get(i + 1..end).unwrap_or("");
                (self.lookup(name).map_or(name.len() + 1, str::len), end)
            }
            Some(other) => (1 + other.len_utf8(), i + 1 + other.len_utf8()),
        }
    }

    /// Handles a bare identifier (altmacro mode) starting at `i`; returns the next index.
    fn bare_ident(&self, text: &str, i: usize, out: &mut String) -> usize {
        let end = ident_end(text, i);
        let name = text.get(i..end).unwrap_or("");
        if let Some(value) = self.lookup(name) {
            out.push_str(value);
        } else {
            out.push_str(name);
        }
        end
    }

    /// Computes the emitted byte length and next index for an altmacro bare identifier.
    fn bare_ident_len(&self, text: &str, i: usize) -> (usize, usize) {
        let end = ident_end(text, i);
        let name = text.get(i..end).unwrap_or("");
        (self.lookup(name).map_or(name.len(), str::len), end)
    }
}

/// Returns the number of ASCII decimal digits in `value`.
fn decimal_len(mut value: u64) -> usize {
    let mut length = 1;
    while value >= 10 {
        value /= 10;
        length += 1;
    }
    length
}

#[cfg(test)]
mod tests {
    use super::Subst;
    use crate::ErrorKind;
    use crate::alloc_prelude::*;

    fn params(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn substitutes_named_parameters() {
        let p = params(&[("a", "1"), ("b", "2")]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: false,
        };
        assert_eq!(subst.apply("add \\a, \\b", 8).unwrap(), "add 1, 2");
    }

    #[test]
    fn unknown_named_parameter_stays_literal() {
        let p = params(&[]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: false,
        };
        assert_eq!(subst.apply("\\nope", 5).unwrap(), "\\nope");
    }

    #[test]
    fn counter_and_iteration_and_empty_separator() {
        let p = params(&[("base", "store"), ("length", "l")]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 17,
            plus: Some(3),
            altmacro: false,
        };
        assert_eq!(
            subst
                .apply("\\base\\().\\length \\@ \\+", usize::MAX)
                .unwrap(),
            "store.l 17 3"
        );
    }

    #[test]
    fn iteration_counter_literal_without_context() {
        let p = params(&[]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: false,
        };
        assert_eq!(subst.apply("\\+", 2).unwrap(), "\\+");
    }

    #[test]
    fn backslash_other_and_trailing() {
        let p = params(&[]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: false,
        };
        let expected = "\\\\ \\1 end\\";
        assert_eq!(
            subst.apply("\\\\ \\1 end\\", expected.len()).unwrap(),
            expected
        );
    }

    #[test]
    fn substitutes_inside_strings_by_backslash_only() {
        let p = params(&[("bar", "B")]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: true,
        };
        assert_eq!(subst.apply("\"\\bar bar\"", 7).unwrap(), "\"B bar\"");
    }

    #[test]
    fn apostrophe_character_constants_suppress_all_substitution() {
        let p = params(&[("c", "x"), ("name", "expanded")]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 7,
            plus: Some(3),
            altmacro: true,
        };
        let input = "'\\c '\\@ '\\+ 'name name \\c";
        let expected = "'\\c '\\@ '\\+ 'name expanded x";
        assert_eq!(subst.apply(input, expected.len()).unwrap(), expected);
    }

    #[test]
    fn altmacro_preserves_escaped_and_doubled_quotes() {
        let p = params(&[("l", "foo")]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: true,
        };
        assert_eq!(
            subst.apply("\"a\\\" l&\" l&", 12).unwrap(),
            "\"a\\\" l&\" foo"
        );
        assert_eq!(
            subst.apply("\"a\"\" l&\" l&", 12).unwrap(),
            "\"a\"\" l&\" foo"
        );
    }

    #[test]
    fn altmacro_bare_names_and_ampersand() {
        let p = params(&[("l", "foo")]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: true,
        };
        assert_eq!(subst.apply("l&:", 4).unwrap(), "foo:");
        assert_eq!(subst.apply("other", 5).unwrap(), "other");
    }

    #[test]
    fn rejects_substitution_before_crossing_byte_limit() {
        let p = params(&[("value", "12345678")]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: false,
        };
        assert_eq!(subst.apply("x\\value", 9).unwrap(), "x12345678");
        assert_eq!(
            subst.apply("x\\value", 8).unwrap_err().kind(),
            ErrorKind::ExpansionLimit
        );
    }

    #[test]
    fn substitution_limit_counts_utf8_bytes() {
        let p = params(&[("value", "é")]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: false,
        };
        assert_eq!(subst.apply("\\value", 2).unwrap(), "é");
        assert_eq!(
            subst.apply("\\value", 1).unwrap_err().kind(),
            ErrorKind::ExpansionLimit
        );
    }

    #[test]
    fn shrinking_substitution_may_start_larger_than_limit() {
        let p = params(&[("long_parameter_name", "")]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: false,
        };
        assert_eq!(subst.apply("\\long_parameter_name", 0).unwrap(), "");
    }

    #[test]
    fn apostrophe_inside_string_and_unclosed_backslash_paren_are_literal() {
        let p = params(&[("x", "9")]);
        let subst = Subst {
            params: &p,
            parameter_index: None,
            at: 0,
            plus: None,
            altmacro: false,
        };
        assert_eq!(subst.apply("\"'\" \\(x", 64).unwrap(), "\"'\" \\(x");
    }
}

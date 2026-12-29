//! Parsing of C literal spellings into HIR literal values.

use crate::alloc_prelude::*;
use crate::lower::{CDataModel, CLowering, IntegerRank};
use stratum_arena::Symbol as CSymbol;
use stratum_c_ast::{
    CNode, CNodeId, CharEncoding, decode_char_literal, parse_integer, parse_integer_suffix,
};
use stratum_diagnostics::{Diagnostic, Label, Span};
use stratum_hir::{IntRank, IntWidth};

impl CLowering<'_> {
    /// Parses a C integer-constant spelling (e.g. `0x1Fu`, `010`, `42L`) into its value and
    /// C11-selected integer type `(signed, width)`.
    ///
    /// On failure a diagnostic is emitted and `(0, (true, int_width))` is returned.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "retained for unit tests; production lowering uses parse_int_literal_with_rank"
        )
    )]
    pub(crate) fn parse_int_literal(
        &mut self,
        sym: CSymbol,
        span: Span,
    ) -> crate::error::Result<(i128, (bool, IntWidth))> {
        let (value, ty, _) = self.parse_int_literal_with_rank(sym, span)?;
        Ok((value, ty))
    }

    /// Parses a C integer-constant spelling into `(value, (signed, width), rank)`.
    ///
    /// On failure a diagnostic is emitted and `(0, (true, int_width), IntRank::Int)` is returned.
    pub(crate) fn parse_int_literal_with_rank(
        &mut self,
        sym: CSymbol,
        span: Span,
    ) -> crate::error::Result<(i128, (bool, IntWidth), IntRank)> {
        let raw = self.ast.resolve(sym)?;
        if let Some((value, _)) = parse_integer(raw)
            && let Some((signed, rank)) = select_int_literal_rank(raw, value, self.data_model)
        {
            let width = rank_width(rank, self.data_model);
            return Ok((value, (signed, width), hir_int_rank(rank)));
        }
        self.diagnostics.push(
            Diagnostic::error(format!("invalid integer constant `{raw}`"))
                .with_label(Label::new(span, "here")),
        );
        Ok((0, (true, self.data_model.int_width), IntRank::Int))
    }

    /// Parses and validates a C character-constant spelling (e.g. `'A'`, `'\n'`, `'\x41'`, or a
    /// pre-decoded code point from the parser) under `encoding` and the target data model.
    ///
    /// On failure a diagnostic is emitted and `0` is returned.
    pub(crate) fn parse_char_literal(
        &mut self,
        sym: CSymbol,
        encoding: CharEncoding,
        span: Span,
    ) -> crate::error::Result<u32> {
        let raw = self.ast.resolve(sym)?;
        if let Some(value) = decode_char_literal(raw)
            && char_value_fits_encoding(value, encoding, self.data_model)
        {
            return Ok(value);
        }
        self.diagnostics.push(
            Diagnostic::error(format!("invalid character constant `{raw}`"))
                .with_label(Label::new(span, "here")),
        );
        Ok(0)
    }

    /// Best-effort evaluation of an array-length expression (integer literals only, for now).
    pub(crate) fn const_array_len(&self, id: CNodeId) -> crate::error::Result<Option<u64>> {
        match self.ast.node(id) {
            CNode::IntLiteral(sym) => Ok(parse_integer(self.ast.resolve(*sym)?)
                .map(|(value, _)| value)
                .and_then(|v| u64::try_from(v).ok())),
            _ => Ok(None),
        }
    }
}

/// Best-effort evaluation of an array-length integer literal directly against `ast`.
pub(crate) fn const_array_len_opt(ast: &stratum_c_ast::CAst, id: CNodeId) -> Option<u64> {
    let CNode::IntLiteral(sym) = ast.node(id) else {
        return None;
    };
    let raw = ast.resolve(*sym).ok()?;
    let (value, _) = parse_integer(raw)?;
    u64::try_from(value).ok()
}

const fn char_value_fits_encoding(value: u32, encoding: CharEncoding, dm: CDataModel) -> bool {
    match encoding {
        CharEncoding::Utf8 => value <= 0xff,
        CharEncoding::Utf16 => value <= 0xffff,
        CharEncoding::Wide => {
            let (_, wchar_width, _) = dm.wchar_spec();
            let max_val = u64::MAX >> (64 - wchar_width.bits());
            (value as u64) <= max_val
        }
        CharEncoding::Narrow | CharEncoding::Utf32 => true,
    }
}

/// Selects the C11 §6.4.4.1 integer rank `(signed, rank)` for an integer constant spelling, or
/// returns `None` if the suffix is malformed or `value` is not representable in the target data
/// model.
pub(crate) fn select_int_literal_rank(
    raw: &str,
    value: i128,
    dm: CDataModel,
) -> Option<(bool, IntegerRank)> {
    if value < 0 {
        return None;
    }
    let digits = raw.trim_end_matches(['u', 'U', 'l', 'L']);
    let suffix = raw.get(digits.len()..).unwrap_or("");
    let (has_u, long_count) = parse_integer_suffix(suffix)?;
    let suffix_rank = match long_count {
        0 => IntegerRank::Int,
        1 => IntegerRank::Long,
        _ => IntegerRank::LongLong,
    };
    let is_decimal = !(digits.starts_with("0x")
        || digits.starts_with("0X")
        || (digits.starts_with('0') && digits.len() > 1));
    let candidates: &[(bool, IntegerRank)] = match (has_u, suffix_rank, is_decimal) {
        (false, IntegerRank::Int, true) => &[
            (true, IntegerRank::Int),
            (true, IntegerRank::Long),
            (true, IntegerRank::LongLong),
        ],
        (false, IntegerRank::Int, false) => &[
            (true, IntegerRank::Int),
            (false, IntegerRank::Int),
            (true, IntegerRank::Long),
            (false, IntegerRank::Long),
            (true, IntegerRank::LongLong),
        ],
        (true, IntegerRank::Int, _) => &[(false, IntegerRank::Int), (false, IntegerRank::Long)],
        (false, IntegerRank::Long, true) => {
            &[(true, IntegerRank::Long), (true, IntegerRank::LongLong)]
        }
        (false, IntegerRank::Long, false) => &[
            (true, IntegerRank::Long),
            (false, IntegerRank::Long),
            (true, IntegerRank::LongLong),
        ],
        (true, IntegerRank::Long, _) => &[(false, IntegerRank::Long)],
        (false, _, _) => &[(true, IntegerRank::LongLong)],
        (true, _, _) => &[],
    };
    for &(signed, rank) in candidates {
        if fits_int(value, signed, rank_width(rank, dm)) {
            return Some((signed, rank));
        }
    }
    fits_int(value, false, dm.long_long_width).then_some((false, IntegerRank::LongLong))
}

/// Selects the C11 §6.4.4.1 integer type `(signed, width)` for an integer constant spelling.
#[cfg(test)]
pub(crate) fn select_int_literal_type(raw: &str, value: i128, dm: CDataModel) -> (bool, IntWidth) {
    let (signed, rank) = select_int_literal_rank(raw, value, dm).unwrap();
    (signed, rank_width(rank, dm))
}

const fn hir_int_rank(rank: IntegerRank) -> IntRank {
    match rank {
        IntegerRank::Char => IntRank::Char,
        IntegerRank::Short => IntRank::Short,
        IntegerRank::Int => IntRank::Int,
        IntegerRank::Long => IntRank::Long,
        IntegerRank::LongLong => IntRank::LongLong,
    }
}

const fn rank_width(rank: IntegerRank, dm: CDataModel) -> IntWidth {
    match rank {
        IntegerRank::Int => dm.int_width,
        IntegerRank::Long => dm.long_width,
        _ => dm.long_long_width,
    }
}

const fn fits_int(value: i128, signed: bool, width: IntWidth) -> bool {
    let bits = width.bits();
    let max = if signed {
        (1_i128 << (bits - 1)) - 1
    } else {
        (1_i128 << bits) - 1
    };
    value <= max
}

#[cfg(test)]
mod tests {
    use super::CLowering;
    use stratum_c_ast::{CAst, CNode};
    use stratum_c_ast::{decode_char_literal, parse_integer};
    use stratum_diagnostics::{FileId, Span};

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    #[test]
    fn integer_parser_covers_bases_suffixes_and_invalid_digits() {
        assert_eq!(parse_integer(""), None);
        assert_eq!(parse_integer("0x10ul"), Some((16, true)));
        assert_eq!(parse_integer("0xzz"), None);
        assert_eq!(parse_integer("010"), Some((8, false)));
        assert_eq!(parse_integer("42"), Some((42, false)));
        assert_eq!(parse_integer("09"), None);
        assert_eq!(parse_integer("bad"), None);
    }

    #[test]
    fn character_parser_covers_numeric_plain_and_escape_spellings() {
        assert_eq!(decode_char_literal("65"), Some(65));
        assert_eq!(decode_char_literal("'A'"), Some(65));
        assert_eq!(decode_char_literal("'\\n'"), Some(u32::from(b'\n')));
        assert_eq!(decode_char_literal("'\\t'"), Some(u32::from(b'\t')));
        assert_eq!(decode_char_literal("'\\r'"), Some(u32::from(b'\r')));
        assert_eq!(decode_char_literal("'\\0'"), Some(0));
        assert_eq!(decode_char_literal("'\\\\'"), Some(u32::from(b'\\')));
        assert_eq!(decode_char_literal("'\\''"), Some(u32::from(b'\'')));
        assert_eq!(decode_char_literal("'\\\"'"), Some(u32::from(b'"')));
        assert_eq!(decode_char_literal("'\\?'"), Some(u32::from(b'?')));
        assert_eq!(decode_char_literal("'\\a'"), Some(0x07));
        assert_eq!(decode_char_literal("'\\b'"), Some(0x08));
        assert_eq!(decode_char_literal("'\\f'"), Some(0x0c));
        assert_eq!(decode_char_literal("'\\v'"), Some(0x0b));
        assert_eq!(decode_char_literal("'\\x41'"), Some(65));
        assert_eq!(decode_char_literal("'\\101'"), Some(65));
        assert_eq!(decode_char_literal("'\\12x'"), Some(u32::from(b'\n')));
        assert_eq!(decode_char_literal("'\\z'"), None);
        assert_eq!(decode_char_literal("''"), None);
        assert_eq!(decode_char_literal("'"), None);
    }

    #[test]
    fn invalid_literals_record_diagnostics_and_default_values() {
        let mut ast = CAst::new();
        let int = ast.intern("09").unwrap();
        let ch = ast.intern("'\\z'").unwrap();
        let mut lowering = CLowering::new(&ast);

        assert_eq!(
            lowering.parse_int_literal(int, span()).unwrap(),
            (0, (true, stratum_hir::IntWidth::W32))
        );
        assert_eq!(
            lowering
                .parse_char_literal(ch, stratum_c_ast::CharEncoding::Narrow, span())
                .unwrap(),
            0
        );
        assert_eq!(lowering.diagnostics.len(), 2);
    }

    #[test]
    fn valid_literal_helpers_return_parsed_values() {
        let mut ast = CAst::new();
        let int = ast.intern("0x2a").unwrap();
        let ch = ast.intern("'\\x41'").unwrap();
        let len_sym = ast.intern("12").unwrap();
        let len = ast.alloc(CNode::IntLiteral(len_sym), span()).unwrap();
        let lowering = CLowering::new(&ast);
        let mut lowering = lowering;

        assert_eq!(
            lowering.parse_int_literal(int, span()).unwrap(),
            (42, (true, stratum_hir::IntWidth::W32))
        );
        assert_eq!(
            lowering
                .parse_char_literal(ch, stratum_c_ast::CharEncoding::Narrow, span())
                .unwrap(),
            65
        );
        assert_eq!(lowering.const_array_len(len).unwrap(), Some(12));
        assert!(lowering.diagnostics.is_empty());
    }

    #[test]
    fn const_array_len_ignores_non_integer_nodes() {
        let mut ast = CAst::new();
        let name = ast.intern("n").unwrap();
        let node = ast.alloc(CNode::Ident(name), span()).unwrap();
        let lowering = CLowering::new(&ast);

        assert_eq!(lowering.const_array_len(node).unwrap(), None);
    }

    #[test]
    fn select_int_literal_type_follows_c11_suffix_and_radix_rules() {
        use super::select_int_literal_type;
        use crate::lower::CDataModel;
        use stratum_hir::IntWidth;

        let lp64 = CDataModel::lp64();
        let ilp32 = CDataModel::ilp32();
        let avr16 = CDataModel::avr16();

        assert_eq!(select_int_literal_type("1", 1, lp64), (true, IntWidth::W32));
        assert_eq!(
            select_int_literal_type("1", 1, avr16),
            (true, IntWidth::W16)
        );
        assert_eq!(
            select_int_literal_type("1U", 1, lp64),
            (false, IntWidth::W32)
        );
        assert_eq!(
            select_int_literal_type("1u", 1, lp64),
            (false, IntWidth::W32)
        );
        assert_eq!(
            select_int_literal_type("1L", 1, lp64),
            (true, IntWidth::W64)
        );
        assert_eq!(
            select_int_literal_type("1l", 1, lp64),
            (true, IntWidth::W64)
        );
        assert_eq!(
            select_int_literal_type("1L", 1, ilp32),
            (true, IntWidth::W32)
        );
        assert_eq!(
            select_int_literal_type("1UL", 1, ilp32),
            (false, IntWidth::W32)
        );
        assert_eq!(
            select_int_literal_type("1LL", 1, lp64),
            (true, IntWidth::W64)
        );
        assert_eq!(
            select_int_literal_type("1ULL", 1, lp64),
            (false, IntWidth::W64)
        );
        assert_eq!(
            select_int_literal_type("0xffffffff", 0xffff_ffff, lp64),
            (false, IntWidth::W32)
        );
        assert_eq!(
            select_int_literal_type("0Xffffffff", 0xffff_ffff, lp64),
            (false, IntWidth::W32)
        );
        assert_eq!(
            select_int_literal_type("037777777777", 0xffff_ffff, lp64),
            (false, IntWidth::W32)
        );
        assert_eq!(
            select_int_literal_type("4294967295", 0xffff_ffff, lp64),
            (true, IntWidth::W64)
        );
        assert_eq!(
            select_int_literal_type("0xffffffffL", 0xffff_ffff, ilp32),
            (false, IntWidth::W32)
        );
        assert_eq!(
            select_int_literal_type("0xffffffffffffffff", i128::from(u64::MAX), lp64),
            (false, IntWidth::W64)
        );
        assert_eq!(
            select_int_literal_type("0xffffffffffffffffL", i128::from(u64::MAX), lp64),
            (false, IntWidth::W64)
        );
        assert_eq!(
            select_int_literal_type("0xffffffffffffffffLL", i128::from(u64::MAX), lp64),
            (false, IntWidth::W64)
        );
        assert_eq!(
            select_int_literal_type("18446744073709551615", i128::from(u64::MAX), lp64),
            (false, IntWidth::W64)
        );
        assert_eq!(
            super::select_int_literal_rank("18446744073709551616", i128::from(u64::MAX) + 1, lp64),
            None
        );
        assert_eq!(super::select_int_literal_rank("1uu", 1, lp64), None);
        assert_eq!(super::select_int_literal_rank("1lL", 1, lp64), None);
        assert_eq!(super::select_int_literal_rank("1", -1, lp64), None);
    }

    #[test]
    fn literal_edge_cases_cover_overflow_char_encodings_and_rank_mapping() {
        use super::{CDataModel, hir_int_rank};
        use crate::lower::IntegerRank;
        use stratum_c_ast::CharEncoding;
        use stratum_hir::IntRank;

        let mut ast = CAst::new();
        let overflow = ast.intern("4294967296").unwrap();
        let ch_ascii = ast.intern("'a'").unwrap();
        let ch_256 = ast.intern("256").unwrap();
        let ch_65536 = ast.intern("65536").unwrap();
        let mut narrow_dm = CDataModel::llp64();
        narrow_dm.long_long_width = stratum_hir::IntWidth::W32;
        let mut lowering = CLowering::with_data_model(&ast, narrow_dm);

        assert_eq!(
            lowering.parse_int_literal(overflow, span()).unwrap(),
            (0, (true, stratum_hir::IntWidth::W32))
        );
        assert_eq!(
            lowering
                .parse_char_literal(ch_ascii, CharEncoding::Utf8, span())
                .unwrap(),
            u32::from(b'a')
        );
        assert_eq!(
            lowering
                .parse_char_literal(ch_256, CharEncoding::Utf8, span())
                .unwrap(),
            0
        );
        assert_eq!(
            lowering
                .parse_char_literal(ch_ascii, CharEncoding::Utf16, span())
                .unwrap(),
            u32::from(b'a')
        );
        assert_eq!(
            lowering
                .parse_char_literal(ch_65536, CharEncoding::Utf16, span())
                .unwrap(),
            0
        );
        assert_eq!(
            lowering
                .parse_char_literal(ch_ascii, CharEncoding::Wide, span())
                .unwrap(),
            u32::from(b'a')
        );
        assert_eq!(
            lowering
                .parse_char_literal(ch_65536, CharEncoding::Wide, span())
                .unwrap(),
            0
        );
        assert_eq!(
            lowering
                .parse_char_literal(ch_65536, CharEncoding::Utf32, span())
                .unwrap(),
            65536
        );
        assert_eq!(lowering.diagnostics.len(), 4);

        assert_eq!(hir_int_rank(IntegerRank::Char), IntRank::Char);
        assert_eq!(hir_int_rank(IntegerRank::Short), IntRank::Short);
        assert_eq!(hir_int_rank(IntegerRank::Int), IntRank::Int);
        assert_eq!(hir_int_rank(IntegerRank::Long), IntRank::Long);
        assert_eq!(hir_int_rank(IntegerRank::LongLong), IntRank::LongLong);
    }
}

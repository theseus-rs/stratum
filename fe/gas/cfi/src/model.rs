//! The collected debug model and the lightly-modeled tertiary directives.
//!
//! [`DebugModel`] is the output of [`process`](crate::process()): the per-function CFI [`Fde`]s,
//! the line-table [`LineProgram`], and the tertiary directives that are recognized and stored but
//! whose full byte encoding is deferred to a later stage.

use crate::alloc_prelude::*;
use crate::cfi::Fde;
use crate::line::LineProgram;

/// A `.cfi_sections` declaration.
///
/// The section names (for example `.eh_frame`, `.debug_frame`, `.sframe`) are stored verbatim;
/// deciding which sections to actually emit is deferred to a later stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfiSections {
    /// The requested section names, in source order.
    pub sections: Vec<String>,
}

/// Which stabs directive produced a [`Stab`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StabKind {
    /// `.stabs "string", type, other, desc, value`.
    Stabs,
    /// `.stabn type, other, desc, value`.
    Stabn,
    /// `.stabd type, other, desc`.
    Stabd,
}

/// A stabs debug directive, recognized and stored with its raw operand text.
///
/// Stabs encoding is deferred: the operand text is preserved verbatim for a later stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stab {
    /// Which stabs directive this is.
    pub kind: StabKind,
    /// The raw operand text following the directive.
    pub operands: String,
}

/// A `.gnu_attribute tag, value` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnuAttribute {
    /// The attribute tag.
    pub tag: i128,
    /// The attribute value.
    pub value: i128,
    /// A named attribute tag, when the source did not use a numeric tag.
    pub tag_name: Option<String>,
    /// A string-valued attribute, preserved after escape decoding.
    pub value_string: Option<String>,
    /// A symbolic value, when the source did not use a numeric or string value.
    pub value_symbol: Option<String>,
}

/// The neutral debug model extracted from GAS source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DebugModel {
    /// The per-function CFI frame descriptions, in source order.
    pub fdes: Vec<Fde>,
    /// The DWARF line-table program.
    pub lines: LineProgram,
    /// The most recent `.cfi_sections` declaration, if any (tertiary, deferred encoding).
    pub cfi_sections: Option<CfiSections>,
    /// Recognized stabs directives (tertiary, deferred encoding).
    pub stabs: Vec<Stab>,
    /// Recognized `.gnu_attribute` directives (tertiary, deferred encoding).
    pub gnu_attributes: Vec<GnuAttribute>,
}

impl DebugModel {
    /// Returns `true` if no CFI or debug-line directives were recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fdes.is_empty()
            && self.lines.is_empty()
            && self.cfi_sections.is_none()
            && self.stabs.is_empty()
            && self.gnu_attributes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{CfiSections, DebugModel, GnuAttribute, Stab, StabKind};
    use crate::alloc_prelude::*;

    #[test]
    fn empty_model_reports_empty() {
        let model = DebugModel::default();
        assert!(model.is_empty());
    }

    #[test]
    fn tertiary_types_format_and_compare() {
        let sections = CfiSections {
            sections: vec![String::from(".eh_frame")],
        };
        assert!(format!("{sections:?}").contains("eh_frame"));

        let stab = Stab {
            kind: StabKind::Stabd,
            operands: String::from("68,0,1"),
        };
        assert_eq!(stab.kind, StabKind::Stabd);
        assert_ne!(StabKind::Stabs, StabKind::Stabn);

        let attribute = GnuAttribute {
            tag: 4,
            value: 1,
            tag_name: None,
            value_string: None,
            value_symbol: None,
        };
        assert_eq!(attribute.tag, 4);

        let model = DebugModel {
            cfi_sections: Some(sections),
            stabs: vec![stab.clone()],
            gnu_attributes: vec![attribute],
            ..DebugModel::default()
        };
        assert!(!model.is_empty());

        // Each individual section of DebugModel makes is_empty() false.
        let span = stratum_diagnostics::Span::new(stratum_diagnostics::FileId::from_raw(0), 0, 1);
        let with_fde = DebugModel {
            fdes: vec![crate::cfi::Fde {
                simple: false,
                instructions: Vec::new(),
                start_span: span,
                end_span: span,
            }],
            ..DebugModel::default()
        };
        assert!(!with_fde.is_empty());

        let with_lines = DebugModel {
            lines: crate::line::LineProgram {
                mark_labels: Some(true),
                ..crate::line::LineProgram::default()
            },
            ..DebugModel::default()
        };
        assert!(!with_lines.is_empty());

        let with_stab = DebugModel {
            stabs: vec![stab],
            ..DebugModel::default()
        };
        assert!(!with_stab.is_empty());
    }
}

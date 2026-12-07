//! Neutral models for GAS DWARF line-table directives (`.file`, `.loc`, `.loc_mark_labels`).
//!
//! These map onto the OIR `SourceFileRecord` / `LineRecord` structures once instruction
//! addresses are known: a [`FileEntry`] becomes a source-file record and each [`LocEntry`] becomes
//! a line record for the address range it introduces.

use crate::alloc_prelude::*;
use stratum_diagnostics::Span;

/// A source file declared by `.file`.
///
/// The default `.file "name"` form yields an entry with no [`number`](FileEntry::number); the
/// DWARF2/DWARF5 `.file fileno [dir] "name"` forms record the explicit file index and any
/// directory component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// The DWARF file index, or `None` for the default (non-DWARF) `.file "name"` form.
    pub number: Option<u32>,
    /// The file name.
    pub name: String,
    /// The directory component, present only for the DWARF5 `.file fileno dir name` form.
    pub directory: Option<String>,
    /// Optional DWARF5 `md5 value` operand, preserved verbatim.
    pub md5: Option<String>,
    /// The source span of the `.file` directive.
    pub span: Span,
}

/// Non-numeric `view` forms carried by a `.loc` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocView {
    /// `view -0`: reset the view in this row.
    Reset,
    /// `view label`: let the assembler bind the view label.
    Label(String),
}

/// The per-row state machine options carried by a `.loc` directive.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocOptions {
    /// `basic_block`: sets the `basic_block` register.
    pub basic_block: bool,
    /// `prologue_end`: sets the `prologue_end` register.
    pub prologue_end: bool,
    /// `epilogue_begin`: sets the `epilogue_begin` register.
    pub epilogue_begin: bool,
    /// `is_stmt value`: sets the `is_stmt` register, if present.
    pub is_stmt: Option<bool>,
    /// `isa value`: sets the `isa` register, if present.
    pub isa: Option<u32>,
    /// `discriminator value`: sets the `discriminator` register, if present.
    pub discriminator: Option<u32>,
    /// `view value`: sets the `view` register, if present.
    pub view: Option<i128>,
    /// Non-numeric `view` forms (`-0` reset or label), if present.
    pub view_extra: Option<LocView>,
}

/// A source location declared by `.loc fileno line [column] [options...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocEntry {
    /// The DWARF file index this location refers to.
    pub file: u32,
    /// The 1-based source line.
    pub line: u32,
    /// The 1-based source column, if given.
    pub column: Option<u32>,
    /// The line-program state-machine options.
    pub options: LocOptions,
    /// The source span of the `.loc` directive.
    pub span: Span,
}

/// A source-order change to GAS's label-marking line-table policy.
///
/// When enabled, a label reached while a `.loc` row is active introduces another row at the
/// label address with the `basic_block` flag set.  Retaining every transition (rather than only
/// the final value) is necessary because compilers can bracket individual code regions with
/// `.loc_mark_labels`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkLabelsEntry {
    /// Whether subsequent labels create line-table rows.
    pub enabled: bool,
    /// The source span of the `.loc_mark_labels` directive.
    pub span: Span,
}

/// The collected line-table program: the file table and the ordered `.loc` locations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineProgram {
    /// File declarations, in source order.
    pub files: Vec<FileEntry>,
    /// Location entries, in source order.
    pub locations: Vec<LocEntry>,
    /// Source-order `.loc_mark_labels 0|1` state transitions.
    pub mark_label_events: Vec<MarkLabelsEntry>,
    /// The most recent `.loc_mark_labels 0|1` setting, if any.
    ///
    /// This compatibility summary mirrors the last entry in [`mark_label_events`](Self::mark_label_events).
    pub mark_labels: Option<bool>,
}

impl LineProgram {
    /// Returns `true` if no line directives were recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
            && self.locations.is_empty()
            && self.mark_label_events.is_empty()
            && self.mark_labels.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::{FileEntry, LineProgram, LocEntry, LocOptions, LocView, MarkLabelsEntry};
    use crate::alloc_prelude::*;
    use stratum_diagnostics::{FileId, Span};

    fn span() -> Span {
        Span::new(FileId::from_raw(0), 0, 1)
    }

    #[test]
    fn empty_program_reports_empty() {
        let program = LineProgram::default();
        assert!(program.is_empty());
    }

    #[test]
    fn non_empty_program_and_option_defaults() {
        let mut program = LineProgram::default();
        program.files.push(FileEntry {
            number: Some(1),
            name: String::from("a.c"),
            directory: None,
            md5: None,
            span: span(),
        });
        program.locations.push(LocEntry {
            file: 1,
            line: 2,
            column: Some(3),
            options: LocOptions::default(),
            span: span(),
        });
        program.mark_label_events.push(MarkLabelsEntry {
            enabled: true,
            span: span(),
        });
        program.mark_labels = Some(true);
        assert!(!program.is_empty());
        assert_eq!(program.locations.first().map(|loc| loc.line), Some(2));
        let options = LocOptions::default();
        assert!(!options.basic_block);
        assert_eq!(options.view, None);
        assert_eq!(options.view_extra, None);
        let label = LocView::Label(String::from("v"));
        assert_ne!(label, LocView::Reset);

        // Each field individually makes LineProgram non-empty.
        let with_loc = LineProgram {
            locations: vec![LocEntry {
                file: 1,
                line: 2,
                column: None,
                options: LocOptions::default(),
                span: span(),
            }],
            ..LineProgram::default()
        };
        assert!(!with_loc.is_empty());

        let with_mark = LineProgram {
            mark_label_events: vec![MarkLabelsEntry {
                enabled: true,
                span: span(),
            }],
            ..LineProgram::default()
        };
        assert!(!with_mark.is_empty());
    }
}

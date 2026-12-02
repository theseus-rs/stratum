//! Neutral models for GAS call-frame-information (`.cfi_*`) directives.
//!
//! A function's unwind information is modeled as an [`Fde`] (frame description entry): the
//! ordered list of [`CfiInstruction`]s recorded between `.cfi_startproc` and `.cfi_endproc`.
//! Register operands are DWARF register numbers and offsets are signed byte counts, matching the
//! DWARF CFI semantics that GAS lowers these directives to.
//!
//! Because instruction addresses are not known at this stage, each [`CfiInstruction`] carries a
//! symbolic [`advance`](CfiInstruction::advance) index — a monotonically increasing marker that a
//! later integration step maps onto real code offsets — instead of a concrete address.

use crate::alloc_prelude::*;
use stratum_diagnostics::Span;

/// A DWARF register number, as used by CFI directive operands.
pub type Register = u32;

/// A personality routine reference from `.cfi_personality encoding [, exp]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Personality {
    /// The `DW_EH_PE_*` encoding byte.
    pub encoding: u8,
    /// The raw operand expression text, or `None` when the encoding is `0xff` (`DW_EH_PE_omit`).
    ///
    /// The text is preserved verbatim because it may reference a symbol that is not yet defined.
    pub expr: Option<String>,
}

/// An LSDA (language-specific data area) reference from `.cfi_lsda encoding [, exp]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lsda {
    /// The `DW_EH_PE_*` encoding byte.
    pub encoding: u8,
    /// The raw operand expression text, or `None` when the encoding is `0xff` (`DW_EH_PE_omit`).
    pub expr: Option<String>,
}

/// A typed item inside `.cfi_escape`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfiEscapeKind {
    /// A single byte expression.
    Byte,
    /// `data2(expression)`.
    Data2,
    /// `data4(expression)`.
    Data4,
    /// `data8(expression)`.
    Data8,
    /// `addr(expression)`.
    Addr,
    /// `sleb128(expression)`.
    Sleb128,
    /// `uleb128(expression)`.
    Uleb128,
}

/// One expression item from `.cfi_escape`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfiEscapeItem {
    /// The item form requested by the source.
    pub kind: CfiEscapeKind,
    /// The raw expression text.
    pub expression: String,
}

/// A single CFI operation, faithfully mirroring one GAS `.cfi_*` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CfiOp {
    /// `.cfi_def_cfa register, offset`: CFA is `register + offset`.
    DefCfa {
        /// CFA base register.
        register: Register,
        /// Offset added to the register.
        offset: i128,
    },
    /// `.cfi_def_cfa_register register`: change the CFA base register, keeping the offset.
    DefCfaRegister {
        /// New CFA base register.
        register: Register,
    },
    /// `.cfi_def_cfa_offset offset`: set the absolute CFA offset, keeping the register.
    DefCfaOffset {
        /// New absolute CFA offset.
        offset: i128,
    },
    /// `.cfi_adjust_cfa_offset delta`: add `delta` to the current CFA offset.
    AdjustCfaOffset {
        /// Relative change applied to the CFA offset.
        delta: i128,
    },
    /// `.cfi_offset register, offset`: the previous `register` is saved at CFA + offset.
    Offset {
        /// The saved register.
        register: Register,
        /// Offset from the CFA.
        offset: i128,
    },
    /// `.cfi_rel_offset register, offset`: previous `register` saved at offset from the CFA
    /// register (rather than the CFA itself).
    RelOffset {
        /// The saved register.
        register: Register,
        /// Offset from the current CFA register.
        offset: i128,
    },
    /// `.cfi_register register1, register2`: previous `register` is saved in `in_register`.
    RegisterIn {
        /// The saved register (`register1`).
        register: Register,
        /// The register holding its previous value (`register2`).
        in_register: Register,
    },
    /// `.cfi_restore register`: restore `register`'s rule to its `.cfi_startproc` state.
    Restore {
        /// The restored register.
        register: Register,
    },
    /// `.cfi_undefined register`: the previous value of `register` can no longer be restored.
    Undefined {
        /// The affected register.
        register: Register,
    },
    /// `.cfi_same_value register`: `register` has the same value as in the previous frame.
    SameValue {
        /// The affected register.
        register: Register,
    },
    /// `.cfi_remember_state`: push the current register rule set onto the implicit stack.
    RememberState,
    /// `.cfi_restore_state`: pop the register rule set previously pushed.
    RestoreState,
    /// `.cfi_return_column register`: change the return-address column.
    ReturnColumn {
        /// The new return-address register.
        register: Register,
    },
    /// `.cfi_signal_frame`: mark the current function as a signal trampoline.
    SignalFrame,
    /// `.cfi_personality encoding [, exp]`: define the personality routine.
    Personality(Personality),
    /// `.cfi_lsda encoding [, exp]`: define the LSDA.
    Lsda(Lsda),
    /// `.cfi_escape b1, b2, ...`: raw bytes appended to the unwind info.
    Escape {
        /// The literal bytes, each masked to its low 8 bits as GAS does.
        bytes: Vec<u8>,
    },
    /// `.cfi_escape` containing symbolic or typed expression operands.
    EscapeExpressions {
        /// The escaped expression items, in source order.
        items: Vec<CfiEscapeItem>,
    },
    /// `.cfi_val_offset register, offset`: previous `register` value is CFA + offset.
    ValOffset {
        /// The register whose previous value is described.
        register: Register,
        /// Offset from the CFA.
        offset: i128,
    },
    /// `.cfi_val_encoded_addr register, encoding, label`.
    ValEncodedAddr {
        /// The register whose current value is the encoded label.
        register: Register,
        /// The `DW_EH_PE_*` encoding byte.
        encoding: u8,
        /// The raw label or expression text.
        label: String,
    },
    /// `.cfi_window_save`: SPARC register window has been saved.
    WindowSave,
    /// `.cfi_personality_id id`: compact-unwind personality index.
    PersonalityId {
        /// The compact-unwind personality id.
        id: i128,
    },
    /// `.cfi_fde_data [opcode1 [, ...]]`: compact-unwind FDE opcodes.
    FdeData {
        /// Raw opcode expressions, in source order.
        opcodes: Vec<String>,
    },
    /// `.cfi_inline_lsda [align]`: start inline LSDA data.
    InlineLsda {
        /// Optional power-of-two alignment.
        align: Option<i128>,
    },
}

/// A CFI operation together with the symbolic code location it applies at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfiInstruction {
    /// A monotonically increasing marker identifying this operation's code location.
    ///
    /// This is **not** a byte offset: instruction addresses are unknown at this stage. A later
    /// integration step replaces the marker with the real code delta from the function start.
    pub advance: u32,
    /// The operation performed.
    pub op: CfiOp,
    /// The source span of the directive that produced this operation.
    pub span: Span,
}

/// A frame description entry: the CFI program for one function.
///
/// Built between `.cfi_startproc` and `.cfi_endproc`. Maps onto a frame description in the OIR
/// `DebugInfo` once instruction addresses are assigned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fde {
    /// Whether `.cfi_startproc simple` was used (suppressing GAS's architecture-default initial
    /// CFI instructions).
    pub simple: bool,
    /// The span of the opening `.cfi_startproc` directive.
    pub start_span: Span,
    /// The span of the closing `.cfi_endproc` directive.
    ///
    /// Together with [`start_span`](Self::start_span), this lets the integration stage map the
    /// symbolic CFI program onto the laid-out machine-code range without guessing a function
    /// name.
    pub end_span: Span,
    /// The ordered CFI operations recorded for this function.
    pub instructions: Vec<CfiInstruction>,
}

impl Fde {
    /// Returns `true` if any `.cfi_signal_frame` was recorded for this function.
    #[must_use]
    pub fn is_signal_frame(&self) -> bool {
        self.instructions
            .iter()
            .any(|instruction| matches!(instruction.op, CfiOp::SignalFrame))
    }
}

#[cfg(test)]
mod tests {
    use super::{CfiEscapeItem, CfiEscapeKind, CfiInstruction, CfiOp, Fde, Lsda, Personality};
    use crate::alloc_prelude::*;
    use stratum_diagnostics::{FileId, Span};

    fn span() -> Span {
        Span::new(FileId::from_raw(0), 0, 1)
    }

    #[test]
    fn fde_reports_signal_frame() {
        let fde = Fde {
            simple: true,
            start_span: span(),
            end_span: span(),
            instructions: vec![
                CfiInstruction {
                    advance: 0,
                    op: CfiOp::DefCfaOffset { offset: 8 },
                    span: span(),
                },
                CfiInstruction {
                    advance: 1,
                    op: CfiOp::SignalFrame,
                    span: span(),
                },
            ],
        };
        assert!(fde.is_signal_frame());
        assert!(fde.simple);
    }

    #[test]
    fn fde_without_signal_frame() {
        let fde = Fde {
            simple: false,
            start_span: span(),
            end_span: span(),
            instructions: vec![CfiInstruction {
                advance: 0,
                op: CfiOp::RememberState,
                span: span(),
            }],
        };
        assert!(!fde.is_signal_frame());
    }

    #[test]
    fn op_variants_format_and_compare() {
        let personality = CfiOp::Personality(Personality {
            encoding: 0,
            expr: Some(String::from("__gxx_personality_v0")),
        });
        let lsda = CfiOp::Lsda(Lsda {
            encoding: 0xff,
            expr: None,
        });
        assert_ne!(personality, lsda);
        assert!(format!("{personality:?}").contains("Personality"));
        let clone = personality.clone();
        assert_eq!(personality, clone);
    }

    #[test]
    fn newer_op_variants_format_and_compare() {
        let item = CfiEscapeItem {
            kind: CfiEscapeKind::Data2,
            expression: String::from("label"),
        };
        let op = CfiOp::EscapeExpressions { items: vec![item] };
        assert!(format!("{op:?}").contains("EscapeExpressions"));
        assert_ne!(CfiEscapeKind::Byte, CfiEscapeKind::Addr);
        assert_ne!(CfiEscapeKind::Data4, CfiEscapeKind::Data8);
        assert_ne!(CfiEscapeKind::Sleb128, CfiEscapeKind::Uleb128);
    }
}

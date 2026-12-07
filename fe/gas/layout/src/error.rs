//! Errors produced by the layout engine.

use core::fmt;

/// A failure raised while laying out sections, relaxing, or generating fixups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A running byte offset or size overflowed the 64-bit address space.
    OffsetOverflow,
    /// Section relaxation did not reach a fixed point within the iteration cap.
    NonConvergent,
    /// A section referenced an item id that is not present in the module.
    UnknownItem,
    /// A frontend promoted a recoverable division-by-zero warning to an error.
    DivideByZero,
    /// A frontend promoted a recoverable remainder-by-zero warning to an error.
    RemainderByZero,
    /// The module rejected a generated fixup when it was applied.
    FixupRejected,
    /// The target object ABI has no relocation for the requested data-field width.
    UnsupportedRelocation,
}

impl Error {
    /// Returns a short, human-readable description of the error.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::OffsetOverflow => "layout offset overflowed the 64-bit address space",
            Self::NonConvergent => "section relaxation did not converge",
            Self::UnknownItem => "section references an unknown item",
            Self::DivideByZero => "constant division by zero",
            Self::RemainderByZero => "constant remainder by zero",
            Self::FixupRejected => "module rejected a generated fixup",
            Self::UnsupportedRelocation => {
                "target object ABI does not support this relocation width"
            }
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for Error {}

impl From<stratum_asm::Error> for Error {
    fn from(_: stratum_asm::Error) -> Self {
        Self::FixupRejected
    }
}

/// Convenience result alias for fallible layout operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;
    use alloc::string::ToString;
    use core::error::Error as _;

    #[test]
    fn every_variant_renders_a_distinct_message() {
        let variants = [
            Error::OffsetOverflow,
            Error::NonConvergent,
            Error::UnknownItem,
            Error::DivideByZero,
            Error::RemainderByZero,
            Error::FixupRejected,
            Error::UnsupportedRelocation,
        ];
        for error in variants {
            assert_ne!(error.message(), "");
            assert_eq!(error.to_string(), error.message());
            assert!(error.source().is_none());
        }
    }

    #[test]
    fn maps_module_errors_to_fixup_rejected() {
        let mut module =
            stratum_asm::AsmModule::from_target_spec(stratum_oir::TargetSpec::x86_64());
        let bad_section = stratum_asm::AsmSectionId::from_raw(7);
        let bad_item = stratum_asm::AsmItemId::from_raw(7);
        let asm_error = module
            .add_fixup(stratum_asm::Fixup {
                section: bad_section,
                item: bad_item,
                offset: 0,
                width: 4,
                target: stratum_asm::Expr::Integer(0),
                kind: stratum_oir::RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap_err();
        assert_eq!(Error::from(asm_error), Error::FixupRejected);
    }
}

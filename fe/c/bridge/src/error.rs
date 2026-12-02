use core::fmt;

/// Errors returned when lowering C AST to HIR or raising HIR back to C.
#[derive(Debug)]
pub enum Error {
    /// An underlying arena or interner capacity error.
    Arena(stratum_arena::Error),
    /// An error from the C AST context.
    Ast(stratum_c_ast::Error),
    /// An error from the HIR context.
    Hir(stratum_hir::Error),
    /// Lowering emitted diagnostics that prevented crossing [`HirBridge`](stratum_hir::HirBridge).
    LoweringDiagnostics,
    /// An unexpected C AST node kind was encountered in the named lowering context.
    UnexpectedAstNode(&'static str),
    /// An unexpected HIR node kind was encountered in the named raising context.
    UnexpectedHirNode(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arena(err) => write!(f, "{err}"),
            Self::Ast(err) => write!(f, "{err}"),
            Self::Hir(err) => write!(f, "{err}"),
            Self::LoweringDiagnostics => {
                write!(
                    f,
                    "lowering produced diagnostics that cannot cross HirBridge"
                )
            }
            Self::UnexpectedAstNode(context) => {
                write!(f, "unexpected AST node while lowering {context}")
            }
            Self::UnexpectedHirNode(context) => {
                write!(f, "unexpected HIR node while raising {context}")
            }
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Arena(err) => Some(err),
            Self::Ast(err) => Some(err),
            Self::Hir(err) => Some(err),
            Self::LoweringDiagnostics | Self::UnexpectedAstNode(_) | Self::UnexpectedHirNode(_) => {
                None
            }
        }
    }
}

impl From<stratum_arena::Error> for Error {
    fn from(err: stratum_arena::Error) -> Self {
        Self::Arena(err)
    }
}

impl From<stratum_c_ast::Error> for Error {
    fn from(err: stratum_c_ast::Error) -> Self {
        Self::Ast(err)
    }
}

impl From<stratum_hir::Error> for Error {
    fn from(err: stratum_hir::Error) -> Self {
        Self::Hir(err)
    }
}

/// Convenience result alias for `stratum_c_bridge` operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    #[test]
    fn display_and_source_cover_all_variants() {
        let cases = [
            Error::from(stratum_arena::Error::ArenaFull),
            Error::from(stratum_c_ast::Error::InconsistentNodeStorage),
            Error::from(stratum_hir::Error::from(stratum_arena::Error::ArenaFull)),
            Error::LoweringDiagnostics,
            Error::UnexpectedAstNode("unit test"),
            Error::UnexpectedHirNode("unit test"),
        ];

        for err in cases {
            assert_ne!(err.to_string(), "");
            if matches!(
                err,
                Error::LoweringDiagnostics
                    | Error::UnexpectedAstNode(_)
                    | Error::UnexpectedHirNode(_)
            ) {
                assert!(err.source().is_none());
            } else {
                assert!(err.source().is_some());
            }
        }
    }
}

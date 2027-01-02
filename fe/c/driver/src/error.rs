use core::fmt;

/// Errors returned by the C frontend driver pipeline.
#[derive(Debug)]
pub enum Error {
    /// An underlying arena or interner capacity error.
    Arena(stratum_arena::Error),
    /// A source-map lookup or registration error.
    Diagnostics(stratum_diagnostics::Error),
    /// An error during C-to-HIR lowering.
    Lowering(stratum_c_bridge::Error),
    /// An error during C parsing.
    Parser(stratum_c_parser::Error),
    /// An error during MIR lowering, optimization, or verification.
    Mir(stratum_mir::Error),
    /// An error during LIR lowering, allocation, or code generation.
    Lir(stratum_lir::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arena(err) => write!(f, "{err}"),
            Self::Diagnostics(err) => write!(f, "{err}"),
            Self::Lowering(err) => write!(f, "{err}"),
            Self::Parser(err) => write!(f, "{err}"),
            Self::Mir(err) => write!(f, "{err}"),
            Self::Lir(err) => write!(f, "{err}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Arena(err) => Some(err),
            Self::Diagnostics(err) => Some(err),
            Self::Lowering(err) => Some(err),
            Self::Parser(err) => Some(err),
            Self::Mir(err) => Some(err),
            Self::Lir(err) => Some(err),
        }
    }
}

impl From<stratum_arena::Error> for Error {
    fn from(err: stratum_arena::Error) -> Self {
        Self::Arena(err)
    }
}

impl From<stratum_diagnostics::Error> for Error {
    fn from(err: stratum_diagnostics::Error) -> Self {
        Self::Diagnostics(err)
    }
}

impl From<stratum_c_bridge::Error> for Error {
    fn from(err: stratum_c_bridge::Error) -> Self {
        Self::Lowering(err)
    }
}

impl From<stratum_c_parser::Error> for Error {
    fn from(err: stratum_c_parser::Error) -> Self {
        Self::Parser(err)
    }
}

impl From<stratum_mir::Error> for Error {
    fn from(err: stratum_mir::Error) -> Self {
        Self::Mir(err)
    }
}

impl From<stratum_lir::Error> for Error {
    fn from(err: stratum_lir::Error) -> Self {
        Self::Lir(err)
    }
}

/// Convenience result alias for `stratum_c_driver` operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    #[test]
    fn display_and_sources_forward_inner_errors() {
        let cases = [
            Error::from(stratum_arena::Error::ArenaFull),
            Error::from(stratum_diagnostics::Error::UnknownFile(
                stratum_diagnostics::FileId::from_raw(0),
            )),
            Error::from(stratum_c_bridge::Error::from(
                stratum_arena::Error::ArenaFull,
            )),
            Error::from(stratum_c_parser::Error::from(
                stratum_c_ast::Error::InconsistentNodeStorage,
            )),
            Error::from(stratum_mir::Error::Verify("bad mir".to_string())),
            Error::from(stratum_lir::Error::Verify("bad lir".to_string())),
        ];

        for err in cases {
            assert_ne!(err.to_string(), "");
            assert!(err.source().is_some());
        }
    }
}

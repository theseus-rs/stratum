use core::fmt;

/// Errors returned by the C parser.
#[derive(Debug)]
pub enum Error {
    /// An error while allocating or storing C AST nodes.
    Ast(stratum_c_ast::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ast(err) => write!(f, "{err}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Ast(err) => Some(err),
        }
    }
}

impl From<stratum_c_ast::Error> for Error {
    fn from(err: stratum_c_ast::Error) -> Self {
        Self::Ast(err)
    }
}

/// Convenience result alias for `stratum_c_parser` operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    #[test]
    fn display_and_source_forward_ast_error() {
        let err = Error::from(stratum_c_ast::Error::InconsistentNodeStorage);
        assert_ne!(err.to_string(), "");
        assert!(err.source().is_some());
    }
}

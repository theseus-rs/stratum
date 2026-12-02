use core::fmt;

/// Errors produced by the canonical assembly parser and printer.
#[derive(Debug)]
pub enum Error {
    /// Underlying ASM model error.
    Asm(stratum_asm::Error),
    /// Malformed source.
    Syntax(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Asm(err) => write!(f, "{err}"),
            Self::Syntax(what) => write!(f, "assembly syntax error: {what}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Asm(err) => Some(err),
            Self::Syntax(_) => None,
        }
    }
}

impl From<stratum_asm::Error> for Error {
    fn from(err: stratum_asm::Error) -> Self {
        Self::Asm(err)
    }
}

/// Convenience result alias for parser operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    #[test]
    fn display_is_specific() {
        assert_eq!(
            Error::Syntax("bad directive").to_string(),
            "assembly syntax error: bad directive"
        );
        let err = Error::from(stratum_asm::Error::UnknownSection);
        assert_eq!(err.to_string(), "unknown assembly section");
        assert!(err.source().is_some());
        assert!(Error::Syntax("bad directive").source().is_none());
    }
}

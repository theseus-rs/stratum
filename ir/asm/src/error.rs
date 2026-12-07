//! Error type shared by the assembly model and its future codecs.

use core::fmt;

/// Errors produced while building, validating, or bridging assembly modules.
#[derive(Debug)]
pub enum Error {
    /// An underlying arena or interner reached its capacity.
    Arena(stratum_arena::Error),
    /// An underlying OIR operation failed.
    Oir(stratum_oir::Error),
    /// A section id did not belong to the module.
    UnknownSection,
    /// An item id did not belong to the module.
    UnknownItem,
    /// A symbol id did not belong to the module.
    UnknownSymbol,
    /// A structural invariant was violated.
    Malformed(&'static str),
    /// A value did not fit the width required by the target.
    ValueOutOfRange(&'static str),
    /// The requested capability is recognized but not implemented yet.
    Unsupported(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arena(err) => write!(f, "{err}"),
            Self::Oir(err) => write!(f, "{err}"),
            Self::UnknownSection => write!(f, "unknown assembly section"),
            Self::UnknownItem => write!(f, "unknown assembly item"),
            Self::UnknownSymbol => write!(f, "unknown assembly symbol"),
            Self::Malformed(what) => write!(f, "malformed assembly: {what}"),
            Self::ValueOutOfRange(what) => write!(f, "value out of range: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Arena(err) => Some(err),
            Self::Oir(err) => Some(err),
            _ => None,
        }
    }
}

impl From<stratum_arena::Error> for Error {
    fn from(err: stratum_arena::Error) -> Self {
        Self::Arena(err)
    }
}

impl From<stratum_oir::Error> for Error {
    fn from(err: stratum_oir::Error) -> Self {
        Self::Oir(err)
    }
}

/// Convenience result alias for assembly operations.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::alloc_prelude::*;
    use core::error::Error as _;

    #[test]
    fn display_is_specific() {
        assert_eq!(
            Error::from(stratum_arena::Error::ArenaFull).to_string(),
            stratum_arena::Error::ArenaFull.to_string()
        );
        assert_eq!(
            Error::from(stratum_oir::Error::BadMagic).to_string(),
            stratum_oir::Error::BadMagic.to_string()
        );
        assert_eq!(
            Error::UnknownSection.to_string(),
            "unknown assembly section"
        );
        assert_eq!(Error::UnknownItem.to_string(), "unknown assembly item");
        assert_eq!(Error::UnknownSymbol.to_string(), "unknown assembly symbol");
        assert_eq!(
            Error::Malformed("bad operand").to_string(),
            "malformed assembly: bad operand"
        );
        assert_eq!(
            Error::ValueOutOfRange("immediate").to_string(),
            "value out of range: immediate"
        );
        assert_eq!(
            Error::Unsupported("encoder").to_string(),
            "unsupported: encoder"
        );
    }

    #[test]
    fn arena_errors_chain_as_source() {
        let err = Error::from(stratum_arena::Error::ArenaFull);
        assert!(err.source().is_some());
        let err = Error::from(stratum_oir::Error::BadMagic);
        assert!(err.source().is_some());
        assert!(Error::UnknownSection.source().is_none());
    }
}

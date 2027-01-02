//! Bidirectional bridge trait between MIR ([`MirModule`]) and LIR ([`LirModule`]).

use crate::error::Result;
use crate::model::LirModule;
use crate::target::LirTarget;
use stratum_mir::MirModule;

/// Bidirectional translation seam between target-neutral MIR and target-committed LIR.
///
/// Mirrors `stratum_hir::HirBridge` and [`MirBridge`](stratum_mir::MirBridge) at the
/// `MIR <-> LIR` boundary:
/// - [`lower_from_mir`](Self::lower_from_mir) commits target [`DataLayout`](stratum_mir::DataLayout),
///   stack frames, calling-convention roles, and SSA destruction into a verified [`LirModule`].
/// - [`raise_to_mir`](Self::raise_to_mir) reconstructs a verified [`MirModule`] from a
///   [`LirModule`], enabling lossless semantic round-trip verification via `MirInterpreter`.
pub trait LirBridge {
    /// Lowers `mir` into a verified [`LirModule`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`](crate::Error::Unsupported) for constructs outside the LIR
    /// target subset, or [`Error::Bridge`](crate::Error::Bridge) / [`Error::Verify`](crate::Error::Verify)
    /// if `mir` is malformed or incompatible with the target layout.
    fn lower_from_mir(&self, mir: &MirModule) -> Result<LirModule>;

    /// Raises `lir` back into a verified [`MirModule`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Verify`](crate::Error::Verify) or [`Error::Bridge`](crate::Error::Bridge)
    /// if `lir` cannot be reconstructed into valid MIR.
    fn raise_to_mir(&self, lir: &LirModule) -> Result<MirModule>;
}

/// Canonical bidirectional `MIR <-> LIR` bridge parameterized by [`LirTarget`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MirLirBridge {
    /// Committed target ABI and layout profile.
    pub target: LirTarget,
}

impl MirLirBridge {
    /// Creates a `MIR <-> LIR` bridge targeting `target`.
    #[must_use]
    pub const fn new(target: LirTarget) -> Self {
        Self { target }
    }
}

impl LirBridge for MirLirBridge {
    fn lower_from_mir(&self, mir: &MirModule) -> Result<LirModule> {
        crate::lower_mir::lower_mir_to_lir(mir, self.target)
    }

    fn raise_to_mir(&self, lir: &LirModule) -> Result<MirModule> {
        crate::raise_mir::raise_lir_to_mir(lir)
    }
}

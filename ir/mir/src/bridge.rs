//! Bidirectional bridge trait between HIR ([`HirContext`]) and MIR ([`MirModule`]).

use crate::error::Result;
use crate::layout::DataLayout;
use crate::model::MirModule;
use stratum_hir::HirContext;

/// Configuration options for lowering HIR into MIR.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LowerOptions {
    /// Optional target [`DataLayout`] attached to the produced [`MirModule`] and used when
    /// folding layout-dependent constants. When `None`, MIR remains strictly target-neutral.
    pub data_layout: Option<DataLayout>,
}

/// Bidirectional translation seam between a higher-level IR and [`MirModule`].
///
/// Mirrors [`HirBridge`](stratum_hir::HirBridge) at the `HIR <-> MIR` boundary:
/// - [`lower_from_hir`](Self::lower_from_hir) resolves and lowers a [`HirContext`] into a
///   verified SSA+CFG [`MirModule`].
/// - [`raise_to_hir`](Self::raise_to_hir) reconstructs structured [`HirContext`] from a
///   [`MirModule`], rejecting MIR-only constructs (`Invoke`, SIMD vectors) with explicit
///   [`Error::Unsupported`](crate::Error::Unsupported) errors.
pub trait MirBridge {
    /// Lowers `hir` into a [`MirModule`].
    ///
    /// # Errors
    ///
    /// Returns an error if HIR semantic resolution reports errors or lowering fails.
    fn lower_from_hir(&self, hir: &HirContext) -> Result<MirModule>;

    /// Raises `mir` back into a [`HirContext`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`](crate::Error::Unsupported) if `mir` contains constructs
    /// with no lossless HIR representation, or [`Error::Verify`](crate::Error::Verify) /
    /// [`Error::Bridge`](crate::Error::Bridge) on malformed input.
    fn raise_to_hir(&self, mir: &MirModule) -> Result<HirContext>;
}

/// Canonical bidirectional `HIR <-> MIR` bridge parameterized by [`LowerOptions`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HirMirBridge {
    /// Lowering configuration (including optional target [`DataLayout`]).
    pub options: LowerOptions,
}

impl HirMirBridge {
    /// Creates a target-neutral `HIR <-> MIR` bridge (`data_layout: None`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            options: LowerOptions { data_layout: None },
        }
    }

    /// Creates a `HIR <-> MIR` bridge configured with an explicit [`DataLayout`].
    #[must_use]
    pub const fn with_data_layout(layout: DataLayout) -> Self {
        Self {
            options: LowerOptions {
                data_layout: Some(layout),
            },
        }
    }

    /// Lowers `hir` using a precomputed [`stratum_hir::ResolvedHir`] into a [`MirModule`].
    ///
    /// # Errors
    ///
    /// Returns an error if `resolved` contains semantic errors, was resolved under a different
    /// target layout or integer/character ABI than `self.options.data_layout` / `hir`, or
    /// lowering fails.
    pub fn lower_resolved(
        &self,
        hir: &HirContext,
        resolved: &stratum_hir::ResolvedHir,
    ) -> Result<MirModule> {
        crate::lower_hir::lower_resolved_hir_to_mir(hir, resolved, self.options)
    }
}

impl MirBridge for HirMirBridge {
    fn lower_from_hir(&self, hir: &HirContext) -> Result<MirModule> {
        crate::lower_hir::lower_hir_to_mir(hir, self.options)
    }

    fn raise_to_hir(&self, mir: &MirModule) -> Result<HirContext> {
        crate::raise_hir::raise_mir_to_hir_with_layout(mir, self.options.data_layout)
    }
}

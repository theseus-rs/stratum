#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

mod case;
mod compare;
mod error;
mod hex;
mod isa;
mod manifest;
mod matrix;

pub use case::{CaseKind, Expectation, GoldenCase};
pub use compare::{
    ByteMismatch, compare_bytes, diff_report, render_mismatch, render_mismatch_context,
};
pub use error::{Error, ErrorKind, Result};
pub use isa::{
    AxisState, Coverage, GAS_ISA_FAMILIES, GAS_ISA_FAMILY_COUNT, GasIsaFamily, RUBRIC_AXIS_COUNT,
    Rubric, authoritative_targets, axis_state_count, coverage_count, family, fully_compliant_count,
    target_triple,
};
pub use manifest::{Manifest, parse_manifest, render_manifest};
pub use matrix::{
    COMPAT_SURFACE_COUNT, COMPAT_SURFACES, CompatFeature, CompatSurface, GAS_COMPAT_FEATURE_COUNT,
    GAS_COMPAT_FEATURES, compat_feature, feature_state_count, fully_compatible_surface_count,
    surface_feature_count, surface_is_complete, surface_state_count,
};

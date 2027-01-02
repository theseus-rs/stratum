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

mod cfi;
mod line;
mod operand_warnings;
mod options;
mod pipeline;

pub use options::Options;
pub use pipeline::{
    IncludeFile, IncludeLoader, IncludedSource, PipelineResult, assemble, assemble_with_includes,
};

pub use stratum_asm::{AsmModule, AsmTarget};
pub use stratum_diagnostics::Diagnostic;
pub use stratum_gas_conditionals::Environment;
pub use stratum_gas_directives::RiscvProfile;
pub use stratum_gas_layout::Layout;

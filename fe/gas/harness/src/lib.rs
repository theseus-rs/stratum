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

mod report;
mod run;

pub use report::{CaseResult, CaseStatus, HarnessReport};
pub use run::{AssembleOutput, run_case, run_manifest};

#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod codec;
mod tables;

use stratum_asm::{FamilyMetadata, IsaFamily, TableProvenance};

pub use codec::{Backend, backend};
pub use tables::{INSTRUCTION_FORMS, INSTRUCTIONS, operand_has_ext_word};

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum clean-room black-box specification (docs/provenance/cleanroom/pdp11.toml; audited in be/asm/pdp11/AUDIT.md)",
        license: "Clean-room black-box (cleanroom-black-box) neutral facts only (no third-party source or copyrighted prose)",
        baseline: "2026-12-02; cleanroom-black-box; verified against pdp11-aout-as 2.47.20260726 and SIMH PDP-11",
    },
    TableProvenance {
        source: "Stratum first-party PDP-11 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-02; cleanroom-black-box; stratum_asm_pdp11",
    },
];

/// Public metadata describing the PDP-11 target family and structured instruction table.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Pdp11,
    aliases: &["pdp11", "pdp-11"],
    modes: &["pdp11"],
    features: &[
        "base",
        "eis",
        "fis",
        "fpp",
        "cis",
        "mxps",
        "spl",
        "mfpt",
        "csm",
        "multiproc",
        "ucode",
        "raw",
    ],
    operand_kinds: &[
        "register",
        "immediate",
        "expression",
        "memory",
        "target-specific",
    ],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

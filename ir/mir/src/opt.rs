//! Composable MIR optimization pass manager and standard `O0`/`O1`/`O2` pipelines.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::model::{FuncId, MirModule};

/// Standard MIR optimization tiers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum OptLevel {
    /// No transformations.
    #[default]
    O0,
    /// Fast scalar + SSA cleanup (`sroa`, `mem2reg`, `simplify_cfg`, `sccp`, `inst_combine`, `dce`).
    O1,
    /// Full staged optimization pipeline including `gvn`, `licm`, `dse`, `inline`, `tco`, and
    /// bounded `loop_unroll`.
    O2,
}

impl OptLevel {
    /// Parses an optimization level from `"0"`, `"1"`, `"2"`, `"O0"`, `"O1"`, or `"O2"`.
    #[must_use]
    pub fn from_str_level(value: &str) -> Option<Self> {
        match value {
            "0" | "O0" | "o0" => Some(Self::O0),
            "1" | "O1" | "o1" => Some(Self::O1),
            "2" | "O2" | "o2" => Some(Self::O2),
            _ => None,
        }
    }
}

/// Identifier for each individual MIR optimization pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PassId {
    /// Scalar Replacement of Aggregates (`sroa`).
    Sroa,
    /// Dominance-frontier stack-slot SSA promotion (`mem2reg`).
    Mem2Reg,
    /// CFG simplification, block merging, and unused block-param pruning (`simplify_cfg`).
    SimplifyCfg,
    /// Sparse Conditional Constant Propagation (`sccp`).
    Sccp,
    /// Algebraic peephole simplification and constant folding (`inst_combine`).
    InstCombine,
    /// Dominator-scoped Global Value Numbering / CSE (`gvn`).
    Gvn,
    /// Loop-Invariant Code Motion (`licm`).
    Licm,
    /// Intra-block load forwarding and dead store elimination (`dse`).
    Dse,
    /// Aggressive Dead Code Elimination (`dce`).
    Dce,
    /// Cost-model function inlining (`inline`).
    Inline,
    /// Automatic tail-call optimization (`tco`).
    Tco,
    /// Bounded constant-trip loop unrolling (`loop_unroll`).
    LoopUnroll,
}

impl PassId {
    /// Canonical lowercase pass name used by CLI tools and diagnostics.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sroa => "sroa",
            Self::Mem2Reg => "mem2reg",
            Self::SimplifyCfg => "simplify_cfg",
            Self::Sccp => "sccp",
            Self::InstCombine => "inst_combine",
            Self::Gvn => "gvn",
            Self::Licm => "licm",
            Self::Dse => "dse",
            Self::Dce => "dce",
            Self::Inline => "inline",
            Self::Tco => "tco",
            Self::LoopUnroll => "loop_unroll",
        }
    }

    /// Parses a pass identifier from its canonical name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "sroa" => Some(Self::Sroa),
            "mem2reg" => Some(Self::Mem2Reg),
            "simplify_cfg" => Some(Self::SimplifyCfg),
            "sccp" => Some(Self::Sccp),
            "inst_combine" => Some(Self::InstCombine),
            "gvn" => Some(Self::Gvn),
            "licm" => Some(Self::Licm),
            "dse" => Some(Self::Dse),
            "dce" | "adce" => Some(Self::Dce),
            "inline" => Some(Self::Inline),
            "tco" => Some(Self::Tco),
            "loop_unroll" => Some(Self::LoopUnroll),
            _ => None,
        }
    }
}

/// Ordered sequence of MIR optimization passes with optional post-pass verification.
#[derive(Debug, Clone, Default)]
pub struct PassManager {
    passes: Vec<PassId>,
    verify_each: bool,
}

impl PassManager {
    /// Creates an empty pass manager.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            passes: Vec::new(),
            verify_each: false,
        }
    }

    /// Creates a pass manager preconfigured for `level`.
    #[must_use]
    pub fn for_level(level: OptLevel) -> Self {
        let passes = match level {
            OptLevel::O0 => Vec::new(),
            OptLevel::O1 => vec![
                PassId::Sroa,
                PassId::Mem2Reg,
                PassId::SimplifyCfg,
                PassId::Sccp,
                PassId::InstCombine,
                PassId::Dce,
                PassId::SimplifyCfg,
            ],
            OptLevel::O2 => vec![
                PassId::Sroa,
                PassId::Mem2Reg,
                PassId::SimplifyCfg,
                PassId::Sccp,
                PassId::InstCombine,
                PassId::Dse,
                PassId::Gvn,
                PassId::Dce,
                PassId::Inline,
                PassId::Sroa,
                PassId::Mem2Reg,
                PassId::SimplifyCfg,
                PassId::Licm,
                PassId::LoopUnroll,
                PassId::SimplifyCfg,
                PassId::Sccp,
                PassId::InstCombine,
                PassId::Gvn,
                PassId::Dse,
                PassId::Tco,
                PassId::Dce,
                PassId::SimplifyCfg,
            ],
        };
        Self {
            passes,
            verify_each: false,
        }
    }

    /// Appends a single pass to the pipeline.
    pub fn add_pass(&mut self, pass: PassId) -> &mut Self {
        self.passes.push(pass);
        self
    }

    /// Enables or disables running [`verify_module`](crate::verify_module) after every pass.
    pub const fn set_verify_each(&mut self, enable: bool) -> &mut Self {
        self.verify_each = enable;
        self
    }

    /// Returns the configured pass sequence.
    #[must_use]
    pub fn passes(&self) -> &[PassId] {
        &self.passes
    }

    /// Executes all configured passes over `module`, returning `true` if any pass modified IR.
    ///
    /// # Errors
    ///
    /// Returns an error if any pass or verification check fails.
    pub fn run(&self, module: &mut MirModule) -> Result<bool> {
        if self.verify_each && self.passes.is_empty() {
            crate::verify::verify_module(module)?;
        }
        let mut any_changed = false;
        for &pass in &self.passes {
            if run_pass(module, pass)? {
                any_changed = true;
            }
            if self.verify_each {
                crate::verify::verify_module(module)?;
            }
        }
        Ok(any_changed)
    }
}

/// Runs a single optimization pass over `module`.
///
/// # Errors
///
/// Returns an error if arena allocation fails during transformation.
pub fn run_pass(module: &mut MirModule, pass: PassId) -> Result<bool> {
    let changed = match pass {
        PassId::Inline => crate::opt_scalar::run_inline(module)?,
        PassId::Sroa => crate::opt_mem::run_sroa_module(module)?,
        PassId::Mem2Reg => crate::opt_mem::run_mem2reg_module(module)?,
        PassId::SimplifyCfg => run_each(module, |m, f| Ok(crate::opt_cfg::run_simplify_cfg(m, f)))?,
        PassId::Sccp => run_each(module, crate::opt_scalar::run_sccp)?,
        PassId::InstCombine => run_each(module, crate::opt_scalar::run_inst_combine)?,
        PassId::Gvn => run_each(module, |m, f| Ok(crate::opt_scalar::run_gvn(m, f)))?,
        PassId::Licm => run_each(module, |m, f| Ok(crate::opt_cfg::run_licm(m, f)))?,
        PassId::Dse => run_each(module, |m, f| Ok(crate::opt_mem::run_dse(m, f)))?,
        PassId::Dce => crate::opt_scalar::run_dce_module(module)?,
        PassId::Tco => crate::opt_cfg::run_tco_module(module),
        PassId::LoopUnroll => run_each(module, crate::opt_cfg::run_loop_unroll)?,
    };
    if changed {
        prune_dead_debug_values(module);
    }
    Ok(changed)
}

fn prune_dead_debug_values(module: &mut MirModule) {
    let fids: Vec<FuncId> = module.funcs().map(|(id, _)| id).collect();
    for fid in fids {
        let mut defined = stratum_utils::HashSet::default();
        let func = module.func(fid);
        for (_, bb) in &func.blocks {
            for &p in &bb.params {
                defined.insert(p);
            }
            for &iid in &bb.insts {
                if let Some(res) = func.inst(iid).result {
                    defined.insert(res);
                }
            }
        }
        module.debug_mut().retain_defined_values(fid, &defined);
    }
}

fn run_each(
    module: &mut MirModule,
    pass: fn(&mut MirModule, FuncId) -> Result<bool>,
) -> Result<bool> {
    let fids: Vec<FuncId> = module.funcs().map(|(id, _)| id).collect();
    let mut changed = false;
    for fid in fids {
        changed |= pass(module, fid)?;
    }
    Ok(changed)
}

/// Optimizes `module` using the standard pipeline for `level`.
///
/// # Errors
///
/// Returns an error if any optimization pass fails.
pub fn optimize(module: &mut MirModule, level: OptLevel) -> Result<bool> {
    PassManager::for_level(level).run(module)
}

/// Parses a comma-separated list of pass names (e.g. `"mem2reg,sccp,dce"`).
///
/// # Errors
///
/// Returns [`Error::Opt`] if the list is empty or any pass name is unknown.
pub fn parse_pass_list(spec: &str) -> Result<Vec<PassId>> {
    let mut out = Vec::new();
    for raw in spec.split(',') {
        let name = raw.trim();
        if name.is_empty() {
            continue;
        }
        let pass = PassId::from_name(name)
            .ok_or_else(|| Error::Opt(format!("unknown MIR pass `{name}`")))?;
        out.push(pass);
    }
    if out.is_empty() {
        return Err(Error::Opt("pass list cannot be empty".to_string()));
    }
    Ok(out)
}

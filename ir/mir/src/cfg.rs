//! Control-flow graph, dominator tree, dominance frontier, and natural loop analyses.
//!
//! Shared by the strict SSA verifier, optimization passes (`mem2reg`, `gvn`, `licm`,
//! `loop_unroll`, `simplify_cfg`), and structured CFG recovery in `MIR -> HIR` raising.

use crate::alloc_prelude::*;
use crate::model::{BlockId, MirFunction};
use core::ops::Index;
use stratum_utils::{HashMap, HashSet};

/// Precomputed CFG topology, reverse post-order (RPO), dominator tree, and dominance frontiers
/// for a [`MirFunction`].
#[derive(Debug, Clone)]
pub struct CfgAnalysis {
    /// Entry block id (if the function has a body).
    pub entry: Option<BlockId>,
    /// Reachable blocks in reverse post-order (entry first).
    pub rpo: Vec<BlockId>,
    /// Position of each reachable block in `rpo`.
    pub rpo_index: HashMap<BlockId, usize>,
    /// Unique reachable predecessors for each reachable block.
    pub preds: HashMap<BlockId, Vec<BlockId>>,
    /// Immediate dominator for each reachable block (entry dominates itself).
    pub idom: HashMap<BlockId, BlockId>,
    /// Children in the dominator tree for each reachable block.
    pub dom_children: HashMap<BlockId, Vec<BlockId>>,
    /// Euler-tour `(enter, exit)` timestamps over the dominator tree for `O(1)` dominance queries.
    dom_tour: HashMap<BlockId, (u32, u32)>,
}

impl CfgAnalysis {
    /// Computes CFG reachability, RPO, predecessors, and the dominator tree (Cooper-Harvey-Kennedy).
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "computes RPO, predecessor lists, dominator tree, and Euler tour in one cohesive pass"
    )]
    pub fn compute(func: &MirFunction) -> Self {
        let Some(entry) = func.entry else {
            return Self {
                entry: None,
                rpo: Vec::new(),
                rpo_index: HashMap::default(),
                preds: HashMap::default(),
                idom: HashMap::default(),
                dom_children: HashMap::default(),
                dom_tour: HashMap::default(),
            };
        };

        // Iterative DFS to compute post-order without risking stack overflow on deep CFGs.
        // Successor lists are materialized once per frame to avoid O(K^2) switch scans.
        let succs_of = |bb: BlockId| {
            func.block(bb)
                .terminator
                .as_ref()
                .map_or_else(Vec::new, crate::inst::Terminator::successors)
        };
        let mut visited = HashSet::default();
        let mut postorder = Vec::new();
        let mut stack: Vec<(BlockId, Vec<BlockId>, usize)> = vec![(entry, succs_of(entry), 0)];
        visited.insert(entry);
        while let Some((bb, succs, next_idx)) = stack.last_mut() {
            if *next_idx < succs.len() {
                let target = *succs.index(*next_idx);
                *next_idx += 1;
                if visited.insert(target) {
                    stack.push((target, succs_of(target), 0));
                }
            } else {
                let done = *bb;
                let _ = stack.pop();
                postorder.push(done);
            }
        }

        let mut rpo = postorder;
        rpo.reverse();
        let mut rpo_index = HashMap::default();
        let mut preds: HashMap<BlockId, Vec<BlockId>> = HashMap::default();
        for (idx, &bb) in rpo.iter().enumerate() {
            rpo_index.insert(bb, idx);
            preds.insert(bb, Vec::new());
        }
        let mut pred_seen: HashSet<(BlockId, BlockId)> = HashSet::default();
        for &bb in &rpo {
            if let Some(term) = &func.block(bb).terminator {
                term.for_each_target(|t| {
                    if pred_seen.insert((t.block, bb)) {
                        preds.entry(t.block).or_default().push(bb);
                    }
                });
            }
        }

        // Cooper-Harvey-Kennedy iterative dominator algorithm.
        let mut idom: HashMap<BlockId, BlockId> = HashMap::default();
        idom.insert(entry, entry);
        let mut changed = true;
        while changed {
            changed = false;
            for &bb in rpo.iter().skip(1) {
                let pred_list = preds.index(&bb);
                let mut new_idom: Option<BlockId> = None;
                for &p in pred_list {
                    if idom.contains_key(&p) {
                        new_idom = Some(match new_idom {
                            None => p,
                            Some(curr) => intersect(p, curr, &idom, &rpo_index),
                        });
                    }
                }
                let d = new_idom.unwrap_or(entry);
                if idom.get(&bb).copied() != Some(d) {
                    idom.insert(bb, d);
                    changed = true;
                }
            }
        }

        let mut dom_children: HashMap<BlockId, Vec<BlockId>> = HashMap::default();
        for &bb in &rpo {
            dom_children.insert(bb, Vec::new());
        }
        for &bb in rpo.iter().skip(1) {
            let parent = *idom.index(&bb);
            dom_children.entry(parent).or_default().push(bb);
        }

        // Iterative Euler tour over the dominator tree for O(1) dominance queries.
        let mut dom_tour: HashMap<BlockId, (u32, u32)> = HashMap::default();
        let mut timer = 0_u32;
        let mut tour_stack: Vec<(BlockId, usize)> = vec![(entry, 0)];
        dom_tour.insert(entry, (0, 0));
        while let Some((node, idx)) = tour_stack.last_mut() {
            let children = dom_children.index(node);
            if *idx < children.len() {
                let child = *children.index(*idx);
                *idx += 1;
                timer = timer.wrapping_add(1);
                dom_tour.insert(child, (timer, 0));
                tour_stack.push((child, 0));
            } else {
                let done = *node;
                let _ = tour_stack.pop();
                let enter = dom_tour.index(&done).0;
                dom_tour.insert(done, (enter, timer));
            }
        }

        Self {
            entry: Some(entry),
            rpo,
            rpo_index,
            preds,
            idom,
            dom_children,
            dom_tour,
        }
    }

    /// Returns `true` if `bb` is reachable from the function entry block.
    #[must_use]
    pub fn is_reachable(&self, bb: BlockId) -> bool {
        self.rpo_index.contains_key(&bb)
    }

    /// Returns `true` if `a` dominates `b` (including `a == b`).
    #[must_use]
    pub fn dominates(&self, a: BlockId, b: BlockId) -> bool {
        match (self.dom_tour.get(&a), self.dom_tour.get(&b)) {
            (Some(&(a_in, a_out)), Some(&(b_in, b_out))) => a_in <= b_in && b_out <= a_out,
            _ => false,
        }
    }

    /// Returns `true` if `a` strictly dominates `b` (`a != b && dominates(a, b)`).
    #[must_use]
    pub fn strictly_dominates(&self, a: BlockId, b: BlockId) -> bool {
        a != b && self.dominates(a, b)
    }

    /// Computes dominance frontiers for all reachable blocks (Cytron et al.).
    #[must_use]
    pub fn dominance_frontiers(&self) -> HashMap<BlockId, Vec<BlockId>> {
        let mut df: HashMap<BlockId, Vec<BlockId>> = HashMap::default();
        for &bb in &self.rpo {
            df.insert(bb, Vec::new());
        }
        let mut df_seen: HashSet<(BlockId, BlockId)> = HashSet::default();
        for &bb in &self.rpo {
            let pred_list = self.preds.index(&bb);
            if Some(bb) == self.entry {
                // Account for the implicit synthetic-root -> entry edge: any backedge into the
                // entry block makes `entry` a join point whose synthetic immediate dominator sits
                // above `entry` itself.
                if !pred_list.is_empty() {
                    for &p in pred_list {
                        let mut runner = Some(p);
                        while let Some(r) = runner {
                            if df_seen.insert((r, bb)) {
                                df.entry(r).or_default().push(bb);
                            }
                            runner = (r != bb).then(|| *self.idom.index(&r));
                        }
                    }
                }
            } else if pred_list.len() >= 2 {
                let bb_idom = *self.idom.index(&bb);
                for &p in pred_list {
                    let mut runner = p;
                    while runner != bb_idom {
                        if df_seen.insert((runner, bb)) {
                            df.entry(runner).or_default().push(bb);
                        }
                        runner = *self.idom.index(&runner);
                    }
                }
            }
        }
        df
    }

    /// Detects all natural loops keyed by loop header (back-edges `latch -> header` where
    /// `header` dominates `latch`).
    #[must_use]
    pub fn natural_loops(&self, func: &MirFunction) -> Vec<NaturalLoop> {
        let mut by_header: HashMap<BlockId, (Vec<BlockId>, HashSet<BlockId>)> = HashMap::default();
        let mut latch_seen: HashSet<(BlockId, BlockId)> = HashSet::default();
        for &bb in &self.rpo {
            if let Some(term) = &func.block(bb).terminator {
                term.for_each_target(|t| {
                    let succ = t.block;
                    if self.dominates(succ, bb) {
                        let entry = by_header
                            .entry(succ)
                            .or_insert_with(|| (Vec::new(), HashSet::default()));
                        if latch_seen.insert((succ, bb)) {
                            entry.0.push(bb);
                        }
                        entry.1.insert(succ);
                        let mut work = vec![bb];
                        while let Some(node) = work.pop() {
                            if entry.1.insert(node) {
                                for &p in self.preds.index(&node) {
                                    if !entry.1.contains(&p) {
                                        work.push(p);
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }
        let mut loops = Vec::new();
        for &bb in &self.rpo {
            if let Some((latches, body)) = by_header.remove(&bb) {
                let mut exits = Vec::new();
                let mut exit_seen: HashSet<BlockId> = HashSet::default();
                for &member in &self.rpo {
                    if body.contains(&member) {
                        func.block(member).for_each_successor(|succ| {
                            if !body.contains(&succ) && exit_seen.insert(succ) {
                                exits.push(succ);
                            }
                        });
                    }
                }
                loops.push(NaturalLoop {
                    header: bb,
                    latches,
                    body,
                    exits,
                });
            }
        }
        loops
    }
}

/// One natural loop discovered in a [`MirFunction`].
#[derive(Debug, Clone)]
pub struct NaturalLoop {
    /// Dominating loop header block.
    pub header: BlockId,
    /// Back-edge source blocks jumping to `header`.
    pub latches: Vec<BlockId>,
    /// All blocks belonging to this loop (including `header`).
    pub body: HashSet<BlockId>,
    /// Blocks outside `body` targeted by edges leaving `body`.
    pub exits: Vec<BlockId>,
}

fn intersect(
    mut a: BlockId,
    mut b: BlockId,
    idom: &HashMap<BlockId, BlockId>,
    rpo_index: &HashMap<BlockId, usize>,
) -> BlockId {
    while a != b {
        while rpo_index.index(&a) > rpo_index.index(&b) {
            a = *idom.index(&a);
        }
        while rpo_index.index(&b) > rpo_index.index(&a) {
            b = *idom.index(&b);
        }
    }
    a
}

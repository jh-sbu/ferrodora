//! Recover regions from the final local CFG without rewriting its edges.
mod tree;

use super::{BasicBlock, Function};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
pub use tree::BlockTree;

/// All back edges to one dominating header form a single natural loop.
#[derive(Debug, PartialEq, Eq)]
pub struct NaturalLoop {
    /// Blocks with an edge back to this header, in address order.
    pub latches: Vec<u64>,
    /// Immediately enclosing loop header.
    pub parent: Option<u64>,
}

/// Each nonempty arm is the dominator subtree of its entry block.
#[derive(Debug, PartialEq, Eq)]
pub struct Conditional {
    /// None when the taken edge goes directly to the join.
    pub taken: Option<u64>,
    /// None when the sequential edge goes directly to the join.
    pub fallthrough: Option<u64>,
    /// First common continuation, absent for arms with no shared exit block.
    pub join: Option<u64>,
}

#[derive(Debug)]
pub struct ControlFlowStructure<'a> {
    /// Rooted at the function entry.
    pub dominators: BlockTree,
    /// Rooted at a hidden exit. Blocks with no path to a terminal are
    /// conservatively treated as possible exits themselves.
    pub post_dominators: BlockTree,
    /// Natural loops keyed by header.
    pub loops: BTreeMap<u64, NaturalLoop>,
    /// Single-entry arms keyed by the conditional branch's block start.
    pub conditionals: BTreeMap<u64, Conditional>,
    nesting: BlockTree,
    blocks: &'a BTreeMap<u64, BasicBlock>,
}

impl Function {
    /// Analyze the stabilized CFG on demand. Calls stay inside their local blocks.
    pub fn structure(&self) -> ControlFlowStructure<'_> {
        ControlFlowStructure::build(self.entry, &self.blocks)
    }
}

impl<'a> ControlFlowStructure<'a> {
    fn build(entry: u64, blocks: &'a BTreeMap<u64, BasicBlock>) -> Self {
        let mut cfg = IndexedCfg::new(blocks);
        let root = cfg.index(entry);
        let parents = tree::immediate(root, &cfg.edges, &cfg.incoming);
        let dominators = BlockTree::new(&cfg.addresses, &parents);
        let order: Vec<_> = dominators
            .subtree(entry)
            .iter()
            .map(|&a| cfg.index(a))
            .collect();
        let (loops, nesting) = natural_loops(&cfg, &order, &dominators);
        let post_dominators = cfg.post_dominators();
        let conditionals = conditionals(
            blocks,
            &cfg,
            &order,
            &parents,
            &dominators,
            &post_dominators,
        );
        Self {
            dominators,
            post_dominators,
            loops,
            conditionals,
            nesting,
            blocks,
        }
    }

    /// The header and all member blocks, including nested loops.
    pub fn loop_body(&self, header: u64) -> &[u64] {
        if self.loops.contains_key(&header) {
            self.nesting.subtree(header)
        } else {
            &[]
        }
    }

    /// Edges (source, destination) leaving this loop, including exits from nested loops.
    pub fn loop_exits(&self, header: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.loop_body(header).iter().flat_map(move |&block| {
            self.blocks[&block]
                .successors()
                .filter(move |&target| !self.nesting.contains(header, target))
                .map(move |target| (block, target))
        })
    }

    /// Emit the immediate tree relationships and region boundaries in address order.
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        for &block in self.blocks.keys() {
            if let Some(parent) = self.dominators.parent(block) {
                writeln!(out, "idom:{block:x}={parent:x}")?;
            }
            if let Some(parent) = self.post_dominators.parent(block) {
                writeln!(out, "ipdom:{block:x}={parent:x}")?;
            }
            // Emit membership once even for deeply nested loops.
            if let Some(header) = self.nesting.parent(block) {
                writeln!(out, "enclosing-loop:{block:x}={header:x}")?;
            }
            if let Some(region) = self.loops.get(&block) {
                write!(out, "loop:{block:x}:latches=")?;
                for (i, latch) in region.latches.iter().enumerate() {
                    if i > 0 {
                        write!(out, ",")?;
                    }
                    write!(out, "{latch:x}")?;
                }
                writeln!(out)?;
            }
            if let Some(region) = self.conditionals.get(&block) {
                for (name, target) in [
                    ("taken", region.taken),
                    ("fallthrough", region.fallthrough),
                    ("join", region.join),
                ] {
                    if let Some(target) = target {
                        writeln!(out, "if:{block:x}:{name}={target:x}")?;
                    }
                }
            }
        }
        Ok(())
    }
}

// Dense indices keep graph walks independent of the target address width.
struct IndexedCfg {
    addresses: Vec<u64>,
    edges: Vec<Vec<usize>>,
    incoming: Vec<Vec<usize>>,
}

impl IndexedCfg {
    fn new(blocks: &BTreeMap<u64, BasicBlock>) -> Self {
        let addresses: Vec<_> = blocks.keys().copied().collect();
        let n = addresses.len();
        let mut edges = vec![vec![]; n];
        let mut incoming = vec![vec![]; n];
        for (i, block) in blocks.values().enumerate() {
            for target in block.successors() {
                let j = addresses.binary_search(&target).unwrap();
                edges[i].push(j);
                incoming[j].push(i);
            }
        }
        Self {
            addresses,
            edges,
            incoming,
        }
    }

    fn index(&self, address: u64) -> usize {
        self.addresses.binary_search(&address).unwrap()
    }

    // Reverse the graph and start at a virtual exit. A block with no path
    // to any terminal gets its own edge to that exit. This avoids arbitrarily
    // picking a join inside a closed cycle or ignoring an endless alternative.
    fn post_dominators(&mut self) -> BlockTree {
        let Self {
            addresses,
            edges,
            incoming,
        } = self;
        let exit = addresses.len();
        let mut pending: Vec<_> = (0..exit).filter(|&i| edges[i].is_empty()).collect();
        let mut reaches_exit = vec![false; exit];
        while let Some(i) = pending.pop() {
            if !std::mem::replace(&mut reaches_exit[i], true) {
                pending.extend(&incoming[i]);
            }
        }
        edges.push(vec![]);
        incoming.push(vec![]);
        for i in 0..exit {
            if edges[i].is_empty() || !reaches_exit[i] {
                incoming[exit].push(i);
                edges[i].push(exit);
            }
        }
        let parents = tree::immediate(exit, incoming, edges);
        edges.pop();
        for i in incoming.pop().unwrap() {
            edges[i].pop();
        }
        BlockTree::new(addresses, &parents)
    }
}

fn natural_loops(
    cfg: &IndexedCfg,
    order: &[usize],
    dom: &BlockTree,
) -> (BTreeMap<u64, NaturalLoop>, BlockTree) {
    let IndexedCfg {
        addresses,
        incoming,
        ..
    } = cfg;
    let n = addresses.len();
    let mut loops = BTreeMap::new();
    let mut parents = vec![n; n];
    let mut representative: Vec<_> = (0..n).collect();
    // Inner headers first. Once a loop is complete, its only possible
    // external entry is the header. Collapse it for subsequent searches,
    // retaining the uncompressed parents for membership and nesting.
    for &h in order.iter().rev() {
        let header = addresses[h];
        let mut pending: Vec<_> = incoming[h]
            .iter()
            .copied()
            .filter(|&i| dom.contains(header, addresses[i]))
            .collect();
        if pending.is_empty() {
            continue;
        }
        let latches = pending.iter().map(|&i| addresses[i]).collect();
        loops.insert(
            header,
            NaturalLoop {
                latches,
                parent: None,
            },
        );
        while let Some(mut i) = pending.pop() {
            while i != representative[i] {
                representative[i] = representative[representative[i]];
                i = representative[i];
            }
            if i == h {
                continue;
            }
            if let Some(inner) = loops.get_mut(&addresses[i]) {
                inner.parent = Some(header);
            }
            parents[i] = h;
            representative[i] = h;
            pending.extend(&incoming[i]);
        }
    }
    (loops, BlockTree::new(addresses, &parents))
}

// Summarize the destinations outside each dominator subtree. A descendant
// other than a direct child cannot be entered from outside its child's
// subtree, so removing the root and direct children suffices at each step.
fn conditionals(
    blocks: &BTreeMap<u64, BasicBlock>,
    cfg: &IndexedCfg,
    order: &[usize],
    parents: &[usize],
    dom: &BlockTree,
    post: &BlockTree,
) -> BTreeMap<u64, Conditional> {
    let IndexedCfg {
        addresses,
        edges,
        incoming,
    } = cfg;
    let mut regions = BTreeMap::new();
    let mut children = vec![vec![]; addresses.len()];
    for &i in order.iter().skip(1) {
        children[parents[i]].push(i);
    }
    let mut exits = vec![BTreeSet::new(); addresses.len()];
    for &i in order.iter().rev() {
        let head = addresses[i];
        let join = post.parent(head);
        // Only the branch may enter an arm from outside. Internal back
        // edges are fine, but control can leave only through the join.
        let valid_arm = |&arm: &usize| {
            let start = addresses[arm];
            Some(start) == join
                || (parents[arm] == i
                    && incoming[arm]
                        .iter()
                        .all(|&p| p == i || dom.contains(start, addresses[p]))
                    && exits[arm].iter().all(|&target| Some(target) == join))
        };
        let block = &blocks[&head];
        if let (Some(taken), Some(fallthrough)) = (block.jump, block.fallthrough)
            && taken != fallthrough
            && edges[i].iter().all(valid_arm)
        {
            regions.insert(
                head,
                Conditional {
                    taken: (Some(taken) != join).then_some(taken),
                    fallthrough: (Some(fallthrough) != join).then_some(fallthrough),
                    join,
                },
            );
        }
        let mut targets: BTreeSet<_> = edges[i].iter().map(|&t| addresses[t]).collect();
        // Reuse the larger set instead of copying every outgoing edge at
        // every level of a deeply nested branch.
        for &child in &children[i] {
            let mut other = std::mem::take(&mut exits[child]);
            if targets.len() < other.len() {
                std::mem::swap(&mut targets, &mut other);
            }
            targets.extend(other);
        }
        targets.remove(&head);
        for &child in &children[i] {
            targets.remove(&addresses[child]);
        }
        exits[i] = targets;
    }
    regions
}

#[cfg(test)]
mod tests;

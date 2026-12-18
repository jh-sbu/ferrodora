//! Function discovery from a root and the direct calls reachable from it.
use super::cfg::{AnalysisState, analyze_in_context};
use super::{Function, LiftContext, architecture};
use crate::program::Program;
use std::collections::{BTreeMap, VecDeque, btree_map::Entry};
use std::error::Error;
use std::io::{self, Write};

#[derive(Debug)]
pub struct CallGraph {
    pub root: u64,
    /// Complete, non-overlapping functions keyed by entry address.
    pub functions: BTreeMap<u64, Function>,
    /// Call destinations without a recoverable function body and the reason.
    pub unresolved: BTreeMap<u64, String>,
}

/// Follow direct calls breadth first, using each call's destination context.
/// An invalid root, inconsistent entry contexts or exhaustion of the shared
/// instruction budget fails discovery. Other callee errors are local to the
/// target and leave references from its callers intact.
pub fn discover(program: &Program<'_>, root: u64) -> Result<CallGraph, Box<dyn Error>> {
    let context = LiftContext::new(architecture(program, root)?);
    let mut contexts = BTreeMap::from([(root, context)]);
    let mut pending = VecDeque::from([root]);
    let mut state = AnalysisState::default();
    let mut graph = CallGraph {
        root,
        functions: BTreeMap::new(),
        unresolved: BTreeMap::new(),
    };
    while let Some(entry) = pending.pop_front() {
        let function = match analyze_in_context(program, entry, contexts[&entry], &mut state) {
            Ok(function) => function,
            Err(error) if entry == root || state.over_budget() => return Err(error),
            Err(error) => {
                graph.unresolved.insert(entry, error.to_string());
                continue;
            }
        };
        state.claim(&function);
        for ins in function.instructions.values() {
            let Some(target) = ins.flow.call_target() else {
                continue;
            };
            let context = ins
                .target_context
                .expect("direct call has a target context");
            // Remember queued entries as well as completed ones. Multiple
            // sites, shared callees and recursive calls keep all their edges.
            match contexts.entry(target) {
                Entry::Vacant(slot) => {
                    slot.insert(context);
                    pending.push_back(target);
                }
                Entry::Occupied(slot) if *slot.get() != context => {
                    return Err(format!("conflicting function contexts at {target:#x}").into());
                }
                _ => {}
            }
        }
        graph.functions.insert(entry, function);
    }
    Ok(graph)
}

impl CallGraph {
    /// (caller entry, call site, target) in caller and then instruction order.
    /// Includes repeated calls, recursive calls and unresolved destinations.
    pub fn calls(&self) -> impl Iterator<Item = (u64, u64, u64)> {
        self.functions.iter().flat_map(|(&entry, function)| {
            function
                .calls()
                .map(move |(site, target)| (entry, site, target))
        })
    }

    /// Write inclusive function ranges, unresolved targets and call-site references.
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "root={:x}", self.root)?;
        for (entry, function) in &self.functions {
            write!(out, "function:{entry:x}=")?;
            for (index, range) in function.body.ranges().enumerate() {
                if index != 0 {
                    write!(out, ",")?;
                }
                write!(out, "{:x}-{:x}", range.start(), range.end())?;
            }
            writeln!(out)?;
        }
        for (target, reason) in &self.unresolved {
            writeln!(out, "unresolved:{target:x}={reason}")?;
        }
        for (caller, site, target) in self.calls() {
            writeln!(out, "call:{caller:x}:{site:x}={target:x}")?;
        }
        Ok(())
    }

    /// Emit one Graphviz edge per call site, including parallel edges.
    pub fn write_dot(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "digraph callgraph_{:x} {{", self.root)?;
        writeln!(out, "  node [shape=box, fontname=\"monospace\"];")?;
        for &entry in self.functions.keys() {
            let style = if entry == self.root {
                "penwidth=2, "
            } else {
                ""
            };
            writeln!(out, "  f{entry:x} [{style}label=\"{entry:#x}\"];")?;
        }
        for target in self.unresolved.keys() {
            writeln!(
                out,
                "  f{target:x} [style=dashed, label=\"{target:#x} (unresolved)\"];"
            )?;
        }
        for (caller, site, target) in self.calls() {
            writeln!(out, "  f{caller:x} -> f{target:x} [label=\"{site:#x}\"];")?;
        }
        writeln!(out, "}}")
    }
}

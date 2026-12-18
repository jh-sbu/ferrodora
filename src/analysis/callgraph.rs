//! Function discovery from a root and the known calls reachable from it.
use super::cfg::{AnalysisState, analyze_in_context};
use super::{Function, LiftContext, architecture};
use crate::program::Program;
use std::collections::{BTreeMap, VecDeque};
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

/// Follow known calls breadth first, using each call's destination context.
/// An invalid root, conflicting contexts for a recovered function or exhaustion
/// of the shared instruction budget fails discovery. Other callee errors are
/// local to the target and leave references from its callers intact.
pub fn discover(program: &Program<'_>, root: u64) -> Result<CallGraph, Box<dyn Error>> {
    let context = LiftContext::new(architecture(program, root)?);
    let mut pending = VecDeque::from([(root, context)]);
    let mut state = AnalysisState::default();
    let mut graph = CallGraph {
        root,
        functions: BTreeMap::new(),
        unresolved: BTreeMap::new(),
    };
    while let Some((entry, context)) = pending.pop_front() {
        // Check duplicate destinations here so even calls queued together
        // agree on the result of the first attempt. Only a recovered body
        // has an entry context that other calls must match.
        if graph.unresolved.contains_key(&entry) {
            continue;
        }
        if let Some(function) = graph.functions.get(&entry) {
            if function.instructions[&entry].context != context {
                return Err(format!("conflicting function contexts at {entry:#x}").into());
            }
            continue;
        }
        let function = match analyze_in_context(program, entry, context, &mut state) {
            Ok(function) => function,
            Err(error) if entry == root || state.over_budget() => return Err(error),
            Err(error) => {
                graph.unresolved.insert(entry, error.to_string());
                continue;
            }
        };
        state.claim(&function);
        for (&pc, ins) in &function.instructions {
            if let Some(target) = function.call(pc, ins) {
                pending.push_back(target);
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

    /// Indirect calls with no known address, as (caller, site).
    pub fn unknown_calls(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.functions
            .iter()
            .flat_map(|(&entry, f)| f.unknown_calls().map(move |site| (entry, site)))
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
        for (caller, site) in self.unknown_calls() {
            writeln!(out, "call:{caller:x}:{site:x}=?")?;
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
        for (caller, site) in self.unknown_calls() {
            writeln!(out, "  u{site:x} [style=dashed, label=\"unknown callee\"];")?;
            writeln!(out, "  f{caller:x} -> u{site:x} [label=\"{site:#x}\"];")?;
        }
        writeln!(out, "}}")
    }
}

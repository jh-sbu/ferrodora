//! Reachable basic blocks and constant returns for a known function entry.
use super::{Architecture, Flow, Instruction, LiftContext, REGISTER, architecture, ssa::Ssa};
use crate::address::AddressSet;
use crate::pcode::Varnode;
use crate::program::Program;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::{self, Write};

/// A conditional block has both edges, even if their destinations coincide.
/// A return has neither.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BasicBlock {
    /// Inclusive end, including any delay slot.
    pub end: u64,
    /// Direct jump destination, taken when a branch condition holds.
    pub jump: Option<u64>,
    /// Sequential destination, after any delay slot.
    pub fallthrough: Option<u64>,
}

impl BasicBlock {
    /// Distinct successor block starts, jump first.
    pub fn successors(&self) -> impl Iterator<Item = u64> {
        self.jump
            .into_iter()
            .chain(self.fallthrough.filter(|&next| Some(next) != self.jump))
    }
}

#[derive(Debug)]
pub struct Function {
    pub entry: u64,
    pub instructions: BTreeMap<u64, Instruction>,
    pub body: AddressSet,
    /// Reachable basic blocks keyed by start address.
    pub blocks: BTreeMap<u64, BasicBlock>,
    pub ssa: Ssa,
    /// A constant shared by all reachable returns, if known.
    pub return_value: Option<u64>,
}

/// Follow both arms of direct branches and assume direct calls return.
/// Only the return site is followed for calls. Each reachable instruction
/// must decode in a single context and have supported control flow.
pub fn analyze(program: &Program<'_>, entry: u64) -> Result<Function, Box<dyn Error>> {
    let context = LiftContext::new(architecture(program, entry)?);
    analyze_in_context(program, entry, context, &mut AnalysisState::default())
}

/// Shared by all functions in a discovery run. Charge failed decodes too,
/// since many call targets could otherwise each exhaust a fresh budget.
#[derive(Default)]
pub(super) struct AnalysisState {
    attempts: usize,
    /// Disjoint inclusive ranges already assigned to other functions.
    claimed: BTreeMap<u64, u64>,
}

impl AnalysisState {
    pub fn over_budget(&self) -> bool {
        self.attempts > 65_536
    }

    /// Reserve the body only after every path has decoded successfully.
    pub fn claim(&mut self, function: &Function) {
        for range in function.body.ranges() {
            self.claimed.insert(range.start(), range.end());
        }
    }
}

pub(super) fn analyze_in_context(
    program: &Program<'_>,
    entry: u64,
    context: LiftContext,
    state: &mut AnalysisState,
) -> Result<Function, Box<dyn Error>> {
    let mut instructions = BTreeMap::<u64, Instruction>::new();
    let mut leaders = BTreeSet::from([entry]);
    let mut pending = vec![(entry, context)];
    while let Some((pc, context)) = pending.pop() {
        if let Some(previous) = instructions.get(&pc) {
            if previous.context != context {
                return Err(format!("conflicting instruction contexts at {pc:#x}").into());
            }
            continue;
        }
        state.attempts += 1;
        if state.over_budget() {
            return Err("instruction budget exceeded".into());
        }
        let ins = context.lift(program, pc)?;
        let range = ins.execution_range();
        if state
            .claimed
            .range(..=range.end())
            .next_back()
            .is_some_and(|(_, &end)| end >= pc)
        {
            return Err(format!("overlapping function bodies at {pc:#x}").into());
        }
        if instructions
            .range(..=range.end())
            .next_back()
            .is_some_and(|(_, prev)| prev.execution_range().intersects(range))
        {
            return Err(format!("overlapping instructions at {pc:#x}").into());
        }
        if matches!(
            ins.flow,
            Flow::Call { target: None, .. } | Flow::Indirect | Flow::Complex
        ) {
            return Err(format!("unsupported function control flow at {pc:#x}").into());
        }
        if let Some(target) = ins.flow.jump_target() {
            leaders.insert(target);
            pending.push((
                target,
                ins.target_context
                    .expect("direct jump has a target context"),
            ));
        }
        if let Some(next) = ins.flow.fallthrough() {
            // A fallthrough across the end of the address space is not contiguous.
            if matches!(ins.flow, Flow::Conditional { .. }) || next <= pc {
                leaders.insert(next);
            }
            pending.push((next, ins.fallthrough_context));
        }
        instructions.insert(pc, ins);
    }

    // Only partition after discovery. A back edge can split an already
    // decoded sequence, and a join may be reached by fallthrough first.
    let mut blocks = BTreeMap::new();
    let mut body = AddressSet::new();
    let mut start = entry;
    for (&pc, ins) in &instructions {
        let range = ins.execution_range();
        body.insert(range);
        if leaders.contains(&pc) {
            start = pc;
        }
        // Like Ghidra's BasicBlockModel, keep returning calls inside a block
        // unless their return site is itself a block start.
        let fallthrough = ins.flow.fallthrough();
        if fallthrough.is_some_and(|next| !leaders.contains(&next)) {
            continue;
        }
        blocks.insert(
            start,
            BasicBlock {
                end: range.end(),
                jump: ins.flow.jump_target(),
                fallthrough,
            },
        );
    }
    let mut function = Function {
        entry,
        instructions,
        body,
        blocks,
        ssa: Ssa::default(),
        return_value: None,
    };
    function.ssa = Ssa::build(&function, program);
    function.return_value = function.ssa.constant_return();
    Ok(function)
}

impl Function {
    /// Direct (call site, target) references in instruction address order.
    /// Targets need not be mapped and are separate from local CFG successors.
    pub fn calls(&self) -> impl Iterator<Item = (u64, u64)> {
        self.instructions
            .iter()
            .filter_map(|(&pc, ins)| Some((pc, ins.flow.call_target()?)))
    }

    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "entry={:x}", self.entry)?;
        for range in self.body.ranges() {
            writeln!(out, "range:{:x}={:x}", range.start(), range.end())?;
        }
        for (&start, block) in &self.blocks {
            writeln!(out, "block:{start:x}={:x}", block.end)?;
            match (block.jump, block.fallthrough) {
                (Some(target), Some(next)) => {
                    writeln!(out, "edge:{start:x}:taken={target:x}")?;
                    writeln!(out, "edge:{start:x}:fallthrough={next:x}")?;
                }
                (Some(target), None) | (None, Some(target)) => {
                    writeln!(out, "edge:{start:x}={target:x}")?;
                }
                (None, None) => {}
            }
        }
        for ins in self.instructions.values() {
            ins.write(out)?;
        }
        if let Some(value) = self.return_value {
            writeln!(out, "statement=return {value:#x};")?;
        }
        Ok(())
    }

    /// Emit a Graphviz directed graph with one node per basic block.
    pub fn write_dot(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "digraph function_{:x} {{", self.entry)?;
        writeln!(out, "  node [shape=box, fontname=\"monospace\"];")?;
        for (&start, block) in &self.blocks {
            write!(out, "  b{start:x} [")?;
            if start == self.entry {
                write!(out, "penwidth=2, ")?;
            }
            write!(out, "label=<")?;
            for (pc, ins) in self.instructions.range(start..=block.end) {
                // Keep assembly literal inside Graphviz's HTML-like labels.
                let text = ins
                    .text
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                write!(out, "{pc:#x}  {text}<BR ALIGN=\"LEFT\"/>")?;
            }
            writeln!(out, ">];")?;
            if let Some(target) = block.jump {
                let label = if block.fallthrough.is_some() {
                    "taken"
                } else {
                    "jump"
                };
                writeln!(out, "  b{start:x} -> b{target:x} [label=\"{label}\"];")?;
            }
            if let Some(next) = block.fallthrough {
                writeln!(out, "  b{start:x} -> b{next:x} [label=\"fallthrough\"];")?;
            }
        }
        writeln!(out, "}}")
    }
}

// ABI return registers in the corresponding SLEIGH register spaces. Graph
// recovery is independent of whether we know the return register.
pub(super) fn return_register(arch: Architecture) -> Option<Varnode> {
    let offset = match arch {
        a if a.is_x86() => 0,
        a if a.is_aarch64() => 0x4000,
        a if a.is_arm() => 0x20,
        a if a.is_powerpc32_gpr() => 0xc,
        a if a.is_powerpc64_gpr() => 0x18,
        a if a.is_riscv32() => 0x2028,
        a if a.is_riscv64() => 0x2050,
        a if a.is_mips64() => 0x10,
        a if a.is_mips() => 8,
        _ => return None,
    };
    let size = match arch {
        Architecture::X86_32Smm | Architecture::X86_16Protected | Architecture::X86_16Real => 2,
        a if a.is_aarch64() || a.is_mips64() || a.is_powerpc64_gpr() => 8,
        _ => arch.pointer_size(),
    };
    Some(Varnode {
        space: REGISTER,
        offset,
        size,
    })
}

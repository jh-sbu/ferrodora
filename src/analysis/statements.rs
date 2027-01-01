//! Recover block statements and sequential assignments on CFG edges.
//! Edge assignments execute after selecting the successor, before entering it.
mod copies;

use super::expressions::Renderer;
use super::ssa::{Definition, ValueId};
use super::{
    Effect, Expression, ExpressionKind, Expressions, Flow, Function, RAM, REGISTER, UNIQUE, abi,
};
use crate::pcode::Opcode;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalKind {
    /// Defined by the incoming edge, including function entry for loop headers.
    Merge,
    /// A shared computation or unknown value with multiple sources.
    Temporary,
    /// Result of a load or another anchored operation.
    Result,
    /// Observed view of the ABI result register following a call.
    CallResult,
    /// Saves a right-hand side during a cyclic parallel copy.
    Scratch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub local: ValueId,
    pub value: ValueId,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StatementKind {
    Assign(Assignment),
    /// The first operand is the target. Possible inputs are reaching
    /// definitions, which can include alternatives from different paths.
    Call {
        effect: Effect,
        results: Vec<ValueId>,
    },
    /// The ABI result is distinct from the machine return address in the effect.
    Return {
        effect: Effect,
        value: Option<ValueId>,
    },
    /// Includes loads, stores, branches and opaque or trapping operations.
    /// A live result assigns the local identified by effect.result.
    Effect(Effect),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Statement {
    pub pc: u64,
    /// Original p-code index within this instruction.
    pub index: usize,
    pub kind: StatementKind,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Statements {
    pub entry: u64,
    /// Phi-free expressions. Local reads are leaves. Their storage records
    /// the original location and width, not a mutable machine register read.
    pub values: BTreeMap<ValueId, Expression>,
    /// Local IDs also index values. Synthetic IDs start beyond the original SSA.
    pub locals: BTreeMap<ValueId, LocalKind>,
    pub blocks: BTreeMap<u64, Vec<Statement>>,
    /// One list per distinct (predecessor, successor), in execution order.
    /// None denotes external entry, separate from any back edges to entry.
    pub edges: BTreeMap<(Option<u64>, u64), Vec<Assignment>>,
}

impl Function {
    /// Lower live expressions into statements without changing the SSA or CFG.
    pub fn statements(&self) -> Statements {
        let Expressions {
            values,
            effects,
            returns,
            temporaries,
        } = self.expressions();
        let mut result = Statements {
            entry: self.entry,
            values,
            locals: BTreeMap::new(),
            blocks: BTreeMap::new(),
            edges: BTreeMap::from([((None, self.entry), vec![])]),
        };
        for (&start, block) in &self.blocks {
            result.blocks.insert(start, vec![]);
            for next in block.successors() {
                result.edges.insert((Some(start), next), vec![]);
            }
        }

        let mut next_id = self.ssa.values.len();
        let mut call_results = BTreeMap::<u64, Vec<ValueId>>::new();
        let mut statements = vec![];
        for (&id, node) in &mut result.values {
            let kind = match node.kind {
                ExpressionKind::Phi {
                    block,
                    ref predecessors,
                } => {
                    for (&pred, &value) in predecessors.iter().zip(&node.inputs) {
                        if id != value {
                            result
                                .edges
                                .get_mut(&(pred, block))
                                .unwrap()
                                .push(Assignment { local: id, value });
                        }
                    }
                    LocalKind::Merge
                }
                ExpressionKind::Result { .. } => LocalKind::Result,
                ExpressionKind::Clobber { pc }
                    if node.inputs.is_empty() && self.call_result(pc, node) =>
                {
                    call_results.entry(pc).or_default().push(id);
                    LocalKind::CallResult
                }
                _ => continue,
            };
            result.locals.insert(id, kind);
            node.kind = ExpressionKind::Local;
            node.inputs.clear();
        }

        for ((pc, index), effect) in effects {
            let kind = match effect.opcode {
                Opcode::Call | Opcode::Callind => StatementKind::Call {
                    effect,
                    results: call_results.remove(&pc).unwrap_or_default(),
                },
                Opcode::Return => StatementKind::Return {
                    effect,
                    value: returns.get(&pc).copied(),
                },
                _ => StatementKind::Effect(effect),
            };
            statements.push(Statement { pc, index, kind });
        }

        // Keep the original ID for reads and move the defining expression to
        // a new ID. Synthetic views follow the operation producing their source.
        for id in temporaries {
            if result.locals.contains_key(&id) {
                continue;
            }
            let Some((pc, index)) = self.computation_site(id) else {
                continue;
            };
            let storage = result.values[&id].storage;
            let rhs = result
                .values
                .insert(
                    id,
                    Expression {
                        storage,
                        kind: ExpressionKind::Local,
                        inputs: vec![],
                    },
                )
                .unwrap();
            result.values.insert(next_id, rhs);
            result.locals.insert(id, LocalKind::Temporary);
            statements.push(Statement {
                pc,
                index,
                kind: StatementKind::Assign(Assignment {
                    local: id,
                    value: next_id,
                }),
            });
            next_id += 1;
        }

        // Stable ordering puts an effect before views of its result.
        statements.sort_by_key(|s| (s.pc, s.index));
        for statement in statements {
            let (_, block) = result
                .blocks
                .range_mut(..=statement.pc)
                .next_back()
                .unwrap();
            block.push(statement);
        }
        for copies in result.edges.values_mut() {
            if copies.len() > 1 {
                copies::schedule(copies, &mut result.values, &mut result.locals, &mut next_id);
            }
        }
        result
    }

    // Partial writes and predicated clobbers carry source information. Only
    // a source-free clobber inside the ABI result register can be a call result.
    fn call_result(&self, pc: u64, node: &Expression) -> bool {
        let ins = &self.instructions[&pc];
        let v = node.storage;
        let Some(reg) = abi::return_register(ins.context.architecture()) else {
            return false;
        };
        matches!(ins.flow, Flow::Call { .. })
            && v.space == reg.space
            && v.offset >= reg.offset
            && v.size <= reg.size
            && v.offset - reg.offset <= u64::from(reg.size - v.size)
    }

    fn computation_site(&self, mut id: ValueId) -> Option<(u64, usize)> {
        loop {
            let value = &self.ssa.values[id];
            match value.definition {
                Definition::Op { pc, index, .. } | Definition::Select { pc, index } => {
                    return Some((pc, index));
                }
                Definition::Extract { .. } => id = value.inputs[0],
                // Predicated and partial writes can share both sources with
                // the next write. Name the unknown value at the update to
                // avoid recursively duplicating its provenance on every use.
                Definition::Clobber { pc } => {
                    let &source = value.inputs.first()?;
                    if value
                        .storage
                        .is_some_and(|v| matches!(v.space, REGISTER | UNIQUE))
                    {
                        id = source;
                        continue;
                    }
                    // A memory clobber can refer to a value computed long
                    // before the store. Anchor it at the write itself.
                    let mut writes =
                        self.instructions[&pc]
                            .ops
                            .iter()
                            .enumerate()
                            .filter(|(index, op)| {
                                let Some(&op_id) = self.ssa.operations.get(&(pc, *index)) else {
                                    return false;
                                };
                                if op.opcode == Opcode::Store {
                                    self.ssa.values[op_id].inputs.get(2) == Some(&source)
                                } else {
                                    op_id == source && op.output.is_some_and(|v| v.space == RAM)
                                }
                            });
                    let (index, _) = writes.next()?;
                    return writes.next().is_none().then_some((pc, index));
                }
                Definition::StackAdjust { pc, .. } => {
                    let index = self.instructions[&pc]
                        .ops
                        .iter()
                        .position(|op| matches!(op.opcode, Opcode::Call | Opcode::Callind))?;
                    return Some((pc, index));
                }
                // A synthetic view without an instruction site remains inline.
                _ => return None,
            }
        }
    }
}

impl Statements {
    /// Print block statements followed by the assignments on each outgoing edge.
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        let renderer = Renderer {
            values: &self.values,
            temporaries: &BTreeSet::new(),
        };

        for (&id, kind) in &self.locals {
            writeln!(
                out,
                "local v{id}:{} {kind:?}",
                self.values[&id].storage.size
            )?;
        }
        writeln!(out, "entry -> {:#x}", self.entry)?;
        for a in &self.edges[&(None, self.entry)] {
            write!(out, "  ")?;
            renderer.assignment(out, a)?;
            writeln!(out)?;
        }
        for (&start, block) in &self.blocks {
            writeln!(out, "block {start:#x}")?;
            for statement in block {
                write!(out, "  {:#x}.{} ", statement.pc, statement.index)?;
                match &statement.kind {
                    StatementKind::Assign(a) => renderer.assignment(out, a)?,
                    StatementKind::Call { effect, results } => {
                        for (i, id) in results.iter().enumerate() {
                            if i > 0 {
                                write!(out, ", ")?;
                            }
                            write!(out, "v{id}")?;
                        }
                        if !results.is_empty() {
                            write!(out, " = ")?;
                        }
                        renderer.effect(out, effect)?;
                    }
                    StatementKind::Return { value, .. } => {
                        write!(out, "return")?;
                        if let Some(id) = value {
                            write!(out, " ")?;
                            renderer.render(out, *id, false)?;
                        }
                    }
                    StatementKind::Effect(effect) => renderer.effect(out, effect)?,
                }
                writeln!(out)?;
            }
            for (&(_, next), copies) in self.edges.range((Some(start), 0)..=(Some(start), u64::MAX))
            {
                writeln!(out, "  edge -> {next:#x}")?;
                for a in copies {
                    write!(out, "    ")?;
                    renderer.assignment(out, a)?;
                    writeln!(out)?;
                }
            }
        }
        Ok(())
    }
}

impl Renderer<'_> {
    fn assignment(&self, out: &mut impl Write, a: &Assignment) -> io::Result<()> {
        write!(out, "v{} = ", a.local)?;
        self.render(out, a.value, false)
    }
}

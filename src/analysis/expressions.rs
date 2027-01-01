//! Width-preserving expression recovery over the final register and memory SSA.
mod display;
pub(super) use display::Renderer;
mod simplify;

use super::ssa::{Definition, Ssa, ValueId};
use super::{CONSTANT, Function, RAM, REGISTER, UNIQUE};
use crate::pcode::{Opcode, Varnode};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Operands are expression IDs. Widths are in bytes, as in p-code.
#[derive(Debug, PartialEq, Eq)]
pub struct Expression {
    /// Original SSA output, including the width of this intermediate result.
    pub storage: Varnode,
    pub kind: ExpressionKind,
    pub inputs: Vec<ValueId>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ExpressionKind {
    /// A read of the local with this value ID, after statement recovery.
    Local,
    Constant(u64),
    /// Displacement from the stack pointer on entry.
    StackAddress(i64),
    Parameter(usize),
    Input,
    /// A value whose precise definition is unknown, even if sources are available.
    Clobber {
        pc: u64,
    },
    /// Read the result of an effect at its original site.
    Result {
        pc: u64,
        index: usize,
    },
    /// A side-effect-free p-code operation.
    Op(Opcode),
    Extract {
        shift: u32,
    },
    StackAdjust {
        delta: i64,
    },
    Phi {
        block: u64,
        predecessors: Vec<Option<u64>>,
    },
}

/// An operation retained at its instruction and p-code index, even if its
/// result is unused or can be replaced by a known value.
#[derive(Debug, PartialEq, Eq)]
pub struct Effect {
    pub opcode: Opcode,
    pub inputs: Vec<ValueId>,
    /// Direct RAM operands by input index, even after memory forwarding.
    pub direct_reads: Vec<(usize, Varnode)>,
    pub output: Option<Varnode>,
    /// Named result when a live expression needs the effect's computed value.
    pub result: Option<ValueId>,
    /// Possible reaching register definitions at a call, not an argument list.
    pub possible_inputs: Vec<(Varnode, ValueId)>,
}

#[derive(Debug, Default)]
pub struct Expressions {
    /// Live expressions keyed by the defining SSA value ID after simplification.
    pub values: BTreeMap<ValueId, Expression>,
    /// Operations keyed by (instruction address, p-code index).
    pub effects: BTreeMap<(u64, usize), Effect>,
    /// Implicit ABI results, separate from the machine RETURN destination.
    pub returns: BTreeMap<u64, ValueId>,
    /// Phi nodes and shared computations that should be named instead of inlined.
    pub temporaries: BTreeSet<ValueId>,
}

impl Function {
    /// Recover a shared expression graph without changing the underlying SSA.
    pub fn expressions(&self) -> Expressions {
        let mut params = HashMap::new();
        if let Some(signature) = &self.signature {
            for parameter in &signature.parameters {
                params.insert(parameter.storage(), parameter.index);
            }
        }
        let mut result = Expressions::default();
        if self
            .signature
            .as_ref()
            .is_none_or(|sig| sig.has_return_value)
        {
            result.returns.clone_from(&self.ssa.returns);
        }
        let mut live_clobbers = None;
        for (&site, &id) in &self.ssa.operations {
            let value = &self.ssa.values[id];
            let ins = &self.instructions[&site.0];
            let op = &ins.ops[site.1];
            if !is_effect(op)
                || super::ssa::mode_change(ins.context.architecture(), op)
                || super::ssa::noop_callother(ins.context.architecture(), op)
            {
                continue;
            }
            // A local conditional skip (e.g. ARM predicated mov) whose live
            // register writes were resolved in SSA needs no residual CBRANCH.
            if op.opcode == Opcode::Cbranch
                && op.inputs[0].space == RAM
                && op.inputs[0].offset == ins.range.end().wrapping_add(1)
                && site.1 + 1 < ins.ops.len()
                && ins.ops[site.1 + 1..].iter().all(|later| !is_effect(later))
                && !live_clobbers
                    .get_or_insert_with(|| live_clobber_sites(self))
                    .contains(&site.0)
            {
                continue;
            }
            let possible_inputs = self
                .ssa
                .call_inputs
                .get(&id)
                .into_iter()
                .flatten()
                .filter_map(|&arg| Some((self.ssa.values[arg].storage?, arg)))
                .collect();
            let direct_reads = op
                .inputs
                .iter()
                .copied()
                .enumerate()
                .filter(|&(slot, v)| {
                    v.space == RAM
                        && !(slot == 0
                            && matches!(op.opcode, Opcode::Call | Opcode::Branch | Opcode::Cbranch))
                })
                .collect();
            result.effects.insert(
                site,
                Effect {
                    opcode: if op.opcode == Opcode::Branchind && ins.flow == super::Flow::Return {
                        Opcode::Return
                    } else {
                        op.opcode
                    },
                    // Memory SSA appends a reaching definition to LOAD. It is
                    // evidence for forwarding, not an operand of the machine read.
                    inputs: value.inputs[..op.inputs.len()].to_vec(),
                    direct_reads,
                    output: op.output,
                    result: None,
                    possible_inputs,
                },
            );
        }
        result.recover(&self.ssa, &params);
        result
    }
}

// A flag implicitly read by another conditional move can be dead even
// when it has users in a different instruction.
fn live_clobber_sites(f: &Function) -> HashSet<u64> {
    let live = f.ssa.live_values(f);
    f.ssa
        .values
        .iter()
        .zip(live)
        .filter_map(|(value, used)| match value.definition {
            Definition::Clobber { pc } if used => Some(pc),
            _ => None,
        })
        .collect()
}

// Shared by expression simplification and type propagation. The caller
// checks that the source and destination have the same width.
pub(super) fn identity(
    op: Opcode,
    inputs: &[ValueId],
    constant: impl Fn(ValueId) -> Option<u64>,
) -> Option<ValueId> {
    use Opcode::*;
    match (op, inputs) {
        (Copy | Cast | IntZext | IntSext, &[x]) => Some(x),
        (IntOr | IntAnd | BoolOr | BoolAnd, &[a, b]) if a == b => Some(a),
        (IntAdd | IntOr | IntXor | IntSub | IntLeft | IntRight | IntSright, &[x, k])
            if constant(k) == Some(0) =>
        {
            Some(x)
        }
        (IntAdd | IntOr | IntXor, &[k, x]) if constant(k) == Some(0) => Some(x),
        (IntMult, &[a, b]) if constant(a) == Some(1) => Some(b),
        (IntMult, &[a, b]) if constant(b) == Some(1) => Some(a),
        _ => None,
    }
}

// Recognize width-preserving p-code sequences before both type inference
// and expression recovery, so the discarded arithmetic supplies no type hints.
pub(super) fn arithmetic_alias(ssa: &Ssa, id: ValueId) -> Option<ValueId> {
    use Opcode::*;
    let values = &ssa.values;
    let Definition::Op {
        opcode: op @ (IntAnd | Int2Comp),
        ..
    } = values[id].definition
    else {
        return None;
    };
    let width = values[id].storage?.size;
    let args = |i: ValueId, expected| {
        let v = &values[i];
        (v.storage?.size == width
            && matches!(v.definition, Definition::Op { opcode, .. } if opcode == expected))
        .then_some(v.inputs.as_slice())
    };
    if op == Int2Comp {
        // -(x - (x + y)) == y under wrapping arithmetic (e.g. subfe; neg).
        let &[sub] = args(id, Int2Comp)? else {
            return None;
        };
        let &[x, add] = args(sub, IntSub)? else {
            return None;
        };
        let &[base, y] = args(add, IntAdd)? else {
            return None;
        };
        return (x == base && values[y].storage?.size == width).then_some(y);
    }

    // A zero-bit word rotate followed by a byte mask preserves a
    // zero-extended byte. PPC64 duplicates the low word before rotating.
    let &[rotate, mask] = args(id, IntAnd)? else {
        return None;
    };
    if values[mask].constant != Some(255) || !matches!(width, 4 | 8) {
        return None;
    }
    let &[left, right] = args(rotate, IntOr)? else {
        return None;
    };
    let &[mut x, zero] = args(left, IntLeft)? else {
        return None;
    };
    let &[other, bits] = args(right, IntRight)? else {
        return None;
    };
    if x != other
        || values[zero].constant != Some(0)
        || values[bits].constant != Some(u64::from(width) * 8)
    {
        return None;
    }
    if width == 8
        && let Some(&[high, low]) = args(x, IntOr)
    {
        let &[a, shift] = args(high, IntLeft)? else {
            return None;
        };
        let &[b, mask] = args(low, IntAnd)? else {
            return None;
        };
        if a != b
            || values[shift].constant != Some(32)
            || values[mask].constant != Some(0xffff_ffff)
        {
            return None;
        }
        x = a;
    }
    let &[byte] = args(x, IntZext)? else {
        return None;
    };
    (values[byte].storage?.size == 1).then_some(x)
}

pub(super) fn is_effect(op: &super::PcodeOp) -> bool {
    !op.output
        .is_some_and(|v| matches!(v.space, REGISTER | UNIQUE))
        || op
            .inputs
            .iter()
            .any(|v| !matches!(v.space, REGISTER | UNIQUE | CONSTANT))
        || !pure(op.opcode)
}

// Keep reads, writes, transfers, potentially trapping division and unfamiliar
// operations anchored. Unknown p-code must never become movable by default.
fn pure(opcode: Opcode) -> bool {
    use Opcode::*;
    matches!(
        opcode,
        Copy | IntEqual
            | IntNotequal
            | IntSless
            | IntSlessequal
            | IntLess
            | IntLessequal
            | IntZext
            | IntSext
            | IntAdd
            | IntSub
            | IntCarry
            | IntScarry
            | IntSborrow
            | Int2Comp
            | IntNegate
            | IntXor
            | IntAnd
            | IntOr
            | IntLeft
            | IntRight
            | IntSright
            | IntMult
            | BoolNegate
            | BoolXor
            | BoolAnd
            | BoolOr
            | FloatEqual
            | FloatNotequal
            | FloatLess
            | FloatLessequal
            | FloatNan
            | FloatAdd
            | FloatSub
            | FloatMult
            | FloatNeg
            | FloatAbs
            | FloatInt2Float
            | FloatFloat2Float
            | FloatTrunc
            | FloatCeil
            | FloatFloor
            | FloatRound
            | Piece
            | Subpiece
            | Cast
            | Ptradd
            | Ptrsub
            | Insert
            | Zpull
            | Spull
            | Popcount
            | Lzcount
    )
}

impl Expressions {
    fn recover(&mut self, ssa: &Ssa, params: &HashMap<Varnode, usize>) {
        let n = ssa.values.len();
        let mut aliases: Vec<_> = (0..n).collect();
        let mut nodes: Vec<Option<Expression>> = (0..n).map(|_| None).collect();
        let mut views = HashMap::new();
        for (id, v) in ssa.values.iter().enumerate() {
            if v.definition == Definition::Input
                && let Some((view, size)) = ssa.low_input_view(id)
                && let Some(&index) = params.get(&Varnode {
                    size,
                    ..v.storage.unwrap()
                })
            {
                views.insert(view, index);
            }
        }
        let mut pending = vec![];
        let mut remaining = vec![0; n];
        // Phis cut all cycles. Resolve their operands after simplifying the
        // acyclic computations, including definitions added by memory SSA.
        for (id, v) in ssa.values.iter().enumerate() {
            if !matches!(v.definition, Definition::Phi { .. }) {
                remaining[id] = v.inputs.len();
            }
            if remaining[id] == 0 {
                pending.push(id);
            }
        }
        while let Some(id) = pending.pop() {
            let v = &ssa.values[id];
            if let Some(storage) = v.storage {
                let mut inputs: Vec<_> = v.inputs.iter().map(|&i| aliases[i]).collect();
                let kind = match v.definition {
                    _ if let Some(c) = v.constant => ExpressionKind::Constant(c),
                    _ if let Some(off) = v.stack_offset => ExpressionKind::StackAddress(off),
                    Definition::Literal => ExpressionKind::Constant(storage.offset),
                    Definition::Input => params
                        .get(&storage)
                        .copied()
                        .or_else(|| {
                            (storage.space == super::REGISTER).then(|| {
                                params.iter().find_map(|(&ps, &idx)| {
                                    (ps.space == super::REGISTER
                                        && ps.offset >= storage.offset
                                        && ps.offset + u64::from(ps.size)
                                            <= storage.offset + u64::from(storage.size))
                                    .then_some(idx)
                                })
                            })?
                        })
                        .map_or(ExpressionKind::Input, ExpressionKind::Parameter),
                    Definition::Op { pc, index, .. } if self.effects.contains_key(&(pc, index)) => {
                        ExpressionKind::Result { pc, index }
                    }
                    Definition::Op { opcode, .. } => ExpressionKind::Op(opcode),
                    Definition::Extract { .. } if let Some(&index) = views.get(&id) => {
                        inputs.clear();
                        ExpressionKind::Parameter(index)
                    }
                    Definition::Extract { shift } => ExpressionKind::Extract { shift },
                    Definition::StackAdjust { delta, .. } => ExpressionKind::StackAdjust { delta },
                    Definition::Clobber { pc } => ExpressionKind::Clobber { pc },
                    Definition::Phi {
                        block,
                        ref predecessors,
                    } => ExpressionKind::Phi {
                        block,
                        predecessors: predecessors.clone(),
                    },
                };
                if matches!(
                    kind,
                    ExpressionKind::Constant(_) | ExpressionKind::StackAddress(_)
                ) {
                    inputs.clear();
                }
                let mut node = Expression {
                    storage,
                    kind,
                    inputs,
                };
                if matches!(node.kind, ExpressionKind::Op(_))
                    && let Some(src) = arithmetic_alias(ssa, id)
                {
                    aliases[id] = aliases[src];
                } else if let Some(other) = simplify::rewrite(&mut node, &nodes, ssa, id) {
                    aliases[id] = other;
                } else {
                    if matches!(node.kind, ExpressionKind::Result { .. }) {
                        node.inputs.clear();
                    }
                    nodes[id] = Some(node);
                }
            }
            for &user in &v.users {
                if remaining[user] != 0 {
                    remaining[user] -= 1;
                    if remaining[user] == 0 {
                        pending.push(user);
                    }
                }
            }
        }

        simplify::phis(&nodes, &mut aliases);
        let mut uses = vec![0usize; n];
        let mut visit = |input: &mut ValueId, pending: &mut Vec<ValueId>| {
            *input = aliases[*input];
            uses[*input] += 1;
            if uses[*input] == 1 {
                pending.push(*input);
            }
        };
        for effect in self.effects.values_mut() {
            for input in &mut effect.inputs {
                visit(input, &mut pending);
            }
            for (_, arg) in &mut effect.possible_inputs {
                visit(arg, &mut pending);
            }
        }
        for input in self.returns.values_mut() {
            visit(input, &mut pending);
        }

        // Count live edges after folding. Dead flag computations otherwise
        // make simple arithmetic look shared and retain unnecessary names.
        while let Some(id) = pending.pop() {
            let mut node = nodes[id].take().expect("SSA operand has a definition");
            if let ExpressionKind::Result { pc, index } = node.kind {
                self.effects.get_mut(&(pc, index)).unwrap().result = Some(id);
            }
            for input in &mut node.inputs {
                visit(input, &mut pending);
            }
            self.values.insert(id, node);
        }
        for (&id, node) in &self.values {
            if matches!(node.kind, ExpressionKind::Phi { .. })
                || (uses[id] > 1 && !node.inputs.is_empty())
            {
                self.temporaries.insert(id);
            }
        }
    }
}

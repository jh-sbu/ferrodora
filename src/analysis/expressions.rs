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
    /// Conditional select (`inputs[0] ? inputs[1] : inputs[2]`).
    Select,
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
        let value_live = value_live_map(self);
        let mut narrowed_divs = HashMap::<ValueId, u32>::new();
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
            // Drop the unused quotient or remainder half of a paired DIV/IDIV
            // when its twin in the same instruction is live on the same inputs.
            if is_div_or_rem(op.opcode)
                && !value_live[id]
                && has_live_div_twin(self, site.0, site.1, id, &value_live)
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
            let (inputs, output) = if let Some((_, a, b, half)) = double_width_div(&self.ssa, id)
                && all_low_extract_users(&self.ssa, id, half, &value_live)
            {
                narrowed_divs.insert(id, half);
                (vec![a, b], op.output.map(|v| Varnode { size: half, ..v }))
            } else {
                // Memory SSA appends a reaching definition to LOAD. It is
                // evidence for forwarding, not an operand of the machine read.
                (value.inputs[..op.inputs.len()].to_vec(), op.output)
            };
            result.effects.insert(
                site,
                Effect {
                    opcode: if op.opcode == Opcode::Branchind && ins.flow == super::Flow::Return {
                        Opcode::Return
                    } else {
                        op.opcode
                    },
                    inputs,
                    direct_reads,
                    output,
                    result: None,
                    possible_inputs,
                },
            );
        }
        result.recover(&self.ssa, &params, &narrowed_divs);
        result
    }
}

pub(super) fn is_div_or_rem(op: Opcode) -> bool {
    matches!(
        op,
        Opcode::IntDiv | Opcode::IntRem | Opcode::IntSdiv | Opcode::IntSrem
    )
}

fn value_live_map(f: &Function) -> Vec<bool> {
    let ssa = &f.ssa;
    let mut live = vec![false; ssa.values.len()];
    let mut work = Vec::new();
    for (&(pc, index), &id) in &ssa.operations {
        let op = &f.instructions[&pc].ops[index];
        if is_effect(op) && !is_div_or_rem(op.opcode) {
            work.push(id);
        }
    }
    if f.signature.as_ref().is_none_or(|sig| sig.has_return_value) {
        work.extend(ssa.returns.values().copied());
    }
    work.extend(ssa.call_inputs.values().flatten().copied());
    while let Some(id) = work.pop() {
        if !std::mem::replace(&mut live[id], true) {
            work.extend(&ssa.values[id].inputs);
        }
    }
    live
}

fn has_live_div_twin(
    f: &Function,
    pc: u64,
    index: usize,
    id: ValueId,
    value_live: &[bool],
) -> bool {
    let twin_op = match f.instructions[&pc].ops[index].opcode {
        Opcode::IntDiv => Opcode::IntRem,
        Opcode::IntRem => Opcode::IntDiv,
        Opcode::IntSdiv => Opcode::IntSrem,
        Opcode::IntSrem => Opcode::IntSdiv,
        _ => return false,
    };
    let inputs = &f.ssa.values[id].inputs;
    f.instructions[&pc]
        .ops
        .iter()
        .enumerate()
        .any(|(other_idx, other_op)| {
            other_idx != index
                && other_op.opcode == twin_op
                && f.ssa
                    .operations
                    .get(&(pc, other_idx))
                    .is_some_and(|&other_id| {
                        value_live[other_id] && f.ssa.values[other_id].inputs == *inputs
                    })
        })
}

fn all_low_extract_users(ssa: &Ssa, id: ValueId, half: u32, value_live: &[bool]) -> bool {
    ssa.values[id].users.iter().all(|&user| {
        !value_live[user]
            || match ssa.values[user].definition {
                Definition::Extract { shift: 0 } => {
                    ssa.values[user].storage.is_some_and(|s| s.size == half)
                }
                Definition::Op {
                    opcode: Opcode::Subpiece,
                    ..
                } => {
                    ssa.values[user].storage.is_some_and(|s| s.size == half)
                        && ssa.values[user].inputs.first() == Some(&id)
                        && ssa.values[user]
                            .inputs
                            .get(1)
                            .and_then(|&o| ssa.values[o].constant)
                            == Some(0)
                }
                _ => false,
            }
    })
}

fn canonical_value(ssa: &Ssa, mut id: ValueId) -> ValueId {
    loop {
        let v = &ssa.values[id];
        match v.definition {
            Definition::Op {
                opcode: Opcode::Copy | Opcode::Cast,
                ..
            } if v.inputs.len() == 1 => {
                id = v.inputs[0];
            }
            Definition::Op {
                opcode: Opcode::Load,
                ..
            } if v.inputs.len() >= 3
                && ssa.values[v.inputs[1]].stack_offset.is_some()
                && !matches!(
                    ssa.values[v.inputs[2]].definition,
                    Definition::Clobber { .. }
                )
                && ssa.values[v.inputs[2]].storage.map(|s| s.size) == v.storage.map(|s| s.size) =>
            {
                id = v.inputs[2];
            }
            _ => return id,
        }
    }
}

/// Recognize double-width integer division or remainder whose inputs are
/// sign- or zero-extended from width `W` (e.g. x86 `CQO/CDQ; IDIV` or `XOR EDX, EDX; DIV`).
pub(super) fn double_width_div(ssa: &Ssa, id: ValueId) -> Option<(Opcode, ValueId, ValueId, u32)> {
    use Opcode::*;
    let v = &ssa.values[id];
    let Definition::Op { opcode, .. } = v.definition else {
        return None;
    };
    let signed = match opcode {
        IntSdiv | IntSrem => true,
        IntDiv | IntRem => false,
        _ => return None,
    };
    let wide = v.storage?.size;
    if !matches!(wide, 2 | 4 | 8 | 16) {
        return None;
    }
    let half = wide / 2;
    let &[dividend, divisor] = v.inputs.as_slice() else {
        return None;
    };
    let a = unfold_div_dividend(ssa, dividend, half, signed)?;
    let b = unfold_div_divisor(ssa, divisor, half, signed)?;
    Some((opcode, a, b, half))
}

fn unfold_div_divisor(ssa: &Ssa, id: ValueId, half: u32, signed: bool) -> Option<ValueId> {
    let v = &ssa.values[canonical_value(ssa, id)];
    let expected = if signed {
        Opcode::IntSext
    } else {
        Opcode::IntZext
    };
    if let Definition::Op { opcode, .. } = v.definition
        && opcode == expected
        && let &[src] = v.inputs.as_slice()
        && ssa.values[src].storage.is_some_and(|s| s.size == half)
    {
        return Some(src);
    }
    None
}

fn unfold_div_dividend(ssa: &Ssa, id: ValueId, half: u32, signed: bool) -> Option<ValueId> {
    use Opcode::*;
    let v = &ssa.values[canonical_value(ssa, id)];
    match (&v.definition, v.inputs.as_slice()) {
        (
            Definition::Op {
                opcode: IntZext, ..
            },
            &[lo],
        ) if !signed && ssa.values[lo].storage.is_some_and(|s| s.size == half) => Some(lo),
        (
            Definition::Op {
                opcode: IntSext, ..
            },
            &[lo],
        ) if signed && ssa.values[lo].storage.is_some_and(|s| s.size == half) => Some(lo),
        (Definition::Op { opcode: Piece, .. }, &[hi, lo])
            if ssa.values[lo].storage.is_some_and(|s| s.size == half)
                && matches_div_high(ssa, hi, lo, half, signed) =>
        {
            Some(lo)
        }
        (Definition::Op { opcode: IntOr, .. }, &[x, y]) => {
            for (hi_part, lo_part) in [(x, y), (y, x)] {
                let lo_val = &ssa.values[canonical_value(ssa, lo_part)];
                let Definition::Op {
                    opcode: IntZext, ..
                } = lo_val.definition
                else {
                    continue;
                };
                let &[lo] = lo_val.inputs.as_slice() else {
                    continue;
                };
                if !ssa.values[lo].storage.is_some_and(|s| s.size == half) {
                    continue;
                }
                if !signed && ssa.values[hi_part].constant == Some(0) {
                    return Some(lo);
                }
                let hi_val = &ssa.values[canonical_value(ssa, hi_part)];
                if let Definition::Op {
                    opcode: IntLeft, ..
                } = hi_val.definition
                    && let &[zhi, shift] = hi_val.inputs.as_slice()
                    && ssa.values[shift].constant == Some(u64::from(half) * 8)
                {
                    let zhi_val = &ssa.values[canonical_value(ssa, zhi)];
                    if let Definition::Op {
                        opcode: IntZext, ..
                    } = zhi_val.definition
                        && let &[hi] = zhi_val.inputs.as_slice()
                        && matches_div_high(ssa, hi, lo, half, signed)
                    {
                        return Some(lo);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn matches_div_high(ssa: &Ssa, hi: ValueId, lo: ValueId, half: u32, signed: bool) -> bool {
    let hi_canon = canonical_value(ssa, hi);
    if !signed {
        return ssa.values[hi_canon].constant == Some(0);
    }
    let lo_canon = canonical_value(ssa, lo);
    let h = &ssa.values[hi_canon];
    match (&h.definition, h.inputs.as_slice()) {
        (
            Definition::Op {
                opcode: Opcode::Subpiece,
                ..
            },
            &[src, off],
        ) if ssa.values[off].constant == Some(u64::from(half)) => {
            let s = &ssa.values[canonical_value(ssa, src)];
            matches!(
                s.definition,
                Definition::Op {
                    opcode: Opcode::IntSext,
                    ..
                }
            ) && s
                .inputs
                .first()
                .is_some_and(|&orig| canonical_value(ssa, orig) == lo_canon)
        }
        (
            Definition::Op {
                opcode: Opcode::IntSright,
                ..
            },
            &[src, shift],
        ) => {
            ssa.values[shift].constant == Some(u64::from(half) * 8 - 1)
                && canonical_value(ssa, src) == lo_canon
        }
        _ => false,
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
    fn recover(
        &mut self,
        ssa: &Ssa,
        params: &HashMap<Varnode, usize>,
        narrowed_divs: &HashMap<ValueId, u32>,
    ) {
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
            if let Some(mut storage) = v.storage {
                if let Some(&half) = narrowed_divs.get(&id) {
                    storage.size = half;
                }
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
                        .or_else(|| {
                            (storage.space == super::STACK).then(|| {
                                params.iter().find_map(|(&ps, &idx)| {
                                    (ps.space == super::STACK
                                        && ps.offset == storage.offset
                                        && ps.size <= storage.size)
                                        .then_some(idx)
                                })
                            })?
                        })
                        .map_or(ExpressionKind::Input, ExpressionKind::Parameter),
                    Definition::Op { pc, index, .. }
                        if self.effects.contains_key(&(pc, index))
                            && ssa.operations.get(&(pc, index)) == Some(&id) =>
                    {
                        ExpressionKind::Result { pc, index }
                    }
                    Definition::Op { opcode, .. } => ExpressionKind::Op(opcode),
                    Definition::Extract { .. } if let Some(&index) = views.get(&id) => {
                        inputs.clear();
                        ExpressionKind::Parameter(index)
                    }
                    Definition::Extract { shift } => ExpressionKind::Extract { shift },
                    Definition::StackAdjust { delta, .. } => ExpressionKind::StackAdjust { delta },
                    Definition::Select { .. } => ExpressionKind::Select,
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

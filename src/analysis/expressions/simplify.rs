use super::{Expression, ExpressionKind::*};
use crate::analysis::ssa::{Definition, Ssa, ValueId};
use crate::pcode::Opcode::*;

// Return an equivalent value, or simplify this expression in place. All
// identities that discard an operation must preserve the result width.
pub(super) fn rewrite(
    expr: &mut Expression,
    nodes: &[Option<Expression>],
    ssa: &Ssa,
    id: ValueId,
) -> Option<ValueId> {
    let get = |i: ValueId| nodes[i].as_ref().unwrap();
    let size = expr.storage.size;
    let same = |i| get(i).storage.size == size;
    let constant = |i| match get(i).kind {
        Constant(n) => Some(n),
        _ => None,
    };
    if let Result { .. } = expr.kind {
        // The memory pass supplies the exact reaching stack version, including
        // any sub-width extract. Keep the read itself at the original site.
        if let Definition::Op { opcode: Load, .. } = ssa.values[id].definition
            && let &[_, address, value] = expr.inputs.as_slice()
            && ssa.values[address].stack_offset.is_some()
            && !matches!(get(value).kind, Clobber { .. })
            && same(value)
        {
            return Some(value);
        }
        return None;
    }
    if let Op(op) = expr.kind
        && let Some(src) = super::identity(op, &expr.inputs, constant).filter(|&src| same(src))
    {
        return Some(src);
    }
    match (&expr.kind, expr.inputs.as_slice()) {
        (Op(Subpiece), &[x, offset]) if constant(offset) == Some(0) => {
            expr.kind = Extract { shift: 0 };
            expr.inputs = vec![x];
        }
        (Op(IntEqual | IntNotequal), &[a, b]) => {
            // A zero flag after a full-width subtraction compares its inputs.
            let diff = if constant(a) == Some(0) {
                b
            } else if constant(b) == Some(0) {
                a
            } else {
                return None;
            };
            let d = get(diff);
            if matches!(expr.kind, Op(IntEqual)) && same(diff) && is_bool_op(nodes, diff) {
                expr.kind = Op(BoolNegate);
                expr.inputs = vec![diff];
                return rewrite(expr, nodes, ssa, id);
            }
            if matches!(expr.kind, Op(IntNotequal))
                && same(diff)
                && matches!(
                    d.kind,
                    Op(IntEqual
                        | IntNotequal
                        | IntLess
                        | IntLessequal
                        | IntSless
                        | IntSlessequal
                        | BoolNegate
                        | BoolXor
                        | BoolAnd
                        | BoolOr)
                )
            {
                return Some(diff);
            }
            if let Op(IntSub) = d.kind
                && let &[x, y] = d.inputs.as_slice()
                && get(x).storage.size == d.storage.size
                && get(y).storage.size == d.storage.size
            {
                expr.inputs = vec![x, y];
            }
        }
        (Op(IntRight), &[x, shift])
            if let Some(k) = constant(shift)
                && k > 0
                && k < 64 =>
        {
            let mut cur = x;
            while let Op(IntOr) = get(cur).kind
                && let &[a, b] = get(cur).inputs.as_slice()
            {
                if low_bits_below(nodes, b, k) {
                    cur = a;
                } else if low_bits_below(nodes, a, k) {
                    cur = b;
                } else {
                    break;
                }
            }
            if let Op(IntLeft) = get(cur).kind
                && let &[inner, lshift] = get(cur).inputs.as_slice()
                && constant(lshift) == Some(k)
                && is_bool_op(nodes, inner)
                && same(inner)
                && k < u64::from(size) * 8
            {
                return Some(inner);
            }
        }
        (Op(IntZext), &[low])
            if let Extract { shift: 0 } = get(low).kind
                && let &[wide] = get(low).inputs.as_slice()
                && same(wide)
                && let Op(IntZext) = get(wide).kind
                && get(get(wide).inputs[0]).storage.size <= get(low).storage.size =>
        {
            return Some(wide);
        }
        (Op(IntAnd), &[a, b]) => {
            // A copied condition-register bit: isolate the inserted
            // predicate only if the old bit was explicitly cleared.
            if constant(b) == Some(1)
                && let Op(IntRight) = get(a).kind
                && let &[packed, shift] = get(a).inputs.as_slice()
                && let Some(k) = constant(shift).filter(|&k| k < 64)
                && let Op(IntOr) = get(packed).kind
                && let &[rest, bit] = get(packed).inputs.as_slice()
                && let Op(IntAnd) = get(rest).kind
                && constant(get(rest).inputs[1]).is_some_and(|mask| mask & (1 << k) == 0)
                && let Op(IntLeft) = get(bit).kind
                && let &[predicate, pos] = get(bit).inputs.as_slice()
                && constant(pos) == Some(k)
                && k < u64::from(size) * 8
                && same(predicate)
                && is_bool_op(nodes, predicate)
            {
                return Some(predicate);
            }
            if constant(b).is_some_and(|n| n & 1 != 0) && is_bool_op(nodes, a) && same(a) {
                return Some(a);
            }
            if constant(a).is_some_and(|n| n & 1 != 0) && is_bool_op(nodes, b) && same(b) {
                return Some(b);
            }
        }
        // CSET followed by a masked subregister read and zero extension.
        // The mask and truncation preserve a zero-extended comparison.
        (Op(IntZext), &[x])
            if let Op(IntAnd) = get(x).kind
                && let &[low, mask] = get(x).inputs.as_slice()
                && constant(mask).is_some_and(|n| n & 1 != 0)
                && let Extract { shift: 0 } = get(low).kind
                && let &[wide] = get(low).inputs.as_slice()
                && same(wide)
                && let Op(IntZext) = get(wide).kind
                && is_bool_op(nodes, get(wide).inputs[0]) =>
        {
            return Some(wide);
        }
        (Op(BoolNegate), &[x]) if same(x) => {
            let child = get(x);
            let Op(opcode) = child.kind else { return None };
            let (inverse, swap) = match opcode {
                IntEqual => (IntNotequal, false),
                IntNotequal => (IntEqual, false),
                IntLess => (IntLessequal, true),
                IntLessequal => (IntLess, true),
                IntSless => (IntSlessequal, true),
                IntSlessequal => (IntSless, true),
                _ => return None,
            };
            expr.kind = Op(inverse);
            expr.inputs.clone_from(&child.inputs);
            if swap {
                expr.inputs.reverse();
            }
        }
        _ => {}
    }
    if let Extract { shift: 0 } = expr.kind
        && let &[x] = expr.inputs.as_slice()
    {
        if same(x) {
            return Some(x);
        }
        let source = get(x);
        if let Op(IntZext | IntSext) = source.kind
            && let &[original] = source.inputs.as_slice()
            && same(original)
            && source.storage.size >= size
        {
            return Some(original);
        }
    }
    None
}

fn is_bool_op(nodes: &[Option<Expression>], id: ValueId) -> bool {
    let mut node = nodes[id].as_ref().unwrap();
    while node.kind == Op(IntZext) {
        node = nodes[node.inputs[0]].as_ref().unwrap();
    }
    matches!(
        node.kind,
        Op(IntEqual
            | IntNotequal
            | IntLess
            | IntLessequal
            | IntSless
            | IntSlessequal
            | BoolNegate
            | BoolXor
            | BoolAnd
            | BoolOr)
    )
}

fn low_bits_below(nodes: &[Option<Expression>], id: ValueId, k: u64) -> bool {
    let get = |i: ValueId| nodes[i].as_ref().unwrap();
    let constant = |i: ValueId| match get(i).kind {
        Constant(n) => Some(n),
        _ => None,
    };
    let expr = get(id);
    match (&expr.kind, expr.inputs.as_slice()) {
        (Constant(c), _) => *c < (1u64 << k),
        (Op(IntAnd), &[a, b]) => {
            constant(a).is_some_and(|m| m < (1u64 << k))
                || constant(b).is_some_and(|m| m < (1u64 << k))
        }
        (Op(IntLeft), &[val, s]) => {
            constant(s).is_some_and(|s| is_bool_op(nodes, val) && s.saturating_add(1) <= k)
        }
        (Op(IntOr), &[a, b]) => low_bits_below(nodes, a, k) && low_bits_below(nodes, b, k),
        _ => false,
    }
}

// Follow replacement chains iteratively. A loop-invariant phi may refer
// to itself on a back edge. Ignore that edge, but keep genuine recurrences.
fn resolve(aliases: &mut [ValueId], mut id: ValueId) -> ValueId {
    while aliases[id] != id {
        aliases[id] = aliases[aliases[id]];
        id = aliases[id];
    }
    id
}

pub(super) fn phis(nodes: &[Option<Expression>], aliases: &mut [ValueId]) {
    // Demand-driven SSA often creates an outer join before the joins
    // feeding it. Visit nested phis in postorder, cutting cyclic references.
    let mut seen = vec![false; nodes.len()];
    let mut pending = vec![];
    for root in 0..nodes.len() {
        if !matches!(
            &nodes[root],
            Some(Expression {
                kind: Phi { .. },
                ..
            })
        ) {
            continue;
        }
        pending.push((root, false));
        while let Some((id, leaving)) = pending.pop() {
            let Some(Expression {
                kind: Phi { .. },
                inputs,
                storage,
            }) = &nodes[id]
            else {
                continue;
            };
            if !leaving {
                if !std::mem::replace(&mut seen[id], true) {
                    pending.push((id, true));
                    pending.extend(inputs.iter().map(|&i| (aliases[i], false)));
                }
                continue;
            }
            let mut others = inputs
                .iter()
                .map(|&i| resolve(aliases, i))
                .filter(|&i| i != id);
            if let Some(first) = others.next()
                && others.all(|i| i == first)
                && nodes[first]
                    .as_ref()
                    .is_some_and(|v| v.storage.size == storage.size)
            {
                aliases[id] = first;
            }
        }
    }
    for id in 0..aliases.len() {
        aliases[id] = resolve(aliases, id);
    }
}

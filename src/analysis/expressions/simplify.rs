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
        // any sub-width extract. Keep the read itself at the original site,
        // and never forward across a memory phi or view that reaches a clobber.
        if let Definition::Op { opcode: Load, .. } = ssa.values[id].definition
            && let &[_, address, value] = expr.inputs.as_slice()
            && ssa.values[address].stack_offset.is_some()
            && !matches!(get(value).kind, Clobber { .. })
            && !reaches_clobber(ssa, ssa.values[id].inputs[2])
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
        (Op(IntAnd | BoolAnd | IntMult), &[a, b])
            if constant(a) == Some(0) || constant(b) == Some(0) =>
        {
            expr.kind = Constant(0);
            expr.inputs.clear();
            return None;
        }
        (Op(IntLeft | IntRight | IntSright), &[a, _]) if constant(a) == Some(0) => {
            expr.kind = Constant(0);
            expr.inputs.clear();
            return None;
        }
        (Op(BoolOr), &[a, b]) if constant(a) == Some(1) || constant(b) == Some(1) => {
            expr.kind = Constant(1);
            expr.inputs.clear();
            return None;
        }
        (Op(IntSub), &[a, b]) if constant(a) == Some(0) && same(b) => {
            expr.kind = Op(Int2Comp);
            expr.inputs = vec![b];
            return None;
        }
        (Op(Subpiece), &[x, offset])
            if let Some(k) = constant(offset)
                && get(x).storage.size <= 8
                && k < 8 =>
        {
            expr.kind = Extract {
                shift: (k * 8) as u32,
            };
            expr.inputs = vec![x];
        }
        (Op(IntEqual | IntNotequal | BoolXor), &[a, b]) => {
            // x86 signed comparisons combine OF = INT_SBORROW(x, y) and
            // SF = INT_SLESS(INT_SUB(x, y), 0): OF != SF is x <s y and
            // OF == SF is y <=s x.
            if let Some((x, y)) = signed_flag_cmp(nodes, a, b) {
                if matches!(expr.kind, Op(IntEqual)) {
                    expr.kind = Op(IntSlessequal);
                    expr.inputs = vec![y, x];
                } else {
                    expr.kind = Op(IntSless);
                    expr.inputs = vec![x, y];
                }
                return None;
            }
            if matches!(expr.kind, Op(BoolXor)) {
                return None;
            }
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
        (Op(BoolOr), &[a, b]) => {
            // (x == y) || (x < y) -> x <= y (both signed and unsigned).
            for (eq_id, lt_id) in [(a, b), (b, a)] {
                if get(eq_id).kind == Op(IntEqual)
                    && let &[e0, e1] = get(eq_id).inputs.as_slice()
                    && let Op(lt_op @ (IntLess | IntSless)) = get(lt_id).kind
                    && let &[l0, l1] = get(lt_id).inputs.as_slice()
                    && ((same_operand(nodes, e0, l0) && same_operand(nodes, e1, l1))
                        || (same_operand(nodes, e0, l1) && same_operand(nodes, e1, l0)))
                {
                    expr.kind = Op(if lt_op == IntSless {
                        IntSlessequal
                    } else {
                        IntLessequal
                    });
                    expr.inputs = vec![l0, l1];
                    return None;
                }
            }
        }
        (Op(BoolAnd), &[a, b]) => {
            // (x != y) && (y <= x) -> y < x (both signed and unsigned).
            for (ne_id, le_id) in [(a, b), (b, a)] {
                if get(ne_id).kind == Op(IntNotequal)
                    && let &[e0, e1] = get(ne_id).inputs.as_slice()
                    && let Op(le_op @ (IntLessequal | IntSlessequal)) = get(le_id).kind
                    && let &[l0, l1] = get(le_id).inputs.as_slice()
                    && ((same_operand(nodes, e0, l0) && same_operand(nodes, e1, l1))
                        || (same_operand(nodes, e0, l1) && same_operand(nodes, e1, l0)))
                {
                    expr.kind = Op(if le_op == IntSlessequal {
                        IntSless
                    } else {
                        IntLess
                    });
                    expr.inputs = vec![l0, l1];
                    return None;
                }
            }
        }
        (Select, &[cond, when_true, when_false]) => {
            if same_operand(nodes, when_true, when_false) && same(when_true) {
                return Some(when_true);
            }
            if constant(cond) == Some(1) && same(when_true) {
                return Some(when_true);
            }
            if constant(cond) == Some(0) && same(when_false) {
                return Some(when_false);
            }
            if get(cond).kind == Op(BoolNegate)
                && let &[inner] = get(cond).inputs.as_slice()
            {
                expr.inputs = vec![inner, when_false, when_true];
                return None;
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
            if constant(b).is_some_and(|m| nzmask(nodes, a).is_some_and(|k| k & !m == 0)) && same(a)
            {
                return Some(a);
            }
            if constant(a).is_some_and(|m| nzmask(nodes, b).is_some_and(|k| k & !m == 0)) && same(b)
            {
                return Some(b);
            }
            // Drop dead upper-bit halves of partial-register compositions:
            // ((old & keep) | sub) & mask -> sub & mask when (old & keep) & mask == 0.
            for (or_id, mask_id) in [(a, b), (b, a)] {
                if let Some(m) = constant(mask_id)
                    && get(or_id).kind == Op(IntOr)
                    && let &[x, y] = get(or_id).inputs.as_slice()
                {
                    if nzmask(nodes, x).is_some_and(|kx| kx & m == 0) {
                        expr.inputs = vec![y, mask_id];
                        return rewrite(expr, nodes, ssa, id);
                    }
                    if nzmask(nodes, y).is_some_and(|ky| ky & m == 0) {
                        expr.inputs = vec![x, mask_id];
                        return rewrite(expr, nodes, ssa, id);
                    }
                }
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
        if let Op(IntZext | IntSext | Copy | Cast) = source.kind
            && let &[original] = source.inputs.as_slice()
            && get(original).storage.size >= size
            && source.storage.size >= size
        {
            if same(original) {
                return Some(original);
            }
            expr.inputs = vec![original];
            return rewrite(expr, nodes, ssa, id);
        }
        if let Op(IntOr) = source.kind
            && let &[a, b] = source.inputs.as_slice()
            && size <= 8
            && let low_mask = u64::MAX >> (64 - 8 * size)
        {
            if nzmask(nodes, a).is_some_and(|ka| ka & low_mask == 0) {
                expr.inputs = vec![b];
                return rewrite(expr, nodes, ssa, id);
            }
            if nzmask(nodes, b).is_some_and(|kb| kb & low_mask == 0) {
                expr.inputs = vec![a];
                return rewrite(expr, nodes, ssa, id);
            }
        }
        // Low-half truncation of a widened multiply equals a narrow multiply
        // (e.g. x86-32 IMUL lifting through 64-bit INT_SEXT).
        if let Op(IntMult) = source.kind
            && let &[lhs, rhs] = source.inputs.as_slice()
            && let Some(a) = unwrap_ext(nodes, lhs, size)
            && let Some(b) = unwrap_ext(nodes, rhs, size)
        {
            expr.kind = Op(IntMult);
            expr.inputs = vec![a, b];
            return None;
        }
        // Narrowing a modular op with a small constant (e.g. (uint8_t)(arg & 0x1f)
        // or (uint32_t)(arg + 3)) keeps the operation directly at the narrower width.
        if let Op(op @ (IntAnd | IntOr | IntXor | IntAdd | IntSub)) = source.kind
            && let &[a, b] = source.inputs.as_slice()
            && size <= 8
            && let mask = u64::MAX >> (64 - 8 * size)
            && ((matches!(get(a).kind, Parameter(_)) && constant(b).is_some_and(|c| c <= mask))
                || (matches!(get(b).kind, Parameter(_)) && constant(a).is_some_and(|c| c <= mask)))
        {
            expr.kind = Op(op);
            expr.inputs = vec![a, b];
            return None;
        }
    }
    None
}

fn unwrap_ext(nodes: &[Option<Expression>], id: ValueId, width: u32) -> Option<ValueId> {
    let node = nodes[id].as_ref()?;
    if matches!(node.kind, Op(IntSext | IntZext))
        && let &[src] = node.inputs.as_slice()
        && nodes[src].as_ref().is_some_and(|n| n.storage.size == width)
    {
        return Some(src);
    }
    None
}

fn same_operand(nodes: &[Option<Expression>], a: ValueId, b: ValueId) -> bool {
    if a == b {
        return true;
    }
    let (Some(na), Some(nb)) = (nodes[a].as_ref(), nodes[b].as_ref()) else {
        return false;
    };
    matches!((&na.kind, &nb.kind), (Constant(ca), Constant(cb)) if ca == cb && na.storage.size == nb.storage.size)
}

fn signed_flag_cmp(
    nodes: &[Option<Expression>],
    a: ValueId,
    b: ValueId,
) -> Option<(ValueId, ValueId)> {
    let get = |i: ValueId| nodes[i].as_ref().unwrap();
    for (of_id, sf_id) in [(a, b), (b, a)] {
        if get(of_id).kind == Op(IntSborrow)
            && let &[x, y] = get(of_id).inputs.as_slice()
            && get(sf_id).kind == Op(IntSless)
            && let &[diff, zero] = get(sf_id).inputs.as_slice()
            && get(zero).kind == Constant(0)
            && get(diff).kind == Op(IntSub)
            && let &[dx, dy] = get(diff).inputs.as_slice()
            && same_operand(nodes, dx, x)
            && same_operand(nodes, dy, y)
        {
            return Some((x, y));
        }
    }
    None
}

fn nzmask(nodes: &[Option<Expression>], id: ValueId) -> Option<u64> {
    let node = nodes[id].as_ref()?;
    let width = node.storage.size;
    if !(1..=8).contains(&width) {
        return None;
    }
    let full = u64::MAX >> (64 - 8 * width);
    if is_bool_op(nodes, id) {
        return Some(1);
    }
    match (&node.kind, node.inputs.as_slice()) {
        (Constant(c), _) => Some(*c & full),
        (Op(IntAnd), &[a, b]) => {
            let ma = nzmask(nodes, a).unwrap_or(full);
            let mb = nzmask(nodes, b).unwrap_or(full);
            Some(ma & mb & full)
        }
        (Op(IntZext), &[src]) => nzmask(nodes, src),
        (Extract { shift }, &[src]) if *shift < 64 => {
            Some((nzmask(nodes, src).unwrap_or(u64::MAX) >> *shift) & full)
        }
        (Op(IntRight), &[src, shift]) => {
            if let Constant(k) = nodes[shift].as_ref()?.kind
                && k < 64
            {
                Some((nzmask(nodes, src).unwrap_or(full) >> k) & full)
            } else {
                Some(full)
            }
        }
        (Op(IntLeft), &[src, shift]) => {
            if let Constant(k) = nodes[shift].as_ref()?.kind
                && k < 64
            {
                Some((nzmask(nodes, src).unwrap_or(full) << k) & full)
            } else {
                Some(full)
            }
        }
        (Op(IntOr), &[a, b]) => {
            let ma = nzmask(nodes, a).unwrap_or(full);
            let mb = nzmask(nodes, b).unwrap_or(full);
            Some((ma | mb) & full)
        }
        _ => Some(full),
    }
}

fn reaches_clobber(ssa: &Ssa, root: ValueId) -> bool {
    let mut stack = vec![root];
    let mut seen = std::collections::HashSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let v = &ssa.values[id];
        match v.definition {
            Definition::Clobber { .. } => return true,
            Definition::Phi { .. } | Definition::Extract { .. } => {
                stack.extend(v.inputs.iter().copied());
            }
            Definition::Select { .. } => {
                if let &[_, t, f] = v.inputs.as_slice() {
                    stack.push(t);
                    stack.push(f);
                }
            }
            Definition::Op {
                opcode: Copy | Cast,
                ..
            } => stack.extend(v.inputs.iter().copied()),
            _ => {}
        }
    }
    false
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
    // Collapse multi-node invariant phi cycles (e.g. nested loops or irreducible
    // two-entry cycles carrying an unmodified value or return address).
    for root in 0..nodes.len() {
        let root_id = resolve(aliases, root);
        let Some(Expression {
            kind: Phi { .. },
            storage,
            ..
        }) = &nodes[root_id]
        else {
            continue;
        };
        let width = storage.size;
        let mut group = Vec::new();
        let mut in_group = std::collections::HashSet::new();
        let mut stack = vec![root_id];
        let mut external: Option<ValueId> = None;
        let mut ok = true;
        while let Some(cur) = stack.pop() {
            let cur = resolve(aliases, cur);
            if !in_group.insert(cur) {
                continue;
            }
            if let Some(Expression {
                kind: Phi { .. },
                inputs,
                storage,
            }) = &nodes[cur]
                && storage.size == width
            {
                group.push(cur);
                for &inp in inputs {
                    stack.push(inp);
                }
            } else {
                in_group.remove(&cur);
                if nodes[cur].as_ref().is_none_or(|v| v.storage.size != width) {
                    ok = false;
                    break;
                }
                match external {
                    None => external = Some(cur),
                    Some(prev) if prev == cur => {}
                    Some(_) => {
                        ok = false;
                        break;
                    }
                }
            }
        }
        if ok && let Some(ext) = external {
            for pid in group {
                aliases[pid] = ext;
            }
        }
    }
    for id in 0..aliases.len() {
        aliases[id] = resolve(aliases, id);
    }
}

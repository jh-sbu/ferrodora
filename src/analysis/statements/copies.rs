use super::{Assignment, Expression, ExpressionKind, LocalKind, ValueId};
use std::collections::{BTreeMap, BTreeSet};

/// Sequentialize simultaneous assignments. A destination can be overwritten
/// once no other pending RHS reads it, even inside an inline expression.
pub(super) fn schedule(
    copies: &mut Vec<Assignment>,
    values: &mut BTreeMap<ValueId, Expression>,
    locals: &mut BTreeMap<ValueId, LocalKind>,
    next_id: &mut ValueId,
) {
    let mut readers: BTreeMap<_, _> = copies.iter().map(|a| (a.local, 0usize)).collect();
    let mut pending = BTreeMap::new();
    let mut dependent = BTreeSet::new();
    for a in copies.drain(..) {
        let mut reads = vec![];
        let mut visit = vec![a.value];
        while let Some(id) = visit.pop() {
            if id != a.local
                && let Some(count) = readers.get_mut(&id)
            {
                *count += 1;
                reads.push(id);
            }
            visit.extend(&values[&id].inputs);
        }
        if !reads.is_empty() {
            dependent.insert(a.local);
        }
        pending.insert(a.local, (a.value, reads));
    }

    let mut ready: BTreeSet<_> = readers
        .iter()
        .filter_map(|(&id, &count)| (count == 0).then_some(id))
        .collect();
    while !pending.is_empty() {
        let reads = if let Some(local) = ready.pop_first() {
            dependent.remove(&local);
            let (value, reads) = pending.remove(&local).unwrap();
            copies.push(Assignment { local, value });
            reads
        } else {
            // Save the entire expression before overwriting any of its inputs.
            // Its final move no longer depends on any pending destination.
            let id = dependent.pop_first().unwrap();
            let (value, reads) = pending.get_mut(&id).unwrap();
            let scratch = *next_id;
            *next_id += 1;
            values.insert(
                scratch,
                Expression {
                    storage: values[&id].storage,
                    kind: ExpressionKind::Local,
                    inputs: vec![],
                },
            );
            locals.insert(scratch, LocalKind::Scratch);
            copies.push(Assignment {
                local: scratch,
                value: *value,
            });
            *value = scratch;
            std::mem::take(reads)
        };
        for id in reads {
            let count = readers.get_mut(&id).unwrap();
            *count -= 1;
            if *count == 0 {
                ready.insert(id);
            }
        }
    }
}

#[test]
fn sequential_copies_match_simultaneous_evaluation() {
    use crate::pcode::{Opcode, Varnode};

    // Each of three destinations can read one of the three old locals or
    // the difference of any pair. Include self-reads, fan-out and cycles.
    for case in 0..12usize.pow(3) {
        let storage = Varnode {
            space: crate::analysis::REGISTER,
            offset: 0,
            size: 4,
        };
        let mut values = BTreeMap::new();
        for id in 0..12 {
            let (kind, inputs) = if id < 3 {
                (ExpressionKind::Local, vec![])
            } else {
                (ExpressionKind::Op(Opcode::IntSub), vec![id / 3 - 1, id % 3])
            };
            values.insert(
                id,
                Expression {
                    storage,
                    kind,
                    inputs,
                },
            );
        }
        let sources = [case % 12, case / 12 % 12, case / 144];
        let mut copies = sources
            .iter()
            .enumerate()
            .map(|(local, &value)| Assignment { local, value })
            .collect();
        let mut next_id = 12;
        schedule(&mut copies, &mut values, &mut BTreeMap::new(), &mut next_id);
        let mut state = vec![0i32; next_id];
        state[..3].copy_from_slice(&[7, 41, 101]);
        let read = |id: usize, state: &[i32]| match values[&id].inputs.as_slice() {
            [] => state[id],
            &[a, b] => state[a] - state[b],
            _ => unreachable!(),
        };
        let expected = sources.map(|id| read(id, &state));
        for a in copies {
            state[a.local] = read(a.value, &state);
        }
        assert_eq!(state[..3], expected, "sources {sources:?}");
    }
}

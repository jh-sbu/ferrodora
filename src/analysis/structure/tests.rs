use super::*;

fn blocks(edges: &[&[u64]]) -> BTreeMap<u64, BasicBlock> {
    edges
        .iter()
        .enumerate()
        .map(|(i, targets)| {
            let start = i as u64;
            (
                start,
                BasicBlock {
                    end: start,
                    jump: targets.first().copied(),
                    fallthrough: targets.get(1).copied(),
                    switch: vec![],
                },
            )
        })
        .collect()
}

#[test]
fn nested_loops_merge_latches_and_keep_all_exits() {
    let graph = blocks(&[
        &[1],
        &[2, 7],
        &[3, 4],
        &[2, 8],
        &[5, 6],
        &[1],
        &[1],
        &[],
        &[],
    ]);
    let s = ControlFlowStructure::build(0, &graph);
    assert_eq!(s.loops.len(), 2);
    assert_eq!(
        s.loops[&1],
        NaturalLoop {
            latches: vec![5, 6],
            parent: None
        }
    );
    assert_eq!(
        s.loops[&2],
        NaturalLoop {
            latches: vec![3],
            parent: Some(1)
        }
    );
    assert_eq!(s.loop_body(1), [1, 2, 3, 4, 5, 6]);
    assert_eq!(s.loop_body(2), [2, 3]);
    assert_eq!(s.loop_exits(1).collect::<Vec<_>>(), [(1, 7), (3, 8)]);
    assert_eq!(s.loop_exits(2).collect::<Vec<_>>(), [(2, 4), (3, 8)]);
    assert_eq!(s.conditionals.len(), 1);
    assert_eq!(s.conditionals[&4].join, Some(1));
}

#[test]
fn nested_conditions_keep_inner_join_inside_outer_arm() {
    let graph = blocks(&[&[1, 5], &[2, 3], &[4], &[4], &[6], &[6], &[]]);
    let s = ControlFlowStructure::build(0, &graph);
    assert_eq!(s.conditionals[&0].join, Some(6));
    assert_eq!(s.conditionals[&1].join, Some(4));
    assert_eq!(s.dominators.subtree(1), [1, 2, 3, 4]);
}

#[test]
fn side_entries_and_crossing_arms_stay_unstructured() {
    // Either half of the cycle can be entered directly from the function entry.
    let graph = blocks(&[&[1, 2], &[2], &[1, 3], &[]]);
    let s = ControlFlowStructure::build(0, &graph);
    assert!(s.loops.is_empty());
    assert!(s.conditionals.is_empty());
    assert_eq!(s.post_dominators.parent(0), Some(2));

    // Block 3 is shared before the first common post-dominator.
    let graph = blocks(&[&[1, 2], &[3, 4], &[3], &[4], &[]]);
    let s = ControlFlowStructure::build(0, &graph);
    assert_eq!(s.post_dominators.parent(0), Some(4));
    assert!(s.conditionals.is_empty());
}

#[test]
fn endless_alternative_cannot_make_the_return_a_join() {
    let graph = blocks(&[&[1], &[0], &[], &[2, 1]]);
    let s = ControlFlowStructure::build(3, &graph);
    assert_eq!(s.post_dominators.parent(3), None);
    assert_eq!(s.post_dominators.parent(1), None);
    assert_eq!(s.conditionals[&3].join, None);
    assert_eq!(s.loop_body(1), [1, 0]);
    assert_eq!(s.loop_exits(1).next(), None);
}

#[test]
fn deep_nesting_uses_explicit_stacks_and_shared_loop_bodies() {
    // Each step forward adds a back edge to the previous header.
    let depth = 10_000;
    let graph = (0..=depth)
        .map(|i| {
            (
                i,
                BasicBlock {
                    end: i,
                    jump: (i < depth).then_some(i + 1),
                    fallthrough: (i > 0 && i < depth).then(|| i - 1),
                    switch: vec![],
                },
            )
        })
        .collect();
    let s = ControlFlowStructure::build(0, &graph);
    assert_eq!(s.loops.len(), depth as usize - 1);
    assert_eq!(s.loop_body(0).len(), depth as usize);
    assert_eq!(s.loop_body(depth - 2), [depth - 2, depth - 1]);
    assert!(s.post_dominators.contains(depth, 0));
}

// Deleting a dominator disconnects its descendants.
// Exercise every reachable directed four-node graph without self-edges.
#[test]
fn dominators_match_node_removal() {
    fn reachable(edges: &[Vec<usize>], skip: usize) -> [bool; 4] {
        let mut seen = [false; 4];
        let mut pending = vec![0];
        while let Some(i) = pending.pop() {
            if i != skip && !std::mem::replace(&mut seen[i], true) {
                pending.extend(&edges[i]);
            }
        }
        seen
    }

    for mask in 0..1u32 << 12 {
        let mut edges = vec![vec![]; 4];
        let mut incoming = vec![vec![]; 4];
        let mut bit = 1;
        for (i, successors) in edges.iter_mut().enumerate() {
            for (j, predecessors) in incoming.iter_mut().enumerate() {
                if i != j {
                    if mask & bit != 0 {
                        successors.push(j);
                        predecessors.push(i);
                    }
                    bit <<= 1;
                }
            }
        }
        if reachable(&edges, 4).contains(&false) {
            continue;
        }
        let parents = tree::immediate(0, &edges, &incoming);
        let dom = BlockTree::new(&[0, 1, 2, 3], &parents);
        for i in 0..4 {
            for (j, connected) in reachable(&edges, i).into_iter().enumerate() {
                assert_eq!(dom.contains(i as u64, j as u64), !connected, "{edges:?}");
            }
        }
    }
}

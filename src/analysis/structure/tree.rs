//! Immediate dominators and compact subtree membership queries.
use std::collections::BTreeMap;
use std::ops::Range;

#[derive(Debug)]
struct Node {
    parent: Option<u64>,
    range: Range<usize>,
}

/// A forest of basic blocks. Each subtree occupies one interval in preorder.
/// The synthetic root, if any, has no address and is omitted.
#[derive(Debug)]
pub struct BlockTree {
    nodes: BTreeMap<u64, Node>,
    order: Vec<u64>,
}

impl BlockTree {
    pub(super) fn new(addresses: &[u64], parents: &[usize]) -> Self {
        let root = addresses.len();
        let mut children = vec![vec![]; root + 1];
        for (i, &parent) in parents.iter().take(root).enumerate() {
            children[parent].push(i);
        }
        let mut nodes = BTreeMap::<u64, Node>::new();
        let mut order = Vec::with_capacity(root);
        let mut pending = vec![(root, false)];
        while let Some((i, leaving)) = pending.pop() {
            if i != root {
                let address = addresses[i];
                if leaving {
                    nodes.get_mut(&address).unwrap().range.end = order.len();
                    continue;
                }
                let parent = addresses.get(parents[i]).copied();
                nodes.insert(
                    address,
                    Node {
                        parent,
                        range: order.len()..order.len(),
                    },
                );
                order.push(address);
                pending.push((i, true));
            }
            pending.extend(children[i].iter().rev().map(|&child| (child, false)));
        }
        Self { nodes, order }
    }

    /// Immediate ancestor, or None for a root or an unknown address.
    pub fn parent(&self, block: u64) -> Option<u64> {
        self.nodes.get(&block)?.parent
    }

    /// Inclusive ancestor test, e.g. `dominators.contains(a, b)` if a dominates b.
    pub fn contains(&self, ancestor: u64, block: u64) -> bool {
        match (self.nodes.get(&ancestor), self.nodes.get(&block)) {
            (Some(a), Some(b)) => a.range.contains(&b.range.start),
            _ => false,
        }
    }

    /// The block and its descendants in tree preorder, empty for an unknown block.
    pub fn subtree(&self, block: u64) -> &[u64] {
        self.nodes
            .get(&block)
            .map_or(&[], |n| &self.order[n.range.clone()])
    }
}

// Simple Lengauer-Tarjan. Work with dense block indices, keeping DFS numbers
// separate from addresses. Both DFS and path compression use explicit stacks.
pub(super) fn immediate(root: usize, edges: &[Vec<usize>], incoming: &[Vec<usize>]) -> Vec<usize> {
    let n = edges.len();
    let mut order = Vec::with_capacity(n);
    let mut parent = vec![root; n];
    let mut semi = vec![usize::MAX; n];
    let mut pending = vec![(root, root)];
    while let Some((v, from)) = pending.pop() {
        if semi[v] != usize::MAX {
            continue;
        }
        semi[v] = order.len();
        order.push(v);
        parent[v] = from;
        pending.extend(edges[v].iter().rev().map(|&next| (next, v)));
    }

    // The extra index represents the root's absent parent.
    let mut idom = vec![n; n];
    let mut buckets = vec![vec![]; n];
    let mut paths = Paths {
        ancestor: (0..n).collect(),
        label: (0..n).collect(),
        scratch: vec![],
    };
    for &v in order.iter().skip(1).rev() {
        for &pred in &incoming[v] {
            let best = paths.eval(pred, &semi);
            semi[v] = semi[v].min(semi[best]);
        }
        buckets[order[semi[v]]].push(v);
        let p = parent[v];
        paths.ancestor[v] = p;
        // Linking v completes the paths from p through this DFS subtree.
        for w in buckets[p].drain(..) {
            let best = paths.eval(w, &semi);
            idom[w] = if semi[best] < semi[w] { best } else { p };
        }
    }
    // Resolve provisional ancestors once their own dominators are final.
    for &v in order.iter().skip(1) {
        if idom[v] != order[semi[v]] {
            idom[v] = idom[idom[v]];
        }
    }
    idom
}

struct Paths {
    ancestor: Vec<usize>,
    label: Vec<usize>,
    scratch: Vec<usize>,
}

impl Paths {
    // Minimum semidominator on the path up to, but excluding, the unlinked root.
    fn eval(&mut self, v: usize, semi: &[usize]) -> usize {
        let mut x = v;
        while self.ancestor[x] != self.ancestor[self.ancestor[x]] {
            self.scratch.push(x);
            x = self.ancestor[x];
        }
        while let Some(x) = self.scratch.pop() {
            let p = self.ancestor[x];
            if semi[self.label[p]] < semi[self.label[x]] {
                self.label[x] = self.label[p];
            }
            self.ancestor[x] = self.ancestor[p];
        }
        self.label[v]
    }
}

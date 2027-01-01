//! Reuse the proven table and recover its selector in the lowered value graph.
use super::*;
use ExpressionKind::{Constant, Op};
use Opcode::{
    BoolNegate, BoolOr, Branchind, IntAdd, IntEqual, IntLeft, IntLess, IntLessequal, IntMult,
    IntSext, IntSub, IntZext,
};

#[derive(Clone, Copy)]
pub(super) struct Dispatch {
    pub load: ValueId,
    pub selector: ValueId,
}

pub(super) struct Switch {
    site: u64,
    selector: ValueId,
    slots: bool,
    default: Option<u64>,
}

fn unsigned(s: &Statements, mut id: ValueId) -> ValueId {
    while s.values[&id].kind == Op(IntZext) {
        id = s.values[&id].inputs[0];
    }
    id
}

fn unscale(s: &Statements, id: ValueId, op: Opcode, constant: u64) -> Option<ValueId> {
    let node = &s.values[&id];
    let &[a, b] = node.inputs.as_slice() else {
        return None;
    };
    if node.kind != Op(op) {
        return None;
    }
    if s.values[&b].kind == Constant(constant) {
        Some(a)
    } else if !matches!(op, IntLeft | IntSub) && s.values[&a].kind == Constant(constant) {
        Some(b)
    } else {
        None
    }
}

pub(super) fn recover(
    s: &Statements,
    pc: u64,
    table: &JumpTable,
    uses: &BTreeMap<ValueId, usize>,
    loads: &BTreeMap<ValueId, ValueId>,
) -> Option<Dispatch> {
    let mut load = s.blocks[&pc].iter().find_map(|stmt| match &stmt.kind {
        StatementKind::Effect(e) if e.opcode == Branchind => Some(e.inputs[0]),
        _ => None,
    })?;
    if let Some(base) = table.relative_base {
        load = unscale(s, load, IntAdd, base)?;
        if s.values[&load].kind == Op(IntSext) {
            load = s.values[&load].inputs[0];
        }
    }
    let load = unsigned(s, load);
    // A read used for anything else is still observable.
    if uses.get(&load) != Some(&1) {
        return None;
    }
    let address = unsigned(s, *loads.get(&load)?);
    let offset = if table.address == 0 {
        address
    } else {
        unscale(s, address, IntAdd, table.address)?
    };
    let scaled = unsigned(s, offset);
    let index = if table.entry_size == 1 {
        scaled
    } else {
        unscale(s, scaled, IntMult, table.entry_size.into())
            .or_else(|| unscale(s, scaled, IntLeft, table.entry_size.trailing_zeros().into()))?
    };
    Some(Dispatch {
        load,
        selector: unsigned(s, index),
    })
}

// Recognize the exact unsigned bounds check. A guard on a different
// expression, or a tighter mask, must remain a separate conditional.
fn guards(s: &Statements, cond: ValueId, mut taken: bool, index: ValueId, count: u64) -> bool {
    let mut test = &s.values[&cond];
    if test.kind == Op(BoolNegate) {
        test = &s.values[&test.inputs[0]];
        taken = !taken;
    }
    let &[a, b] = test.inputs.as_slice() else {
        return false;
    };
    let same = |x| unsigned(s, x) == index;
    let limit = |x, n| s.values[&x].kind == Constant(n);
    match test.kind {
        Op(IntLess) if taken => same(a) && limit(b, count),
        Op(IntLessequal) if taken => same(a) && limit(b, count - 1),
        Op(IntLessequal) => limit(a, count) && same(b),
        Op(IntLess) => limit(a, count - 1) && same(b),
        Op(BoolOr) if taken => {
            let cmp = |id, op| {
                let node = &s.values[&id];
                node.kind == Op(op) && same(node.inputs[0]) && limit(node.inputs[1], count - 1)
            };
            cmp(a, IntLess) && cmp(b, IntEqual)
        }
        _ => false,
    }
}

impl Emitter<'_> {
    pub(super) fn dispatch(&mut self, head: u64) -> Option<Switch> {
        let f = self.function;
        if !f.blocks[&head].switch.is_empty() {
            let dispatch = self.switches.get(&head);
            return Some(Switch {
                site: head,
                selector: dispatch
                    .map(|d| d.selector)
                    .or(self.blocks[&head].indirect)?,
                slots: dispatch.is_some(),
                default: None,
            });
        }
        let cond = self.blocks[&head].condition?;
        let b = &f.blocks[&head];
        let (t, fallback) = (b.jump?, b.fallthrough?);
        if t == fallback || self.blocks[&head].inverted {
            return None;
        }
        for (mut site, default) in [(t, fallback), (fallback, t)] {
            let mut prev = head;
            let mut chain = vec![];
            while site != f.entry
                && !self.seen.contains(&site)
                && self.blocks[&site].code.is_empty()
                && f.ssa.predecessors[&site] == [prev]
                && self.statements.edges[&(Some(prev), site)]
                    .iter()
                    .all(|a| self.omitted.contains(&a.local))
            {
                chain.push(site);
                if let Some(d) = self.switches.get(&site) {
                    let Indirect::Table(table) = &f.indirect[&site] else {
                        unreachable!()
                    };
                    if guards(
                        &self.statements,
                        cond,
                        chain[0] == t,
                        d.selector,
                        table.targets.len() as u64,
                    ) {
                        self.seen.extend(chain);
                        return Some(Switch {
                            site,
                            selector: d.selector,
                            slots: true,
                            default: Some(default),
                        });
                    }
                    break;
                }
                let block = &f.blocks[&site];
                if block.jump.is_some() {
                    break;
                }
                let Some(next) = block.fallthrough else { break };
                prev = site;
                site = next;
            }
        }
        None
    }

    pub(super) fn emit_switch(&mut self, head: u64, sw: Switch, depth: usize) -> Option<u64> {
        let Indirect::Table(table) = &self.function.indirect[&sw.site] else {
            unreachable!()
        };
        let join = self.structure.post_dominators.parent(head);
        let (selector, case_base) = if sw.slots && table.case_base != 0 {
            let s = &self.statements;
            let sel = unsigned(s, sw.selector);
            let w = s.values[&sel].storage.size;
            let neg = if (1..=8).contains(&w) {
                0u64.wrapping_sub(table.case_base) & (u64::MAX >> (64 - 8 * w))
            } else {
                0
            };
            if let Some(orig) = unscale(s, sel, IntSub, table.case_base)
                .or_else(|| (neg != 0).then(|| unscale(s, sel, IntAdd, neg)).flatten())
            {
                (orig, table.case_base)
            } else {
                (sw.selector, 0)
            }
        } else {
            (sw.selector, 0)
        };
        self.line(depth, format!("switch ({}) {{", self.expr(selector)));
        let mut groups = BTreeMap::<u64, Vec<usize>>::new();
        for (slot, &target) in table.targets.iter().enumerate() {
            groups.entry(target).or_default().push(slot);
        }
        for (target, slots) in groups {
            if sw.slots {
                for slot in slots {
                    let label = case_base.wrapping_add(slot as u64);
                    self.line(depth + 1, format!("case {label}:"));
                }
            } else {
                self.line(depth + 1, format!("case {target:#x}:"));
            }
            self.case(sw.site, target, join, depth + 2);
        }
        if let Some(default) = sw.default {
            self.line(depth + 1, "default:");
            self.case(head, default, join, depth + 2);
        }
        self.line(depth, "}");
        join
    }

    fn case(&mut self, from: u64, target: u64, join: Option<u64>, depth: usize) {
        self.copies(Some(from), target, depth);
        if Some(target) != join
            && (depth >= MAX_DEPTH || self.function.ssa.predecessors[&target] != [from])
        {
            self.goto(target, depth);
        } else if self.path(target, join, depth, false) {
            self.line(depth, "break;");
        }
    }
}

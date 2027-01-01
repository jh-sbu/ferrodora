use super::{Definition, Ssa, Value, read_constant};
use crate::analysis::RAM;
use crate::pcode::{Opcode, Varnode};
use crate::program::Program;
use std::collections::VecDeque;

#[derive(Clone, Copy, PartialEq)]
enum Fact {
    Pending,
    Known(u64),
    Stack(i64),
    Unknown,
}
use Fact::*;

impl Fact {
    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Pending, x) | (x, Pending) => x,
            (Known(a), Known(b)) if a == b => self,
            (Stack(a), Stack(b)) if a == b => self,
            _ => Unknown,
        }
    }
}

// Each value can change at most twice, including loop-carried operands.
// Accumulate phi inputs incrementally to keep large joins linear.
pub(super) fn propagate(graph: &mut Ssa, program: &Program<'_>, stack_pointer: Option<Varnode>) {
    let mut facts = vec![Pending; graph.values.len()];
    let mut work = VecDeque::new();
    for (id, v) in graph.values.iter().enumerate() {
        if v.inputs.is_empty() {
            facts[id] = evaluate(v, graph, &facts, program, stack_pointer);
            work.push_back(id);
        }
    }
    while let Some(id) = work.pop_front() {
        for &user in &graph.values[id].users {
            if facts[user] == Unknown {
                continue;
            }
            let value = &graph.values[user];
            let next = if matches!(value.definition, Definition::Phi { .. }) {
                facts[id]
            } else {
                evaluate(value, graph, &facts, program, stack_pointer)
            };
            let merged = facts[user].merge(next);
            if merged != facts[user] {
                facts[user] = merged;
                work.push_back(user);
            }
        }
    }
    for (v, fact) in graph.values.iter_mut().zip(facts) {
        match fact {
            Known(n) => {
                v.constant = Some(n);
                v.stack_offset = None;
            }
            Stack(off) => {
                v.constant = None;
                v.stack_offset = Some(off);
            }
            Pending | Unknown => {
                v.constant = None;
                v.stack_offset = None;
            }
        }
    }
}

fn evaluate(
    v: &Value,
    graph: &Ssa,
    facts: &[Fact],
    program: &Program<'_>,
    stack_pointer: Option<Varnode>,
) -> Fact {
    let Some(dst) = v.storage.filter(|v| (1..=8).contains(&v.size)) else {
        return Unknown;
    };
    let mask = u64::MAX >> (64 - dst.size * 8);
    let known = |n| Known(n & mask);
    // Stack displacements wrap at the same width as the pointer arithmetic.
    let stack = |off: i64| {
        let shift = 64 - dst.size * 8;
        Stack((off << shift) >> shift)
    };
    let opcode = match v.definition {
        Definition::Input if dst.space == RAM => {
            return read_constant(program, dst.offset, dst.size).map_or(Unknown, Known);
        }
        Definition::Input
            if stack_pointer.is_some_and(|sp| {
                dst == sp
                    || (dst.space == sp.space && dst.offset == sp.offset && dst.size > sp.size)
            }) =>
        {
            return Stack(0);
        }
        // A direct transfer names a RAM address. Its varnode size can
        // describe a single byte at that address even on a wider machine.
        Definition::Literal if dst.space == RAM => return Known(dst.offset),
        Definition::Literal => return known(dst.offset),
        Definition::Extract { shift } => {
            let src = graph.values[v.inputs[0]].storage;
            return match facts[v.inputs[0]] {
                Known(n) => known(n >> shift),
                Stack(off) if shift == 0 && src.is_some_and(|s| s.size == dst.size) => Stack(off),
                Pending => Pending,
                _ => Unknown,
            };
        }
        Definition::StackAdjust { delta, .. } => {
            return match facts[v.inputs[0]] {
                Stack(off) => stack(off.wrapping_add(delta)),
                Known(n) => known(n.wrapping_add_signed(delta)),
                other => other,
            };
        }
        Definition::Select { .. } => {
            let [cond, when_true, when_false] = v.inputs[..] else {
                return Unknown;
            };
            return match facts[cond] {
                Known(1) => facts[when_true],
                Known(0) => facts[when_false],
                Pending => Pending,
                _ => {
                    if facts[when_true] == facts[when_false]
                        && matches!(facts[when_true], Known(_) | Stack(_))
                    {
                        facts[when_true]
                    } else {
                        Unknown
                    }
                }
            };
        }
        Definition::Op { opcode, .. } => opcode,
        _ => return Unknown,
    };
    use Opcode::*;
    if opcode == Load && v.inputs.len() >= 3 {
        return match facts[v.inputs[2]] {
            Known(n) => known(n),
            Stack(off) => Stack(off),
            other => other,
        };
    }
    let Some(&first) = v.inputs.first() else {
        return Unknown;
    };
    let Some(src) = graph.values[first]
        .storage
        .filter(|s| (1..=8).contains(&s.size))
    else {
        return Unknown;
    };
    if v.inputs.get(1) == Some(&first) {
        match opcode {
            IntXor | IntSub | IntNotequal | IntLess | IntSless | IntSborrow => return Known(0),
            IntEqual | IntLessequal | IntSlessequal => return Known(1),
            _ => {}
        }
    }
    if opcode == IntSborrow && v.inputs.get(1).is_some_and(|&id| facts[id] == Known(0)) {
        return Known(0);
    }
    let bits = src.size * 8;
    let signed = |n: u64| ((n << (64 - bits)) as i64) >> (64 - bits);
    if matches!(facts[first], Stack(_))
        || v.inputs
            .get(1)
            .is_some_and(|&id| matches!(facts[id], Stack(_)))
    {
        if v.inputs.iter().any(|&id| facts[id] == Unknown) {
            return Unknown;
        }
        if v.inputs.iter().any(|&id| facts[id] == Pending) {
            return Pending;
        }
        let second = v.inputs.get(1).map(|&id| facts[id]);
        return match (opcode, facts[first], second) {
            (Copy | Cast | IntSext, Stack(off), None) if dst.size == src.size => Stack(off),
            (IntZext, Stack(off), None) if dst.size >= src.size => Stack(off),
            (IntAdd, Stack(off), Some(Known(k))) | (IntAdd, Known(k), Some(Stack(off))) => {
                stack(off.wrapping_add(signed(k)))
            }
            // MSP430 word accesses clear bit zero. Entry SP is word-aligned.
            (IntAnd, Stack(off), Some(Known(0xfffe)))
                if dst.size == 2
                    && matches!(&program.format, crate::program::Format::Elf(e) if e.header.machine == 105) =>
            {
                stack(off & !1)
            }
            (IntSub, Stack(off), Some(Known(k))) => stack(off.wrapping_sub(signed(k))),
            (IntSub, Stack(a), Some(Stack(b))) => known(a.wrapping_sub(b) as u64),
            (IntEqual, Stack(a), Some(Stack(b))) => Known(u64::from(a == b)),
            (IntNotequal, Stack(a), Some(Stack(b))) => Known(u64::from(a != b)),
            _ => Unknown,
        };
    }
    if v.inputs.iter().any(|&id| facts[id] == Unknown) {
        return Unknown;
    }
    let Known(a) = facts[first] else {
        return Pending;
    };
    let b = match v.inputs.get(1) {
        Some(&id) => match facts[id] {
            Known(b) => b,
            _ => return Pending,
        },
        None => 0,
    };
    let shift = b.min(64) as u32;
    known(match opcode {
        Copy | Cast | IntZext => a,
        IntSext => signed(a) as u64,
        IntAdd => a.wrapping_add(b),
        IntSub => a.wrapping_sub(b),
        IntMult => a.wrapping_mul(b),
        IntDiv if b != 0 => a / b,
        IntRem if b != 0 => a % b,
        IntSdiv if signed(b) != 0 => signed(a).wrapping_div(signed(b)) as u64,
        IntSrem if signed(b) != 0 => signed(a).wrapping_rem(signed(b)) as u64,
        Int2Comp => a.wrapping_neg(),
        IntNegate => !a,
        IntXor | BoolXor => a ^ b,
        IntAnd | BoolAnd => a & b,
        IntOr | BoolOr => a | b,
        BoolNegate => u64::from(a == 0),
        IntLeft => a.checked_shl(shift).unwrap_or(0),
        IntRight => a.checked_shr(shift).unwrap_or(0),
        IntSright => (signed(a) >> shift.min(63)) as u64,
        IntEqual => u64::from(a == b),
        IntNotequal => u64::from(a != b),
        IntLess => u64::from(a < b),
        IntLessequal => u64::from(a <= b),
        IntSless => u64::from(signed(a) < signed(b)),
        IntSlessequal => u64::from(signed(a) <= signed(b)),
        IntCarry => u64::from(a as u128 + b as u128 >= (1u128 << bits)),
        IntScarry => u64::from(signed(a).checked_add(signed(b)) != Some(signed(a.wrapping_add(b)))),
        IntSborrow => {
            u64::from(signed(a).checked_sub(signed(b)) != Some(signed(a.wrapping_sub(b))))
        }
        Popcount => u64::from(a.count_ones()),
        Lzcount => u64::from(a.leading_zeros() - (64 - bits)),
        Subpiece => a.checked_shr(shift * 8).unwrap_or(0),
        Piece if dst.size > src.size => (a << (8 * (dst.size - src.size))) | b,
        Load if a == u64::from(RAM) => {
            return read_constant(program, b, dst.size).map_or(Unknown, Known);
        }
        _ => return Unknown,
    })
}

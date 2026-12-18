//! Bounded, dense switch dispatch. Match p-code data dependencies, including
//! the index checked by a dominating unsigned range guard. Never infer the
//! end of a table by scanning until a pointer looks invalid.
use super::ssa::{Definition, Ssa, ValueId, read_constant};
use super::{Function, RAM};
use crate::pcode::Opcode::{self, *};
use crate::program::Program;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JumpTable {
    pub address: u64,
    pub entry_size: u32,
    /// Base added to sign-extended entries, absent for absolute pointers.
    pub relative_base: Option<u64>,
    /// Destinations in zero-based slot order, including duplicates.
    pub targets: Vec<u64>,
}

impl Ssa {
    fn args(&self, id: ValueId, expected: Opcode) -> Option<&[ValueId]> {
        let v = &self.values[id];
        match v.definition {
            Definition::Op { opcode, .. } if opcode == expected => Some(&v.inputs),
            _ => None,
        }
    }

    // Both COPY and zero extension preserve the unsigned integer value.
    fn unsigned(&self, mut id: ValueId) -> ValueId {
        loop {
            if let Some(&[input]) = self.args(id, Copy).or_else(|| self.args(id, IntZext)) {
                id = input;
                continue;
            }
            // After an EAX write, CMP EAX reads the low half of zero-extended
            // RAX. Only discard a view when no significant bits were lost.
            let value = &self.values[id];
            if let Definition::Extract { shift: 0 } = value.definition
                && let Some(&[input]) = self.args(value.inputs[0], IntZext)
                && self.values[input].storage.unwrap().size <= value.storage.unwrap().size
            {
                id = input;
                continue;
            }
            return id;
        }
    }

    fn with_constant(&self, id: ValueId, opcode: Opcode) -> Option<(ValueId, u64)> {
        let &[a, b] = self.args(id, opcode)? else {
            return None;
        };
        if let Some(n) = self.values[b].constant {
            Some((a, n))
        } else {
            Some((b, self.values[a].constant?))
        }
    }

    // Return the exclusive bound when the selected edge proves index < N.
    fn bound(&self, mut cond: ValueId, taken: bool, index: ValueId) -> Option<u64> {
        if let Some(&[inner]) = self.args(cond, BoolNegate) {
            if taken {
                return None;
            }
            cond = inner;
        } else if !taken {
            return None;
        }
        // x86 JA/JBE uses CF || ZF. Check that ZF is the equality
        // from the very same subtraction, not a stale or unrelated flag.
        let (less, equal) = match self.args(cond, BoolOr) {
            Some(&[less, equal]) => (less, Some(equal)),
            _ => (cond, None),
        };
        if let Some(&[lhs, rhs]) = self.args(less, IntLessequal)
            && equal.is_none()
            && self.unsigned(lhs) == index
        {
            return self.values[rhs].constant?.checked_add(1);
        }
        let &[lhs, rhs] = self.args(less, IntLess)? else {
            return None;
        };
        if self.unsigned(lhs) != index {
            return None;
        }
        let limit = self.values[rhs].constant?;
        if let Some(eq) = equal {
            let (diff, 0) = self.with_constant(eq, IntEqual)? else {
                return None;
            };
            let &[a, b] = self.args(diff, IntSub)? else {
                return None;
            };
            if self.unsigned(a) != index || self.values[b].constant != Some(limit) {
                return None;
            }
            limit.checked_add(1)
        } else {
            Some(limit)
        }
    }
}

impl Function {
    fn table_count(&self, pc: u64, index: ValueId) -> Option<u64> {
        let ssa = &self.ssa;
        let index = ssa.unsigned(index);
        if let Some((_, mask)) = ssa.with_constant(index, IntAnd)
            && let Some(count) = mask.checked_add(1)
            && count.is_power_of_two()
        {
            return Some(count);
        }
        let mut start = *self.blocks.range(..=pc).next_back()?.0;
        // Walk through straight-line blocks, including a split at the switch.
        // A second incoming edge could bypass the bound.
        while start != self.entry {
            let &[pred] = ssa.predecessors.get(&start)?.as_slice() else {
                return None;
            };
            let block = &self.blocks[&pred];
            if let (Some(taken), Some(next)) = (block.jump, block.fallthrough) {
                if taken == next {
                    return None;
                }
                let (&site, ins) = self.instructions.range(pred..=block.end).next_back()?;
                let op = ins.ops.iter().position(|op| op.opcode == Cbranch)?;
                let branch = ssa.operations[&(site, op)];
                let condition = *ssa.values[branch].inputs.get(1)?;
                return ssa.bound(condition, taken == start, index);
            }
            start = pred;
        }
        None
    }

    pub(super) fn jump_table(
        &self,
        program: &Program<'_>,
        pc: u64,
        target: ValueId,
        visits: &mut usize,
    ) -> Option<JumpTable> {
        let ssa = &self.ssa;
        let arch = self.instructions[&pc].context.architecture();
        // These forms assume byte addresses and a single instruction mode.
        if !(arch.is_x86() || arch.is_aarch64() || arch.is_riscv()) {
            return None;
        }
        let (load, relative_base) = if let Some((offset, base)) = ssa.with_constant(target, IntAdd)
        {
            let &[load] = ssa.args(offset, IntSext)? else {
                return None;
            };
            (load, Some(base))
        } else {
            (ssa.unsigned(target), None)
        };
        let &[space, pointer] = ssa.args(load, Load)? else {
            return None;
        };
        if ssa.values[space].constant? != u64::from(RAM) {
            return None;
        }
        let size = ssa.values[load].storage?.size;
        if !matches!(size, 1 | 2 | 4 | 8) {
            return None;
        }
        let (scaled, address) = ssa.with_constant(pointer, IntAdd)?;
        let index = if let Some((index, stride)) = ssa.with_constant(scaled, IntMult) {
            if stride != u64::from(size) {
                return None;
            }
            index
        } else if let Some(&[index, shift]) = ssa.args(scaled, IntLeft) {
            if ssa.values[shift].constant? != u64::from(size.trailing_zeros()) {
                return None;
            }
            index
        } else if size == 1 {
            scaled
        } else {
            return None;
        };
        let count = self.table_count(pc, index)?;
        if !(1..=4096).contains(&count) {
            return None;
        }
        *visits += count as usize;
        if *visits > super::cfg::MAX_VISITS {
            return None;
        }
        let end = address.checked_add(count * u64::from(size) - 1)?;
        if end > arch.max_address()
            || self
                .instructions
                .range(..=end)
                .next_back()
                .is_some_and(|(_, ins)| ins.execution_range().end() >= address)
        {
            return None;
        }
        let mut targets = Vec::with_capacity(count as usize);
        for i in 0..count {
            let bits = read_constant(program, address + i * u64::from(size), size)?;
            let dest = match relative_base {
                Some(base) => {
                    let shift = 64 - 8 * size;
                    let offset = ((bits << shift) as i64) >> shift;
                    base.checked_add_signed(offset)?
                }
                None => bits,
            };
            if dest > arch.max_address() || (address..=end).contains(&dest) {
                return None;
            }
            targets.push(dest);
        }
        Some(JumpTable {
            address,
            entry_size: size,
            relative_base,
            targets,
        })
    }
}

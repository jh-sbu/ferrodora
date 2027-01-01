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
    /// Case label offset when the selector was biased by `sel - case_base`.
    pub case_base: u64,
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

    fn skip_copies(&self, mut id: ValueId) -> ValueId {
        while let Some(&[input]) = self.args(id, Copy) {
            id = input;
        }
        id
    }

    // Look through operations that preserve the unsigned integer value.
    fn unsigned(&self, mut id: ValueId) -> ValueId {
        loop {
            if let Some(&[input]) = self.args(id, Copy).or_else(|| self.args(id, IntZext)) {
                id = input;
                continue;
            }
            // x86 SIB addressing can multiply an already scaled index by one.
            if let Some((input, 1)) = self.with_constant(id, IntMult) {
                id = input;
                continue;
            }
            // Forwarded stack-slot reloads preserve the spilled index across -O0 blocks.
            if let Some(&[_, addr, forwarded]) = self.args(id, Load)
                && self.values[addr].stack_offset.is_some()
                && !matches!(
                    self.values[forwarded].definition,
                    Definition::Clobber { .. }
                )
                && self.values[forwarded].storage.map(|s| s.size)
                    == self.values[id].storage.map(|s| s.size)
            {
                id = forwarded;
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
            let &[a, b] = self.args(self.unsigned(diff), IntSub)? else {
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
    fn guard_bound(&self, pred: u64, successor: u64, index: ValueId) -> Option<u64> {
        let block = &self.blocks[&pred];
        let taken = block.jump?;
        if taken == block.fallthrough? {
            return None;
        }
        let (&site, ins) = self.instructions.range(pred..=block.end).next_back()?;
        let op = ins.ops.iter().position(|op| op.opcode == Cbranch)?;
        let branch = *self.ssa.operations.get(&(site, op))?;
        let condition = *self.ssa.values[branch].inputs.get(1)?;
        self.ssa.bound(condition, taken == successor, index)
    }

    fn table_count(&self, pc: u64, index: ValueId) -> Option<u64> {
        let ssa = &self.ssa;
        let index = ssa.unsigned(index);
        let mut count = ssa
            .with_constant(index, IntAnd)
            .and_then(|(_, mask)| mask.checked_add(1))
            .filter(|n| n.is_power_of_two());
        let mut start = *self.blocks.range(..=pc).next_back()?.0;
        // Every guard on this chain dominates the dispatch. Keep any
        // tighter bound, stopping at a join where a guard could be bypassed.
        while start != self.entry {
            let &[pred] = ssa.predecessors[&start].as_slice() else {
                break;
            };
            if let Some(bound) = self.guard_bound(pred, start, index) {
                count = Some(count.map_or(bound, |n| n.min(bound)));
            }
            start = pred;
        }
        count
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
        let target = ssa.unsigned(target);
        let width = ssa.values[target].storage?.size;
        if !(1..=8).contains(&width) {
            return None;
        }
        let (load, relative_base) = if let Some((offset, base)) = ssa.with_constant(target, IntAdd)
        {
            // An entry as wide as the addition needs no sign extension.
            // Preserve the distinction between signed and zero-extended
            // narrow offsets when following copies.
            let offset = ssa.skip_copies(offset);
            let load = match ssa.args(offset, IntSext) {
                Some(&[input]) => ssa.skip_copies(input),
                None if ssa.values[offset].storage?.size == width => offset,
                _ => return None,
            };
            (load, Some(base))
        } else {
            (target, None)
        };
        let &[space, pointer, ..] = ssa.args(load, Load)? else {
            return None;
        };
        if ssa.values[space].constant? != u64::from(RAM) {
            return None;
        }
        let size = ssa.values[load].storage?.size;
        if !matches!(size, 1 | 2 | 4 | 8) {
            return None;
        }
        let (scaled, address) = ssa.with_constant(ssa.unsigned(pointer), IntAdd)?;
        let scaled = ssa.unsigned(scaled);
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
        // INT_ADD wraps at its output width, including PE32 offsets whose
        // sum crosses the address-space boundary.
        let mask = u64::MAX >> (64 - 8 * width);
        let mut targets = Vec::with_capacity(count as usize);
        for i in 0..count {
            let bits = read_constant(program, address + i * u64::from(size), size)?;
            let dest = match relative_base {
                Some(base) => {
                    let shift = 64 - 8 * size;
                    let offset = ((bits << shift) as i64) >> shift;
                    base.wrapping_add_signed(offset) & mask
                }
                None => bits,
            };
            if dest > arch.max_address() || (address..=end).contains(&dest) {
                return None;
            }
            targets.push(dest);
        }
        let base_id = ssa.unsigned(index);
        let case_base = if let Some(&[_, rhs]) = ssa.args(base_id, IntSub)
            && let Some(k) = ssa.values[rhs].constant
        {
            k
        } else if let Some((_, k)) = ssa.with_constant(base_id, IntAdd)
            && let Some(w) = ssa.values[base_id].storage.map(|s| s.size)
            && (1..=8).contains(&w)
        {
            let wmask = u64::MAX >> (64 - 8 * w);
            let signed = ((k << (64 - 8 * w)) as i64) >> (64 - 8 * w);
            if signed < 0 {
                0u64.wrapping_sub(k) & wmask
            } else {
                0
            }
        } else {
            0
        };
        Some(JumpTable {
            address,
            entry_size: size,
            relative_base,
            case_base,
            targets,
        })
    }
}

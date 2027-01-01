//! Demand-driven register and memory SSA over the recovered CFG. A join gets a
//! phi only when a read reaches its entry. Defer the operands until all back
//! edges have definitions, so neither construction nor propagation needs recursion.
use super::abi::{Abi, FunctionSignature, return_register, stack_pointer};
use super::{Architecture, CONSTANT, Flow, Function, RAM, REGISTER, STACK, UNIQUE};
use crate::binary::Endian;
use crate::pcode::{Opcode, Varnode};
use crate::program::{Format, Program};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, Write};

mod fold;
mod memory;

pub use memory::{StackFrame, StackSlot, StackSlotKind};

/// Index into one function's SSA graph.
pub type ValueId = usize;

// Each additional level of pointer indirection can require a full graph pass.
const MAX_MEMORY_PASSES: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum Definition {
    Input,
    Literal,
    /// Includes operations without outputs, so stores and transfers are users too.
    Op {
        pc: u64,
        index: usize,
        opcode: Opcode,
    },
    /// Predecessor starts in operand order. None is the external function entry.
    Phi {
        block: u64,
        predecessors: Vec<Option<u64>>,
    },
    /// A smaller view of a previously written register or memory slot.
    Extract {
        shift: u32,
    },
    /// Stack pointer adjustment across a call (ABI extrapop).
    StackAdjust {
        pc: u64,
        delta: i64,
    },
    /// Conditional register assignment (`cond ? when_true : when_false`).
    Select {
        pc: u64,
        index: usize,
    },
    /// A partial write, predicated assignment or unknown side effect.
    Clobber {
        pc: u64,
    },
}

#[derive(Debug)]
pub struct Value {
    pub storage: Option<Varnode>,
    pub definition: Definition,
    pub inputs: Vec<ValueId>,
    /// One entry per use, including repeated operands.
    pub users: Vec<ValueId>,
    pub constant: Option<u64>,
    /// Byte offset relative to the function-entry stack pointer, if known.
    pub stack_offset: Option<i64>,
}

#[derive(Debug, Default)]
pub struct Ssa {
    pub values: Vec<Value>,
    /// Distinct incoming CFG blocks, excluding the external entry.
    pub predecessors: BTreeMap<u64, Vec<u64>>,
    /// Map instruction and p-code index to the corresponding SSA operation.
    pub operations: BTreeMap<(u64, usize), ValueId>,
    /// Possible register inputs keyed by call operation ID. Multiple reaching
    /// definitions can represent alternatives, not positional arguments.
    pub call_inputs: BTreeMap<ValueId, Vec<ValueId>>,
    /// ABI result read at each return site, when the ABI is known.
    pub returns: BTreeMap<u64, ValueId>,
}

impl Ssa {
    pub(super) fn add(
        &mut self,
        storage: Option<Varnode>,
        definition: Definition,
        inputs: Vec<ValueId>,
    ) -> ValueId {
        let id = self.values.len();
        self.values.push(Value {
            storage,
            definition,
            inputs,
            users: Vec::new(),
            constant: None,
            stack_offset: None,
        });
        id
    }

    // A caller may supply a full word even though only its low bytes
    // survive a load and register copy. Do not narrow any shared value.
    pub(super) fn low_input_view(&self, id: ValueId) -> Option<(ValueId, u32)> {
        let input = &self.values[id];
        if input.definition != Definition::Input
            || self.predecessors.len() != 1
            || !self.call_inputs.is_empty()
        {
            return None;
        }
        let load = match (input.storage?.space, input.users.as_slice()) {
            (STACK, &[load]) => load,
            // An exact reload from a private spill has two uses of the
            // entry value: the store itself and the forwarded load.
            (REGISTER, &[store, load]) => {
                let save = &self.values[store];
                if !matches!(
                    save.definition,
                    Definition::Op {
                        opcode: Opcode::Store,
                        ..
                    }
                ) || save.inputs.get(2) != Some(&id)
                    || self.values[save.inputs[1]].stack_offset? >= 0
                    || self.returns.values().any(|&r| r == id)
                {
                    return None;
                }
                load
            }
            _ => return None,
        };
        if !matches!(
            self.values[load].definition,
            Definition::Op {
                opcode: Opcode::Load,
                ..
            }
        ) || self.values[load].inputs.get(2) != Some(&id)
        {
            return None;
        }
        let mut cur = load;
        while !self.returns.values().any(|&r| r == cur) {
            let &[user] = self.values[cur].users.as_slice() else {
                return None;
            };
            let value = &self.values[user];
            match value.definition {
                Definition::Op {
                    opcode: Opcode::Copy,
                    ..
                } => cur = user,
                Definition::Extract { shift: 0 } => return Some((user, value.storage?.size)),
                _ => return None,
            }
        }
        None
    }

    // Backward consumed-byte demand on a little-endian input value (iterative
    // least fixed point so loop-carried phis preserve narrow downstream demand).
    pub(super) fn consumed_input_bytes(
        &self,
        id: ValueId,
        live: &[bool],
        frame_escaped: bool,
    ) -> Option<u32> {
        let size = self.values[id].storage?.size;
        if !matches!(size, 2 | 4 | 8) {
            return None;
        }
        let mut pinned = HashSet::new();
        pinned.extend(self.returns.values().copied());
        pinned.extend(self.call_inputs.values().flatten().copied());
        let mut cone = Vec::new();
        let mut in_cone = HashSet::new();
        let mut work = VecDeque::from([id]);
        while let Some(v) = work.pop_front() {
            if !in_cone.insert(v) {
                continue;
            }
            cone.push(v);
            for &user in &self.values[v].users {
                let u = &self.values[user];
                if !live[user]
                    && !matches!(
                        u.definition,
                        Definition::Op {
                            opcode: Opcode::IntZext,
                            ..
                        }
                    )
                {
                    continue;
                }
                work.push_back(user);
            }
        }
        let mut demand = HashMap::<ValueId, u32>::with_capacity(cone.len());
        for &v in &cone {
            let v_size = self.values[v].storage.map_or(0, |s| s.size);
            demand.insert(v, if pinned.contains(&v) { v_size } else { 0 });
        }
        let mut changed = true;
        while changed {
            changed = false;
            for &v in &cone {
                let v_size = self.values[v].storage.map_or(0, |s| s.size);
                if v_size == 0 {
                    continue;
                }
                let mut need = demand[&v];
                if need >= v_size {
                    continue;
                }
                for &user in &self.values[v].users {
                    let u = &self.values[user];
                    // Operations folded to a compile-time constant (e.g. `xor edx, edx` -> 0)
                    // do not depend on any bytes of their operands.
                    if u.constant.is_some() {
                        continue;
                    }
                    if !live[user]
                        && !matches!(
                            u.definition,
                            Definition::Op {
                                opcode: Opcode::IntZext,
                                ..
                            }
                        )
                    {
                        continue;
                    }
                    let u_size = u.storage.map_or(0, |s| s.size);
                    let u_need = demand.get(&user).copied().unwrap_or(u_size);
                    let edge = match u.definition {
                        Definition::Op {
                            opcode: Opcode::Store,
                            ..
                        } if !frame_escaped
                            && u.inputs.get(2) == Some(&v)
                            && u.inputs.get(1) != Some(&v)
                            && u.inputs.get(1).is_some_and(|&a| {
                                self.values[a].stack_offset.is_some_and(|o| o < 0)
                            }) =>
                        {
                            0
                        }
                        Definition::Extract { shift: 0 } => {
                            // `movzx eax, al; test eax, eax` (`zext(sub(x, 0))` consumed
                            // at full width) is equivalent to `x & mask` at the wider width,
                            // matching Ghidra's RuleSubZext / RuleSubvarAnd.
                            let has_live_user = u.users.iter().any(|&uz| live[uz]);
                            let zext_mask = has_live_user
                                && u.users.iter().all(|&uz| {
                                    !live[uz]
                                        || (matches!(
                                            self.values[uz].definition,
                                            Definition::Op {
                                                opcode: Opcode::IntZext,
                                                ..
                                            }
                                        ) && demand.get(&uz).copied().unwrap_or(v_size)
                                            > u_size)
                                });
                            // Sub-byte constant mask tests on a wider register op or copy
                            // (e.g. `xor esi, r8d; test r8b, 3` or `mov eax, edx; test al, 1`)
                            // keep the full width in Ghidra when testing via a unique temp,
                            // whereas a 1-byte register write (`and bl, 3`) narrows to 1 byte.
                            let mut base = v;
                            while let Definition::Op {
                                opcode: Opcode::IntZext,
                                ..
                            } = self.values[base].definition
                                && let &[inner] = self.values[base].inputs.as_slice()
                            {
                                base = inner;
                            }
                            let partial_mask = u_size < v_size
                                && has_live_user
                                && matches!(
                                    self.values[base].definition,
                                    Definition::Op {
                                        opcode: Opcode::Copy
                                            | Opcode::IntXor
                                            | Opcode::IntAnd
                                            | Opcode::IntOr
                                            | Opcode::IntAdd
                                            | Opcode::IntSub,
                                        ..
                                    }
                                )
                                && u.users.iter().all(|&uz| {
                                    !live[uz]
                                        || (matches!(
                                            self.values[uz].definition,
                                            Definition::Op {
                                                opcode: Opcode::IntAnd,
                                                ..
                                            }
                                        ) && (self.values[uz]
                                            .storage
                                            .is_some_and(|s| s.space == UNIQUE)
                                            || base != v)
                                            && self.values[uz].inputs.iter().any(|&mi| {
                                                self.values[mi].constant.is_some_and(|m| {
                                                    m >= 1 && m < (u64::MAX >> (64 - 8 * u_size))
                                                })
                                            })
                                            && self.values[uz].users.iter().any(|&cmp| live[cmp])
                                            && self.values[uz].users.iter().all(|&cmp| {
                                                !live[cmp]
                                                    || matches!(
                                                        self.values[cmp].definition,
                                                        Definition::Op {
                                                            opcode: Opcode::IntEqual
                                                                | Opcode::IntNotequal,
                                                            ..
                                                        }
                                                    )
                                            }))
                                });
                            if zext_mask || partial_mask {
                                v_size
                            } else {
                                u_size.min(u_need)
                            }
                        }
                        Definition::Op {
                            opcode: Opcode::Subpiece,
                            ..
                        } if u.inputs.first() == Some(&v)
                            && u.inputs.get(1).and_then(|&o| self.values[o].constant)
                                == Some(0) =>
                        {
                            u_size.min(u_need)
                        }
                        Definition::Op {
                            opcode: Opcode::IntZext,
                            ..
                        } => v_size.min(u_need),
                        Definition::Op {
                            opcode: Opcode::Copy | Opcode::Cast,
                            ..
                        }
                        | Definition::Phi { .. } => u_need,
                        Definition::Op {
                            opcode: Opcode::Load,
                            ..
                        } if u.inputs.get(2) == Some(&v) && u.inputs.get(1) != Some(&v) => u_need,
                        Definition::Op {
                            opcode: Opcode::IntAnd,
                            ..
                        } => {
                            let low_mask = if u_need == 0 {
                                0
                            } else if u_need >= 8 {
                                u64::MAX
                            } else {
                                u64::MAX >> (64 - 8 * u_need)
                            };
                            if let &[a, b] = u.inputs.as_slice()
                                && let other = if a == v { b } else { a }
                                && let Some(m) = self.values[other].constant
                            {
                                let active = m & low_mask;
                                let mut target = v;
                                for _ in 0..8 {
                                    match self.values[target].definition {
                                        Definition::Extract { shift: 0 }
                                        | Definition::Op {
                                            opcode: Opcode::Copy | Opcode::Cast | Opcode::IntZext,
                                            ..
                                        } if self.values[target].inputs.len() == 1 => {
                                            target = self.values[target].inputs[0];
                                        }
                                        _ => break,
                                    }
                                }
                                let partial_or = self.has_dead_partial_high(target, active);
                                if active == 0 {
                                    0
                                } else if partial_or
                                    || matches!(
                                        self.values[target].definition,
                                        Definition::Op {
                                            opcode: Opcode::IntLeft,
                                            ..
                                        }
                                    )
                                {
                                    (64 - active.leading_zeros()).div_ceil(8)
                                } else {
                                    u_need
                                }
                            } else {
                                u_need
                            }
                        }
                        Definition::Op {
                            opcode:
                                Opcode::IntAdd
                                | Opcode::IntSub
                                | Opcode::IntOr
                                | Opcode::IntXor
                                | Opcode::IntMult
                                | Opcode::IntNegate
                                | Opcode::Int2Comp,
                            ..
                        } => u_need,
                        Definition::Op {
                            opcode: Opcode::IntLeft,
                            ..
                        } if u.inputs.first() == Some(&v) && u.inputs.get(1) != Some(&v) => {
                            if let Some(k) = u.inputs.get(1).and_then(|&s| self.values[s].constant)
                                && u_need <= 8
                            {
                                let bits = u64::from(u_need) * 8;
                                if k >= bits {
                                    0
                                } else {
                                    ((bits - k) as u32).div_ceil(8)
                                }
                            } else {
                                u_need
                            }
                        }
                        Definition::Select { .. }
                            if u.inputs.first() != Some(&v)
                                && (u.inputs.get(1) == Some(&v) || u.inputs.get(2) == Some(&v)) =>
                        {
                            u_need
                        }
                        _ => v_size,
                    };
                    need = need.max(edge.min(v_size));
                    if need >= v_size {
                        break;
                    }
                }
                if need > demand[&v] {
                    demand.insert(v, need);
                    changed = true;
                }
            }
        }
        let result = match demand[&id] {
            0 => 0,
            1 => 1,
            2 => 2,
            3..=4 => 4,
            _ => size,
        };
        (result > 0 && result < size).then_some(result)
    }

    // True when `root` feeds through low-bit-preserving integer operations from
    // a partial-register composition `(old & keep) | sub` whose upper-byte mask
    // `keep` is wholly disjoint from `active`.
    fn has_dead_partial_high(&self, root: ValueId, active: u64) -> bool {
        let mut stack = vec![root];
        let mut seen = HashSet::new();
        while let Some(id) = stack.pop() {
            if seen.len() >= 32 || !seen.insert(id) {
                continue;
            }
            let val = &self.values[id];
            match val.definition {
                Definition::Op {
                    opcode: Opcode::IntOr,
                    ..
                } => {
                    let is_partial = val.inputs.iter().any(|&branch| {
                        matches!(
                            self.values[branch].definition,
                            Definition::Op {
                                opcode: Opcode::IntAnd,
                                ..
                            }
                        ) && self.values[branch].inputs.iter().any(|&mi| {
                            self.values[mi]
                                .constant
                                .is_some_and(|keep| keep & active == 0)
                        })
                    });
                    if is_partial {
                        return true;
                    }
                    stack.extend(val.inputs.iter().copied());
                }
                Definition::Extract { shift: 0 }
                | Definition::Op {
                    opcode:
                        Opcode::Copy | Opcode::Cast | Opcode::IntZext | Opcode::IntXor | Opcode::IntMult,
                    ..
                } => stack.extend(val.inputs.iter().copied()),
                _ => {}
            }
        }
        false
    }

    // Rewrite strict subregister and narrow stack Inputs as Extracts of the
    // widest live containing Input so mixed-width reads share one parameter.
    fn unify_subregister_inputs(
        &mut self,
        big: bool,
        results: &HashSet<ValueId>,
        frame_escaped: bool,
    ) {
        let inputs: Vec<(ValueId, Varnode)> = self
            .values
            .iter()
            .enumerate()
            .filter_map(|(id, v)| {
                let storage = v.storage?;
                (v.definition == Definition::Input
                    && matches!(storage.space, REGISTER | STACK)
                    && super::abi::has_effective_use(self, id, results, frame_escaped))
                .then_some((id, storage))
            })
            .collect();
        let mut changed = false;
        for &(id, sub) in &inputs {
            let parent = inputs
                .iter()
                .filter(|&&(wide_id, wide)| {
                    if wide_id == id
                        || wide.space != sub.space
                        || wide.size <= sub.size
                        || wide.size > 8
                    {
                        return false;
                    }
                    if wide.space == STACK {
                        let s_off = i128::from(sub.offset as i64);
                        let w_off = i128::from(wide.offset as i64);
                        s_off >= w_off
                            && s_off + i128::from(sub.size) <= w_off + i128::from(wide.size)
                    } else {
                        sub.offset >= wide.offset
                            && sub.offset + u64::from(sub.size)
                                <= wide.offset + u64::from(wide.size)
                    }
                })
                .max_by_key(|&&(_, wide)| wide.size)
                .copied();
            if let Some((wide_id, wide)) = parent {
                let offset = if wide.space == STACK {
                    ((sub.offset as i64) - (wide.offset as i64)) as u32
                } else {
                    (sub.offset - wide.offset) as u32
                };
                let bytes = if big {
                    wide.size - sub.size - offset
                } else {
                    offset
                };
                self.values[id].definition = Definition::Extract { shift: 8 * bytes };
                self.values[id].inputs = vec![wide_id];
                changed = true;
            }
        }
        if changed {
            self.rebuild_users();
        }
    }

    pub(super) fn rebuild_users(&mut self) {
        for value in &mut self.values {
            value.users.clear();
        }
        for id in 0..self.values.len() {
            for index in 0..self.values[id].inputs.len() {
                let input = self.values[id].inputs[index];
                self.values[input].users.push(id);
            }
        }
    }

    pub(super) fn build(
        function: &Function,
        program: &Program<'_>,
        override_abi: Option<Abi>,
    ) -> (Self, StackFrame, Option<FunctionSignature>) {
        let arch = function.instructions[&function.entry]
            .context
            .architecture();
        // Resolvers consider all candidate register inputs before scoring
        // which model won.
        let resolver = if override_abi
            .as_ref()
            .is_some_and(|a| a.convention == super::CallingConvention::X86BorlandAuto)
        {
            Some(super::abi::Resolver::Borland)
        } else if override_abi
            .as_ref()
            .is_some_and(|a| a.convention == super::CallingConvention::X86Win32Auto)
        {
            Some(super::abi::Resolver::Win32)
        } else if override_abi
            .as_ref()
            .is_some_and(|a| a.convention == super::CallingConvention::Cr16Auto)
        {
            Some(super::abi::Resolver::Cr16)
        } else if override_abi
            .as_ref()
            .is_some_and(|a| a.convention == super::CallingConvention::Hcs12Auto)
        {
            Some(super::abi::Resolver::Hcs12)
        } else if override_abi.is_none()
            && matches!(arch, Architecture::X86_32 | Architecture::X86_64Compat32)
        {
            if matches!(program.format, Format::Pe(_)) {
                Some(super::abi::Resolver::Win32)
            } else {
                Some(super::abi::Resolver::GccRegparm)
            }
        } else if override_abi.is_none() && arch == Architecture::Cr16C {
            Some(super::abi::Resolver::Cr16)
        } else if override_abi.is_none()
            && matches!(
                arch,
                Architecture::Hcs12 | Architecture::Hcs12X | Architecture::Hcs12Legacy
            )
        {
            Some(super::abi::Resolver::Hcs12)
        } else {
            None
        };
        let abi = override_abi.or_else(|| match resolver {
            Some(super::abi::Resolver::Win32) => {
                Abi::for_convention(arch, super::CallingConvention::X86Fastcall)
            }
            Some(super::abi::Resolver::GccRegparm) => {
                Abi::for_convention(arch, super::CallingConvention::X86Regparm3)
            }
            Some(super::abi::Resolver::Cr16) => {
                Abi::for_convention(arch, super::CallingConvention::Cr16Stdcall)
            }
            Some(super::abi::Resolver::Hcs12) => {
                Abi::for_convention(arch, super::CallingConvention::Hcs12Longcall)
            }
            _ => Abi::for_program(arch, &program.format),
        });
        let sp = stack_pointer(arch);
        let mut written_callee_saved = HashSet::new();
        if let Some(ref abi) = abi {
            for ins in function.instructions.values() {
                for op in &ins.ops {
                    if let Some(out) = op.output
                        && out.space == REGISTER
                    {
                        for reg in abi.callee_saved {
                            if reg.varnode != abi.stack_pointer.varnode
                                && overlaps(out, reg.varnode)
                            {
                                written_callee_saved.insert(reg.varnode);
                            }
                        }
                    }
                }
            }
        }
        let mut builder = Builder {
            big: arch.big_endian(),
            entry: function.entry,
            abi,
            stack_pointer: sp,
            written_callee_saved,
            ..Builder::default()
        };
        for (&start, block) in &function.blocks {
            for next in block.successors() {
                builder.blocks.entry(next).or_default().pred.push(start);
            }
        }
        builder.blocks.entry(function.entry).or_default();
        // Visit predecessors before single-predecessor children. At joins,
        // reads stop at a phi, even when a predecessor hasn't been visited yet.
        let mut pending = VecDeque::from([function.entry]);
        let mut visited = BTreeSet::new();
        while let Some(start) = pending.pop_front() {
            if !visited.insert(start) {
                continue;
            }
            let block = &function.blocks[&start];
            pending.extend(block.successors());
            for (&pc, ins) in function.instructions.range(start..=block.end) {
                builder.instruction(start, pc, ins, program);
            }
        }
        builder.finish(function, program, resolver)
    }

    pub(super) fn constant_return(&self) -> Option<u64> {
        let result = self.values[*self.returns.values().next()?].constant?;
        self.returns
            .values()
            .all(|&id| self.values[id].constant == Some(result))
            .then_some(result)
    }

    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        for (id, value) in self.values.iter().enumerate() {
            write!(out, "%{id} ")?;
            if let Some(v) = value.storage {
                if v.space == STACK {
                    write!(
                        out,
                        "stack:{}:{} ",
                        memory::format_signed(v.offset as i64),
                        v.size
                    )?;
                } else {
                    write!(out, "{}:{:x}:{} ", v.space, v.offset, v.size)?;
                }
            }
            match &value.definition {
                Definition::Op { pc, index, opcode } => write!(out, "{pc:#x}.{index} {opcode}")?,
                Definition::Phi {
                    block,
                    predecessors,
                } => {
                    write!(out, "{block:#x} PHI")?;
                    for (pred, input) in predecessors.iter().zip(&value.inputs) {
                        match pred {
                            Some(p) => write!(out, " [{p:#x}: %{input}]")?,
                            None => write!(out, " [entry: %{input}]")?,
                        }
                    }
                }
                Definition::StackAdjust { pc, delta } => {
                    write!(
                        out,
                        "{pc:#x} STACK_ADJUST {}",
                        memory::format_signed(*delta)
                    )?;
                }
                other => write!(out, "{other:?}")?,
            }
            if !matches!(value.definition, Definition::Phi { .. }) {
                for input in &value.inputs {
                    write!(out, " %{input}")?;
                }
            }
            if let Some(n) = value.constant {
                write!(out, " = {n:#x}")?;
            } else if let Some(off) = value.stack_offset {
                if off == 0 {
                    write!(out, " = sp")?;
                } else if off > 0 {
                    write!(out, " = sp+{off:#x}")?;
                } else {
                    write!(out, " = sp-{:#x}", off.unsigned_abs())?;
                }
            }
            write!(out, " users")?;
            for user in &value.users {
                write!(out, " %{user}")?;
            }
            writeln!(out)?;
        }
        for (pc, id) in &self.returns {
            writeln!(out, "{pc:#x} return %{id}")?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Block {
    pred: Vec<u64>,
    incoming: HashMap<Varnode, ValueId>,
    writes: HashMap<Varnode, ValueId>,
    clobber: Option<u64>,
    call_clobber: Option<u64>,
}

#[derive(Default)]
struct Builder {
    entry: u64,
    big: bool,
    abi: Option<Abi>,
    stack_pointer: Option<Varnode>,
    written_callee_saved: HashSet<Varnode>,
    blocks: BTreeMap<u64, Block>,
    phis: Vec<(u64, Varnode, ValueId, bool)>,
    guarded_literals: HashMap<ValueId, (ValueId, u64)>,
    views: HashMap<(ValueId, Varnode), ValueId>,
    partial_views: HashMap<(u64, Varnode, ValueId), ValueId>,
    callee_pops: HashMap<u64, Option<i64>>,
    pop_visits: usize,
    call_sp: BTreeMap<u64, ValueId>,
    call_arg_queries: Vec<(ValueId, u64, Varnode)>,
    return_sp: BTreeMap<u64, ValueId>,
    return_callee_saved: HashMap<Varnode, BTreeMap<u64, ValueId>>,
    ptr_returns: BTreeMap<u64, ValueId>,
    wide_returns: BTreeMap<u64, ValueId>,
    wide_high_returns: BTreeMap<u64, ValueId>,
    graph: Ssa,
}

fn overlaps(a: Varnode, b: Varnode) -> bool {
    a.space == b.space
        && a.offset <= b.offset.saturating_add(u64::from(b.size.saturating_sub(1)))
        && b.offset <= a.offset.saturating_add(u64::from(a.size.saturating_sub(1)))
}

// Follow direct control flow without descending into nested calls. An
// unresolved transfer or disagreement between exits makes SP unknown.
fn callee_pop(program: &Program<'_>, abi: &Abi, target: u64, visits: &mut usize) -> Option<i64> {
    let mut pending = vec![target];
    let mut seen = HashSet::new();
    let mut pop = None;
    while let Some(pc) = pending.pop() {
        if !seen.insert(pc) {
            continue;
        }
        *visits += 1;
        if *visits > 4096 {
            return None;
        }
        let ins = super::lift(program, pc).ok()?;
        match ins.flow {
            Flow::Return => {
                let bytes = abi.return_pop(&ins)?;
                if pop.replace(bytes).is_some_and(|prior| prior != bytes) {
                    return None;
                }
            }
            Flow::Next(next)
            | Flow::Jump(next)
            | Flow::Call {
                fallthrough: next, ..
            } => pending.push(next),
            Flow::Conditional {
                target,
                fallthrough,
            } => pending.extend([target, fallthrough]),
            _ => return None,
        }
    }
    pop
}

// SparcV9.sinc guards the physical register-window backing store with
// DECOMPILE_MODE. Take that local branch during analysis while keeping the
// original instruction and operation indices intact for raw p-code export.
fn window_skip(arch: Architecture, op: &crate::pcode::PcodeOp) -> Option<usize> {
    if matches!(arch, Architecture::Sparc32 | Architecture::Sparc64)
        && op.opcode == Opcode::Cbranch
        && let [delta, mode] = op.inputs.as_slice()
        && delta.space == CONSTANT
        && mode.space == REGISTER
        && mode.offset == 0x5020
    {
        return usize::try_from(delta.offset).ok();
    }
    None
}

impl Builder {
    fn previous_literal(&self, old: ValueId, skip: ValueId) -> Option<u64> {
        if let Some(&(prior, n)) = self.guarded_literals.get(&old) {
            let (flag, polarity) = guard(&self.graph, skip);
            return (guard(&self.graph, prior) == (flag, !polarity)).then_some(n);
        }
        literal_const(&self.graph, old)
    }

    fn view(&mut self, v: Varnode, id: ValueId) -> ValueId {
        if let Some(&view) = self.views.get(&(id, v)) {
            return view;
        }
        let view = self.extract(v, id);
        if view != id {
            self.views.insert((id, v), view);
        }
        view
    }

    fn sub_input(&mut self, sub: Varnode) -> ValueId {
        if let Some(&existing) = self.blocks[&self.entry].incoming.get(&sub) {
            return existing;
        }
        let input = self.graph.add(Some(sub), Definition::Input, vec![]);
        self.blocks
            .get_mut(&self.entry)
            .unwrap()
            .incoming
            .insert(sub, input);
        input
    }

    fn extract(&mut self, v: Varnode, id: ValueId) -> ValueId {
        let source = &self.graph.values[id];
        let written = source.storage.unwrap();
        if written == v {
            return id;
        }
        if let Some(offset) = v.offset.checked_sub(written.offset)
            && written.size <= 8
            && offset + u64::from(v.size) <= u64::from(written.size)
        {
            // Narrow reads of a copied input (e.g. SW after MV on RV64)
            // constrain just the corresponding bytes of the original register.
            if matches!(v.space, UNIQUE | REGISTER)
                && let Some(reg) = copied_input(&self.graph, id)
                && reg.space == REGISTER
                && reg.size == written.size
            {
                let sub = Varnode {
                    space: REGISTER,
                    offset: reg.offset + offset,
                    size: v.size,
                };
                return self.sub_input(sub);
            }
            let bytes = if self.big {
                written.size - v.size - offset as u32
            } else {
                offset as u32
            };
            return self
                .graph
                .add(Some(v), Definition::Extract { shift: 8 * bytes }, vec![id]);
        }
        // The new write only covers part of the requested view.
        let pc = match source.definition {
            Definition::Op { pc, .. }
            | Definition::Select { pc, .. }
            | Definition::Clobber { pc }
            | Definition::StackAdjust { pc, .. } => pc,
            _ => unreachable!("only writes are stored in the register map"),
        };
        self.graph
            .add(Some(v), Definition::Clobber { pc }, vec![id])
    }

    fn register(&mut self, start: u64, v: Varnode) -> ValueId {
        self.register_inner(start, v, true)
    }

    fn register_incoming(
        &mut self,
        mut start: u64,
        v: Varnode,
        compose_from_input: bool,
    ) -> ValueId {
        let mut path = Vec::new();
        let id = loop {
            let block = &self.blocks[&start];
            if !path.is_empty()
                && let Some(id) = last_write(&block.writes, v)
            {
                break self.read_write(start, v, id, compose_from_input);
            }
            if let Some(&id) = block.incoming.get(&v) {
                break id;
            }
            path.push(start);
            if let Some(pc) = block.clobber {
                break self.graph.add(Some(v), Definition::Clobber { pc }, vec![]);
            }
            if let Some(pc) = block.call_clobber
                && !self.abi.as_ref().is_some_and(|abi| abi.is_callee_saved(v))
            {
                break self.graph.add(Some(v), Definition::Clobber { pc }, vec![]);
            }
            if start != self.entry && block.pred.len() == 1 {
                start = block.pred[0];
                continue;
            }
            if block.pred.is_empty() {
                break self.graph.add(Some(v), Definition::Input, vec![]);
            }
            let mut predecessors: Vec<_> = block.pred.iter().copied().map(Some).collect();
            if start == self.entry {
                predecessors.insert(0, None);
            }
            let id = self.graph.add(
                Some(v),
                Definition::Phi {
                    block: start,
                    predecessors,
                },
                vec![],
            );
            self.phis.push((start, v, id, compose_from_input));
            break id;
        };
        for block in path {
            self.blocks.get_mut(&block).unwrap().incoming.insert(v, id);
        }
        id
    }

    fn read_write(
        &mut self,
        start: u64,
        v: Varnode,
        latest_id: ValueId,
        compose_from_input: bool,
    ) -> ValueId {
        if compose_from_input
            && v.space == REGISTER
            && (1..=8).contains(&v.size)
            && let Some(written) = self.graph.values[latest_id].storage
            && written.size < v.size
            && written.offset >= v.offset
            && written.offset + u64::from(written.size) <= v.offset + u64::from(v.size)
            && let Some(composed) = self.compose_partial(start, v, latest_id)
        {
            return composed;
        }
        self.view(v, latest_id)
    }

    fn has_prior_full_write(&self, start: u64, v: Varnode) -> bool {
        let covers = |w: Varnode| {
            w.space == v.space
                && w.offset <= v.offset
                && w.offset + u64::from(w.size) >= v.offset + u64::from(v.size)
        };
        let mut pending: VecDeque<u64> = self.blocks[&start].pred.iter().copied().collect();
        let mut seen = BTreeSet::new();
        while let Some(b) = pending.pop_front() {
            if !seen.insert(b) {
                continue;
            }
            let block = &self.blocks[&b];
            if block.writes.keys().any(|&w| covers(w)) {
                return true;
            }
            if block.clobber.is_some()
                || (block.call_clobber.is_some()
                    && !self.abi.as_ref().is_some_and(|abi| abi.is_callee_saved(v)))
            {
                continue;
            }
            pending.extend(block.pred.iter().copied());
        }
        false
    }

    fn compose_partial(&mut self, start: u64, v: Varnode, latest_id: ValueId) -> Option<ValueId> {
        if let Some(&cached) = self.partial_views.get(&(start, v, latest_id)) {
            return Some(cached);
        }
        let mut overlapping: Vec<(Varnode, ValueId)> = self.blocks[&start]
            .writes
            .iter()
            .filter_map(|(&w, &id)| overlaps(w, v).then_some((w, id)))
            .collect();
        overlapping.sort_by_key(|&(_, id)| id);
        let covers = |w: Varnode| {
            w.offset <= v.offset && w.offset + u64::from(w.size) >= v.offset + u64::from(v.size)
        };
        let strictly_inside = |w: Varnode| {
            w.offset >= v.offset
                && w.offset + u64::from(w.size) <= v.offset + u64::from(v.size)
                && w.size < v.size
        };
        let base_pos = overlapping.iter().rposition(|&(w, _)| covers(w));
        let subs_start = base_pos.map_or(0, |p| p + 1);
        let subs = &overlapping[subs_start..];
        if subs.is_empty() || !subs.iter().all(|&(w, _)| strictly_inside(w)) {
            return None;
        }
        let mut cur = if let Some(pos) = base_pos {
            let (_, base_id) = overlapping[pos];
            Some(self.view(v, base_id))
        } else {
            let block = &self.blocks[&start];
            let clobbered = block.clobber.is_some()
                || (block.call_clobber.is_some()
                    && !self.abi.as_ref().is_some_and(|abi| abi.is_callee_saved(v)));
            let already_input = self.blocks[&self.entry]
                .incoming
                .keys()
                .any(|&w| overlaps(w, v));
            if !clobbered && (self.has_prior_full_write(start, v) || already_input) {
                Some(self.register_incoming(start, v, true))
            } else {
                // Upper bytes were never written (e.g. `mov r9b, 4; lea r10d, [r9-3]`
                // or `mov dl, [rdi]; mov eax, edx; and eax, 7`). Zero-extend the
                // subregister write without synthesizing a spurious register Input.
                None
            }
        };
        let full_mask = u64::MAX >> (64 - 8 * v.size);
        for (i, &(sw, sid)) in subs.iter().enumerate() {
            // Skip any sub-write wholly overwritten by a later sub-write.
            let shadowed = subs[i + 1..].iter().any(|&(later, _)| {
                later.offset <= sw.offset
                    && later.offset + u64::from(later.size) >= sw.offset + u64::from(sw.size)
            });
            if shadowed {
                continue;
            }
            let (pc, index) = op_site(&self.graph, sid, start);
            let byte_off = if self.big {
                v.size - sw.size - (sw.offset - v.offset) as u32
            } else {
                (sw.offset - v.offset) as u32
            };
            let shift = 8 * byte_off;
            let sub_mask = (u64::MAX >> (64 - 8 * sw.size)) << shift;
            let keep_mask = full_mask & !sub_mask;
            let zext = self.graph.add(
                Some(v),
                Definition::Op {
                    pc,
                    index,
                    opcode: Opcode::IntZext,
                },
                vec![sid],
            );
            let piece = if shift == 0 {
                zext
            } else {
                let shift_lit = self.graph.add(
                    Some(Varnode {
                        space: CONSTANT,
                        offset: u64::from(shift),
                        size: 4,
                    }),
                    Definition::Literal,
                    vec![],
                );
                self.graph.add(
                    Some(v),
                    Definition::Op {
                        pc,
                        index,
                        opcode: Opcode::IntLeft,
                    },
                    vec![zext, shift_lit],
                )
            };
            cur = Some(match cur {
                None => piece,
                Some(_) if keep_mask == 0 => piece,
                Some(prev) => {
                    let mask_lit = self.graph.add(
                        Some(Varnode {
                            space: CONSTANT,
                            offset: keep_mask,
                            size: v.size,
                        }),
                        Definition::Literal,
                        vec![],
                    );
                    let kept = self.graph.add(
                        Some(v),
                        Definition::Op {
                            pc,
                            index,
                            opcode: Opcode::IntAnd,
                        },
                        vec![prev, mask_lit],
                    );
                    self.graph.add(
                        Some(v),
                        Definition::Op {
                            pc,
                            index,
                            opcode: Opcode::IntOr,
                        },
                        vec![kept, piece],
                    )
                }
            });
        }
        let result = cur?;
        self.partial_views.insert((start, v, latest_id), result);
        Some(result)
    }

    fn register_inner(&mut self, start: u64, v: Varnode, compose_from_input: bool) -> ValueId {
        if let Some(id) = last_write(&self.blocks[&start].writes, v) {
            return self.read_write(start, v, id, compose_from_input);
        }
        self.register_incoming(start, v, compose_from_input)
    }

    /// Collect all reaching definitions of `v` at entry to `start` across all
    /// predecessors (including joins and loops) without creating SSA nodes.
    fn collect_reaching_defs(&self, start: u64, v: Varnode, out: &mut Vec<ValueId>) {
        let mut pending: VecDeque<u64> = self.blocks[&start].pred.iter().copied().collect();
        let mut seen = BTreeSet::new();
        while let Some(block_start) = pending.pop_front() {
            if !seen.insert(block_start) {
                continue;
            }
            let block = &self.blocks[&block_start];
            if let Some(id) = last_write(&block.writes, v) {
                out.push(id);
                continue;
            }
            if let Some(&id) = block.incoming.get(&v) {
                out.push(id);
                continue;
            }
            if block.clobber.is_some()
                || (block.call_clobber.is_some()
                    && !self.abi.as_ref().is_some_and(|abi| abi.is_callee_saved(v)))
            {
                continue;
            }
            for &pred in &block.pred {
                pending.push_back(pred);
            }
        }
    }

    fn record_call_args(&mut self, start: u64, call: ValueId) {
        let args = self.graph.call_inputs.entry(call).or_default();
        let block = &self.blocks[&start];
        if let Some(ref abi) = self.abi {
            for v in abi.call_inputs() {
                if let Some(id) = last_write(&block.writes, v) {
                    args.push(id);
                } else if let Some(&id) = block.incoming.get(&v) {
                    args.push(id);
                } else if block.clobber.is_none()
                    && (block.call_clobber.is_none() || abi.is_callee_saved(v))
                {
                    self.call_arg_queries.push((call, start, v));
                }
            }
        } else {
            for (&reg, &id) in &block.writes {
                if Some(reg) != self.stack_pointer {
                    args.push(id);
                }
            }
            for (&reg, &id) in &block.incoming {
                if Some(reg) != self.stack_pointer {
                    args.push(id);
                }
            }
        }
    }

    // Keep one saved caller window in the SLEIGH s_l0..s_i7 slots.
    // Ordinary SSA reads let a restore in a successor block find its save.
    fn rotate_window(&mut self, start: u64, width: u32, save: bool) {
        for index in 0..16 {
            let offset = index * u64::from(width);
            let reg = Varnode {
                space: REGISTER,
                offset: 16 * u64::from(width) + offset,
                size: width,
            };
            let slot = Varnode {
                offset: 0x500 + offset,
                ..reg
            };
            let (from, to) = if save { (reg, slot) } else { (slot, reg) };
            let source = self.register(start, from);
            let id = self
                .graph
                .add(Some(to), Definition::Extract { shift: 0 }, vec![source]);
            self.blocks.get_mut(&start).unwrap().writes.insert(to, id);
        }
    }

    fn instruction(
        &mut self,
        start: u64,
        pc: u64,
        ins: &super::Instruction,
        program: &Program<'_>,
    ) {
        let arch = ins.context.architecture();
        let mut temps = HashMap::new();
        let mut conditional = false;
        let mut local_skip: Option<ValueId> = None;
        let next_pc = ins.range.end().wrapping_add(1);
        let mut resume = 0;
        for (index, op) in ins.ops.iter().enumerate() {
            if index < resume {
                continue;
            }
            if let Some(delta) = window_skip(arch, op) {
                resume = index.saturating_add(delta);
                // SAVE rotates outputs into inputs after the guard. RESTORE
                // rotates inputs into outputs before the guard.
                let width = arch.pointer_size();
                let save = ins.ops.get(resume).is_some_and(|op| {
                    op.output
                        .is_some_and(|r| r.space == REGISTER && r.offset == 24 * u64::from(width))
                });
                self.rotate_window(start, width, save);
                continue;
            }
            let mut inputs = Vec::with_capacity(op.inputs.len());
            for (slot, &v) in op.inputs.iter().enumerate() {
                let id = match v.space {
                    REGISTER => self.register(start, v),
                    UNIQUE if let Some(id) = last_write(&temps, v) => self.view(v, id),
                    CONSTANT => self.graph.add(Some(v), Definition::Literal, vec![]),
                    RAM if slot == 0
                        && matches!(op.opcode, Opcode::Call | Opcode::Branch | Opcode::Cbranch) =>
                    {
                        self.graph.add(Some(v), Definition::Literal, vec![])
                    }
                    _ => self.graph.add(Some(v), Definition::Input, vec![]),
                };
                inputs.push(id);
            }
            let (opcode, inputs) = match (op.opcode, op.output, inputs.as_slice()) {
                // SUBPIECE(Input(reg), k) reads a narrow sub-register directly.
                (Opcode::Subpiece, Some(out), &[src, off])
                    if let Some(reg) = copied_input(&self.graph, src)
                        && reg.space == REGISTER
                        && let Some(shift_bytes) = literal_const(&self.graph, off)
                        && shift_bytes + u64::from(out.size) <= u64::from(reg.size) =>
                {
                    let byte_off = if self.big {
                        u64::from(reg.size - out.size) - shift_bytes
                    } else {
                        shift_bytes
                    };
                    let sub = self.sub_input(Varnode {
                        space: REGISTER,
                        offset: reg.offset + byte_off,
                        size: out.size,
                    });
                    (Opcode::Copy, vec![sub])
                }
                // INT_SRIGHT(INT_LEFT(x, k), k) sign-extends the low (width - k/8) bytes.
                (Opcode::IntSright, Some(out), &[lhs, rhs])
                    if let Some(shift) = literal_const(&self.graph, rhs)
                        && shift > 0
                        && shift % 8 == 0
                        && shift < u64::from(out.size) * 8
                        && matches!(out.size - (shift / 8) as u32, 1 | 2 | 4)
                        && matches!(
                            self.graph.values[lhs].definition,
                            Definition::Op {
                                opcode: Opcode::IntLeft,
                                ..
                            }
                        )
                        && let &[orig, lshift] = self.graph.values[lhs].inputs.as_slice()
                        && literal_const(&self.graph, lshift) == Some(shift)
                        && self.graph.values[orig]
                            .storage
                            .is_some_and(|s| s.size == out.size) =>
                {
                    let narrow = out.size - (shift / 8) as u32;
                    let src = if self.graph.values[orig].definition == Definition::Input
                        && let Some(reg) = self.graph.values[orig].storage
                        && reg.space == REGISTER
                    {
                        let byte_off = if self.big {
                            u64::from(reg.size - narrow)
                        } else {
                            0
                        };
                        self.sub_input(Varnode {
                            space: REGISTER,
                            offset: reg.offset + byte_off,
                            size: narrow,
                        })
                    } else {
                        self.graph.add(
                            Some(Varnode {
                                space: UNIQUE,
                                offset: 0,
                                size: narrow,
                            }),
                            Definition::Extract { shift: 0 },
                            vec![orig],
                        )
                    };
                    (Opcode::IntSext, vec![src])
                }
                _ => (op.opcode, inputs),
            };
            let id = self
                .graph
                .add(op.output, Definition::Op { pc, index, opcode }, inputs);
            self.graph.operations.insert((pc, index), id);
            if matches!(op.opcode, Opcode::Call | Opcode::Callind) {
                self.record_call_args(start, id);
                let sp_after = if let Some(sp) = self.stack_pointer {
                    let pre_sp = self.register(start, sp);

                    let pop = match &self.abi {
                        Some(abi) if abi.model().callee_cleanup() => {
                            ins.flow.call_target().and_then(|target| {
                                *self.callee_pops.entry(target).or_insert_with(|| {
                                    callee_pop(program, abi, target, &mut self.pop_visits)
                                })
                            })
                        }
                        abi => Some(abi.as_ref().map_or(0, |a| a.extrapop)),
                    };
                    let post_sp = match pop {
                        None => self.graph.add(Some(sp), Definition::Clobber { pc }, vec![]),
                        Some(0) => pre_sp,
                        Some(extrapop) => self.graph.add(
                            Some(sp),
                            Definition::StackAdjust {
                                pc,
                                delta: extrapop,
                            },
                            vec![pre_sp],
                        ),
                    };
                    // Callee-popped arguments are dead after the call.
                    let boundary = if self
                        .abi
                        .as_ref()
                        .is_some_and(|a| a.model().callee_cleanup())
                    {
                        post_sp
                    } else {
                        pre_sp
                    };
                    self.call_sp.insert(pc, boundary);
                    Some((sp, post_sp))
                } else {
                    None
                };
                let block = self.blocks.get_mut(&start).unwrap();
                if let Some(ref abi) = self.abi {
                    block.writes.retain(|&reg, _| abi.is_callee_saved(reg));
                    block.incoming.retain(|&reg, _| abi.is_callee_saved(reg));
                    block.call_clobber = Some(pc);
                } else {
                    block.writes.clear();
                    block.incoming.clear();
                    block.clobber = Some(pc);
                }
                if let Some((sp, post_sp)) = sp_after {
                    block.writes.insert(sp, post_sp);
                }
            } else if op.opcode == Opcode::Callother
                && !mode_change(arch, op)
                && !noop_callother(arch, op)
            {
                let block = self.blocks.get_mut(&start).unwrap();
                block.writes.clear();
                block.incoming.clear();
                block.clobber = Some(pc);
            }
            if let Some(v) = op.output {
                // A bypassed write keeps the old value. Retain both sources
                // for pointer provenance even when the result cannot be folded.
                let write = if conditional {
                    let prev = (v.space == REGISTER).then(|| self.register(start, v));
                    if let Some(skip_cond) = local_skip
                        && let Some(old) = prev
                        && op.opcode == Opcode::Copy
                        && let Some(new_val) = literal_const(&self.graph, id).filter(|&n| n <= 1)
                        && let Some(old_val) =
                            self.previous_literal(old, skip_cond).filter(|&n| n <= 1)
                        && old_val != new_val
                    {
                        let cond = if new_val == 1 {
                            self.graph.add(
                                Some(Varnode {
                                    space: UNIQUE,
                                    offset: 0,
                                    size: 1,
                                }),
                                Definition::Op {
                                    pc,
                                    index,
                                    opcode: Opcode::BoolNegate,
                                },
                                vec![skip_cond],
                            )
                        } else {
                            skip_cond
                        };
                        self.graph.add(
                            Some(v),
                            Definition::Op {
                                pc,
                                index,
                                opcode: Opcode::IntZext,
                            },
                            vec![cond],
                        )
                    } else if let Some(skip_cond) = local_skip
                        && let Some(old) = prev
                        && !super::expressions::is_effect(op)
                    {
                        let merged = self.graph.add(
                            Some(v),
                            Definition::Select { pc, index },
                            vec![skip_cond, old, id],
                        );
                        if op.opcode == Opcode::Copy
                            && let Some(n) = literal_const(&self.graph, id)
                        {
                            self.guarded_literals.insert(merged, (skip_cond, n));
                        }
                        merged
                    } else {
                        let mut sources = vec![id];
                        match v.space {
                            REGISTER => sources.push(self.register(start, v)),
                            UNIQUE => sources.extend(last_write(&temps, v)),
                            _ => {}
                        }
                        let merged = self.graph.add(Some(v), Definition::Clobber { pc }, sources);
                        if let Some(skip) = local_skip
                            && v.space == REGISTER
                            && op.opcode == Opcode::Copy
                            && let Some(n) = literal_const(&self.graph, id)
                        {
                            self.guarded_literals.insert(merged, (skip, n));
                        }
                        merged
                    }
                } else {
                    id
                };
                let wide_zext = (v.space == REGISTER && conditional).then(|| {
                    let block = &self.blocks[&start];
                    block
                        .writes
                        .iter()
                        .filter(|&(&w, &wid)| {
                            w.space == REGISTER
                                && w.size > v.size
                                && if self.big {
                                    w.offset + u64::from(w.size) == v.offset + u64::from(v.size)
                                } else {
                                    w.offset == v.offset
                                }
                                && matches!(
                                    self.graph.values[wid].definition,
                                    Definition::Op {
                                        opcode: Opcode::IntZext,
                                        ..
                                    }
                                )
                                && self.graph.values[wid]
                                    .inputs
                                    .first()
                                    .and_then(|&src| self.graph.values[src].storage)
                                    .is_some_and(|s| s.size <= v.size)
                        })
                        .max_by_key(|&(_, &wid)| wid)
                        .map(|(&w, _)| w)
                });
                let wide_write = wide_zext.flatten().map(|w| {
                    (
                        w,
                        self.graph.add(
                            Some(w),
                            Definition::Op {
                                pc,
                                index,
                                opcode: Opcode::IntZext,
                            },
                            vec![write],
                        ),
                    )
                });
                let block = self.blocks.get_mut(&start).unwrap();
                match v.space {
                    REGISTER => {
                        block.writes.insert(v, write);
                        if let Some((w, wid)) = wide_write {
                            block.writes.insert(w, wid);
                        }
                    }
                    UNIQUE => {
                        temps.insert(v, write);
                    }
                    _ => {}
                }
            }
            if !conditional
                && op.opcode == Opcode::Cbranch
                && op.inputs[0].space == RAM
                && op.inputs[0].offset == next_pc
                && index + 1 < ins.ops.len()
            {
                local_skip = self.graph.values[id].inputs.get(1).copied();
            } else if matches!(op.opcode, Opcode::Branch | Opcode::Cbranch) {
                local_skip = None;
            }
            conditional |= matches!(op.opcode, Opcode::Branch | Opcode::Cbranch);
        }
        if ins.flow == Flow::Return {
            let ret_reg = match self.abi.as_ref() {
                Some(abi) => abi.return_register.map(|r| r.varnode),
                None => return_register(arch),
            };
            if let Some(v) = ret_reg {
                let id = self.register_inner(start, v, false);
                self.graph.returns.insert(pc, id);
            }
            if let Some(ptr_ret) = self.abi.as_ref().and_then(|abi| abi.ptr_return_register()) {
                let id = self.register_inner(start, ptr_ret.varnode, false);
                self.ptr_returns.insert(pc, id);
            }
            if let Some(wide) = self.abi.as_ref().and_then(|abi| abi.wide_return_register())
                && let Some(narrow) = ret_reg
                && wide.varnode.size > narrow.size
            {
                let wide_id = self.register_inner(start, wide.varnode, false);
                self.wide_returns.insert(pc, wide_id);
                let high = Varnode {
                    space: wide.varnode.space,
                    offset: wide.varnode.offset + u64::from(narrow.size),
                    size: wide.varnode.size - narrow.size,
                };
                let high_id = self.register_inner(start, high, false);
                self.wide_high_returns.insert(pc, high_id);
            }
            if let Some(sp) = self.stack_pointer {
                let id = self.register(start, sp);
                self.return_sp.insert(pc, id);
            }
            if let Some(ref abi) = self.abi {
                let written: Vec<Varnode> = abi
                    .callee_saved
                    .iter()
                    .map(|r| r.varnode)
                    .filter(|v| self.written_callee_saved.contains(v))
                    .collect();
                for reg in written {
                    let id = self.register_inner(start, reg, false);
                    self.return_callee_saved
                        .entry(reg)
                        .or_default()
                        .insert(pc, id);
                }
            }
        }
    }

    fn finish(
        mut self,
        function: &Function,
        program: &Program<'_>,
        resolver: Option<super::abi::Resolver>,
    ) -> (Ssa, StackFrame, Option<FunctionSignature>) {
        while let Some((block, v, id, compose)) = self.phis.pop() {
            let mut inputs = Vec::new();
            if block == self.entry {
                inputs.push(self.graph.add(Some(v), Definition::Input, vec![]));
            }
            for pred in self.blocks[&block].pred.clone() {
                inputs.push(self.register_inner(pred, v, compose));
            }
            self.graph.values[id].inputs = inputs;
        }
        self.graph.rebuild_users();
        // Resolve call argument queries across all CFG predecessors before
        // consuming `self.blocks`.
        let mut inputs = std::mem::take(&mut self.graph.call_inputs);
        for (call, block_start, v) in std::mem::take(&mut self.call_arg_queries) {
            self.collect_reaching_defs(block_start, v, inputs.get_mut(&call).unwrap());
        }
        for ids in inputs.values_mut() {
            ids.sort_unstable();
            ids.dedup();
        }
        self.graph.call_inputs = inputs;
        self.graph.predecessors = self
            .blocks
            .into_iter()
            .map(|(pc, b)| (pc, b.pred))
            .collect();
        fold::propagate(&mut self.graph, program, self.stack_pointer);

        let call_clobber_offset = self
            .abi
            .as_ref()
            .filter(|a| !a.model().callee_cleanup())
            .map_or(0, |a| a.stack_param_offset.max(a.extrapop));
        let snapshot = |graph: &Ssa| memory::snapshot(graph, &self.call_sp, self.abi.as_ref());
        let mut facts = snapshot(&self.graph);
        let mut passes = 0;
        let escaped = loop {
            let pass = memory::build_pass(
                function,
                program,
                &mut self.graph,
                self.big,
                call_clobber_offset,
                &facts,
            );
            if passes == 0 && !pass.changed(&self.graph) {
                break facts.escaped;
            }
            self.graph.rebuild_users();
            fold::propagate(&mut self.graph, program, self.stack_pointer);
            let next = snapshot(&self.graph);
            if next == facts {
                break facts.escaped;
            }

            // Only the facts cross pass boundaries. Discard speculative edges
            // and memory phis before rebuilding from the register graph.
            pass.undo(&mut self.graph);
            passes += 1;
            if passes == MAX_MEMORY_PASSES {
                // A changing address can invalidate any forwarded value. Use
                // register and immutable image facts only. Without the memory
                // edges we cannot rule out an escaped pointer.
                self.graph.rebuild_users();
                fold::propagate(&mut self.graph, program, self.stack_pointer);
                break true;
            }
            facts = next;
        };

        let mut frame = memory::recover_frame(
            function,
            &self.graph,
            self.abi.as_ref(),
            self.stack_pointer,
            &self.return_sp,
            escaped,
        );
        let active_return_register =
            self.abi.as_ref().and_then(|abi| {
                if let Some(reg) = abi.trim_word_return(&mut self.graph, self.big) {
                    return Some(reg);
                }
                if let Some(reg) = abi.predicate_return(&mut self.graph) {
                    return Some(reg);
                }
                if let Some(reg) = abi.trim_zext_return(&mut self.graph, self.big) {
                    return Some(reg);
                }
                if let Some(wide) = abi.wide_return_register()
                    && let Some(narrow) = abi.return_register
                    && wide.varnode.size > narrow.varnode.size
                {
                    let high = Varnode {
                        space: wide.varnode.space,
                        offset: wide.varnode.offset + u64::from(narrow.varnode.size),
                        size: wide.varnode.size - narrow.varnode.size,
                    };
                    if self
                        .wide_high_returns
                        .values()
                        .any(|&id| !super::abi::is_unmodified_input(&self.graph, id, high))
                    {
                        self.graph.returns = std::mem::take(&mut self.wide_returns);
                        return Some(wide);
                    }
                }
                let int_modified = abi.return_register.is_some_and(|ret_reg| {
                    self.graph.returns.values().any(|&id| {
                        !super::abi::is_unmodified_input(&self.graph, id, ret_reg.varnode)
                    })
                });
                if !int_modified
                    && let Some(ptr_ret) = abi.ptr_return_register()
                    && self.ptr_returns.values().any(|&id| {
                        !super::abi::is_unmodified_input(&self.graph, id, ptr_ret.varnode)
                    })
                {
                    self.graph.returns = std::mem::take(&mut self.ptr_returns);
                    return Some(ptr_ret);
                }
                abi.return_register
            });
        let ret_results: HashSet<_> = active_return_register
            .map(|ret_reg| {
                self.graph
                    .returns
                    .values()
                    .copied()
                    .filter(|&id| {
                        !super::abi::is_unmodified_input(&self.graph, id, ret_reg.varnode)
                    })
                    .collect()
            })
            .unwrap_or_default();
        self.graph
            .unify_subregister_inputs(self.big, &ret_results, frame.escaped);
        let signature = self.abi.as_ref().map(|abi| {
            let live = self.graph.live_values(function);
            FunctionSignature::recover(
                abi,
                resolver,
                &live,
                self.big,
                function.instructions[&function.entry]
                    .context
                    .architecture()
                    .pointer_size(),
                &self.graph,
                &mut frame,
                &self.written_callee_saved,
                &self.return_callee_saved,
                active_return_register,
            )
        });
        (self.graph, frame, signature)
    }
}

fn copied_input(graph: &Ssa, mut id: ValueId) -> Option<Varnode> {
    loop {
        let v = &graph.values[id];
        match v.definition {
            Definition::Input => return v.storage,
            Definition::Op {
                opcode: Opcode::Copy,
                ..
            } => id = v.inputs[0],
            Definition::Op {
                opcode: Opcode::IntOr,
                ..
            } if v.inputs[0] == v.inputs[1] || literal_const(graph, v.inputs[1]) == Some(0) => {
                id = v.inputs[0];
            }
            _ => return None,
        }
    }
}

// ARM and Thumb can materialize a predicate with two complementary
// conditional moves. Only pair guards on the very same SSA flag.
fn guard(graph: &Ssa, mut id: ValueId) -> (ValueId, bool) {
    let mut inverted = false;
    while let Definition::Op { opcode, .. } = graph.values[id].definition {
        let args = &graph.values[id].inputs;
        match opcode {
            Opcode::BoolNegate => inverted = !inverted,
            Opcode::IntEqual | Opcode::IntNotequal if literal_const(graph, args[1]) == Some(0) => {
                inverted ^= opcode == Opcode::IntEqual;
            }
            _ => break,
        }
        id = args[0];
    }
    (id, inverted)
}

fn literal_const(graph: &Ssa, mut id: ValueId) -> Option<u64> {
    loop {
        let v = &graph.values[id];
        match v.definition {
            Definition::Literal => {
                return v.storage.filter(|s| s.space == CONSTANT).map(|s| s.offset);
            }
            Definition::Op {
                opcode: Opcode::Copy,
                ..
            } => {
                id = *v.inputs.first()?;
            }
            _ => return None,
        }
    }
}

fn op_site(graph: &Ssa, mut id: ValueId, fallback_pc: u64) -> (u64, usize) {
    loop {
        match graph.values[id].definition {
            Definition::Op { pc, index, .. } | Definition::Select { pc, index } => {
                return (pc, index);
            }
            Definition::Clobber { pc } | Definition::StackAdjust { pc, .. } => return (pc, 0),
            Definition::Extract { .. } if !graph.values[id].inputs.is_empty() => {
                id = graph.values[id].inputs[0];
            }
            _ => return (fallback_pc, 0),
        }
    }
}

fn last_write(writes: &HashMap<Varnode, ValueId>, v: Varnode) -> Option<ValueId> {
    writes
        .iter()
        .filter_map(|(&w, &id)| overlaps(w, v).then_some(id))
        .max()
}

pub(super) fn noop_callother(arch: Architecture, op: &crate::pcode::PcodeOp) -> bool {
    op.opcode == Opcode::Callother
        && op.inputs.first().is_some_and(|v| {
            // tricore.cspec stubs saveCallerState (0x1e) and restoreCallerState (0x1f) as no-ops.
            v.space == CONSTANT && arch.is_tricore() && matches!(v.offset, 0x1e | 0x1f)
        })
}

pub(super) fn mode_change(arch: Architecture, op: &crate::pcode::PcodeOp) -> bool {
    op.opcode == Opcode::Callother
        && op.inputs.first().is_some_and(|v| {
            v.space == CONSTANT
                && ((arch.is_arm() && v.offset == 0x3e)
                    || (arch.is_mips() && v.offset == 0)
                    || (arch.is_hcs12() && v.offset == 0)
                    || (matches!(
                        arch,
                        Architecture::X86_16Real
                            | Architecture::X86_16Protected
                            | Architecture::X86_32Smm
                    ) && v.offset == 0))
        })
}

fn big_endian(program: &Program<'_>) -> bool {
    match &program.format {
        Format::Elf(e) => e.header.endian == Endian::Big,
        Format::MachO(m) => m.endian == Endian::Big,
        _ => false,
    }
}

pub(super) fn read_constant(program: &Program<'_>, address: u64, size: u32) -> Option<u64> {
    if !(1..=8).contains(&size) {
        return None;
    }
    let end = address.checked_add(u64::from(size) - 1)?;
    let block = program
        .memory
        .blocks()
        .iter()
        .find(|b| b.range.contains(address))?;
    if !block.permissions.read
        || block.permissions.write
        || end - block.range.start() >= block.file_size() as u64
    {
        return None;
    }
    let bytes = program.memory.read(address, size as usize).ok()?;
    let append = |n, &b| (n << 8) | u64::from(b);
    Some(if big_endian(program) {
        bytes.iter().fold(0, append)
    } else {
        bytes.iter().rev().fold(0, append)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{
        LiftContext,
        cfg::{AnalysisState, analyze_in_context},
    };

    #[test]
    fn branch_address_is_independent_of_operand_size() {
        let program = Program::from_raw(&[0x20, 1, 0xc9, 0xc9], 0x1000).unwrap(); // Z80 JR NZ,+1 / RET / RET
        let f = analyze_in_context(
            &program,
            0x1000,
            LiftContext::new(Architecture::Z80),
            &mut AnalysisState::default(),
        )
        .unwrap();
        let branch = f.ssa.operations[&(0x1000, 3)];
        let target = &f.ssa.values[f.ssa.values[branch].inputs[0]];
        assert_eq!(target.storage.unwrap().size, 1);
        assert_eq!(target.constant, Some(0x1003));
    }

    #[test]
    fn reads_big_endian_image_constants() {
        let program =
            Program::from_bytes(include_bytes!("../../tests/parity/fixtures/mips-delay.o"))
                .unwrap();
        assert_eq!(read_constant(&program, 0x10000, 4), Some(0x2402002a));
    }
}

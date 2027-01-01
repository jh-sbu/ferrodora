//! Demand-driven memory SSA for stack slots and mutable global addresses,
//! plus stack-frame slot recovery.
use super::{Definition, Ssa, ValueId, read_constant};
use crate::analysis::abi::Abi;
use crate::analysis::{Flow, Function, RAM, STACK};
use crate::pcode::{Opcode, Varnode};
use crate::program::Program;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, Write};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
enum MemorySlot {
    Stack { offset: i64, size: u32 },
    Global { address: u64, size: u32 },
}

impl MemorySlot {
    fn varnode(self) -> Varnode {
        match self {
            Self::Stack { offset, size } => Varnode {
                space: STACK,
                offset: offset as u64,
                size,
            },
            Self::Global { address, size } => Varnode {
                space: RAM,
                offset: address,
                size,
            },
        }
    }

    fn size(self) -> u32 {
        match self {
            Self::Stack { size, .. } | Self::Global { size, .. } => size,
        }
    }

    fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::Stack {
                    offset: a,
                    size: asz,
                },
                Self::Stack {
                    offset: b,
                    size: bsz,
                },
            ) => {
                let a_start = i128::from(a);
                let a_end = a_start + i128::from(asz.saturating_sub(1));
                let b_start = i128::from(b);
                let b_end = b_start + i128::from(bsz.saturating_sub(1));
                a_start <= b_end && b_start <= a_end
            }
            (
                Self::Global {
                    address: a,
                    size: asz,
                },
                Self::Global {
                    address: b,
                    size: bsz,
                },
            ) => {
                let a_start = u128::from(a);
                let a_end = a_start + u128::from(asz.saturating_sub(1));
                let b_start = u128::from(b);
                let b_end = b_start + u128::from(bsz.saturating_sub(1));
                a_start <= b_end && b_start <= a_end
            }
            _ => false,
        }
    }

    /// Byte offset of `self` inside `written` when `written` wholly contains `self`.
    fn sub_offset(self, written: Self) -> Option<u32> {
        match (self, written) {
            (
                Self::Stack {
                    offset: a,
                    size: asz,
                },
                Self::Stack {
                    offset: b,
                    size: bsz,
                },
            ) => {
                let diff = i128::from(a) - i128::from(b);
                if diff >= 0 && bsz <= 8 && diff + i128::from(asz) <= i128::from(bsz) {
                    Some(diff as u32)
                } else {
                    None
                }
            }
            (
                Self::Global {
                    address: a,
                    size: asz,
                },
                Self::Global {
                    address: b,
                    size: bsz,
                },
            ) => {
                let diff = u128::from(a).checked_sub(u128::from(b))?;
                if bsz <= 8 && diff + u128::from(asz) <= u128::from(bsz) {
                    Some(diff as u32)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum StackSlotKind {
    Parameter,
    ReturnAddress,
    SavedRegister,
    Local,
}

impl StackSlotKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Parameter => "param",
            Self::ReturnAddress => "return-address",
            Self::SavedRegister => "saved-register",
            Self::Local => "local",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StackSlot {
    pub offset: i64,
    pub size: u32,
    pub kind: StackSlotKind,
    pub reads: Vec<u64>,
    pub writes: Vec<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StackFrame {
    pub min_offset: i64,
    pub max_offset: i64,
    /// Post-return stack pointer offset minus ABI extrapop at each reachable return.
    /// Zero indicates a balanced stack at that exit.
    pub return_offsets: BTreeMap<u64, Option<i64>>,
    /// A frame pointer may be observable outside the function. Also set
    /// conservatively if memory propagation exhausts its pass budget.
    pub escaped: bool,
    pub slots: Vec<StackSlot>,
}

impl StackFrame {
    pub fn balanced(&self) -> bool {
        !self.return_offsets.is_empty() && self.return_offsets.values().all(|&o| o == Some(0))
    }

    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "min_offset={}", format_signed(self.min_offset))?;
        writeln!(out, "max_offset={}", format_signed(self.max_offset))?;
        writeln!(out, "balanced={}", self.balanced())?;
        writeln!(out, "escaped={}", self.escaped)?;
        for (pc, offset) in &self.return_offsets {
            match offset {
                Some(o) => writeln!(out, "return_sp:{pc:x}={}", format_signed(*o))?,
                None => writeln!(out, "return_sp:{pc:x}=?")?,
            }
        }
        for slot in &self.slots {
            write!(
                out,
                "slot:{}:{}={}",
                format_signed(slot.offset),
                slot.size,
                slot.kind.as_str()
            )?;
            if !slot.reads.is_empty() {
                let list = slot
                    .reads
                    .iter()
                    .map(|pc| format!("{pc:x}"))
                    .collect::<Vec<_>>()
                    .join(",");
                write!(out, " reads={list}")?;
            }
            if !slot.writes.is_empty() {
                let list = slot
                    .writes
                    .iter()
                    .map(|pc| format!("{pc:x}"))
                    .collect::<Vec<_>>()
                    .join(",");
                write!(out, " writes={list}")?;
            }
            writeln!(out)?;
        }
        Ok(())
    }
}

pub(super) fn format_signed(offset: i64) -> String {
    if offset < 0 {
        format!("-{:#x}", offset.unsigned_abs())
    } else {
        format!("{offset:#x}")
    }
}

#[derive(Default)]
struct MemBlock {
    pred: Vec<u64>,
    incoming: HashMap<MemorySlot, ValueId>,
    writes: HashMap<MemorySlot, (usize, ValueId, u64)>,
    stack_clobber: Option<u64>,
    /// Clobbers local stack slots (< 0) excluding unaffected callee-saved save slots.
    local_clobber: Option<u64>,
    /// Clobbers stack slots strictly below `threshold` (callee stack frame + ABI scratch space).
    stack_clobber_below: Option<(i64, u64)>,
    global_clobber: Option<u64>,
}

struct MemBuilder<'a> {
    entry: u64,
    big: bool,
    /// Bytes above `call_sp` owned by the callee (return address + shadow/home space).
    call_clobber_offset: i64,
    facts: &'a MemSnapshot,
    seq: usize,
    blocks: BTreeMap<u64, MemBlock>,
    phis: Vec<(u64, MemorySlot, ValueId)>,
    views: HashMap<(ValueId, MemorySlot, MemorySlot), ValueId>,
    graph: &'a mut Ssa,
    pass: MemoryPass,
}

impl<'a> MemBuilder<'a> {
    fn view(&mut self, slot: MemorySlot, written: MemorySlot, id: ValueId, pc: u64) -> ValueId {
        if written == slot {
            return id;
        }
        if let Some(&view) = self.views.get(&(id, written, slot)) {
            return view;
        }
        let view = if let Some(offset) = slot.sub_offset(written) {
            let bytes = if self.big {
                written.size() - slot.size() - offset
            } else {
                offset
            };
            self.graph.add(
                Some(slot.varnode()),
                Definition::Extract { shift: 8 * bytes },
                vec![id],
            )
        } else {
            self.graph
                .add(Some(slot.varnode()), Definition::Clobber { pc }, vec![id])
        };
        self.views.insert((id, written, slot), view);
        view
    }

    fn lookup(&mut self, mut start: u64, slot: MemorySlot) -> ValueId {
        let mut path = Vec::new();
        let id = loop {
            let block = &self.blocks[&start];
            if let Some((written, id, pc)) = last_mem_write(&block.writes, slot) {
                break self.view(slot, written, id, pc);
            }
            if let Some(&id) = block.incoming.get(&slot) {
                break id;
            }
            path.push(start);
            match slot {
                MemorySlot::Stack { offset, .. } => {
                    if let Some(pc) = block.stack_clobber {
                        break self.graph.add(
                            Some(slot.varnode()),
                            Definition::Clobber { pc },
                            vec![],
                        );
                    }
                    if let Some(pc) = block.local_clobber
                        && offset < 0
                        && !self.facts.unaffected_slots.contains(&slot)
                    {
                        break self.graph.add(
                            Some(slot.varnode()),
                            Definition::Clobber { pc },
                            vec![],
                        );
                    }
                    if let Some((threshold, pc)) = block.stack_clobber_below
                        && offset < threshold
                    {
                        break self.graph.add(
                            Some(slot.varnode()),
                            Definition::Clobber { pc },
                            vec![],
                        );
                    }
                }
                MemorySlot::Global { .. } => {
                    if let Some(pc) = block.global_clobber {
                        break self.graph.add(
                            Some(slot.varnode()),
                            Definition::Clobber { pc },
                            vec![],
                        );
                    }
                }
            }
            if start != self.entry && block.pred.len() == 1 {
                start = block.pred[0];
                continue;
            }
            if block.pred.is_empty() {
                break self
                    .graph
                    .add(Some(slot.varnode()), Definition::Input, vec![]);
            }
            let mut predecessors: Vec<_> = block.pred.iter().copied().map(Some).collect();
            if start == self.entry {
                predecessors.insert(0, None);
            }
            let id = self.graph.add(
                Some(slot.varnode()),
                Definition::Phi {
                    block: start,
                    predecessors,
                },
                vec![],
            );
            self.phis.push((start, slot, id));
            break id;
        };
        for block in path {
            self.blocks
                .get_mut(&block)
                .unwrap()
                .incoming
                .insert(slot, id);
        }
        id
    }

    fn clobber_globals(&mut self, start: u64, pc: u64) {
        let block = self.blocks.get_mut(&start).unwrap();
        block
            .writes
            .retain(|slot, _| !matches!(slot, MemorySlot::Global { .. }));
        block
            .incoming
            .retain(|slot, _| !matches!(slot, MemorySlot::Global { .. }));
        block.global_clobber = Some(pc);
    }

    fn clobber_all_stack(&mut self, start: u64, pc: u64) {
        let block = self.blocks.get_mut(&start).unwrap();
        block
            .writes
            .retain(|slot, _| !matches!(slot, MemorySlot::Stack { .. }));
        block
            .incoming
            .retain(|slot, _| !matches!(slot, MemorySlot::Stack { .. }));
        block.stack_clobber = Some(pc);
    }

    fn clobber_local_stack(&mut self, start: u64, pc: u64) {
        let block = self.blocks.get_mut(&start).unwrap();
        let unaffected = &self.facts.unaffected_slots;
        block.writes.retain(|slot, _| {
            !matches!(slot, MemorySlot::Stack { offset, .. } if *offset < 0 && !unaffected.contains(slot))
        });
        block.incoming.retain(|slot, _| {
            !matches!(slot, MemorySlot::Stack { offset, .. } if *offset < 0 && !unaffected.contains(slot))
        });
        block.local_clobber = Some(pc);
    }

    fn clobber_stack_below(&mut self, start: u64, threshold: i64, pc: u64) {
        let block = self.blocks.get_mut(&start).unwrap();
        // Keep writes spanning the boundary so their upper bytes still
        // supersede older stores. Mask their lower bytes with a newer clobber.
        let mut lowest = threshold;
        block.writes.retain(|slot, _| {
            if let MemorySlot::Stack { offset, size } = *slot
                && offset < threshold
            {
                if threshold.abs_diff(offset) >= u64::from(size) {
                    return false;
                }
                lowest = lowest.min(offset);
            }
            true
        });
        block.incoming.retain(
            |slot, _| !matches!(slot, MemorySlot::Stack { offset, .. } if *offset < threshold),
        );
        block.stack_clobber_below = Some(match block.stack_clobber_below {
            Some((prev, prev_pc)) if prev > threshold => (prev, prev_pc),
            _ => (threshold, pc),
        });
        if lowest < threshold {
            let slot = MemorySlot::Stack {
                offset: lowest,
                size: threshold.abs_diff(lowest) as u32,
            };
            let id = self
                .graph
                .add(Some(slot.varnode()), Definition::Clobber { pc }, vec![]);
            self.write_slot(start, slot, id, pc);
        }
    }

    fn store(&mut self, start: u64, slot: MemorySlot, id: ValueId, pc: u64, conditional: bool) {
        if slot.size() == 0 {
            match slot {
                MemorySlot::Stack { .. } => self.clobber_all_stack(start, pc),
                MemorySlot::Global { .. } => self.clobber_globals(start, pc),
            }
            return;
        }
        let stored = if conditional || slot.size() > 8 {
            let mut sources = vec![id];
            if conditional {
                sources.push(self.lookup(start, slot));
            }
            self.graph
                .add(Some(slot.varnode()), Definition::Clobber { pc }, sources)
        } else {
            id
        };
        self.write_slot(start, slot, stored, pc);
    }

    fn write_slot(&mut self, start: u64, slot: MemorySlot, val_id: ValueId, pc: u64) {
        self.seq += 1;
        self.blocks
            .get_mut(&start)
            .unwrap()
            .writes
            .insert(slot, (self.seq, val_id, pc));
    }

    fn instruction(
        &mut self,
        start: u64,
        pc: u64,
        ins: &crate::analysis::Instruction,
        program: &Program<'_>,
    ) {
        let arch = ins.context.architecture();
        let mut conditional = false;
        for (index, op) in ins.ops.iter().enumerate() {
            let Some(&op_id) = self.graph.operations.get(&(pc, index)) else {
                continue; // SPARC physical window rotation skipped in decompiler mode
            };
            // Read direct RAM operands before writing this op's output.
            // Direct transfer destinations are literals, not memory reads.
            for (i, v) in op.inputs.iter().enumerate() {
                if v.space != RAM || !(1..=8).contains(&v.size) {
                    continue;
                }
                let original = self.graph.values[op_id].inputs[i];
                if self.graph.values[original].definition == Definition::Literal
                    || read_constant(program, v.offset, v.size).is_some()
                {
                    continue;
                }
                let slot = MemorySlot::Global {
                    address: v.offset,
                    size: v.size,
                };
                let val = self.lookup(start, slot);
                self.pass.direct.push((op_id, i, original));
                self.graph.values[op_id].inputs[i] = val;
            }
            match op.opcode {
                Opcode::Load => {
                    if let Some(Access::Known(slot)) = self.facts.accesses.get(&op_id).copied()
                        && (1..=8).contains(&slot.size())
                        && !matches!(slot, MemorySlot::Global { address, size }
                            if read_constant(program, address, size).is_some())
                    {
                        let val = self.lookup(start, slot);
                        self.graph.values[op_id].inputs.push(val);
                        self.pass.loads.push(op_id);
                    }
                }
                Opcode::Store => match self.facts.accesses.get(&op_id).copied() {
                    Some(Access::Known(slot)) => {
                        let val = self.graph.values[op_id].inputs[2];
                        self.store(start, slot, val, pc, conditional);
                    }
                    Some(Access::Unknown {
                        stack_derived,
                        local_only,
                    }) => {
                        self.clobber_globals(start, pc);
                        if self.facts.escaped || (stack_derived && !local_only) {
                            self.clobber_all_stack(start, pc);
                        } else if stack_derived {
                            self.clobber_local_stack(start, pc);
                        }
                    }
                    None => {}
                },
                Opcode::Call | Opcode::Callind => {
                    self.clobber_globals(start, pc);
                    if !self.facts.escaped
                        && let Some(&off) = self.facts.call_sp.get(&pc)
                        && let Some(threshold) = off.checked_add(self.call_clobber_offset)
                    {
                        self.clobber_stack_below(start, threshold, pc);
                    } else {
                        self.clobber_all_stack(start, pc);
                    }
                }
                Opcode::Callother
                    if !super::mode_change(arch, op) && !super::noop_callother(arch, op) =>
                {
                    self.clobber_globals(start, pc);
                    self.clobber_all_stack(start, pc);
                }
                _ => {}
            }
            if let Some(out) = op.output
                && out.space == RAM
            {
                let slot = MemorySlot::Global {
                    address: out.offset,
                    size: out.size,
                };
                self.store(start, slot, op_id, pc, conditional);
            }
            conditional |= matches!(op.opcode, Opcode::Branch | Opcode::Cbranch);
        }
    }

    fn finish(mut self) -> MemoryPass {
        while let Some((block, slot, id)) = self.phis.pop() {
            let mut inputs = Vec::new();
            if block == self.entry {
                inputs.push(
                    self.graph
                        .add(Some(slot.varnode()), Definition::Input, vec![]),
                );
            }
            for pred in self.blocks[&block].pred.clone() {
                inputs.push(self.lookup(pred, slot));
            }
            self.graph.values[id].inputs = inputs;
        }
        self.pass
    }
}

/// A pass only appends values and edits operands of loads and direct reads.
pub(super) struct MemoryPass {
    base_len: usize,
    loads: Vec<ValueId>,
    direct: Vec<(ValueId, usize, ValueId)>,
}

impl MemoryPass {
    pub(super) fn changed(&self, graph: &Ssa) -> bool {
        graph.values.len() != self.base_len || !self.loads.is_empty() || !self.direct.is_empty()
    }

    /// Restore register SSA operands. Rebuild users before propagating again.
    pub(super) fn undo(self, graph: &mut Ssa) {
        graph.values.truncate(self.base_len);
        for load in self.loads {
            graph.values[load].inputs.pop();
        }
        for (op, i, original) in self.direct {
            graph.values[op].inputs[i] = original;
        }
    }
}

fn last_mem_write(
    writes: &HashMap<MemorySlot, (usize, ValueId, u64)>,
    slot: MemorySlot,
) -> Option<(MemorySlot, ValueId, u64)> {
    writes
        .iter()
        .filter(|(w, _)| w.overlaps(slot))
        .max_by_key(|(_, (seq, _, _))| *seq)
        .map(|(&w, &(_, id, pc))| (w, id, pc))
}

fn compute_stack_derived(graph: &Ssa) -> Vec<bool> {
    let mut derived = vec![false; graph.values.len()];
    let mut work = VecDeque::new();
    for (id, v) in graph.values.iter().enumerate() {
        if v.stack_offset.is_some() {
            derived[id] = true;
            work.push_back(id);
        }
    }
    while let Some(id) = work.pop_front() {
        for &user in &graph.values[id].users {
            if derived[user] || graph.values[user].constant.is_some() {
                continue;
            }
            let u = &graph.values[user];
            let propagates = match u.definition {
                Definition::Phi { .. }
                | Definition::Clobber { .. }
                | Definition::Extract { .. }
                | Definition::StackAdjust { .. } => true,
                Definition::Select { .. } => {
                    u.inputs.get(1) == Some(&id) || u.inputs.get(2) == Some(&id)
                }
                Definition::Op { opcode, .. } => match opcode {
                    Opcode::Copy
                    | Opcode::Cast
                    | Opcode::IntZext
                    | Opcode::IntSext
                    | Opcode::IntAdd
                    | Opcode::IntSub
                    | Opcode::IntAnd
                    | Opcode::IntOr
                    | Opcode::IntXor
                    | Opcode::Ptradd
                    | Opcode::Ptrsub
                    | Opcode::Piece
                    | Opcode::Subpiece => true,
                    Opcode::Load => u.inputs.get(2) == Some(&id),
                    _ => false,
                },
                _ => false,
            };
            if propagates {
                derived[user] = true;
                work.push_back(user);
            }
        }
    }
    derived
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Access {
    Known(MemorySlot),
    Unknown {
        stack_derived: bool,
        local_only: bool,
    },
}

/// All variable inputs to a memory pass. An unresolved store can start
/// aliasing the stack even if its exact address remains unknown.
#[derive(Eq, PartialEq)]
pub(super) struct MemSnapshot {
    pub(super) escaped: bool,
    accesses: HashMap<ValueId, Access>,
    call_sp: BTreeMap<u64, i64>,
    unaffected_slots: BTreeSet<MemorySlot>,
}

/// Return true when every stack base contributing to `addr_id` is strictly
/// below entry SP (e.g. a local array `[rbp + idx*4 - 0x40]` or `[rsp + idx*4 - 0x28]`).
fn is_local_stack_address(graph: &Ssa, derived: &[bool], addr_id: ValueId) -> bool {
    let mut stack = vec![(addr_id, 0i64)];
    let mut seen = BTreeSet::new();
    let mut found = false;
    while let Some((id, disp)) = stack.pop() {
        if !seen.insert((id, disp)) {
            continue;
        }
        let v = &graph.values[id];
        if let Some(off) = v.stack_offset {
            let Some(effective) = off.checked_add(disp) else {
                return false;
            };
            if effective >= 0 {
                return false;
            }
            found = true;
            continue;
        }
        let signed_const = |cid: ValueId| -> Option<i64> {
            let cv = &graph.values[cid];
            let k = cv.constant?;
            let bits = cv.storage?.size * 8;
            if bits == 0 || bits > 64 {
                return None;
            }
            Some(((k << (64 - bits)) as i64) >> (64 - bits))
        };
        match v.definition {
            Definition::Extract { shift: 0 }
            | Definition::Op {
                opcode: Opcode::Copy | Opcode::Cast | Opcode::IntZext | Opcode::IntSext,
                ..
            } if v.inputs.len() == 1 => {
                stack.push((v.inputs[0], disp));
            }
            Definition::Phi { .. } if !v.inputs.is_empty() => {
                for &inp in &v.inputs {
                    if derived[inp] {
                        stack.push((inp, disp));
                    } else {
                        return false;
                    }
                }
            }
            Definition::Select { .. } if v.inputs.len() == 3 => {
                for &inp in &v.inputs[1..] {
                    if derived[inp] {
                        stack.push((inp, disp));
                    } else {
                        return false;
                    }
                }
            }
            Definition::Op {
                opcode: Opcode::IntAdd | Opcode::Ptradd,
                ..
            } if v.inputs.len() >= 2 => {
                let (a, b) = (v.inputs[0], v.inputs[1]);
                match (derived[a], derived[b]) {
                    (true, false) => {
                        let extra = signed_const(b).unwrap_or(0);
                        let Some(next) = disp.checked_add(extra) else {
                            return false;
                        };
                        stack.push((a, next));
                    }
                    (false, true) => {
                        let extra = signed_const(a).unwrap_or(0);
                        let Some(next) = disp.checked_add(extra) else {
                            return false;
                        };
                        stack.push((b, next));
                    }
                    _ => return false,
                }
            }
            Definition::Op {
                opcode: Opcode::IntSub | Opcode::Ptrsub,
                ..
            } if v.inputs.len() == 2 => {
                let (a, b) = (v.inputs[0], v.inputs[1]);
                if derived[a] && !derived[b] {
                    let extra = signed_const(b).unwrap_or(0);
                    let Some(next) = disp.checked_sub(extra) else {
                        return false;
                    };
                    stack.push((a, next));
                } else {
                    return false;
                }
            }
            _ => return false,
        }
    }
    found
}

pub(super) fn snapshot(
    graph: &Ssa,
    call_sp: &BTreeMap<u64, ValueId>,
    abi: Option<&Abi>,
) -> MemSnapshot {
    let derived = compute_stack_derived(graph);
    let mut escaped = graph
        .returns
        .values()
        .chain(graph.call_inputs.values().flatten())
        .any(|&id| derived[id]);
    let mut accesses = HashMap::new();
    let mut fixed_stack_stores: Vec<(MemorySlot, ValueId)> = Vec::new();
    for &op_id in graph.operations.values() {
        let v = &graph.values[op_id];
        // A direct RAM output can publish a pointer without a STORE op.
        if derived[op_id] && v.storage.is_some_and(|out| out.space == RAM) {
            escaped = true;
        }
        let Definition::Op {
            opcode: opcode @ (Opcode::Load | Opcode::Store),
            ..
        } = v.definition
        else {
            continue;
        };
        if graph.values[v.inputs[0]].constant != Some(u64::from(RAM)) {
            continue;
        }
        let addr_id = v.inputs[1];
        let addr = &graph.values[addr_id];
        let size = if opcode == Opcode::Store {
            let value = v.inputs[2];
            // A stack spill can also pass the pointer as a stack argument.
            if derived[value] && (addr.stack_offset.is_none() || !graph.call_inputs.is_empty()) {
                escaped = true;
            }
            graph.values[value].storage.map_or(0, |s| s.size)
        } else {
            v.storage.map_or(0, |s| s.size)
        };
        let access = if let Some(offset) = addr.stack_offset {
            let slot = MemorySlot::Stack { offset, size };
            if opcode == Opcode::Store && offset < 0 && size > 0 {
                fixed_stack_stores.push((slot, v.inputs[2]));
            }
            Access::Known(slot)
        } else if let Some(address) = addr.constant {
            Access::Known(MemorySlot::Global { address, size })
        } else {
            let stack_derived = derived[addr_id];
            let local_only = stack_derived && is_local_stack_address(graph, &derived, addr_id);
            Access::Unknown {
                stack_derived,
                local_only,
            }
        };
        accesses.insert(op_id, access);
    }
    let mut unaffected_slots = BTreeSet::new();
    if let Some(abi) = abi
        && !escaped
    {
        let unwrap_copy = |mut vid: ValueId| {
            let mut depth = 0;
            while depth < 16 {
                let v = &graph.values[vid];
                match v.definition {
                    Definition::Op {
                        opcode: Opcode::Copy | Opcode::Cast,
                        ..
                    } if v.inputs.len() == 1 => {
                        vid = v.inputs[0];
                        depth += 1;
                    }
                    _ => break,
                }
            }
            vid
        };
        for &(slot, val_id) in &fixed_stack_stores {
            let root = unwrap_copy(val_id);
            let val = &graph.values[root];
            let is_saved = val.definition == Definition::Input
                && val
                    .storage
                    .is_some_and(|reg| reg.size == slot.size() && abi.is_callee_saved(reg));
            if !is_saved {
                continue;
            }
            let exclusive = fixed_stack_stores.iter().all(|&(other, other_val)| {
                !slot.overlaps(other) || (other == slot && unwrap_copy(other_val) == root)
            });
            if exclusive {
                unaffected_slots.insert(slot);
            }
        }
    }
    let call_sp = call_sp
        .iter()
        .filter_map(|(&pc, &id)| graph.values[id].stack_offset.map(|off| (pc, off)))
        .collect();
    MemSnapshot {
        escaped,
        accesses,
        call_sp,
        unaffected_slots,
    }
}

/// Wire reaching definitions into loads and direct RAM reads.
pub(super) fn build_pass(
    function: &Function,
    program: &Program<'_>,
    graph: &mut Ssa,
    big: bool,
    call_clobber_offset: i64,
    facts: &MemSnapshot,
) -> MemoryPass {
    let mut blocks = BTreeMap::new();
    for (&start, pred) in &graph.predecessors {
        blocks.insert(
            start,
            MemBlock {
                pred: pred.clone(),
                ..MemBlock::default()
            },
        );
    }
    let mut builder = MemBuilder {
        entry: function.entry,
        big,
        call_clobber_offset,
        facts,
        seq: 0,
        blocks,
        phis: Vec::new(),
        views: HashMap::new(),
        pass: MemoryPass {
            base_len: graph.values.len(),
            loads: Vec::new(),
            direct: Vec::new(),
        },
        graph,
    };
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
    builder.finish()
}

/// Recover the function's stack frame layout from the finalized SSA graph.
pub(super) fn recover_frame(
    function: &Function,
    graph: &Ssa,
    abi: Option<&Abi>,
    stack_pointer: Option<Varnode>,
    return_sp: &BTreeMap<u64, ValueId>,
    escaped: bool,
) -> StackFrame {
    let mut frame = StackFrame {
        escaped,
        ..StackFrame::default()
    };
    let extrapop = abi.map_or(0, |a| a.extrapop);
    let param_offset = abi.map_or(0, |a| a.stack_param_offset);
    if let Some(sp) = stack_pointer {
        for v in &graph.values {
            if v.storage != Some(sp) {
                continue;
            }
            let Some(off) = v.stack_offset else {
                continue;
            };
            // Exclude the post-RET stack pop (e.g. +8 on x86-64) from max_offset.
            if let Definition::Op { pc, .. } = v.definition
                && function
                    .instructions
                    .get(&pc)
                    .is_some_and(|i| i.flow == Flow::Return)
            {
                continue;
            }
            frame.min_offset = frame.min_offset.min(off);
            frame.max_offset = frame.max_offset.max(off);
        }
        for (&pc, &id) in return_sp {
            let pop = abi.map_or(Some(0), |a| a.return_pop(&function.instructions[&pc]));
            let delta = graph.values[id]
                .stack_offset
                .zip(pop)
                .map(|(off, pop)| off.wrapping_sub(pop));
            frame.return_offsets.insert(pc, delta);
        }
    }

    let mut slots: BTreeMap<(i64, u32), (BTreeSet<u64>, BTreeSet<u64>)> = BTreeMap::new();
    for (&(pc, _), &op_id) in &graph.operations {
        let v = &graph.values[op_id];
        let Definition::Op { opcode, .. } = v.definition else {
            continue;
        };
        if !matches!(opcode, Opcode::Load | Opcode::Store) {
            continue;
        }
        if v.inputs.len() < 2 || graph.values[v.inputs[0]].constant != Some(u64::from(RAM)) {
            continue;
        }
        let Some(offset) = graph.values[v.inputs[1]].stack_offset else {
            continue;
        };
        let size = match opcode {
            Opcode::Load => v.storage.map_or(0, |s| s.size),
            Opcode::Store => v
                .inputs
                .get(2)
                .and_then(|&id| graph.values[id].storage)
                .map_or(0, |s| s.size),
            _ => 0,
        };
        if size == 0 {
            continue;
        }
        let entry = slots.entry((offset, size)).or_default();
        if opcode == Opcode::Load {
            entry.0.insert(pc);
        } else {
            entry.1.insert(pc);
        }
    }

    for ((offset, size), (reads, writes)) in slots {
        let kind = if (extrapop > 0 && offset == 0 && size == extrapop as u32)
            || (extrapop == i64::MIN && offset == 0 && size == 3)
        {
            StackSlotKind::ReturnAddress
        } else if (param_offset < 0 && offset >= param_offset && offset < 0)
            || (param_offset >= 0 && offset >= param_offset)
        {
            StackSlotKind::Parameter
        } else {
            StackSlotKind::Local
        };
        frame.slots.push(StackSlot {
            offset,
            size,
            kind,
            reads: reads.into_iter().collect(),
            writes: writes.into_iter().collect(),
        });
    }
    frame
}

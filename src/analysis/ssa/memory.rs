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
    /// Clobbers stack slots strictly below `threshold` (callee stack frame + ABI scratch space).
    stack_clobber_below: Option<(i64, u64)>,
    global_clobber: Option<u64>,
}

struct MemBuilder<'a> {
    entry: u64,
    big: bool,
    /// Bytes above `call_sp` owned by the callee (return address + shadow/home space).
    call_clobber_offset: i64,
    escaped: bool,
    stack_derived: Vec<bool>,
    seq: usize,
    blocks: BTreeMap<u64, MemBlock>,
    phis: Vec<(u64, MemorySlot, ValueId)>,
    views: HashMap<(ValueId, MemorySlot, MemorySlot), ValueId>,
    graph: &'a mut Ssa,
    resolved_loads: Vec<(ValueId, Option<ValueId>)>,
    resolved_direct: Vec<(ValueId, usize, ValueId)>,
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

    fn clobber_stack_below(&mut self, start: u64, threshold: i64, pc: u64) {
        let block = self.blocks.get_mut(&start).unwrap();
        block.writes.retain(
            |slot, _| !matches!(slot, MemorySlot::Stack { offset, .. } if *offset < threshold),
        );
        block.incoming.retain(
            |slot, _| !matches!(slot, MemorySlot::Stack { offset, .. } if *offset < threshold),
        );
        block.stack_clobber_below = Some(match block.stack_clobber_below {
            Some((prev, prev_pc)) if prev > threshold => (prev, prev_pc),
            _ => (threshold, pc),
        });
    }

    fn resolve_load_slot(
        &self,
        program: &Program<'_>,
        space_id: ValueId,
        addr_id: ValueId,
        size: u32,
    ) -> Option<MemorySlot> {
        if self.graph.values[space_id].constant != Some(u64::from(RAM)) {
            return None;
        }
        if !(1..=8).contains(&size) {
            return None;
        }
        let addr = &self.graph.values[addr_id];
        if let Some(offset) = addr.stack_offset {
            return Some(MemorySlot::Stack { offset, size });
        }
        if let Some(address) = addr.constant {
            if read_constant(program, address, size).is_some() {
                return None;
            }
            return Some(MemorySlot::Global { address, size });
        }
        None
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
        call_sp: &BTreeMap<u64, ValueId>,
        direct_reads: &HashMap<ValueId, Vec<(usize, Varnode)>>,
    ) {
        let arch = ins.context.architecture();
        let mut conditional = false;
        for (index, op) in ins.ops.iter().enumerate() {
            let op_id = self.graph.operations[&(pc, index)];
            // Resolve direct RAM input varnodes before any output write of this op.
            if let Some(reads) = direct_reads.get(&op_id) {
                for &(slot_idx, v) in reads {
                    if (1..=8).contains(&v.size)
                        && read_constant(program, v.offset, v.size).is_none()
                    {
                        let slot = MemorySlot::Global {
                            address: v.offset,
                            size: v.size,
                        };
                        let val = self.lookup(start, slot);
                        self.resolved_direct.push((op_id, slot_idx, val));
                    }
                }
            }
            match op.opcode {
                Opcode::Load => {
                    if self.graph.values[op_id].inputs.len() >= 2
                        && let Some(dst) = op.output
                    {
                        let space_id = self.graph.values[op_id].inputs[0];
                        let addr_id = self.graph.values[op_id].inputs[1];
                        if let Some(slot) =
                            self.resolve_load_slot(program, space_id, addr_id, dst.size)
                        {
                            let val = self.lookup(start, slot);
                            self.resolved_loads.push((op_id, Some(val)));
                        } else if self.graph.values[op_id].inputs.len() >= 3 {
                            self.resolved_loads.push((op_id, None));
                        }
                    }
                }
                Opcode::Store => {
                    let space_id = self.graph.values[op_id].inputs[0];
                    let addr_id = self.graph.values[op_id].inputs[1];
                    let val_id = self.graph.values[op_id].inputs[2];
                    if self.graph.values[space_id].constant == Some(u64::from(RAM)) {
                        let size = self.graph.values[val_id].storage.map_or(0, |v| v.size);
                        let stack_off = self.graph.values[addr_id].stack_offset;
                        let const_addr = self.graph.values[addr_id].constant;
                        if let Some(offset) = stack_off {
                            if (1..=8).contains(&size) {
                                let slot = MemorySlot::Stack { offset, size };
                                let stored = if conditional {
                                    self.graph.add(
                                        Some(slot.varnode()),
                                        Definition::Clobber { pc },
                                        vec![val_id],
                                    )
                                } else {
                                    val_id
                                };
                                self.write_slot(start, slot, stored, pc);
                            } else if size > 8 {
                                let slot = MemorySlot::Stack { offset, size };
                                let clobber = self.graph.add(
                                    Some(slot.varnode()),
                                    Definition::Clobber { pc },
                                    vec![val_id],
                                );
                                self.write_slot(start, slot, clobber, pc);
                            } else {
                                self.clobber_all_stack(start, pc);
                            }
                        } else if let Some(address) = const_addr {
                            if (1..=8).contains(&size) {
                                let slot = MemorySlot::Global { address, size };
                                let stored = if conditional {
                                    self.graph.add(
                                        Some(slot.varnode()),
                                        Definition::Clobber { pc },
                                        vec![val_id],
                                    )
                                } else {
                                    val_id
                                };
                                self.write_slot(start, slot, stored, pc);
                            } else if size > 8 {
                                let slot = MemorySlot::Global { address, size };
                                let clobber = self.graph.add(
                                    Some(slot.varnode()),
                                    Definition::Clobber { pc },
                                    vec![val_id],
                                );
                                self.write_slot(start, slot, clobber, pc);
                            } else {
                                self.clobber_globals(start, pc);
                            }
                        } else {
                            self.clobber_globals(start, pc);
                            if self.escaped || self.stack_derived[addr_id] {
                                self.clobber_all_stack(start, pc);
                            }
                        }
                    }
                }
                Opcode::Call | Opcode::Callind => {
                    self.clobber_globals(start, pc);
                    if self.escaped {
                        self.clobber_all_stack(start, pc);
                    } else if let Some(&sp_id) = call_sp.get(&pc)
                        && let Some(sp_off) = self.graph.values[sp_id].stack_offset
                    {
                        self.clobber_stack_below(
                            start,
                            sp_off.wrapping_add(self.call_clobber_offset),
                            pc,
                        );
                    } else {
                        self.clobber_all_stack(start, pc);
                    }
                }
                Opcode::Callother if !super::mode_change(arch, op) => {
                    self.clobber_globals(start, pc);
                    self.clobber_all_stack(start, pc);
                }
                _ => {}
            }
            // Direct RAM output writes (e.g. x86-64 RIP-relative `mov [rip+var], 1`).
            if let Some(out) = op.output
                && out.space == RAM
            {
                if (1..=8).contains(&out.size) {
                    let slot = MemorySlot::Global {
                        address: out.offset,
                        size: out.size,
                    };
                    let stored = if conditional {
                        self.graph.add(
                            Some(slot.varnode()),
                            Definition::Clobber { pc },
                            vec![op_id],
                        )
                    } else {
                        op_id
                    };
                    self.write_slot(start, slot, stored, pc);
                } else if out.size > 8 {
                    let slot = MemorySlot::Global {
                        address: out.offset,
                        size: out.size,
                    };
                    let clobber = self.graph.add(
                        Some(slot.varnode()),
                        Definition::Clobber { pc },
                        vec![op_id],
                    );
                    self.write_slot(start, slot, clobber, pc);
                } else {
                    self.clobber_globals(start, pc);
                }
            }
            conditional |= matches!(op.opcode, Opcode::Branch | Opcode::Cbranch);
        }
    }

    fn finish(mut self) -> usize {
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
        let mut count = 0;
        for (load_id, mem_val) in self.resolved_loads {
            match mem_val {
                Some(mem_val) if self.graph.values[load_id].inputs.len() == 2 => {
                    self.graph.values[load_id].inputs.push(mem_val);
                    self.graph.values[mem_val].users.push(load_id);
                    count += 1;
                }
                Some(mem_val) => {
                    let old = self.graph.values[load_id].inputs[2];
                    if old != mem_val {
                        remove_user(self.graph, old, load_id);
                        self.graph.values[load_id].inputs[2] = mem_val;
                        self.graph.values[mem_val].users.push(load_id);
                        count += 1;
                    }
                }
                None if self.graph.values[load_id].inputs.len() >= 3 => {
                    let old = self.graph.values[load_id].inputs.pop().unwrap();
                    remove_user(self.graph, old, load_id);
                    count += 1;
                }
                None => {}
            }
        }
        for (op_id, slot_idx, mem_val) in self.resolved_direct {
            let old = self.graph.values[op_id].inputs[slot_idx];
            if old != mem_val {
                remove_user(self.graph, old, op_id);
                self.graph.values[op_id].inputs[slot_idx] = mem_val;
                self.graph.values[mem_val].users.push(op_id);
                count += 1;
            }
        }
        count
    }
}

fn remove_user(graph: &mut Ssa, target: ValueId, user: ValueId) {
    if let Some(pos) = graph.values[target].users.iter().position(|&u| u == user) {
        graph.values[target].users.remove(pos);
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
            if derived[user] {
                continue;
            }
            let u = &graph.values[user];
            let propagates = match u.definition {
                Definition::Phi { .. }
                | Definition::Extract { .. }
                | Definition::StackAdjust { .. } => true,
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
                    | Opcode::Subpiece => {
                        !(opcode == Opcode::IntSub
                            && u.inputs.len() >= 2
                            && derived[u.inputs[0]]
                            && derived[u.inputs[1]])
                    }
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

pub(super) fn stack_escaped(graph: &Ssa, call_args: &[ValueId], has_calls: bool) -> bool {
    let derived = compute_stack_derived(graph);
    if graph.returns.values().any(|&id| derived[id]) {
        return true;
    }
    if call_args.iter().any(|&id| derived[id]) {
        return true;
    }
    for v in &graph.values {
        if let Definition::Op {
            opcode: Opcode::Store,
            ..
        } = v.definition
            && v.inputs.len() >= 3
            && derived[v.inputs[2]]
        {
            // Storing a stack-derived pointer to non-stack memory escapes it.
            // Storing one to the stack in a function that makes calls can pass
            // it as a stack argument (e.g. x86 cdecl `push &local; call foo`).
            if graph.values[v.inputs[1]].stack_offset.is_none() || has_calls {
                return true;
            }
        }
    }
    false
}

/// Snapshot of memory-relevant address and escape facts for fixed-point convergence.
#[derive(Eq, PartialEq)]
pub(super) struct MemSnapshot {
    escaped: bool,
    addrs: Vec<(Option<i64>, Option<u64>)>,
}

pub(super) fn snapshot(graph: &Ssa, call_args: &[ValueId], has_calls: bool) -> MemSnapshot {
    let escaped = stack_escaped(graph, call_args, has_calls);
    let mut addrs = Vec::new();
    for &op_id in graph.operations.values() {
        let v = &graph.values[op_id];
        if matches!(
            v.definition,
            Definition::Op {
                opcode: Opcode::Load | Opcode::Store,
                ..
            }
        ) && v.inputs.len() >= 2
        {
            let addr = &graph.values[v.inputs[1]];
            addrs.push((addr.stack_offset, addr.constant));
        }
    }
    MemSnapshot { escaped, addrs }
}

/// Run one pass of demand-driven Memory SSA, wiring reaching definitions into
/// `LOAD` operations and direct `RAM` reads. Returns `(updated_count, escaped)`.
pub(super) fn build_pass(
    function: &Function,
    program: &Program<'_>,
    graph: &mut Ssa,
    big: bool,
    call_clobber_offset: i64,
    call_sp: &BTreeMap<u64, ValueId>,
    call_args: &[ValueId],
    direct_reads: &HashMap<ValueId, Vec<(usize, Varnode)>>,
    has_calls: bool,
) -> (usize, bool) {
    let escaped = stack_escaped(graph, call_args, has_calls);
    let stack_derived = compute_stack_derived(graph);
    let start_len = graph.values.len();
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
        escaped,
        stack_derived,
        seq: 0,
        blocks,
        phis: Vec::new(),
        views: HashMap::new(),
        graph,
        resolved_loads: Vec::new(),
        resolved_direct: Vec::new(),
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
            builder.instruction(start, pc, ins, program, call_sp, direct_reads);
        }
    }
    let resolved = builder.finish();
    for id in start_len..graph.values.len() {
        for i in 0..graph.values[id].inputs.len() {
            let input = graph.values[id].inputs[i];
            graph.values[input].users.push(id);
        }
    }
    (resolved, escaped)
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
            let delta = graph.values[id]
                .stack_offset
                .map(|off| off.wrapping_sub(extrapop));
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
        let kind = if extrapop > 0 && offset == 0 && size == extrapop as u32 {
            StackSlotKind::ReturnAddress
        } else if offset >= param_offset {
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

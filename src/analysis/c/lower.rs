//! Lower anchored operations before arranging blocks into regions.
use super::*;

impl Emitter<'_> {
    pub(super) fn prepare(&mut self) {
        let f = self.function;
        let s = &self.statements;
        let mut uses = BTreeMap::<ValueId, usize>::new();
        for &id in s
            .values
            .values()
            .flat_map(|n| &n.inputs)
            .chain(s.edges.values().flatten().map(|a| &a.value))
        {
            *uses.entry(id).or_default() += 1;
        }
        let mut loads = BTreeMap::new();
        for block in s.blocks.values() {
            for stmt in block {
                let e = match &stmt.kind {
                    StatementKind::Return { effect, value } => {
                        if let Some(id) = value {
                            *uses.entry(*id).or_default() += 1;
                        }
                        effect
                    }
                    StatementKind::Effect(e) | StatementKind::Call { effect: e, .. } => e,
                    StatementKind::Assign(a) => {
                        *uses.entry(a.value).or_default() += 1;
                        continue;
                    }
                };
                if e.opcode == Opcode::Load
                    && let Some(id) = e.result
                {
                    loads.insert(id, e.inputs[1]);
                }
                for &id in e
                    .inputs
                    .iter()
                    .chain(e.possible_inputs.iter().map(|(_, v)| v))
                {
                    *uses.entry(id).or_default() += 1;
                }
            }
        }
        for (&pc, transfer) in &f.indirect {
            if let Indirect::Table(table) = transfer
                && let Some(dispatch) = switch::recover(s, pc, table, &uses, &loads)
            {
                self.omitted.insert(dispatch.load);
                self.switches.insert(pc, dispatch);
            }
        }
        let omit_spills = private_spills(f, s);
        let dup_dead_loads = duplicate_dead_loads(s);
        let is_omitted_effect = |stmt: &Statement, e: &Effect| -> bool {
            let ins = &f.instructions[&stmt.pc];
            let op = &ins.ops[stmt.index];
            let arch = ins.context.architecture();
            match e.opcode {
                Opcode::Branch if op.inputs[0].space == RAM => true,
                Opcode::Load | Opcode::Store
                    if omit_spills
                        && matches!(
                            s.values[&e.inputs[1]].kind,
                            ExpressionKind::StackAddress(off) if spill_offset(f, off)
                        ) =>
                {
                    true
                }
                Opcode::Load | Opcode::Store if saved_register_effect(f, s, e) => true,
                Opcode::Load if dup_dead_loads.contains(&(stmt.pc, stmt.index)) => true,
                Opcode::Load if e.result.is_some_and(|id| self.omitted.contains(&id)) => true,
                Opcode::Load
                    if e.result.is_none()
                        && let [_, _, input] = f.ssa.values
                            [f.ssa.operations[&(stmt.pc, stmt.index)]]
                            .inputs
                            .as_slice()
                        && stack_argument(f, s, *input, e.output) =>
                {
                    true
                }
                Opcode::Load
                    if return_pop(ins, op)
                        && e.result.is_none_or(|id| uses.get(&id) == Some(&1)) =>
                {
                    true
                }
                Opcode::Store if return_push(ins, e, s) => true,
                _ if ins.flow == Flow::Return && (arch.is_hcs12() || arch.is_pic24()) => true,
                _ => false,
            }
        };

        // Prune merge/temporary locals that only fed omitted stack spills,
        // return-address pops, or machine RETURN targets.
        let mut live_roots = Vec::<ValueId>::new();
        for statements in s.blocks.values() {
            for stmt in statements {
                match &stmt.kind {
                    StatementKind::Return {
                        value: Some(id), ..
                    } => live_roots.push(*id),
                    StatementKind::Return { value: None, .. } => {}
                    StatementKind::Call { effect, results } => {
                        live_roots.extend(effect.inputs.iter().copied());
                        live_roots.extend(results.iter().copied());
                    }
                    StatementKind::Effect(e) => {
                        if is_omitted_effect(stmt, e) {
                            continue;
                        }
                        if e.opcode == Opcode::Cbranch
                            && f.instructions[&stmt.pc].ops[stmt.index].inputs[0].space == RAM
                            && matches!(f.instructions[&stmt.pc].flow, Flow::Conditional { .. })
                        {
                            live_roots.push(e.inputs[1]);
                        } else if e.opcode == Opcode::Branchind {
                            if let Some(dispatch) = self.switches.get(&stmt.pc) {
                                live_roots.push(dispatch.selector);
                            } else {
                                live_roots.push(e.inputs[0]);
                            }
                        } else {
                            live_roots.extend(e.inputs.iter().copied());
                        }
                    }
                    StatementKind::Assign(_) => {}
                }
            }
        }
        let mut local_defs = BTreeMap::<ValueId, Vec<ValueId>>::new();
        for statements in s.blocks.values() {
            for stmt in statements {
                if let StatementKind::Assign(a) = &stmt.kind {
                    local_defs.entry(a.local).or_default().push(a.value);
                }
            }
        }
        for copies in s.edges.values() {
            for a in copies {
                local_defs.entry(a.local).or_default().push(a.value);
            }
        }
        let mut emitted_live = BTreeSet::<ValueId>::new();
        while let Some(id) = live_roots.pop() {
            if !emitted_live.insert(id) {
                continue;
            }
            if let Some(node) = s.values.get(&id) {
                live_roots.extend(node.inputs.iter().copied());
            }
            if let Some(defs) = local_defs.get(&id) {
                live_roots.extend(defs.iter().copied());
            }
        }
        for (&id, &kind) in &s.locals {
            if matches!(
                kind,
                LocalKind::Merge | LocalKind::Temporary | LocalKind::Scratch
            ) && !emitted_live.contains(&id)
            {
                self.omitted.insert(id);
            }
        }

        for (&start, statements) in &s.blocks {
            let mut block = Block::default();
            for (pos, stmt) in statements.iter().enumerate() {
                let pc = stmt.pc;
                let ins = &f.instructions[&pc];
                let op = &ins.ops[stmt.index];
                let arch = ins.context.architecture();
                let code = if block.inverted {
                    &mut block.taken
                } else {
                    &mut block.code
                };
                match &stmt.kind {
                    StatementKind::Assign(a) => {
                        if !self.omitted.contains(&a.local) {
                            code.push(self.assignment(a));
                        }
                    }
                    StatementKind::Return { value, .. } => code.push(match value {
                        Some(id) => {
                            format!("return {};", self.expr_as(*id, self.types.return_type))
                        }
                        None => "return;".into(),
                    }),
                    StatementKind::Call { effect, results } => {
                        let call = match f.call(pc, ins) {
                            Some((address, _)) => format!("sub_{address:x}()"),
                            None => format!("call_indirect({})", self.operand(effect, 0)),
                        };
                        match results.as_slice() {
                            [] => code.push(format!("{call};")),
                            [id] if result_shift(arch, s.values[id].storage) == 0 => {
                                code.push(format!("{};", self.assign_result(*id, call)))
                            }
                            _ => {
                                // One call can have multiple live register views.
                                self.declarations.push(format!("uint64_t result_{pc:x};"));
                                code.push(format!("result_{pc:x} = {call};"));
                                for id in results {
                                    let shift = result_shift(arch, s.values[id].storage);
                                    let rhs = format!("(result_{pc:x} >> {shift})");
                                    code.push(format!("{};", self.assign_result(*id, rhs)));
                                }
                            }
                        }
                    }
                    StatementKind::Effect(e) => match e.opcode {
                        Opcode::Branch if op.inputs[0].space == RAM => {}
                        Opcode::Cbranch if op.inputs[0].space == RAM => {
                            if let Flow::Conditional { target, .. } = ins.flow {
                                block.condition = Some(e.inputs[1]);
                                block.inverted = op.inputs[0].offset != target;
                            } else {
                                code.push(self.effect_c(e));
                            }
                        }
                        Opcode::Branchind => block.indirect = Some(e.inputs[0]),
                        Opcode::Load | Opcode::Store
                            if omit_spills
                                && matches!(s.values[&e.inputs[1]].kind,
                                ExpressionKind::StackAddress(off) if spill_offset(f, off)) => {}
                        Opcode::Load | Opcode::Store if saved_register_effect(f, s, e) => {}
                        Opcode::Load if dup_dead_loads.contains(&(pc, stmt.index)) => {}
                        Opcode::Load if e.result.is_some_and(|id| self.omitted.contains(&id)) => {}
                        // Inline a single-use division/remainder when only omitted spills
                        // separate it from a direct return of its value.
                        Opcode::IntDiv | Opcode::IntRem | Opcode::IntSdiv | Opcode::IntSrem
                            if let Some(res) = e.result
                                && uses.get(&res) == Some(&1)
                                && let Some(rhs) = self.div_rem_c(e)
                                && can_inline_into_return(
                                    f,
                                    s,
                                    omit_spills,
                                    &statements[pos + 1..],
                                    res,
                                ) =>
                        {
                            self.omitted.insert(res);
                            self.inlined.insert(res, rhs);
                        }
                        // An exact read of an incoming stack argument is already
                        // represented by its C parameter. Keep other reads,
                        // including loads after a store or an unknown clobber.
                        Opcode::Load
                            if e.result.is_none()
                                && let [_, _, input] = f.ssa.values
                                    [f.ssa.operations[&(pc, stmt.index)]]
                                    .inputs
                                    .as_slice()
                                && stack_argument(f, s, *input, e.output) => {}
                        // Return-address pops and call-site pushes are
                        // implicit in the corresponding C transfers.
                        Opcode::Load
                            if return_pop(ins, op)
                                && e.result.is_none_or(|id| uses.get(&id) == Some(&1)) =>
                        {
                            self.omitted.extend(e.result);
                        }
                        Opcode::Store if return_push(ins, e, s) => {}
                        _ if ins.flow == Flow::Return && (arch.is_hcs12() || arch.is_pic24()) => {
                            self.omitted.extend(e.result);
                        }
                        _ => code.push(self.effect_c(e)),
                    },
                }
            }
            self.blocks.insert(start, block);
        }
    }
}

fn can_inline_into_return(
    f: &Function,
    s: &Statements,
    omit_spills: bool,
    rest: &[Statement],
    res: ValueId,
) -> bool {
    for stmt in rest {
        match &stmt.kind {
            StatementKind::Return {
                value: Some(ret), ..
            } => {
                let mut cur = *ret;
                loop {
                    if cur == res {
                        return true;
                    }
                    let node = &s.values[&cur];
                    if matches!(
                        node.kind,
                        ExpressionKind::Op(
                            Opcode::IntZext | Opcode::IntSext | Opcode::Copy | Opcode::Cast
                        ) | ExpressionKind::Extract { shift: 0 }
                    ) && node.inputs.len() == 1
                    {
                        cur = node.inputs[0];
                    } else {
                        return false;
                    }
                }
            }
            StatementKind::Effect(e)
                if omit_spills
                    && matches!(e.opcode, Opcode::Load | Opcode::Store)
                    && matches!(
                        s.values[&e.inputs[1]].kind,
                        ExpressionKind::StackAddress(off) if spill_offset(f, off)
                    ) => {}
            StatementKind::Effect(e)
                if e.opcode == Opcode::Load
                    && return_pop(
                        &f.instructions[&stmt.pc],
                        &f.instructions[&stmt.pc].ops[stmt.index],
                    ) => {}
            _ => return false,
        }
    }
    false
}

fn stack_argument(f: &Function, s: &Statements, input: ValueId, output: Option<Varnode>) -> bool {
    let Some(location) = f.ssa.values[input].storage else {
        return false;
    };
    if location.space != STACK || output.is_none_or(|v| v.size != location.size) {
        return false;
    }
    let is_param = |id: ValueId| {
        let parameter = |v_id| {
            s.values
                .get(&v_id)
                .is_some_and(|v| matches!(v.kind, ExpressionKind::Parameter(_)))
        };
        parameter(id)
            || f.ssa
                .low_input_view(id)
                .is_some_and(|(view, _)| parameter(view))
    };
    if is_param(input) {
        return true;
    }
    // After loops or joins, memory SSA may wrap an unmodified stack argument
    // in an invariant phi cycle that expression simplification collapsed.
    let mut stack = vec![input];
    let mut seen = BTreeSet::new();
    let mut found = false;
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let v = &f.ssa.values[id];
        match v.definition {
            ssa::Definition::Phi { .. } if !v.inputs.is_empty() => {
                stack.extend(v.inputs.iter().copied());
            }
            ssa::Definition::Input if v.storage == Some(location) && is_param(id) => {
                found = true;
            }
            _ => return false,
        }
    }
    found
}

fn home_area(convention: CallingConvention) -> std::ops::Range<i64> {
    match convention {
        CallingConvention::Win64 => 8..40,
        CallingConvention::MipsO32 => 0..16,
        CallingConvention::PowerPc64 => 48..112,
        _ => 0..0,
    }
}

fn red_zone(convention: CallingConvention) -> Option<i64> {
    Some(match convention {
        CallingConvention::SysVAmd64 => 128,
        CallingConvention::PowerPc64 => 288,
        CallingConvention::X86Cdecl
        | CallingConvention::Aapcs64
        | CallingConvention::Aapcs
        | CallingConvention::Riscv
        | CallingConvention::MipsO32
        | CallingConvention::Mips64
        | CallingConvention::PowerPc32
        | CallingConvention::Win64 => 0,
        _ => return None,
    })
}

fn saved_register_effect(f: &Function, s: &Statements, e: &Effect) -> bool {
    let Some(sig) = f.signature.as_ref() else {
        return false;
    };
    let Some(rz) = red_zone(sig.convention) else {
        return false;
    };
    if !f.frame.balanced()
        || !e.direct_reads.is_empty()
        || e.inputs.len() < 2
        || s.values[&e.inputs[0]].kind != ExpressionKind::Constant(u64::from(RAM))
    {
        return false;
    }
    let ExpressionKind::StackAddress(off) = s.values[&e.inputs[1]].kind else {
        return false;
    };
    if off < f.frame.min_offset.saturating_sub(rz) {
        return false;
    }
    let Some(saved) = sig.saved_registers.iter().find(|r| r.stack_offset == off) else {
        return false;
    };
    match e.opcode {
        Opcode::Store => {
            let val = &s.values[&e.inputs[2]];
            val.kind == ExpressionKind::Input && val.storage == saved.varnode
        }
        Opcode::Load => {
            e.result.is_none() && e.output.is_some_and(|v| v.size == saved.varnode.size)
        }
        _ => false,
    }
}

fn duplicate_dead_loads(s: &Statements) -> BTreeSet<(u64, usize)> {
    let mut dup = BTreeSet::new();
    for block in s.blocks.values() {
        let mut by_pc: BTreeMap<u64, Vec<(usize, bool, u64, ValueId, u32)>> = BTreeMap::new();
        for stmt in block {
            let StatementKind::Effect(e) = &stmt.kind else {
                continue;
            };
            if !e.direct_reads.is_empty() || e.inputs.len() < 2 {
                continue;
            }
            let ExpressionKind::Constant(space) = s.values[&e.inputs[0]].kind else {
                continue;
            };
            match e.opcode {
                Opcode::Load => {
                    let size = e.output.map_or(0, |v| v.size);
                    by_pc.entry(stmt.pc).or_default().push((
                        stmt.index,
                        e.result.is_some(),
                        space,
                        e.inputs[1],
                        size,
                    ));
                }
                Opcode::Store if e.inputs.len() >= 3 => {
                    let size = s.values[&e.inputs[2]].storage.size;
                    by_pc.entry(stmt.pc).or_default().push((
                        stmt.index,
                        true,
                        space,
                        e.inputs[1],
                        size,
                    ));
                }
                _ => {}
            }
        }
        for (pc, accesses) in by_pc {
            for (i, &(idx, live, spc, addr, size)) in accesses.iter().enumerate() {
                if live {
                    continue;
                }
                let covered =
                    accesses
                        .iter()
                        .enumerate()
                        .any(|(j, &(_, o_live, o_spc, o_addr, o_size))| {
                            j != i
                                && o_spc == spc
                                && o_addr == addr
                                && o_size == size
                                && (o_live || j > i)
                        });
                if covered {
                    dup.insert((pc, idx));
                }
            }
        }
    }
    dup
}

fn stack_param_slot(f: &Function, off: i64) -> Option<i64> {
    let slot = f
        .frame
        .slots
        .iter()
        .find(|s| s.offset == off && !s.writes.is_empty())?;
    f.signature.as_ref()?.parameters.iter().find_map(|p| {
        if let ParameterLocation::Stack { offset, .. } = p.location
            && offset == off
        {
            Some(offset + i64::from(slot.size))
        } else {
            None
        }
    })
}

fn spill_offset(f: &Function, off: i64) -> bool {
    off < 0
        || f.signature
            .as_ref()
            .is_some_and(|s| home_area(s.convention).contains(&off))
        || stack_param_slot(f, off).is_some()
}

// Hide private register spills and local frame slots when memory SSA
// has already forwarded every read into expressions. Require disjoint,
// allocated slots with initialized, fully forwarded reads, and reject
// escaped frames, calls and any observable frame pointer.
fn private_spills(f: &Function, s: &Statements) -> bool {
    let Some(convention) = f.signature.as_ref().map(|sig| sig.convention) else {
        return false;
    };
    let win64 = convention == CallingConvention::Win64;
    let red_zone = match convention {
        CallingConvention::SysVAmd64 => 128,
        CallingConvention::PowerPc64 => 288,
        CallingConvention::X86Cdecl
        | CallingConvention::Aapcs64
        | CallingConvention::Aapcs
        | CallingConvention::Riscv
        | CallingConvention::MipsO32
        | CallingConvention::Mips64
        | CallingConvention::PowerPc32
        | CallingConvention::Win64 => 0,
        _ => return false,
    };
    if f.frame.escaped
        || !f.frame.balanced()
        || !f
            .frame
            .slots
            .iter()
            .any(|slot| spill_offset(f, slot.offset))
    {
        return false;
    }
    let mut end = f.frame.min_offset.saturating_sub(red_zone);
    // Clang sometimes uses PUSH RAX / POP RCX to allocate eight bytes.
    // Ignore the allocation pair only when the popped value is dead.
    let scratch = win64
        && s.blocks.len() == 1
        && f.instructions[&f.entry].text == "PUSH RAX"
        && f.instructions
            .values()
            .rev()
            .nth(1)
            .is_some_and(|i| i.text == "POP RCX");
    for slot in f
        .frame
        .slots
        .iter()
        .filter(|slot| spill_offset(f, slot.offset))
    {
        if scratch && slot.offset == -8 && slot.size == 8 {
            continue;
        }
        let back_chain = convention == CallingConvention::PowerPc32
            && slot.offset == f.frame.min_offset
            && slot.size == 4
            && slot.writes == [f.entry];
        let param_end = stack_param_slot(f, slot.offset);
        if slot.offset < end
            || (slot.writes.is_empty() && param_end.is_none())
            || (slot.reads.is_empty() && !back_chain)
        {
            return false;
        }
        end = slot.offset + i64::from(slot.size);
        let limit = if slot.offset < 0 {
            0
        } else if let Some(pe) = param_end {
            pe
        } else {
            home_area(convention).end
        };
        if end > limit {
            return false;
        }
    }
    for statements in s.blocks.values() {
        for stmt in statements {
            let effect = match &stmt.kind {
                StatementKind::Effect(e) if matches!(e.opcode, Opcode::Store | Opcode::Load) => e,
                StatementKind::Effect(e)
                    if matches!(
                        e.opcode,
                        Opcode::Branch
                            | Opcode::Cbranch
                            | Opcode::Branchind
                            | Opcode::IntDiv
                            | Opcode::IntRem
                            | Opcode::IntSdiv
                            | Opcode::IntSrem
                    ) =>
                {
                    continue;
                }
                StatementKind::Assign(_) | StatementKind::Return { .. } => continue,
                _ => return false,
            };
            if !effect.direct_reads.is_empty()
                || s.values[&effect.inputs[0]].kind != ExpressionKind::Constant(u64::from(RAM))
            {
                return false;
            }
            if let ExpressionKind::StackAddress(off) = s.values[&effect.inputs[1]].kind
                && spill_offset(f, off)
            {
                if scratch
                    && off == -8
                    && (stmt.pc == f.entry
                        || (f.instructions[&stmt.pc].text == "POP RCX" && effect.result.is_none()))
                {
                    continue;
                }
                let op = &f.ssa.values[f.ssa.operations[&(stmt.pc, stmt.index)]];
                if effect.opcode == Opcode::Load
                    && (effect.result.is_some()
                        || !op
                            .inputs
                            .get(2)
                            .is_some_and(|&id| !reaches_uninit_spill(f, id)))
                {
                    return false;
                }
            }
        }
    }
    true
}

fn reaches_uninit_spill(f: &Function, root: ValueId) -> bool {
    let mut stack = vec![root];
    let mut seen = BTreeSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let v = &f.ssa.values[id];
        match v.definition {
            ssa::Definition::Clobber { .. } => return true,
            ssa::Definition::Input => {
                if v.storage.is_some_and(|s| {
                    let off = s.offset as i64;
                    s.space == STACK
                        && (off < 0
                            || f.signature
                                .as_ref()
                                .is_some_and(|sig| home_area(sig.convention).contains(&off)))
                }) {
                    return true;
                }
            }
            ssa::Definition::Phi { .. } => stack.extend(v.inputs.iter().copied()),
            ssa::Definition::Select { .. } => {
                if let &[_, t, fl] = v.inputs.as_slice() {
                    stack.push(t);
                    stack.push(fl);
                }
            }
            ssa::Definition::Extract { .. } => stack.extend(v.inputs.iter().copied()),
            ssa::Definition::Op {
                opcode: Opcode::Copy | Opcode::Cast | Opcode::IntZext | Opcode::IntSext,
                ..
            } => stack.extend(v.inputs.iter().copied()),
            _ => {}
        }
    }
    false
}

fn result_shift(arch: Architecture, v: Varnode) -> u64 {
    let reg = abi::return_register(arch).unwrap();
    let offset = v.offset - reg.offset;
    if arch.big_endian() {
        (u64::from(reg.size - v.size) - offset) * 8
    } else {
        offset * 8
    }
}

fn return_pop(ins: &Instruction, op: &PcodeOp) -> bool {
    if ins.flow != Flow::Return {
        return false;
    }
    let arch = ins.context.architecture();
    // MSP430 masks or sign-extends the popped PC before RETURN. Identify
    // the implicit load by the matching SP increment, excluding RETI.
    if arch.is_msp430() {
        let sp = abi::stack_pointer(arch).unwrap();
        return op.output.is_some_and(|out| out.size == sp.size)
            && ins.ops.iter().filter(|p| p.opcode == Opcode::Load).count() == 1
            && ins.ops.iter().any(|p| {
                p.opcode == Opcode::IntAdd && p.output == Some(sp)
                    && matches!(p.inputs.as_slice(), [base, n] if *base == sp && n.space == CONSTANT && n.offset == u64::from(sp.size))
            });
    }
    if matches!(
        arch,
        Architecture::X86_16Real | Architecture::X86_16Protected | Architecture::X86_32Smm
    ) {
        return op.opcode == Opcode::Load
            && ins.ops.iter().any(|seg| {
                seg.opcode == Opcode::Callother
                    && seg.inputs.iter().skip(1).any(|v| Some(*v) == op.output)
                    && ins.ops.iter().any(|transfer| {
                        transfer.opcode == Opcode::Return
                            && transfer.inputs.first() == seg.output.as_ref()
                    })
            });
    }
    (arch.is_x86()
        || arch.is_ebpf()
        || arch.is_m68k()
        || arch == Architecture::Bpf
        || arch.is_z80()
        || arch.is_m6502()
        || arch == Architecture::I8085
        || arch == Architecture::M6805
        || arch.is_m6809()
        || arch.is_hcs08()
        || arch.is_hcs12()
        || matches!(
            arch,
            Architecture::M16C60
                | Architecture::M16C80
                | Architecture::Mcs96
                | Architecture::M8C
                | Architecture::I8048
                | Architecture::I8051
                | Architecture::I80251
                | Architecture::I80390
                | Architecture::Cip51
                | Architecture::Mx51
        )
        || arch.is_avr8()
        || arch.is_pic())
        && ins.ops.iter().any(|transfer| {
            transfer.opcode == Opcode::Return
                && (transfer.inputs.first() == op.output.as_ref()
                    || matches!(op.opcode, Opcode::Load))
        })
}

fn return_push(ins: &Instruction, e: &Effect, s: &Statements) -> bool {
    let Flow::Call { fallthrough, .. } = ins.flow else {
        return false;
    };
    (ins.context.architecture().is_x86()
        || ins.context.architecture().is_msp430()
        || ins.context.architecture().is_m68k())
        && matches!(s.values[&e.inputs[1]].kind, ExpressionKind::StackAddress(_))
        && s.values[&e.inputs[2]].kind == ExpressionKind::Constant(fallthrough)
}

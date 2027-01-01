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
                    StatementKind::Assign(a) => code.push(self.assignment(a)),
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
    let parameter = |id| {
        s.values
            .get(&id)
            .is_some_and(|v| matches!(v.kind, ExpressionKind::Parameter(_)))
    };
    parameter(input)
        || f.ssa
            .low_input_view(input)
            .is_some_and(|(view, _)| parameter(view))
}

fn home_area(convention: CallingConvention) -> std::ops::Range<i64> {
    match convention {
        CallingConvention::Win64 => 8..40,
        CallingConvention::MipsO32 => 0..16,
        CallingConvention::PowerPc64 => 48..112,
        _ => 0..0,
    }
}

fn spill_offset(f: &Function, off: i64) -> bool {
    off < 0
        || f.signature
            .as_ref()
            .is_some_and(|s| home_area(s.convention).contains(&off))
}

// Hide register spills only in straight-line leaves. Memory SSA
// has already substituted the saved values into expressions. Require
// disjoint, single-write slots with fully forwarded reads, and reject
// indirect frame accesses, calls and any observable frame pointer.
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
    if s.blocks.len() != 1
        || f.frame.escaped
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
        if slot.offset < end || slot.writes.len() != 1 || (slot.reads.is_empty() && !back_chain) {
            return false;
        }
        end = slot.offset + i64::from(slot.size);
        let limit = if slot.offset < 0 {
            0
        } else {
            home_area(convention).end
        };
        if end > limit {
            return false;
        }
    }
    let mut stored = BTreeMap::new();
    for stmt in &s.blocks[&f.entry] {
        let effect = match &stmt.kind {
            StatementKind::Effect(e) if matches!(e.opcode, Opcode::Store | Opcode::Load) => e,
            StatementKind::Effect(e)
                if matches!(
                    e.opcode,
                    Opcode::IntDiv | Opcode::IntRem | Opcode::IntSdiv | Opcode::IntSrem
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
        match s.values[&effect.inputs[1]].kind {
            ExpressionKind::StackAddress(off) if spill_offset(f, off) => {
                if scratch
                    && off == -8
                    && (stmt.pc == f.entry
                        || (f.instructions[&stmt.pc].text == "POP RCX" && effect.result.is_none()))
                {
                    continue;
                }
                let op = &f.ssa.values[f.ssa.operations[&(stmt.pc, stmt.index)]];
                if effect.opcode == Opcode::Load {
                    if effect.result.is_some()
                        || !matches!(op.inputs.get(2),
                        Some(id) if stored.get(&off) == Some(id))
                    {
                        return false;
                    }
                } else {
                    let value = &s.values[&effect.inputs[2]].kind;
                    let back_chain = convention == CallingConvention::PowerPc32
                        && stmt.pc == f.entry
                        && off == f.frame.min_offset
                        && *value == ExpressionKind::StackAddress(0);
                    if !(back_chain
                        || matches!(value, ExpressionKind::Parameter(_) | ExpressionKind::Input))
                        || stored.insert(off, op.inputs[2]).is_some()
                    {
                        return false;
                    }
                }
            }
            ExpressionKind::StackAddress(_) | ExpressionKind::Parameter(_) => {}
            _ => return false,
        }
    }
    true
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

use super::{ExpressionKind::*, Expressions};
use crate::analysis::{RAM, REGISTER, STACK, UNIQUE, ssa::ValueId};
use crate::pcode::Varnode;
use std::io::{self, Write};

fn displacement(off: i64) -> String {
    let sign = if off < 0 { '-' } else { '+' };
    format!("{sign}{:#x}", off.unsigned_abs())
}

fn storage(out: &mut impl Write, v: Varnode) -> io::Result<()> {
    match v.space {
        REGISTER => write!(out, "reg[{:#x}]", v.offset),
        RAM => write!(out, "ram[{:#x}]", v.offset),
        STACK => write!(out, "stack[{}]", displacement(v.offset as i64)),
        _ => write!(out, "space{}[{:#x}]", v.space, v.offset),
    }
}

impl Expressions {
    /// Print definitions, effects in instruction order, and implicit return values.
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        for &id in &self.temporaries {
            write!(out, "%{id} = ")?;
            self.render(out, id, true)?;
            writeln!(out)?;
        }
        for (&(pc, index), effect) in &self.effects {
            write!(out, "{pc:#x}.{index} ")?;
            if let Some(id) = effect.result {
                write!(out, "%{id} = ")?;
            }
            write!(out, "{}", effect.opcode)?;
            if let Some(v) = effect.output {
                write!(out, ":{}", v.size)?;
            }
            write!(out, "(")?;
            for (i, &input) in effect.inputs.iter().enumerate() {
                if i > 0 {
                    write!(out, ", ")?;
                }
                self.render(out, input, false)?;
            }
            write!(out, ")")?;
            for &(slot, v) in &effect.direct_reads {
                write!(out, " read[{slot}]=")?;
                storage(out, v)?;
                write!(out, ":{}", v.size)?;
            }
            if let Some(v) = effect.output
                && !matches!(v.space, REGISTER | UNIQUE)
            {
                write!(out, " -> ")?;
                storage(out, v)?;
            }
            for &(reg, input) in &effect.possible_inputs {
                write!(out, " may-read ")?;
                storage(out, reg)?;
                write!(out, ":{}=", reg.size)?;
                self.render(out, input, false)?;
            }
            writeln!(out)?;
        }
        for (&pc, &id) in &self.returns {
            write!(out, "{pc:#x} result = ")?;
            self.render(out, id, false)?;
            writeln!(out)?;
        }
        Ok(())
    }

    // Iterative formatting bounds stack usage even for long arithmetic chains.
    // Referencing shared definitions by ID bounds the output and cuts phi cycles.
    fn render(&self, out: &mut impl Write, root: ValueId, definition: bool) -> io::Result<()> {
        enum Part {
            Value(ValueId),
            Operand(ValueId, usize),
            Close,
        }
        let mut stack = vec![Part::Value(root)];
        let mut expand = definition;
        while let Some(part) = stack.pop() {
            let id = match part {
                Part::Close => {
                    write!(out, ")")?;
                    continue;
                }
                Part::Operand(parent, i) => {
                    if i > 0 {
                        write!(out, ", ")?;
                    }
                    let node = &self.values[&parent];
                    if let Phi { predecessors, .. } = &node.kind {
                        match predecessors[i] {
                            Some(pred) => write!(out, "{pred:#x}: ")?,
                            None => write!(out, "entry: ")?,
                        }
                    }
                    node.inputs[i]
                }
                Part::Value(id) => id,
            };
            let node = &self.values[&id];
            if (!expand && self.temporaries.contains(&id)) || matches!(node.kind, Result { .. }) {
                write!(out, "%{id}")?;
                continue;
            }
            expand = false;
            match node.kind {
                Constant(n) => write!(out, "{n:#x}")?,
                StackAddress(0) => write!(out, "sp")?,
                StackAddress(off) => write!(out, "sp{}", displacement(off))?,
                Parameter(index) => write!(out, "arg{index}")?,
                Input => storage(out, node.storage)?,
                Clobber { pc } => {
                    write!(out, "unknown@{pc:#x}.")?;
                    storage(out, node.storage)?;
                }
                Op(op) => write!(out, "{op}")?,
                Extract { shift } => write!(out, "extract[{shift}]")?,
                StackAdjust { delta } => write!(out, "adjust[{}]", displacement(delta))?,
                Phi { block, .. } => write!(out, "phi@{block:#x}")?,
                Result { .. } => unreachable!(),
            }
            write!(out, ":{}", node.storage.size)?;
            if !node.inputs.is_empty() {
                write!(out, "(")?;
                stack.push(Part::Close);
                stack.extend((0..node.inputs.len()).rev().map(|i| Part::Operand(id, i)));
            }
        }
        Ok(())
    }
}

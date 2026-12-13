//! Native SLEIGH lifting and single-successor function analysis.
mod packed;
mod sleigh;
use crate::address::{AddressRange, AddressSet};
use crate::binary::Endian;
use crate::elf::Class;
use crate::pcode::{Opcode, PcodeOp, Varnode};
use crate::program::{Format, Program};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{self, Write};

// LOAD and STORE use these local space IDs as their first constant operand.
pub const RAM: u32 = 0;
pub const REGISTER: u32 = 1;
pub const CONSTANT: u32 = 2;
pub const UNIQUE: u32 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flow {
    Next(u64),
    Jump(u64),
    Return,
    Conditional {
        target: u64,
        fallthrough: u64,
    },
    Call {
        target: Option<u64>,
        fallthrough: u64,
    },
    Indirect,
    /// Unknown semantics or multiple transfers, e.g. a repeat prefix with an early exit.
    Complex,
}

#[derive(Debug)]
pub struct Instruction {
    pub range: AddressRange,
    pub text: String,
    pub ops: Vec<PcodeOp>,
    pub flow: Flow,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Architecture {
    #[default]
    X86_64,
    AArch64,
}

fn architecture(program: &Program<'_>) -> Result<Architecture, Box<dyn Error>> {
    use Architecture::*;
    let arch = match &program.format {
        Format::Elf(e) if e.header.class == Class::Elf64 && e.header.endian == Endian::Little => {
            match e.header.machine {
                62 => Some(X86_64),
                183 => Some(AArch64),
                _ => None,
            }
        }
        Format::Pe(p) if p.width == crate::pe::PeWidth::Pe32Plus => match p.machine {
            0x8664 => Some(X86_64),
            0xaa64 => Some(AArch64),
            _ => None,
        },
        Format::MachO(m) if m.endian == Endian::Little => match m.cpu_type {
            0x1000007 => Some(X86_64),
            0x100000c => Some(AArch64),
            _ => None,
        },
        Format::Raw => Some(X86_64),
        _ => None,
    };
    arch.ok_or_else(|| "lifting requires little-endian x86-64 or AArch64".into())
}

/// Lift one instruction in default context. Raw programs default to x86-64.
pub fn lift(program: &Program<'_>, pc: u64) -> Result<Instruction, Box<dyn Error>> {
    lift_at(program, pc, architecture(program)?)
}

/// Select the instruction set explicitly for raw bytes.
pub fn lift_raw(
    program: &Program<'_>,
    pc: u64,
    arch: Architecture,
) -> Result<Instruction, Box<dyn Error>> {
    if !matches!(program.format, Format::Raw) {
        return Err("lift_raw requires a raw program".into());
    }
    lift_at(program, pc, arch)
}

fn lift_at(
    program: &Program<'_>,
    pc: u64,
    arch: Architecture,
) -> Result<Instruction, Box<dyn Error>> {
    if arch == Architecture::AArch64 && !pc.is_multiple_of(4) {
        return Err(format!("unaligned AArch64 instruction at {pc:#x}").into());
    }
    let block = program
        .memory
        .blocks()
        .iter()
        .find(|b| {
            b.range.contains(pc) && (b.permissions.execute || matches!(program.format, Format::Raw))
        })
        .ok_or_else(|| format!("instruction outside executable block at {pc:#x}"))?;
    let limit = match arch {
        Architecture::X86_64 => 15,
        Architecture::AArch64 => 4,
    };
    let available = 1 + (block.range.end() - pc).min(limit - 1) as usize;
    let bytes = program.memory.read(pc, available)?;
    let (len, text, ops) = sleigh::decode(arch, &bytes, pc)
        .ok_or_else(|| format!("invalid or truncated instruction at {pc:#x}"))?;
    let range =
        AddressRange::from_start_len(pc, len as u64).ok_or("instruction address overflow")?;
    let next = pc.wrapping_add(len as u64);
    let flow = instruction_flow(&ops, next);
    Ok(Instruction {
        range,
        text,
        ops,
        flow,
    })
}

// Relative p-code labels are local to one instruction. A conditional skip
// to inst_next (e.g. CMOV) can also be local, unless followed by a transfer.
fn instruction_flow(ops: &[PcodeOp], next: u64) -> Flow {
    let mut flow = Flow::Next(next);
    let mut skip = false;
    for (index, op) in ops.iter().enumerate() {
        let transfer = match op.opcode {
            Opcode::Unimplemented => Flow::Complex,
            Opcode::Branch if op.inputs[0].space == RAM => Flow::Jump(op.inputs[0].offset),
            Opcode::Cbranch if op.inputs[0].space == RAM => {
                if op.inputs[0].offset == next && index + 1 < ops.len() {
                    skip = true;
                    continue;
                }
                Flow::Conditional {
                    target: op.inputs[0].offset,
                    fallthrough: next,
                }
            }
            Opcode::Call | Opcode::Callind => Flow::Call {
                target: (op.opcode == Opcode::Call).then_some(op.inputs[0].offset),
                fallthrough: next,
            },
            Opcode::Branchind => Flow::Indirect,
            Opcode::Return => Flow::Return,
            _ => continue,
        };
        flow = if !skip && matches!(flow, Flow::Next(_)) {
            transfer
        } else {
            Flow::Complex
        };
    }
    flow
}

#[derive(Debug)]
pub struct Function {
    pub entry: u64,
    pub instructions: BTreeMap<u64, Instruction>,
    pub body: AddressSet,
    /// Basic block start to inclusive end and optional successor.
    pub blocks: BTreeMap<u64, (u64, Option<u64>)>,
    pub return_value: Option<u64>,
}

pub fn analyze(program: &Program<'_>, entry: u64) -> Result<Function, Box<dyn Error>> {
    let mut f = Function {
        entry,
        instructions: BTreeMap::new(),
        body: AddressSet::new(),
        blocks: BTreeMap::new(),
        return_value: None,
    };
    let mut pc = entry;
    let arch = architecture(program)?;
    // RAX and X0 in the respective SLEIGH register spaces.
    let return_offset = match arch {
        Architecture::X86_64 => 0,
        Architecture::AArch64 => 0x4000,
    };
    let mut result = None;
    let mut leaders = std::collections::BTreeSet::from([entry]);
    while !f.instructions.contains_key(&pc) {
        if f.instructions.len() >= 65536 {
            return Err("instruction budget exceeded".into());
        }
        let ins = lift_at(program, pc, arch)?;
        if f.instructions
            .range(..=ins.range.end())
            .next_back()
            .is_some_and(|(_, prev)| prev.range.intersects(ins.range))
        {
            return Err(format!("overlapping instructions at {pc:#x}").into());
        }
        let mut conditional = false;
        for op in &ins.ops {
            if let Some(v) = op.output
                && v.space == REGISTER
                && (return_offset..return_offset + 8).contains(&v.offset)
            {
                result = if !conditional
                    && v.offset == return_offset
                    && v.size == 8
                    && op.opcode == Opcode::Copy
                    && op.inputs[0].space == CONSTANT
                {
                    Some(op.inputs[0].offset)
                } else {
                    None
                };
            }
            conditional |= matches!(op.opcode, Opcode::Cbranch | Opcode::Branch);
            if op.opcode == Opcode::Callother {
                result = None;
            }
        }
        let flow = ins.flow;
        f.instructions.insert(pc, ins);
        match flow {
            Flow::Next(next) => pc = next,
            Flow::Jump(target) => {
                leaders.insert(target);
                pc = target;
            }
            Flow::Conditional { .. } | Flow::Call { .. } | Flow::Indirect | Flow::Complex => {
                return Err(format!("unsupported function control flow at {pc:#x}").into());
            }
            Flow::Return => {
                f.return_value = result;
                break;
            }
        }
    }
    let mut start = entry;
    for (&address, ins) in &f.instructions {
        f.body.insert(ins.range);
        if leaders.contains(&address) {
            start = address;
        }
        let successor = match ins.flow {
            Flow::Next(n) if !leaders.contains(&n) => continue,
            Flow::Next(n) | Flow::Jump(n) => Some(n),
            Flow::Return => None,
            _ => unreachable!(),
        };
        f.blocks.insert(start, (ins.range.end(), successor));
    }
    Ok(f)
}

fn operand(v: Varnode) -> String {
    let name = match v.space {
        RAM => "ram",
        REGISTER => "register",
        CONSTANT => "const",
        UNIQUE => "unique",
        _ => "unknown",
    };
    format!("{name}:{:x}:{}", v.offset, v.size)
}

impl Instruction {
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        self.write_ops(out)?;
        if let Flow::Jump(target) = self.flow {
            writeln!(out, "jump:{:x}={target:x}", self.range.start())?;
        }
        Ok(())
    }

    /// Write instruction length, assembly and raw p-code without analysis facts.
    pub fn write_lift(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "len:{:x}={}",
            self.range.start(),
            self.range.end() - self.range.start() + 1
        )?;
        self.write_ops(out)
    }

    fn write_ops(&self, out: &mut impl Write) -> io::Result<()> {
        let pc = self.range.start();
        writeln!(out, "ins:{pc:x}={}", self.text)?;
        for (index, op) in self.ops.iter().enumerate() {
            let dst = op.output.map(operand).unwrap_or_else(|| "-".into());
            write!(out, "op:{pc:x}:{index}={dst} {}", op.opcode)?;
            for &v in &op.inputs {
                write!(out, " {}", operand(v))?;
            }
            writeln!(out)?;
        }
        Ok(())
    }
}

impl Function {
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "entry={:x}", self.entry)?;
        for range in self.body.ranges() {
            writeln!(out, "range:{:x}={:x}", range.start(), range.end())?;
        }
        for (&start, &(end, next)) in &self.blocks {
            writeln!(out, "block:{start:x}={end:x}")?;
            if let Some(target) = next {
                writeln!(out, "edge:{start:x}={target:x}")?;
            }
        }
        for ins in self.instructions.values() {
            ins.write(out)?;
        }
        if let Some(value) = self.return_value {
            writeln!(out, "statement=return {value:#x};")?;
        }
        Ok(())
    }
}

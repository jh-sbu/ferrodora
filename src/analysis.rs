//! Native x86-64 long-mode subset based on ia.sinc. Only direct, single-successor
//! flows are supported. Stop on an unknown encoding instead of guessing its length.
use crate::address::{AddressRange, AddressSet};
use crate::binary::Endian;
use crate::elf::Class;
use crate::pcode::{Opcode, PcodeOp, Varnode};
use crate::program::{Format, Program};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{self, Write};

// Local space IDs. LOAD takes the RAM space ID as its first constant operand.
pub const RAM: u32 = 0;
pub const REGISTER: u32 = 1;
pub const CONSTANT: u32 = 2;
const fn node(space: u32, offset: u64) -> Varnode {
    Varnode {
        space,
        offset,
        size: 8,
    }
}
const RAX: Varnode = node(REGISTER, 0);
const RSP: Varnode = node(REGISTER, 0x20);
const RIP: Varnode = node(REGISTER, 0x288);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flow {
    Next(u64),
    Jump(u64),
    Return,
}

#[derive(Debug)]
pub struct Instruction {
    pub range: AddressRange,
    pub text: String,
    pub ops: Vec<PcodeOp>,
    pub flow: Flow,
}

pub fn lift(program: &Program<'_>, pc: u64) -> Result<Instruction, Box<dyn Error>> {
    let supported = match &program.format {
        Format::Elf(e) => {
            e.header.machine == 62
                && e.header.class == Class::Elf64
                && e.header.endian == Endian::Little
        }
        Format::Pe(p) => p.machine == 0x8664 && p.width == crate::pe::PeWidth::Pe32Plus,
        Format::MachO(m) => m.cpu_type == 0x1000007 && m.endian == Endian::Little,
        Format::Raw => true, // Explicit long-mode assumption for raw input.
    };
    if !supported {
        return Err("lifting requires x86-64".into());
    }
    let read = |len| program.memory.read(pc, len);
    let mut opcode = read(1)?[0];
    let wide = opcode == 0x48;
    if wide {
        opcode = read(2)?[1];
    }
    let len = match opcode {
        0xb8..=0xbf => {
            if wide {
                10
            } else {
                5
            }
        }
        0x90 | 0xc3 if !wide => 1,
        0xeb if !wide => 2,
        0xe9 if !wide => 5,
        _ => return Err(format!("unsupported instruction at {pc:#x}").into()),
    };
    let range = AddressRange::from_start_len(pc, len).ok_or("instruction address overflow")?;
    if !program.memory.blocks().iter().any(|b| {
        (b.permissions.execute || matches!(program.format, Format::Raw))
            && b.range.contains(pc)
            && b.range.contains(range.end())
    }) {
        return Err(format!("instruction outside executable block at {pc:#x}").into());
    }
    let bytes = read(len as usize)?;
    let next = pc.wrapping_add(len);
    let mut ops = vec![];
    let mut emit = |opcode, output, inputs| {
        ops.push(PcodeOp {
            opcode,
            output,
            inputs,
        })
    };
    let (text, flow) = match opcode {
        0x90 => ("NOP".into(), Flow::Next(next)),
        0xc3 => {
            emit(
                Opcode::Load,
                Some(RIP),
                vec![node(CONSTANT, RAM.into()), RSP],
            );
            emit(Opcode::IntAdd, Some(RSP), vec![RSP, node(CONSTANT, 8)]);
            emit(Opcode::Return, None, vec![RIP]);
            ("RET".into(), Flow::Return)
        }
        0xeb | 0xe9 => {
            let delta = if opcode == 0xeb {
                bytes[1] as i8 as i64
            } else {
                i32::from_le_bytes(bytes[1..].try_into()?) as i64
            };
            let target = next.wrapping_add_signed(delta);
            emit(Opcode::Branch, None, vec![node(RAM, target)]);
            (format!("JMP {target:#010x}"), Flow::Jump(target))
        }
        _ => {
            let reg = usize::from(opcode - 0xb8);
            let name = ["AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"][reg];
            let (prefix, value) = if wide {
                ('R', u64::from_le_bytes(bytes[2..].try_into()?))
            } else {
                ('E', u64::from(u32::from_le_bytes(bytes[1..].try_into()?)))
            };
            emit(
                Opcode::Copy,
                Some(node(REGISTER, reg as u64 * 8)),
                vec![node(CONSTANT, value)],
            );
            (format!("MOV {prefix}{name},{value:#x}"), Flow::Next(next))
        }
    };
    Ok(Instruction {
        range,
        text,
        ops,
        flow,
    })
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
    let mut rax = None;
    let mut leaders = std::collections::BTreeSet::from([entry]);
    while !f.instructions.contains_key(&pc) {
        if f.instructions.len() >= 65536 {
            return Err("instruction budget exceeded".into());
        }
        let ins = lift(program, pc)?;
        if f.instructions
            .range(..=ins.range.end())
            .next_back()
            .is_some_and(|(_, prev)| prev.range.intersects(ins.range))
        {
            return Err(format!("overlapping instructions at {pc:#x}").into());
        }
        for op in &ins.ops {
            if op.opcode == Opcode::Copy && op.output == Some(RAX) {
                rax = Some(op.inputs[0].offset);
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
            Flow::Return => {
                f.return_value = rax;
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
        _ => "unknown",
    };
    format!("{name}:{:x}:{}", v.offset, v.size)
}

impl Instruction {
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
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
        if let Flow::Jump(target) = self.flow {
            writeln!(out, "jump:{pc:x}={target:x}")?;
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

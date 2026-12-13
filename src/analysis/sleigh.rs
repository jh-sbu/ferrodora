//! Interpret the subset of the compiled SLEIGH format used by the embedded languages.
//! Resolve constructors first. Only then is inst_next known for RIP-relative
//! expressions, operand exports, and the final p-code expansion.
use super::packed::*;
use super::{Architecture, CONSTANT, CSREG, LiftContext, RAM, REGISTER, UNIQUE};
use crate::pcode::{Opcode, PcodeOp, Varnode};

struct Decoder<'a> {
    bytes: &'a [u8],
    context: u64,
    arch: Architecture,
    fallthrough: LiftContext,
    target: LiftContext,
    pc: u64,
    next: u64,
    delay_ops: Option<Vec<PcodeOp>>,
}

struct Tree {
    ctor: Node,
    operands: Vec<Operand>,
    end: usize,
}
impl Tree {
    fn delay_slots(&self) -> u8 {
        if let Some(d) = self
            .ctor
            .children()
            .iter()
            .find(|p| p.kind == TEMPLATE)
            .and_then(|p| p.find(DELAY))
            .filter(|&d| d != 0)
        {
            return d as u8;
        }
        self.operands
            .iter()
            .filter_map(|o| o.tree.as_ref())
            .map(Tree::delay_slots)
            .find(|&d| d != 0)
            .unwrap_or(0)
    }
}
struct Operand {
    def: Node,
    start: usize,
    end: usize,
    tree: Option<Tree>,
}

fn mask(bits: u64) -> u64 {
    u64::MAX >> (64 - bits.min(64))
}

impl Decoder<'_> {
    // Pattern bits are numbered from the MSB, independently of token endianness.
    fn word(&self, context: bool, start: usize) -> u64 {
        let ctx = self.context.to_be_bytes();
        let data = if context { &ctx[..] } else { self.bytes };
        let mut word = [0; 4];
        if let Some(tail) = data.get(start..) {
            let n = tail.len().min(4);
            word[..n].copy_from_slice(&tail[..n]);
        }
        u32::from_be_bytes(word).into()
    }

    fn matches(&self, pat: Node, start: usize) -> bool {
        if pat.kind == COMBINE_PAT {
            return pat.children().iter().all(|&p| self.matches(p, start));
        }
        let block = pat.children()[0];
        let ctx = pat.kind == CONTEXT_PAT;
        let base = if ctx { 0 } else { start } + block.get(OFF) as usize;
        block
            .children()
            .iter()
            .enumerate()
            .all(|(i, w)| self.word(ctx, base + 4 * i) & w.get(MASK) == w.get(VAL))
    }

    fn select(&self, table: Node, start: usize) -> Option<Node> {
        let mut d = *table.children().last()?;
        while d.get(SIZE) != 0 {
            let bit = d.get(START_BIT);
            let ctx = d.get(CONTEXT) != 0;
            let pos = if ctx { 0 } else { start } + (bit / 8) as usize;
            let index = (self.word(ctx, pos) >> (32 - bit % 8 - d.get(SIZE))) & mask(d.get(SIZE));
            d = d.children()[index as usize];
        }
        let pair = d
            .children()
            .iter()
            .find(|p| self.matches(p.children()[0], start))?;
        Some(table.children()[pair.get(ID) as usize])
    }

    fn eval(&self, e: Node, start: usize, t: &Tree) -> u64 {
        let args = e.children();
        let arg = |i: usize| self.eval(args[i], start, t);
        match e.kind {
            INT => e.get(VAL),
            END_EXP => self.next / u64::from(self.arch.space_info(RAM).wordsize),
            START_EXP => self.pc / u64::from(self.arch.space_info(RAM).wordsize),
            SUB => arg(0).wrapping_sub(arg(1)),
            MINUS => arg(0).wrapping_neg(),
            TOKEN_FIELD | CONTEXT_FIELD => {
                let low = e.get(START_BIT);
                let high = e.get(END_BIT);
                let bits = high - low + 1;
                let raw = if e.kind == CONTEXT_FIELD {
                    self.context >> (63 - high)
                } else {
                    // SLEIGH records the byte span in stream order, even for
                    // fields numbered from the low bit of a big-endian token.
                    let first = e.get(START_BYTE) as usize;
                    let width = e.get(END_BYTE) as usize + 1 - first;
                    let big = e.get(BIG_ENDIAN) != 0;
                    let mut bytes = [0; 8];
                    if let Some(tail) = self.bytes.get(start + first..) {
                        let n = tail.len().min(width);
                        let offset = if big { 8 - width } else { 0 };
                        bytes[offset..offset + n].copy_from_slice(&tail[..n]);
                    }
                    let value = if big {
                        u64::from_be_bytes(bytes)
                    } else {
                        u64::from_le_bytes(bytes)
                    };
                    value >> e.get(SHIFT)
                };
                if e.get(SIGN_BIT) != 0 {
                    (((raw << (64 - bits)) as i64) >> (64 - bits)) as u64
                } else {
                    raw & mask(bits)
                }
            }
            OPERAND_EXP => {
                let op = &t.operands[e.get(INDEX) as usize];
                let expr = op.def.children().get(1).or_else(|| {
                    let sym = op.def.symbol(op.def.find(SUBSYM)?);
                    sym.children().first()
                });
                expr.map_or(0, |&expr| self.eval(expr, op.start, t))
            }
            NOT => !arg(0),
            PLUS_EXP => arg(0).wrapping_add(arg(1)),
            MULT => arg(0).wrapping_mul(arg(1)),
            DIV => (arg(0) as i64).wrapping_div(arg(1) as i64) as u64,
            AND => arg(0) & arg(1),
            OR => arg(0) | arg(1),
            XOR => arg(0) ^ arg(1),
            LSHIFT => arg(0).wrapping_shl(arg(1) as u32),
            RSHIFT => (arg(0) as i64).wrapping_shr(arg(1) as u32) as u64,
            _ => unreachable!("expression {}", e.kind),
        }
    }

    fn resolve(&mut self, table: Node, start: usize, depth: usize) -> Option<Tree> {
        if depth > 40 || start > 15 {
            return None;
        }
        let ctor = self.select(table, start)?;
        let mut t = Tree {
            ctor,
            end: start + ctor.get(LENGTH) as usize,
            operands: vec![],
        };
        for &part in ctor.children() {
            match part.kind {
                OPER => {
                    let def = part.symbol(part.get(ID));
                    let pos = start + def.get(OFF) as usize;
                    t.operands.push(Operand {
                        def,
                        start: pos,
                        end: pos + def.get(MIN_LEN) as usize,
                        tree: None,
                    });
                }
                // ARM commits either to inst_next (IT state, LRset,
                // ThumbEE) or a direct BLX target; MIPS commits ext_delay /
                // PAIR_INSTRUCTION_FLAG to inst_next or ISA_MODE to a JALX
                // target. Snapshot at the directive, before a later context
                // operation can restore mode bits.
                COMMIT if self.arch.is_arm() || self.arch.is_mips() => {
                    let mask = part.get(MASK) << (32 * (1 - part.get(NUMBER)));
                    let dest = if part.symbol(part.get(ID)).kind == END_SYM {
                        &mut self.fallthrough
                    } else {
                        &mut self.target
                    };
                    dest.bits = (dest.bits & !mask) | (self.context & mask);
                    if self.arch.is_arm() {
                        dest.arch = self.arch.arm_with_tmode(dest.bits >> 63 == 1);
                    } else {
                        dest.arch = self.arch.mips_with_isa_mode((dest.bits >> 62) & 1 == 1);
                    }
                }
                CONTEXT_OP => {
                    let shift = 32 * (1 - part.get(WORD)) + part.get(SHIFT);
                    let mask = part.get(MASK) << (32 * (1 - part.get(WORD)));
                    let value = self.eval(part.children()[0], start, &t);
                    self.context = (self.context & !mask) | ((value << shift) & mask);
                }
                _ => {}
            }
        }
        for i in 0..t.operands.len() {
            let def = t.operands[i].def;
            let base = def.get(BASE);
            let origin = if base == u64::MAX {
                start
            } else {
                t.operands[base as usize].end
            };
            let op = &mut t.operands[i];
            op.start = origin + def.get(OFF) as usize;
            op.end = op.start + def.get(MIN_LEN) as usize;
            if let Some(sub) = def
                .find(SUBSYM)
                .map(|id| def.symbol(id))
                .filter(|s| s.kind == SUBTABLE)
            {
                let child = self.resolve(sub, op.start, depth + 1)?;
                op.end = child.end;
                op.tree = Some(child);
            }
            t.end = t.end.max(op.end);
        }
        (t.end <= self.bytes.len() && t.end <= 15).then_some(t)
    }
}

// A dynamic export uses a temporary in the parent template. Read and write
// accesses to that temporary insert LOAD and STORE around the consuming op.
#[derive(Clone, Copy)]
struct Pointer {
    space: u32,
    address: Varnode,
}

struct Export {
    value: Varnode,
    pointer: Option<Pointer>,
    text: String,
    scalar_range: Option<std::ops::Range<usize>>,
    ops: Vec<PcodeOp>,
}

fn var(space: u32, offset: u64, size: u32) -> Varnode {
    Varnode {
        space,
        offset,
        size,
    }
}
fn scalar(v: u64, size: u32) -> String {
    let bits = (size * 8).clamp(1, 64);
    let masked = v & mask(u64::from(bits));
    if (v as i64) < 0 {
        let signed = ((masked << (64 - bits)) as i64) >> (64 - bits);
        if signed < 0 {
            format!("-{:#x}", (signed as u64).wrapping_neg())
        } else {
            format!("{:#x}", signed as u64)
        }
    } else {
        format!("{masked:#x}")
    }
}

impl Decoder<'_> {
    fn operand(&self, op: &Operand, t: &Tree, is_mnemonic: bool) -> Option<Export> {
        if let Some(ref child) = op.tree {
            return self.build(child, is_mnemonic);
        }
        let (value, text) = if let Some(id) = op.def.find(SUBSYM) {
            let mut sym = op.def.symbol(id);
            if matches!(sym.kind, VAR_LIST | VALUE_MAP | NAME_SYM) {
                let index = self.eval(sym.children()[0], op.start, t);
                let item = sym.children().get(index as usize + 1)?;
                if sym.kind != VAR_LIST {
                    let (v, text) = if sym.kind == NAME_SYM {
                        item.find(NAME)?;
                        (index, item.string(NAME).to_owned())
                    } else {
                        let v = item.get(VAL);
                        (v, scalar(v, self.arch.pointer_size()))
                    };
                    return Some(Export {
                        value: var(CONSTANT, v, 0),
                        text,
                        scalar_range: None,
                        pointer: None,
                        ops: vec![],
                    });
                }
                sym = sym.symbol(item.find(ID)?);
            }
            if sym.kind != VARNODE {
                return None;
            }
            (
                var(
                    self.arch.space_from_sla(sym.get(SPACE)).local_id,
                    sym.get(OFF),
                    sym.get(SIZE) as u32,
                ),
                sym.name(self.arch, sym.get(ID)).to_owned(),
            )
        } else {
            let v = self.eval(op.def.children()[1], op.start, t);
            (var(CONSTANT, v, 0), scalar(v, self.arch.pointer_size()))
        };
        Some(Export {
            value,
            scalar_range: (value.space == CONSTANT).then_some(0..text.len()),
            text,
            pointer: None,
            ops: vec![],
        })
    }

    fn fix(&self, n: Node, args: &[Export]) -> u64 {
        match n.kind {
            REAL | RELATIVE => n.get(VAL),
            SPACE_ID => self.arch.space_from_sla(n.get(SPACE)).local_id.into(),
            START => self.pc,
            NEXT => self.next,
            CUR_SPACE => RAM.into(),
            CUR_SIZE => u64::from(self.arch.pointer_size()),
            HANDLE => {
                let v = args[n.get(VAL) as usize].value;
                match n.get(SELECT) {
                    0 => v.space.into(),
                    1 => v.offset,
                    2 => v.size.into(),
                    3 if v.space == CONSTANT => {
                        (v.offset as i64).wrapping_shr((n.get(PLUS) >> 16) as u32 * 8) as u64
                    }
                    3 => v.offset.wrapping_add(n.get(PLUS) & 0xffff),
                    _ => unreachable!(),
                }
            }
            _ => unreachable!("constant {}", n.kind),
        }
    }

    // HandleTpl stores the exported space and size, three pointer fields,
    // and the temporary space and offset. A REAL pointer space denotes a
    // plain export, which may forward an already dynamic child.
    fn export(&self, result: Node, args: &[Export]) -> (Varnode, Option<Pointer>) {
        if result.kind == NULL {
            return (var(CONSTANT, 0, 0), None);
        }
        let parts = result.children();
        let field = |i: usize| self.fix(parts[i], args);
        let size = field(1) as u32;
        let mut value = var(field(0) as u32, field(3), size);
        if parts[2].kind == REAL {
            value.offset = self.arch.truncate_space(value.space, value.offset);
            let ptr = if parts[3].kind == HANDLE {
                args[parts[3].get(VAL) as usize].pointer
            } else {
                None
            };
            return (value, ptr);
        }
        let ptr = var(field(2) as u32, field(3), field(4) as u32);
        if ptr.space == CONSTANT {
            let wordsize = u64::from(self.arch.space_info(value.space).wordsize);
            if value.space != CSREG && wordsize > 1 {
                value.offset = value.offset.wrapping_mul(wordsize);
            }
            value.offset = self.arch.truncate_space(value.space, value.offset);
            return (value, None);
        }
        value.offset = self.arch.truncate_space(value.space, value.offset);
        (
            var(field(5) as u32, field(6), size),
            Some(Pointer {
                space: value.space,
                address: ptr,
            }),
        )
    }

    fn location(&self, n: Node, args: &[Export]) -> (Varnode, Option<(Pointer, u64)>) {
        let parts = n.children();
        let offset = parts[1];
        let mut v = var(
            self.fix(parts[0], args) as u32,
            self.fix(offset, args),
            self.fix(parts[2], args) as u32,
        );
        if v.space == CSREG && offset.kind == HANDLE {
            // A CSR handle contains a word index. Fixed varnodes already
            // carry byte offsets, including floating-point control registers.
            v.offset = v.offset.wrapping_mul(u64::from(self.arch.pointer_size()));
        } else if v.space != CONSTANT && v.space != REGISTER && v.space != UNIQUE {
            v.offset = self.arch.truncate_space(v.space, v.offset);
        }
        if v.space == CONSTANT && v.size != 0 {
            v.offset &= mask(8 * u64::from(v.size))
        }
        let pointer = if offset.kind == HANDLE {
            args[offset.get(VAL) as usize]
                .pointer
                .map(|p| (p, offset.find(PLUS).unwrap_or(0) & 0xffff))
        } else {
            None
        };
        (v, pointer)
    }

    fn build(&self, t: &Tree, is_mnemonic: bool) -> Option<Export> {
        const BUILD: u64 = 60;
        const LABEL: u64 = 65;
        let flowthru = if is_mnemonic {
            let mut op_idx = None;
            let mut valid = true;
            for part in t.ctor.children() {
                match part.kind {
                    PRINT => {
                        valid = false;
                        break;
                    }
                    OPPRINT => {
                        if op_idx.is_some() {
                            valid = false;
                            break;
                        }
                        op_idx = Some(part.get(ID) as usize);
                    }
                    _ => {}
                }
            }
            if valid { op_idx } else { None }
        } else {
            None
        };
        let is_body = is_mnemonic && flowthru.is_none();
        let mut args = t
            .operands
            .iter()
            .enumerate()
            .map(|(i, o)| self.operand(o, t, flowthru == Some(i)))
            .collect::<Option<Vec<_>>>()?;
        let parts = t.ctor.children();
        let Some(template) = parts.iter().find(|p| p.kind == TEMPLATE) else {
            // A SLEIGH "unimpl" constructor still has valid assembly.
            let value = var(CONSTANT, 0, 0);
            let (text, scalar_range, _) = render(self.arch, t.ctor, is_body, None, value, &args);
            return Some(Export {
                value,
                pointer: None,
                text,
                scalar_range,
                ops: vec![unimplemented_op()],
            });
        };
        let template = template.children();
        let (value, pointer) = self.export(template[0], &args);
        let (text, scalar_range, promoted) =
            render(self.arch, t.ctor, is_body, Some(template[0]), value, &args);
        if let Some(idx) = promoted {
            args[idx].value = value;
        }
        let mut ops = vec![];
        let mut labels = vec![];
        let mut refs = vec![];
        for op in &template[1..] {
            let fields = op.children();
            let code = op.get(CODE);
            // BUILD and LABEL are directives, not executable p-code.
            if code == BUILD || code == LABEL {
                let id = fields[1].children()[1].get(VAL) as usize;
                if code == BUILD {
                    ops.append(&mut args[id].ops)
                } else {
                    labels.resize(labels.len().max(id + 1), 0);
                    labels[id] = ops.len()
                }
                continue;
            }
            // SLEIGH DELAY_SLOT uses the INDIRECT opcode as a directive.
            // The template decides where slot effects belong relative to
            // condition evaluation, link-register writes and the transfer.
            if code == Opcode::Indirect as u64 {
                ops.extend_from_slice(self.delay_ops.as_ref()?);
                continue;
            }
            let opcode = Opcode::try_from(code as u32).ok()?;
            let mut inputs = vec![];
            for input in &fields[1..] {
                let (v, ptr) = self.location(*input, &args);
                if let Some(ptr) = ptr {
                    memory(t.ctor, &mut ops, ptr, v, false)
                }
                if input.children()[1].kind == RELATIVE {
                    refs.push((ops.len(), v.offset as usize))
                }
                inputs.push(v);
            }
            let (output, store) = if fields[0].kind == NULL {
                (None, None)
            } else {
                let (v, ptr) = self.location(fields[0], &args);
                (Some(v), ptr)
            };
            ops.push(PcodeOp {
                opcode,
                output,
                inputs,
            });
            if let Some(ptr) = store {
                memory(t.ctor, &mut ops, ptr, output.unwrap(), true)
            }
        }
        for (index, label) in refs {
            let dest = &mut ops[index].inputs[0];
            dest.offset =
                (labels[label].wrapping_sub(index) as u64) & mask(u64::from(dest.size) * 8);
        }
        Some(Export {
            value,
            pointer,
            scalar_range,
            text,
            ops,
        })
    }
}

// Constructor.printList promotes a sole printed scalar to an address
// when the export references that same operand. Preserve delimiters
// through nested tables, and leave multi-part expressions alone.
fn render(
    arch: Architecture,
    ctor: Node,
    top: bool,
    result: Option<Node>,
    value: Varnode,
    args: &[Export],
) -> (String, Option<std::ops::Range<usize>>, Option<usize>) {
    let mut text = String::new();
    let mut printed = 0;
    let mut scalar_range = None;
    let mut promoted_idx = None;
    for part in ctor.children() {
        match part.kind {
            PRINT => {
                let mut piece = part.string(PIECE);
                if top {
                    if text.ends_with(',') {
                        piece = piece.trim_start_matches([' ', '\t']);
                    }
                    let mut chars = piece.chars().peekable();
                    while let Some(c) = chars.next() {
                        text.push(c);
                        if c == ',' {
                            while chars.peek().is_some_and(|&n| n == ' ' || n == '\t') {
                                chars.next();
                            }
                        }
                    }
                } else {
                    text.push_str(piece);
                }
            }
            OPPRINT => {
                let index = part.get(ID);
                let arg = &args[index as usize];
                if !arg.text.is_empty() {
                    printed += 1;
                    if printed == 1
                        && let Some(range) = &arg.scalar_range
                        && let Some(offset) = result.and_then(|n| n.children().get(3))
                        && offset.kind == HANDLE
                        && offset.get(VAL) == index
                    {
                        scalar_range = Some(text.len() + range.start..text.len() + range.end);
                        promoted_idx = Some(index as usize);
                    }
                    text.push_str(&arg.text);
                }
            }
            _ => {}
        }
    }
    let mut promoted = None;
    if printed != 1 || value.space == UNIQUE {
        scalar_range = None;
    } else if value.space == CONSTANT
        && value.size != 0
        && let Some(range) = &mut scalar_range
    {
        // Scalar display uses the exported width (e.g. ARM ADR, AArch64 ILP32 NEON).
        let shown = scalar(value.offset, value.size);
        text.replace_range(range.clone(), &shown);
        range.end = range.start + shown.len();
    } else if value.space == CSREG
        && let Some(range) = scalar_range.take()
    {
        let name = super::riscv_csr::name(value.offset)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{:#06x}", value.offset));
        text.replace_range(range, &name);
    } else if value.space != CONSTANT
        && value.space != REGISTER
        && value.space != UNIQUE
        && let Some(range) = scalar_range.take()
    {
        promoted = promoted_idx;
        if let Some(reg) = arch.mapped_register(value.space, value.offset, value.size) {
            text.replace_range(range, reg);
        } else {
            let formatted = match arch {
                Architecture::X86_16Real => {
                    let (seg, off) = if value.offset > 0xfffff {
                        (0xffff, value.offset - 0xffff0)
                    } else {
                        ((value.offset >> 4) & 0xf000, value.offset & 0xffff)
                    };
                    format!("0x{seg:04x}:{off:04x}")
                }
                Architecture::X86_16Protected | Architecture::X86_32Smm => {
                    format!("0x{:04x}:{:04x}", value.offset >> 16, value.offset & 0xffff)
                }
                _ => {
                    let info = arch.space_info(value.space);
                    let addr = value.offset / u64::from(info.wordsize);
                    match info.size {
                        1 => format!("{addr:#04x}"),
                        2 => format!("{addr:#06x}"),
                        3 => format!("{addr:#08x}"),
                        _ => format!("{addr:#010x}"),
                    }
                }
            };
            text.replace_range(range, &formatted);
        }
    }
    (text, scalar_range, promoted)
}

fn memory(
    ctor: Node,
    ops: &mut Vec<PcodeOp>,
    (pointer, plus): (Pointer, u64),
    data: Varnode,
    store: bool,
) {
    let mut ptr = pointer.address;
    if plus != 0 {
        let temp = var(UNIQUE, ctor.bitrange_temp(), ptr.size);
        ops.push(PcodeOp {
            opcode: Opcode::IntAdd,
            output: Some(temp),
            inputs: vec![ptr, var(CONSTANT, plus, ptr.size)],
        });
        ptr = temp;
    }
    let space_id = var(CONSTANT, pointer.space.into(), 4);
    ops.push(if store {
        PcodeOp {
            opcode: Opcode::Store,
            output: None,
            inputs: vec![space_id, ptr, data],
        }
    } else {
        PcodeOp {
            opcode: Opcode::Load,
            output: Some(data),
            inputs: vec![space_id, ptr],
        }
    });
}

fn unimplemented_op() -> PcodeOp {
    PcodeOp {
        opcode: Opcode::Unimplemented,
        output: None,
        inputs: vec![],
    }
}

pub(super) struct Decoded {
    pub len: usize,
    pub delay_slots: u8,
    pub delay_slot_bytes: u8,
    pub text: String,
    pub ops: Vec<PcodeOp>,
    pub fallthrough_context: LiftContext,
    pub target: LiftContext,
}

pub(super) fn decode(initial: LiftContext, bytes: &[u8], pc: u64) -> Option<Decoded> {
    let arch = initial.arch;
    let mut successor = LiftContext::new(arch);
    if arch.is_arm() {
        // Only TMode and TEEMode persist. LRset and condit are noflow
        // fields and must be committed again for each instruction.
        successor.bits = initial.bits & ((1 << 63) | (1 << 59));
    } else if arch.is_mips() {
        // Only ISA_MODE, RELP, and REL6 persist; ext_* and
        // PAIR_INSTRUCTION_FLAG are noflow fields.
        successor.bits = initial.bits & ((1 << 62) | (1 << 35) | (1 << 34));
    }
    let mut context = initial.bits;
    if arch == Architecture::TiMsp430X && pc <= 0xffff {
        context |= 1 << 63;
    }
    let mut decoder = Decoder {
        bytes,
        arch,
        context,
        fallthrough: successor,
        target: successor,
        pc,
        next: 0,
        delay_ops: None,
    };
    let tree = decoder.resolve(arch.root(), 0, 0)?;
    let delay_slots = tree.delay_slots();
    let mut consumed = tree.end;
    let mut delay_slot_bytes = 0u8;
    if delay_slots != 0 {
        let slot_pc = arch.truncate_address(pc.wrapping_add(tree.end as u64));
        let slot = decode(decoder.fallthrough, bytes.get(tree.end..)?, slot_pc)?;
        if slot.delay_slots != 0 {
            return None;
        }
        consumed += slot.len;
        delay_slot_bytes = slot.len as u8;
        decoder.fallthrough = slot.fallthrough_context;
        decoder.delay_ops = Some(slot.ops);
    }
    decoder.next = arch.truncate_address(pc.wrapping_add(consumed as u64));
    let mut result = decoder.build(&tree, true)?;
    // An operand with no export cannot supply a varnode (e.g. indexed
    // USDOT). Ghidra replaces the entire failed expansion with UNIMPLEMENTED.
    if result
        .ops
        .iter()
        .any(|op| op.inputs.iter().chain(&op.output).any(|v| v.size == 0))
    {
        result.ops = vec![unimplemented_op()];
    }
    let text = if arch.is_x86() {
        result.text.trim().to_owned()
    } else {
        result.text
    };
    Some(Decoded {
        len: tree.end,
        delay_slots,
        delay_slot_bytes,
        text,
        ops: result.ops,
        fallthrough_context: decoder.fallthrough,
        target: decoder.target,
    })
}

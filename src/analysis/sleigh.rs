//! Interpret the subset of the compiled SLEIGH format used by the embedded languages.
//! Resolve constructors first. Only then is inst_next known for RIP-relative
//! expressions, operand exports, and the final p-code expansion.
use super::packed::*;
use super::{Architecture, CONSTANT, CSREG, LiftContext, RAM, REGISTER, UNIQUE};
use crate::pcode::{Opcode, PcodeOp, Varnode};

struct Decoder<'a> {
    bytes: &'a [u8],
    context: u128,
    arch: Architecture,
    fallthrough: LiftContext,
    target: LiftContext,
    pc: u64,
    next: u64,
    unique_offset: u64,
    delay_ops: Option<Vec<PcodeOp>>,
}

struct Tree {
    ctor: Node,
    operands: Vec<Operand>,
    end: usize,
    value: Varnode,
    pointer: Option<Pointer>,
}
impl Tree {
    fn delay_slots(&self) -> u8 {
        if let Some(d) = self
            .ctor
            .children()
            .iter()
            .find(|p| p.kind == TEMPLATE && p.find(SECTION).is_none())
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
    value: Varnode,
    pointer: Option<Pointer>,
    handle: Option<usize>,
    name: Option<String>,
}

impl Operand {
    fn current_value(&self, handles: &[HandleState]) -> Varnode {
        self.handle.map_or(self.value, |id| handles[id].value)
    }
}

struct HandleState {
    value: Varnode,
    offset_size: u32,
    fixable: bool,
    name: Option<String>,
}

enum PrintItem {
    Text(String),
    Handle(usize),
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
                    (self.context >> (127 - high)) as u64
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
        if depth > 40 || start > self.bytes.len() {
            return None;
        }
        let ctor = self.select(table, start)?;
        let mut t = Tree {
            ctor,
            end: start + ctor.get(LENGTH) as usize,
            operands: vec![],
            value: var(CONSTANT, 0, 0),
            pointer: None,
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
                        value: var(CONSTANT, 0, 0),
                        pointer: None,
                        handle: None,
                        name: None,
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
                    let upper = (self.context >> 64) as u64;
                    dest.bits = (dest.bits & !mask) | (upper & mask);
                    if self.arch.is_arm() {
                        dest.arch = self.arch.arm_with_tmode(dest.bits >> 63 == 1);
                    } else {
                        dest.arch = self.arch.mips_with_isa_mode((dest.bits >> 62) & 1 == 1);
                    }
                }
                CONTEXT_OP => {
                    let word = part.get(WORD);
                    let shift = 32 * (3 - word) + part.get(SHIFT);
                    let mask = u128::from(part.get(MASK)) << (32 * (3 - word));
                    let value = u128::from(self.eval(part.children()[0], start, &t));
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
        (t.end <= self.bytes.len() && (!self.arch.is_x86() || t.end <= 15)).then_some(t)
    }
}

// A dynamic export uses a temporary in the parent template. Read and write
// accesses to that temporary insert LOAD and STORE around the consuming op.
#[derive(Clone, Copy)]
struct Pointer {
    space: u32,
    address: Varnode,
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
    fn eval_handles(&self, t: &mut Tree, handles: &mut Vec<HandleState>) -> Option<()> {
        for i in 0..t.operands.len() {
            if t.operands[i].tree.is_some() {
                let mut child = t.operands[i].tree.take().unwrap();
                let ok = self.eval_handles(&mut child, handles);
                let (value, pointer) = (child.value, child.pointer);
                t.operands[i].tree = Some(child);
                ok?;
                t.operands[i].value = value;
                t.operands[i].pointer = pointer;
                continue;
            }
            let def = t.operands[i].def;
            let start = t.operands[i].start;
            if let Some(id) = def.find(SUBSYM) {
                let mut sym = def.symbol(id);
                if matches!(sym.kind, VAR_LIST | VALUE_MAP | NAME_SYM) {
                    let index = self.eval(sym.children()[0], start, t);
                    let item = sym.children().get(index as usize + 1)?;
                    if sym.kind == NAME_SYM {
                        item.find(NAME)?;
                        t.operands[i].value = var(CONSTANT, index, 0);
                        t.operands[i].name = Some(item.string(NAME).to_owned());
                        continue;
                    }
                    if sym.kind == VALUE_MAP {
                        let v = var(CONSTANT, item.get(VAL), 0);
                        let hid = handles.len();
                        handles.push(HandleState {
                            value: v,
                            offset_size: 0,
                            fixable: true,
                            name: None,
                        });
                        t.operands[i].value = v;
                        t.operands[i].handle = Some(hid);
                        continue;
                    }
                    sym = sym.symbol(item.find(ID)?);
                }
                if sym.kind != VARNODE {
                    return None;
                }
                let v = var(
                    self.arch.space_from_sla(sym.get(SPACE)).local_id,
                    sym.get(OFF),
                    sym.get(SIZE) as u32,
                );
                let hid = handles.len();
                handles.push(HandleState {
                    value: v,
                    offset_size: 0,
                    fixable: false,
                    name: Some(sym.name(self.arch, sym.get(ID)).to_owned()),
                });
                t.operands[i].value = v;
                t.operands[i].handle = Some(hid);
            } else {
                let offset_size = (t.operands[i].end - start) as u32;
                let v = var(CONSTANT, self.eval(def.children()[1], start, t), 0);
                let hid = handles.len();
                handles.push(HandleState {
                    value: v,
                    offset_size,
                    fixable: true,
                    name: None,
                });
                t.operands[i].value = v;
                t.operands[i].handle = Some(hid);
            }
        }
        if let Some(template) = t
            .ctor
            .children()
            .iter()
            .find(|p| p.kind == TEMPLATE && p.find(SECTION).is_none())
        {
            let (value, pointer) = self.export(template.children()[0], &t.operands, handles);
            t.value = value;
            t.pointer = pointer;
        }
        Some(())
    }

    fn fix(&self, n: Node, args: &[Operand], handles: &[HandleState]) -> u64 {
        match n.kind {
            REAL | RELATIVE => n.get(VAL),
            SPACE_ID => self.arch.space_from_sla(n.get(SPACE)).local_id.into(),
            START => self.pc,
            NEXT => self.next,
            NEXT2 => self.next2(),
            CUR_SPACE => RAM.into(),
            CUR_SIZE => u64::from(self.arch.pointer_size()),
            HANDLE => {
                let v = args[n.get(VAL) as usize].current_value(handles);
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

    fn next2(&self) -> u64 {
        let consumed = self.next.wrapping_sub(self.pc) as usize;
        let Some(tail) = self.bytes.get(consumed..) else {
            return 0;
        };
        if tail.is_empty() {
            return 0;
        }
        let mut sub = Decoder {
            bytes: tail,
            context: self.context,
            arch: self.arch,
            fallthrough: self.fallthrough,
            target: self.target,
            pc: self.next,
            next: 0,
            unique_offset: self.unique_offset,
            delay_ops: None,
        };
        match sub.resolve(self.arch.root(), 0, 0) {
            Some(t) if t.delay_slots() == 0 => self
                .arch
                .truncate_address(self.next.wrapping_add(t.end as u64)),
            _ => 0,
        }
    }

    // HandleTpl stores the exported space and size, three pointer fields,
    // and the temporary space and offset. A REAL pointer space denotes a
    // plain export, which may forward an already dynamic child.
    fn export(
        &self,
        result: Node,
        args: &[Operand],
        handles: &[HandleState],
    ) -> (Varnode, Option<Pointer>) {
        if result.kind == NULL {
            return (var(CONSTANT, 0, 0), None);
        }
        let parts = result.children();
        let field = |i: usize| self.fix(parts[i], args, handles);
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
        let mut ptr = var(field(2) as u32, field(3), field(4) as u32);
        if ptr.space == CONSTANT {
            let wordsize = u64::from(self.arch.space_info(value.space).wordsize);
            if value.space != CSREG && wordsize > 1 {
                value.offset = value.offset.wrapping_mul(wordsize);
            }
            value.offset = self.arch.truncate_space(value.space, value.offset);
            return (value, None);
        }
        if ptr.space == UNIQUE {
            ptr.offset |= self.unique_offset;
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

    fn location(
        &self,
        n: Node,
        args: &[Operand],
        handles: &[HandleState],
    ) -> (Varnode, Option<(Pointer, u64)>) {
        let parts = n.children();
        let offset = parts[1];
        let mut v = var(
            self.fix(parts[0], args, handles) as u32,
            self.fix(offset, args, handles),
            self.fix(parts[2], args, handles) as u32,
        );
        if v.space == CSREG && offset.kind == HANDLE {
            // A CSR handle contains a word index. Fixed varnodes already
            // carry byte offsets, including floating-point control registers.
            v.offset = v.offset.wrapping_mul(u64::from(self.arch.pointer_size()));
        } else if v.space == UNIQUE {
            v.offset |= self.unique_offset;
        } else if v.space != CONSTANT && v.space != REGISTER {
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

    // Constructor.printList promotes a sole fixable scalar handle when the
    // constructor's export references that same operand, mutating the handle
    // in place before p-code emission.
    fn print_list(
        &self,
        t: &Tree,
        is_mnemonic: bool,
        handles: &mut [HandleState],
        out: &mut Vec<PrintItem>,
    ) {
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
        let mut op_symbol_cnt = 0usize;
        let mut last_handle: Option<(usize, u64)> = None;
        for part in t.ctor.children() {
            match part.kind {
                PRINT => {
                    let mut piece = part.string(PIECE);
                    if piece.is_empty() {
                        continue;
                    }
                    if is_body {
                        let ends_comma = matches!(
                            out.last(),
                            Some(PrintItem::Text(s)) if s.ends_with(',')
                        );
                        if ends_comma {
                            piece = piece.trim_start_matches([' ', '\t']);
                        }
                        let mut stripped = String::with_capacity(piece.len());
                        let mut chars = piece.chars().peekable();
                        while let Some(c) = chars.next() {
                            stripped.push(c);
                            if c == ',' {
                                while chars.peek().is_some_and(|&n| n == ' ' || n == '\t') {
                                    chars.next();
                                }
                            }
                        }
                        if !stripped.is_empty() {
                            out.push(PrintItem::Text(stripped));
                        }
                    } else {
                        out.push(PrintItem::Text(piece.to_owned()));
                    }
                }
                OPPRINT => {
                    let index = part.get(ID);
                    let op = &t.operands[index as usize];
                    let prev = out.len();
                    if let Some(ref child) = op.tree {
                        self.print_list(child, flowthru == Some(index as usize), handles, out);
                    } else if let Some(hid) = op.handle {
                        out.push(PrintItem::Handle(hid));
                    } else if let Some(ref name) = op.name
                        && !name.is_empty()
                    {
                        out.push(PrintItem::Text(name.clone()));
                    }
                    if out.len() != prev {
                        op_symbol_cnt += 1;
                        if op_symbol_cnt == 1 {
                            let mut found = None;
                            for item in &out[prev..] {
                                if let PrintItem::Handle(hid) = *item {
                                    if found.is_some() {
                                        found = None;
                                        break;
                                    }
                                    found = Some((hid, index));
                                }
                            }
                            last_handle = found;
                        }
                    }
                }
                _ => {}
            }
        }
        if op_symbol_cnt == 1
            && let Some((hid, hidx)) = last_handle
            && handles[hid].fixable
            && let Some(template) = t
                .ctor
                .children()
                .iter()
                .find(|p| p.kind == TEMPLATE && p.find(SECTION).is_none())
        {
            let result = template.children()[0];
            if result.kind != NULL {
                if handles[hid].value.space != CONSTANT {
                    handles[hid].fixable = false;
                } else {
                    let parts = result.children();
                    if parts[0].kind == SPACE_ID
                        && self.arch.space_from_sla(parts[0].get(SPACE)).local_id == UNIQUE
                    {
                        handles[hid].fixable = false;
                    } else if parts[3].kind == HANDLE && parts[3].get(VAL) == hidx {
                        let new_space = self.fix(parts[0], &t.operands, handles) as u32;
                        let new_size = self.fix(parts[1], &t.operands, handles) as u32;
                        let mut new_offset = handles[hid].value.offset;
                        if new_space != CONSTANT {
                            let wordsize = u64::from(self.arch.space_info(new_space).wordsize);
                            if new_space != CSREG && wordsize > 1 {
                                new_offset = new_offset.wrapping_mul(wordsize);
                            }
                            new_offset = self.arch.truncate_space(new_space, new_offset);
                        }
                        handles[hid].value = var(new_space, new_offset, new_size);
                    } else {
                        handles[hid].fixable = false;
                    }
                }
            }
        }
    }

    fn format_items(&self, items: &[PrintItem], handles: &[HandleState]) -> String {
        let mut text = String::new();
        for item in items {
            match item {
                PrintItem::Text(s) => text.push_str(s),
                PrintItem::Handle(hid) => {
                    let h = &handles[*hid];
                    if let Some(ref name) = h.name {
                        text.push_str(name);
                    } else if h.value.space == CONSTANT {
                        let width = if h.value.size != 0 {
                            h.value.size
                        } else if h.offset_size != 0 {
                            h.offset_size
                        } else {
                            self.arch.pointer_size()
                        };
                        text.push_str(&scalar(h.value.offset, width));
                    } else if h.value.space == UNIQUE {
                        // Ghidra's SleighInstructionPrototype.getHandleAddr returns null for unique handles.
                    } else if h.value.space == CSREG {
                        if let Some(name) = super::riscv_csr::name(h.value.offset) {
                            text.push_str(name);
                        } else {
                            use std::fmt::Write;
                            let _ = write!(text, "{:#06x}", h.value.offset);
                        }
                    } else if let Some(reg) =
                        self.arch
                            .mapped_register(h.value.space, h.value.offset, h.value.size)
                    {
                        text.push_str(reg);
                    } else if h.value.space == REGISTER {
                        use std::fmt::Write;
                        let _ = write!(
                            text,
                            "<BAD_register_{}:{}>",
                            h.value.offset as i64, h.value.size
                        );
                    } else {
                        let formatted = match self.arch {
                            Architecture::X86_16Real => {
                                let (seg, off) = if h.value.offset > 0xfffff {
                                    (0xffff, h.value.offset - 0xffff0)
                                } else {
                                    ((h.value.offset >> 4) & 0xf000, h.value.offset & 0xffff)
                                };
                                format!("0x{seg:04x}:{off:04x}")
                            }
                            Architecture::X86_16Protected | Architecture::X86_32Smm => {
                                format!(
                                    "0x{:04x}:{:04x}",
                                    h.value.offset >> 16,
                                    h.value.offset & 0xffff
                                )
                            }
                            _ => {
                                let info = self.arch.space_info(h.value.space);
                                let addr = h.value.offset / u64::from(info.wordsize);
                                match info.size {
                                    1 => format!("{addr:#04x}"),
                                    2 => format!("{addr:#06x}"),
                                    3 => format!("{addr:#08x}"),
                                    _ => format!("{addr:#010x}"),
                                }
                            }
                        };
                        text.push_str(&formatted);
                    }
                }
            }
        }
        text
    }

    fn emit_ops(
        &self,
        root: &Tree,
        t: &Tree,
        handles: &[HandleState],
        section: Option<u64>,
    ) -> Option<Vec<PcodeOp>> {
        const BUILD: u64 = 60;
        const LABEL: u64 = 65;
        const CROSSBUILD: u64 = 66;
        let template = t
            .ctor
            .children()
            .iter()
            .find(|p| p.kind == TEMPLATE && p.find(SECTION) == section);
        let Some(template) = template else {
            if let Some(sec) = section {
                let mut ops = vec![];
                for o in &t.operands {
                    if let Some(ref child) = o.tree {
                        ops.append(&mut self.emit_ops(root, child, handles, Some(sec))?);
                    }
                }
                return Some(ops);
            }
            return Some(vec![unimplemented_op()]);
        };
        let template = template.children();
        let mut ops = vec![];
        let mut labels = vec![];
        let mut refs = vec![];
        for op in &template[1..] {
            let fields = op.children();
            let code = op.get(CODE);
            // BUILD, LABEL, and CROSSBUILD are directives, not executable p-code.
            if code == BUILD || code == LABEL {
                let id = fields[1].children()[1].get(VAL) as usize;
                if code == BUILD {
                    if let Some(ref child) = t.operands[id].tree {
                        ops.append(&mut self.emit_ops(root, child, handles, section)?);
                    }
                } else {
                    labels.resize(labels.len().max(id + 1), 0);
                    labels[id] = ops.len()
                }
                continue;
            }
            if code == CROSSBUILD {
                if section.is_some() {
                    return None;
                }
                let (addr, _) = self.location(fields[1], &t.operands, handles);
                let sec = fields[2].children()[1].get(VAL);
                if addr.offset == self.pc {
                    ops.append(&mut self.emit_ops(root, root, handles, Some(sec))?);
                } else {
                    return None;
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
                let (v, ptr) = self.location(*input, &t.operands, handles);
                if let Some(ptr) = ptr {
                    memory(t.ctor, self.unique_offset, &mut ops, ptr, v, false)
                }
                if input.children()[1].kind == RELATIVE {
                    refs.push((ops.len(), v.offset as usize))
                }
                inputs.push(v);
            }
            let (output, store) = if fields[0].kind == NULL {
                (None, None)
            } else {
                let (v, ptr) = self.location(fields[0], &t.operands, handles);
                (Some(v), ptr)
            };
            ops.push(PcodeOp {
                opcode,
                output,
                inputs,
            });
            if let Some(ptr) = store {
                memory(
                    t.ctor,
                    self.unique_offset,
                    &mut ops,
                    ptr,
                    output.unwrap(),
                    true,
                )
            }
        }
        for (index, label) in refs {
            let dest = &mut ops[index].inputs[0];
            dest.offset =
                (labels[label].wrapping_sub(index) as u64) & mask(u64::from(dest.size) * 8);
        }
        Some(ops)
    }
}

fn memory(
    ctor: Node,
    unique_offset: u64,
    ops: &mut Vec<PcodeOp>,
    (pointer, plus): (Pointer, u64),
    data: Varnode,
    store: bool,
) {
    let mut ptr = pointer.address;
    if plus != 0 {
        let temp = var(UNIQUE, ctor.bitrange_temp() | unique_offset, ptr.size);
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
    let mut context = u128::from(initial.bits) << 64;
    if (arch == Architecture::TiMsp430X && pc <= 0xffff)
        || (arch == Architecture::I8048 && (0x800..=0xfff).contains(&pc))
    {
        context |= 1u128 << 127;
    }
    let mut decoder = Decoder {
        bytes,
        arch,
        context,
        fallthrough: successor,
        target: successor,
        pc,
        next: 0,
        unique_offset: (pc & arch.unique_mask()) << 8,
        delay_ops: None,
    };
    let mut tree = decoder.resolve(arch.root(), 0, 0)?;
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
    let mut handles = Vec::new();
    decoder.eval_handles(&mut tree, &mut handles)?;
    let mut items = Vec::new();
    decoder.print_list(&tree, true, &mut handles, &mut items);
    let raw_text = decoder.format_items(&items, &handles);
    let mut ops = decoder.emit_ops(&tree, &tree, &handles, None)?;
    // An unimplemented constructor/subconstructor or an operand with no export
    // (e.g. indexed USDOT) aborts p-code emission in Ghidra and replaces the
    // entire instruction's p-code with a single UNIMPLEMENTED op.
    if ops.iter().any(|op| {
        op.opcode == Opcode::Unimplemented
            || op.inputs.iter().chain(&op.output).any(|v| v.size == 0)
    }) {
        ops = vec![unimplemented_op()];
    }
    let text = if arch.is_x86() {
        raw_text.trim().to_owned()
    } else {
        raw_text
    };
    Some(Decoded {
        len: tree.end,
        delay_slots,
        delay_slot_bytes,
        text,
        ops,
        fallthrough_context: decoder.fallthrough,
        target: decoder.target,
    })
}

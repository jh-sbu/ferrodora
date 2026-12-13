//! Read the trusted, uncompressed SLA v4 resource. Record layout and IDs
//! follow Ghidra's marshal.hh (PackedFormat) and slaformat.cc. Only the
//! embedded language is parsed here, never bytes from an imported program.
use std::sync::LazyLock;

const DATA: &[u8] = include_bytes!("x86-64.packed");

// Element and attribute IDs used by the long-mode interpreter.
pub const REAL: u8 = 1;
pub const SPACE_ID: u8 = 3;
pub const HANDLE: u8 = 4;
pub const PRINT: u8 = 8;
pub const CONTEXT_PAT: u8 = 10;
pub const NULL: u8 = 11;
pub const OPERAND_EXP: u8 = 12;
pub const OPER: u8 = 15;
pub const OPPRINT: u8 = 17;
pub const COMBINE_PAT: u8 = 19;
pub const TEMPLATE: u8 = 21;
const SCOPE: u8 = 22;
pub const VARNODE: u8 = 23;
pub const TOKEN_FIELD: u8 = 27;
pub const CONTEXT_FIELD: u8 = 29;
pub const RELATIVE: u8 = 31;
pub const CONTEXT_OP: u8 = 32;
pub const AND: u8 = 47;
pub const LSHIFT: u8 = 49;
pub const MULT: u8 = 51;
pub const NOT: u8 = 52;
pub const OR: u8 = 53;
pub const PLUS_EXP: u8 = 54;
pub const RSHIFT: u8 = 55;
pub const XOR: u8 = 57;
pub const INT: u8 = 58;
pub const END_EXP: u8 = 59;
pub const SUBTABLE: u8 = 71;
pub const VALUE_MAP: u8 = 73;
pub const VAR_LIST: u8 = 76;
pub const START: u8 = 80;
pub const NEXT: u8 = 81;
pub const CUR_SPACE: u8 = 83;
pub const CUR_SIZE: u8 = 84;

pub const VAL: u8 = 2;
pub const ID: u8 = 3;
pub const SPACE: u8 = 4;
pub const SELECT: u8 = 5;
pub const OFF: u8 = 6;
pub const CODE: u8 = 7;
pub const MASK: u8 = 8;
pub const INDEX: u8 = 9;
pub const PIECE: u8 = 11;
const NAME: u8 = 12;
pub const START_BIT: u8 = 14;
pub const SIZE: u8 = 15;
pub const MIN_LEN: u8 = 18;
pub const BASE: u8 = 19;
pub const CONTEXT: u8 = 21;
pub const PARENT: u8 = 22;
pub const SUBSYM: u8 = 23;
pub const LENGTH: u8 = 26;
pub const PLUS: u8 = 28;
pub const SHIFT: u8 = 29;
pub const END_BIT: u8 = 30;
pub const SIGN_BIT: u8 = 31;
const UNIQUE_BASE: u8 = 37;
const SYMBOL_SIZE: u8 = 46;
pub const WORD: u8 = 52;

#[derive(Clone, Copy, Default)]
pub struct Node {
    pub kind: u8,
    attrs: u32,
    first: u32,
    count: u16,
}

struct Reader(usize);
impl Reader {
    fn byte(&mut self) -> u8 {
        self.0 += 1;
        DATA[self.0 - 1]
    }

    fn tag(&mut self) -> u8 {
        let tag = self.byte() & 63;
        if tag < 32 {
            tag
        } else {
            assert_eq!(tag, 32);
            self.byte() & 127
        }
    }

    fn attr(&mut self) -> (u8, u64) {
        let id = self.tag();
        let ty = self.byte();
        let len = ty & 15;
        if ty >> 4 == 1 {
            return (id, len.into());
        }
        let mut v = 0u64;
        for _ in 0..len {
            v = (v << 7) | u64::from(self.byte() & 127)
        }
        match ty >> 4 {
            3 => v = v.wrapping_neg(),
            7 => self.0 += v as usize,
            _ => {}
        }
        (id, v)
    }

    // Store siblings contiguously for constant-time decision and constructor lookup.
    fn element(&mut self, arena: &mut Vec<Node>, stack: &mut Vec<Node>) -> Node {
        let kind = self.tag();
        let attrs = self.0 as u32;
        while DATA[self.0] >= 192 {
            self.attr();
        }
        let base = stack.len();
        while DATA[self.0] < 128 {
            let child = self.element(arena, stack);
            stack.push(child);
        }
        assert_eq!(self.tag(), kind);
        let first = arena.len() as u32;
        let count = (stack.len() - base).try_into().unwrap();
        arena.extend(stack.drain(base..));
        Node {
            kind,
            attrs,
            first,
            count,
        }
    }
}

struct Language {
    arena: Vec<Node>,
    symbols: Vec<Node>,
    names: Vec<&'static str>,
    unique_base: u64,
}

impl Node {
    fn slice(self, arena: &[Node]) -> &[Node] {
        let i = self.first as usize;
        &arena[i..i + self.count as usize]
    }

    pub fn children(self) -> &'static [Node] {
        self.slice(&LANGUAGE.arena)
    }

    pub fn find(self, id: u8) -> Option<u64> {
        let mut r = Reader(self.attrs as usize);
        while DATA[r.0] >= 192 {
            let (k, v) = r.attr();
            if k == id {
                return Some(v);
            }
        }
        None
    }

    pub fn get(self, id: u8) -> u64 {
        self.find(id).expect("missing SLA attribute")
    }

    pub fn string(self, id: u8) -> &'static str {
        let mut r = Reader(self.attrs as usize);
        while DATA[r.0] >= 192 {
            let (k, n) = r.attr();
            if k == id {
                return std::str::from_utf8(&DATA[r.0 - n as usize..r.0]).unwrap();
            }
        }
        unreachable!("missing SLA string")
    }
}

static LANGUAGE: LazyLock<Language> = LazyLock::new(|| {
    let mut arena = Vec::new();
    let root = Reader(0).element(&mut arena, &mut Vec::new());
    let table = *root.slice(&arena).last().unwrap();
    let n = table.get(SYMBOL_SIZE) as usize;
    let mut symbols = vec![Node::default(); n];
    let mut names = vec![""; n];
    for &node in table.slice(&arena) {
        if node.kind == SCOPE {
            continue;
        }
        let i = node.get(ID) as usize;
        if node.find(NAME).is_some() {
            names[i] = node.string(NAME)
        } else {
            symbols[i] = node
        }
    }
    Language {
        arena,
        symbols,
        names,
        unique_base: root.get(UNIQUE_BASE),
    }
});

pub fn symbol(id: u64) -> Node {
    LANGUAGE.symbols[id as usize]
}

pub fn name(id: u64) -> &'static str {
    LANGUAGE.names[id as usize]
}

pub fn bitrange_temp() -> u64 {
    LANGUAGE.unique_base + 0x100
}

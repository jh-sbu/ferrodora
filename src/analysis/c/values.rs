use super::*;
use crate::pcode::Varnode;
use std::fmt::Write;

pub(super) fn ty(size: u32) -> String {
    let bits = u64::from(size) * 8;
    match size {
        1 | 2 | 4 | 8 => format!("uint{bits}_t"),
        _ => format!("bits{bits}_t"),
    }
}

fn signed(size: u32) -> String {
    format!("int{}_t", u64::from(size) * 8)
}

fn input(v: Varnode) -> String {
    match v.space {
        REGISTER => format!("in_reg_{:x}_{}", v.offset, v.size),
        STACK => format!("in_stack_{:x}_{}", v.offset, v.size),
        _ => format!("in_space{}_{:x}_{}", v.space, v.offset, v.size),
    }
}

fn helper(op: Opcode, size: u32) -> String {
    format!("pcode_{}_{}", op.mnemonic().to_ascii_lowercase(), size)
}

impl Statements {
    // Use explicit tasks for long single-use expressions. Each operation
    // narrows its result before its parent uses it, even inside comparisons.
    pub(super) fn expr(&self, root: ValueId) -> String {
        enum Part {
            Text(String),
            Value(ValueId),
        }
        use ExpressionKind::*;
        use Opcode::*;
        use Part::*;
        let mut pending = vec![Value(root)];
        let mut out = String::new();
        while let Some(part) = pending.pop() {
            let id = match part {
                Text(s) => {
                    out.push_str(&s);
                    continue;
                }
                Value(id) => id,
            };
            let node = &self.values[&id];
            let size = node.storage.size;
            let args = &node.inputs;
            let width = |arg: ValueId| self.values[&arg].storage.size;
            match node.kind {
                Local => write!(out, "v{id}").unwrap(),
                Parameter(i) => write!(out, "arg{i}").unwrap(),
                Constant(n) => write!(out, "{n:#x}").unwrap(),
                StackAddress(0) => out.push_str("sp"),
                StackAddress(off) => write!(
                    out,
                    "(sp {} {:#x})",
                    if off < 0 { "-" } else { "+" },
                    off.unsigned_abs()
                )
                .unwrap(),
                Input => out.push_str(&input(node.storage)),
                Clobber { pc } => write!(
                    out,
                    "unknown_{}({pc:#x}, {}, {:#x})",
                    size, node.storage.space, node.storage.offset
                )
                .unwrap(),
                Extract { shift } if width(args[0]) <= 8 && size <= 8 => {
                    write!(out, "(({})(", ty(size)).unwrap();
                    pending.push(Text(format!(" >> {shift}))")));
                    pending.push(Value(args[0]));
                }
                StackAdjust { delta } => {
                    write!(out, "(({})(", ty(size)).unwrap();
                    pending.push(Text(format!(" + ({delta})))")));
                    pending.push(Value(args[0]));
                }
                Op(IntZext | IntSext | Cast | Copy)
                    if args.len() == 1 && size <= 8 && width(args[0]) <= 8 =>
                {
                    write!(out, "(({})", ty(size)).unwrap();
                    if node.kind == Op(IntSext) {
                        write!(out, "({})", signed(width(args[0]))).unwrap();
                    }
                    pending.push(Text(")".into()));
                    pending.push(Value(args[0]));
                }
                Op(op @ (BoolNegate | IntNegate | Int2Comp)) if args.len() == 1 && size <= 8 => {
                    let symbol = match op {
                        BoolNegate => "!",
                        IntNegate => "~",
                        _ => "-",
                    };
                    write!(out, "(({}){symbol}(uint64_t)", ty(size)).unwrap();
                    pending.push(Text(")".into()));
                    pending.push(Value(args[0]));
                }
                Op(op @ (IntLeft | IntRight))
                    if let &[a, b] = args.as_slice()
                        && let Constant(n) = self.values[&b].kind
                        && n < 64
                        && width(a) <= 8
                        && size <= 8 =>
                {
                    let symbol = if op == IntLeft { "<<" } else { ">>" };
                    write!(out, "(({})((uint64_t)", ty(size)).unwrap();
                    pending.push(Text(format!(" {symbol} {n}))")));
                    pending.push(Value(a));
                }
                Op(op)
                    if let &[a, b] = args.as_slice()
                        && let Some(symbol) = binary(op)
                        && width(a) <= 8
                        && width(b) <= 8
                        && size <= 8 =>
                {
                    let comparison = matches!(
                        op,
                        IntEqual
                            | IntNotequal
                            | IntLess
                            | IntLessequal
                            | IntSless
                            | IntSlessequal
                            | BoolAnd
                            | BoolOr
                            | BoolXor
                    );
                    let sign = matches!(op, IntSless | IntSlessequal);
                    out.push('(');
                    if !comparison {
                        // Prevent signed overflow when C promotes narrow products.
                        write!(out, "({})((uint64_t)", ty(size)).unwrap();
                    } else if sign {
                        write!(out, "({})", signed(width(a))).unwrap();
                    }
                    pending.push(Text(if comparison { ")" } else { "))" }.into()));
                    pending.push(Value(b));
                    pending.push(Text(if sign {
                        format!(" {symbol} ({})", signed(width(b)))
                    } else {
                        format!(" {symbol} ")
                    }));
                    pending.push(Value(a));
                }
                Op(_) | Extract { .. } => {
                    let name = match node.kind {
                        Op(op) => helper(op, size),
                        Extract { shift } => format!("extract_{shift}_{size}"),
                        _ => unreachable!(),
                    };
                    write!(out, "{name}(").unwrap();
                    pending.push(Text(")".into()));
                    for (i, &child) in args.iter().enumerate().rev() {
                        pending.push(Value(child));
                        if i > 0 {
                            pending.push(Text(", ".into()));
                        }
                    }
                }
                Phi { .. } | Result { .. } => unreachable!("lowered by statement recovery"),
            }
        }
        out
    }

    pub(super) fn assignment(&self, a: &Assignment) -> String {
        format!("v{} = {};", a.local, self.expr(a.value))
    }

    pub(super) fn condition(&self, id: ValueId, inverted: bool) -> String {
        let expr = self.expr(id);
        if inverted {
            format!("(!{expr})")
        } else if expr.starts_with('(') {
            expr
        } else {
            format!("({expr})")
        }
    }

    pub(super) fn operand(&self, e: &Effect, index: usize) -> String {
        if let Some((_, v)) = e.direct_reads.iter().find(|(i, _)| *i == index) {
            format!("load{}({:#x})", 8 * u64::from(v.size), v.offset)
        } else {
            self.expr(e.inputs[index])
        }
    }

    pub(super) fn effect_c(&self, e: &Effect) -> String {
        let args: Vec<_> = (0..e.inputs.len()).map(|i| self.operand(e, i)).collect();
        let size = e.output.map_or(0, |v| v.size);
        let mut rhs = match (e.opcode, args.as_slice()) {
            (Opcode::Copy, [source]) => source.clone(),
            (Opcode::Load, [_, addr])
                if self.values[&e.inputs[0]].kind == ExpressionKind::Constant(0) =>
            {
                format!("load{}({addr})", u64::from(size) * 8)
            }
            (Opcode::Store, [_, addr, value])
                if self.values[&e.inputs[0]].kind == ExpressionKind::Constant(0) =>
            {
                format!(
                    "store{}({addr}, {value})",
                    u64::from(self.values[&e.inputs[2]].storage.size) * 8
                )
            }
            _ => format!("{}({})", helper(e.opcode, size), args.join(", ")),
        };
        if let Some(id) = e.result {
            rhs = format!("v{id} = {rhs}");
        }
        if let Some(v) = e.output
            && !matches!(v.space, REGISTER | UNIQUE)
        {
            rhs = if v.space == RAM {
                format!("store{}({:#x}, {rhs})", u64::from(size) * 8, v.offset)
            } else {
                format!("write_space{}_{size}({:#x}, {rhs})", v.space, v.offset)
            };
        }
        format!("{rhs};")
    }
}

fn binary(op: Opcode) -> Option<&'static str> {
    use Opcode::*;
    Some(match op {
        IntAdd => "+",
        IntSub => "-",
        IntMult => "*",
        IntAnd => "&",
        IntOr => "|",
        IntXor | BoolXor => "^",
        IntEqual => "==",
        IntNotequal => "!=",
        IntLess | IntSless => "<",
        IntLessequal | IntSlessequal => "<=",
        BoolAnd => "&&",
        BoolOr => "||",
        _ => return None,
    })
}

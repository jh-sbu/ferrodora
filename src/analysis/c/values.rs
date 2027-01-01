use super::*;
use crate::pcode::Varnode;
use std::fmt::Write;

fn ty(size: u32) -> String {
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

impl Emitter<'_> {
    // A C pointer has the target's native address width. Keep other spaces
    // and non-native widths as machine integers.
    fn pointer(&self, t: RecoveredType) -> Option<&'static str> {
        let TypeKind::Pointer {
            space: RAM,
            pointee_size,
        } = t.kind
        else {
            return None;
        };
        let arch = self.function.instructions[&self.function.entry]
            .context
            .architecture();
        if !matches!(t.size, 2 | 4 | 8) || t.size != arch.pointer_size() {
            return None;
        }
        Some(match pointee_size {
            Some(1) => "uint8_t *",
            Some(2) => "uint16_t *",
            Some(4) => "uint32_t *",
            Some(8) => "uint64_t *",
            _ => "void *",
        })
    }

    pub(super) fn declare(&self, t: RecoveredType, name: &str) -> String {
        if let Some(ptr) = self.pointer(t) {
            return format!("{ptr}{name}");
        }
        let scalar = match t.kind {
            TypeKind::Signed if matches!(t.size, 1 | 2 | 4 | 8) => signed(t.size),
            TypeKind::Bool => "_Bool".into(),
            _ => ty(t.size),
        };
        format!("{scalar} {name}")
    }

    fn declared_type(&self, id: ValueId) -> Option<RecoveredType> {
        match self.statements.values[&id].kind {
            ExpressionKind::Local => self.types.values[id],
            ExpressionKind::Parameter(i) => Some(self.types.parameters[i]),
            _ => None,
        }
    }

    pub(super) fn assign_result(&self, id: ValueId, rhs: String) -> String {
        let cast = match self.pointer(self.types.values[id].unwrap()) {
            Some(ptr) => format!("({ptr})(uintptr_t)"),
            None => String::new(),
        };
        format!("v{id} = {cast}{rhs}")
    }

    pub(super) fn expr(&self, root: ValueId) -> String {
        self.expr_as(root, None)
    }

    // Use explicit tasks for long single-use expressions. Each operation
    // narrows its result before its parent uses it, even inside comparisons.
    pub(super) fn expr_as(&self, root: ValueId, dest: Option<RecoveredType>) -> String {
        enum Part {
            Native(ValueId),
            Text(String),
            Value(ValueId),
        }
        use ExpressionKind::*;
        use Opcode::*;
        use Part::*;
        let mut out = String::new();
        let same = dest.is_some() && dest == self.declared_type(root);
        if !same && let Some(ptr) = dest.and_then(|t| self.pointer(t)) {
            write!(out, "({ptr})(uintptr_t)").unwrap();
        }
        let mut pending = vec![if same { Native(root) } else { Value(root) }];
        while let Some(part) = pending.pop() {
            let (id, native) = match part {
                Text(s) => {
                    out.push_str(&s);
                    continue;
                }
                Native(id) => (id, true),
                Value(id) => {
                    // An inlined division/remainder expression already carries
                    // its own unsigned result wrapper.
                    if !self.inlined.contains_key(&id)
                        && let Some(t) = self.declared_type(id)
                    {
                        if self.pointer(t).is_some() {
                            out.push_str("(uintptr_t)");
                        } else if t.kind == TypeKind::Signed {
                            write!(out, "({})", ty(t.size)).unwrap();
                        }
                    }
                    (id, false)
                }
            };
            let node = &self.statements.values[&id];
            let size = node.storage.size;
            let args = &node.inputs;
            let width = |arg: ValueId| self.statements.values[&arg].storage.size;
            match node.kind {
                Local => {
                    if let Some(inlined) = self.inlined.get(&id) {
                        out.push_str(inlined);
                    } else {
                        write!(out, "v{id}").unwrap();
                    }
                }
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
                Extract { shift: 0 }
                    if let Parameter(i) = self.statements.values[&args[0]].kind
                        && self.types.parameters[i].size <= size =>
                {
                    pending.push(if native && self.types.parameters[i].size == size {
                        Native(args[0])
                    } else {
                        Value(args[0])
                    });
                }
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
                Select
                    if let &[cond, when_true, when_false] = args.as_slice()
                        && size <= 8
                        && width(when_true) <= 8
                        && width(when_false) <= 8 =>
                {
                    out.push_str("((");
                    pending.push(Text(")".into()));
                    pending.push(Value(when_false));
                    pending.push(Text(" : ".into()));
                    pending.push(Value(when_true));
                    pending.push(Text(") ? ".into()));
                    pending.push(Value(cond));
                }
                Op(IntZext | IntSext | Cast | Copy)
                    if args.len() == 1 && size <= 8 && width(args[0]) <= 8 =>
                {
                    write!(out, "(({})", ty(size)).unwrap();
                    let sext = node.kind == Op(IntSext);
                    if sext {
                        write!(out, "({})", signed(width(args[0]))).unwrap();
                    }
                    pending.push(Text(")".into()));
                    pending.push(if sext {
                        Native(args[0])
                    } else {
                        Value(args[0])
                    });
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
                        && width(a) <= 8
                        && width(b) <= 8
                        && size <= 8 =>
                {
                    let symbol = if op == IntLeft { "<<" } else { ">>" };
                    write!(out, "(({})((uint64_t)", ty(size)).unwrap();
                    if let Constant(n) = self.statements.values[&b].kind
                        && n < 64
                    {
                        pending.push(Text(format!(" {symbol} {n}))")));
                    } else {
                        pending.push(Text("))".into()));
                        pending.push(Value(b));
                        pending.push(Text(format!(" {symbol} ")));
                    }
                    pending.push(Value(a));
                }
                Op(IntSright)
                    if let &[a, b] = args.as_slice()
                        && matches!(width(a), 1 | 2 | 4 | 8)
                        && width(b) <= 8
                        && size == width(a) =>
                {
                    write!(out, "(({})(({})", ty(size), signed(size)).unwrap();
                    if let Constant(n) = self.statements.values[&b].kind
                        && n < 64
                    {
                        pending.push(Text(format!(" >> {n}))")));
                    } else {
                        pending.push(Text("))".into()));
                        pending.push(Value(b));
                        pending.push(Text(" >> ".into()));
                    }
                    pending.push(Native(a));
                }
                Op(IntCarry)
                    if let &[a, b] = args.as_slice()
                        && matches!(width(a), 1 | 2 | 4 | 8)
                        && width(b) == width(a) =>
                {
                    let w = width(a);
                    let max = u64::MAX >> (64 - 8 * w);
                    write!(out, "(({})", ty(w)).unwrap();
                    pending.push(Text("))".into()));
                    pending.push(Value(b));
                    pending.push(Text(format!(" > ({max:#x}ULL - ({})", ty(w))));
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
                    let pointers = matches!(op, IntEqual | IntNotequal)
                        && self.declared_type(a) == self.declared_type(b)
                        && self
                            .declared_type(a)
                            .and_then(|t| self.pointer(t))
                            .is_some();
                    let operand = if pointers || sign { Native } else { Value };
                    pending.push(operand(b));
                    pending.push(Text(if sign {
                        format!(" {symbol} ({})", signed(width(b)))
                    } else {
                        format!(" {symbol} ")
                    }));
                    pending.push(operand(a));
                }
                Op(_) | Extract { .. } | Select => {
                    let name = match node.kind {
                        Op(op) => helper(op, size),
                        Extract { shift } => format!("extract_{shift}_{size}"),
                        Select => format!("pcode_select_{size}"),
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
        format!(
            "v{} = {};",
            a.local,
            self.expr_as(a.value, self.types.values[a.local])
        )
    }

    pub(super) fn condition(&self, id: ValueId, inverted: bool) -> String {
        let expr = self.expr_as(id, self.declared_type(id));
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
        } else if index == 1 && matches!(e.opcode, Opcode::Load | Opcode::Store) {
            let id = e.inputs[index];
            self.expr_as(
                id,
                self.declared_type(id)
                    .filter(|&t| self.pointer(t).is_some()),
            )
        } else {
            self.expr(e.inputs[index])
        }
    }

    pub(super) fn div_rem_c(&self, e: &Effect) -> Option<String> {
        let size = e.output?.size;
        let &[a, b] = e.inputs.as_slice() else {
            return None;
        };
        let wa = self.statements.values[&a].storage.size;
        let wb = self.statements.values[&b].storage.size;
        if !matches!(size, 1 | 2 | 4 | 8) || wa > 8 || wb > 8 {
            return None;
        }
        let symbol = match e.opcode {
            Opcode::IntDiv | Opcode::IntSdiv => "/",
            Opcode::IntRem | Opcode::IntSrem => "%",
            _ => return None,
        };
        if matches!(e.opcode, Opcode::IntSdiv | Opcode::IntSrem) {
            if wa != size || wb != size {
                return None;
            }
            let st = signed(size);
            let lhs = self.expr_as(
                a,
                Some(RecoveredType {
                    size,
                    kind: TypeKind::Signed,
                }),
            );
            let rhs = self.expr_as(
                b,
                Some(RecoveredType {
                    size,
                    kind: TypeKind::Signed,
                }),
            );
            Some(format!(
                "(({})(({st}){lhs} {symbol} ({st}){rhs}))",
                ty(size)
            ))
        } else {
            let lhs = self.operand(e, 0);
            let rhs = self.operand(e, 1);
            Some(format!("(({})((uint64_t){lhs} {symbol} {rhs}))", ty(size)))
        }
    }

    pub(super) fn effect_c(&self, e: &Effect) -> String {
        let args: Vec<_> = (0..e.inputs.len()).map(|i| self.operand(e, i)).collect();
        let size = e.output.map_or(0, |v| v.size);
        let mut rhs = if let Some(div) = self.div_rem_c(e) {
            div
        } else {
            match (e.opcode, args.as_slice()) {
                (Opcode::Copy, [source]) => source.clone(),
                (Opcode::Load, [_, addr])
                    if self.statements.values[&e.inputs[0]].kind == ExpressionKind::Constant(0) =>
                {
                    format!("load{}({addr})", u64::from(size) * 8)
                }
                (Opcode::Store, [_, addr, value])
                    if self.statements.values[&e.inputs[0]].kind == ExpressionKind::Constant(0) =>
                {
                    format!(
                        "store{}({addr}, {value})",
                        u64::from(self.statements.values[&e.inputs[2]].storage.size) * 8
                    )
                }
                _ => format!("{}({})", helper(e.opcode, size), args.join(", ")),
            }
        };
        if let Some(id) = e.result {
            rhs = self.assign_result(id, rhs);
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

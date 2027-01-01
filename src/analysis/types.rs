//! Local type recovery over register and memory SSA.
use super::ssa::{Definition, Ssa, ValueId};
use super::{Function, Opcode, RAM, expressions};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeKind {
    /// No evidence, or incompatible uses of the same bits.
    Unknown,
    Signed,
    Unsigned,
    /// A proven zero-or-one result of a predicate.
    Bool,
    Pointer {
        space: u32,
        /// Access width in bytes, absent for mixed or unknown widths.
        pointee_size: Option<u32>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveredType {
    /// Machine width in bytes, including for widened predicates.
    pub size: u32,
    pub kind: TypeKind,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Types {
    /// Indexed by SSA value ID. Operations without storage have no type.
    pub values: Vec<Option<RecoveredType>>,
    /// Indexed by ABI argument number, including gaps in register use.
    pub parameters: Vec<RecoveredType>,
    /// Common ABI result across return sites, excluding the return address.
    pub return_type: Option<RecoveredType>,
}

impl fmt::Display for RecoveredType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            TypeKind::Unknown => write!(f, "unknown"),
            TypeKind::Signed => write!(f, "signed"),
            TypeKind::Unsigned => write!(f, "unsigned"),
            TypeKind::Bool => write!(f, "bool"),
            TypeKind::Pointer {
                space,
                pointee_size,
            } => {
                write!(f, "pointer(space={space}")?;
                if let Some(size) = pointee_size {
                    write!(f, ",access={size}")?;
                }
                write!(f, ")")
            }
        }?;
        write!(f, ":{}", self.size)
    }
}

impl Types {
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        for (i, ty) in self.parameters.iter().enumerate() {
            writeln!(out, "arg{i} {ty}")?;
        }
        match self.return_type {
            Some(ty) => writeln!(out, "return {ty}")?,
            None => writeln!(out, "return void")?,
        }
        for (id, ty) in self.values.iter().enumerate() {
            if let Some(ty) = ty {
                writeln!(out, "%{id} {ty}")?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Hint<T> {
    #[default]
    None,
    One(T),
    Mixed,
}

impl<T: Copy + Eq> Hint<T> {
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::None, x) | (x, Self::None) => x,
            (x, y) if x == y => x,
            _ => Self::Mixed,
        }
    }
}

// A predicate can join a literal zero or one. Any other possible source
// rules out _Bool, since converting to it would discard machine bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Range {
    #[default]
    Pending,
    ZeroOrOne,
    Predicate,
    Other,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Fact {
    signed: Hint<bool>,
    // Ordinary arithmetic carries weaker evidence than an explicit use
    // such as a signed comparison. Index signedness cannot erase a pointer.
    arithmetic: Hint<bool>,
    // Default for plain integer arithmetic. Never override explicit evidence.
    default_signed: bool,
    space: Hint<u32>,
    access: Hint<u32>,
    range: Range,
}

impl Fact {
    fn merge(&mut self, other: Fact) {
        self.signed = self.signed.join(other.signed);
        self.arithmetic = self.arithmetic.join(other.arithmetic);
        self.default_signed |= other.default_signed;
        self.space = self.space.join(other.space);
        self.access = self.access.join(other.access);
        self.range = self.range.max(other.range);
    }

    fn ty(self, size: u32) -> RecoveredType {
        use Hint::One;
        let kind = match (self.range, self.space, self.signed) {
            (Range::Predicate, _, _) => TypeKind::Bool,
            (_, One(space), Hint::None) => TypeKind::Pointer {
                space,
                pointee_size: match self.access {
                    One(n) => Some(n),
                    _ => None,
                },
            },
            (_, Hint::None, _) => match self.signed.join(self.arithmetic) {
                One(true) => TypeKind::Signed,
                One(false) => TypeKind::Unsigned,
                Hint::None if self.default_signed => TypeKind::Signed,
                _ => TypeKind::Unknown,
            },
            _ => TypeKind::Unknown,
        };
        RecoveredType { size, kind }
    }
}

#[derive(Clone, Copy)]
enum Edge {
    // Copies carry value ranges forward and usage constraints both ways.
    Copy,
    Use,
    Range,
    Address,
    Arithmetic,
}

impl Edge {
    fn transfer(self, fact: Fact) -> Fact {
        match self {
            Self::Copy => fact,
            Self::Use => Fact {
                range: Range::Pending,
                ..fact
            },
            Self::Range => Fact {
                range: fact.range,
                ..Fact::default()
            },
            Self::Arithmetic => Fact {
                arithmetic: fact.signed.join(fact.arithmetic),
                ..Fact::default()
            },
            Self::Address => Fact {
                space: fact.space,
                access: fact.access,
                ..Fact::default()
            },
        }
    }
}

pub(super) fn predicate_op(op: Opcode) -> bool {
    use Opcode::*;
    matches!(
        op,
        IntEqual
            | IntNotequal
            | IntSless
            | IntSlessequal
            | IntLess
            | IntLessequal
            | IntCarry
            | IntScarry
            | IntSborrow
            | BoolNegate
            | BoolXor
            | BoolAnd
            | BoolOr
            | FloatEqual
            | FloatNotequal
            | FloatLess
            | FloatLessequal
            | FloatNan
    )
}

struct Inference<'a> {
    ssa: &'a Ssa,
    facts: Vec<Fact>,
    edges: Vec<Vec<(ValueId, Edge)>>,
}

impl Function {
    /// Infer machine types without modifying the function or its signature.
    pub fn types(&self) -> Types {
        let ssa = &self.ssa;
        let n = ssa.values.len();
        let mut pass = Inference {
            ssa,
            facts: vec![Fact::default(); n],
            edges: vec![vec![]; n],
        };
        let live = ssa.live_values(self);
        let params = self.signature.as_ref().map_or(&[][..], |s| &s.parameters);
        let by_storage: HashMap<_, _> = params.iter().map(|p| (p.storage(), p.index)).collect();
        let mut inputs = vec![Fact::default(); params.len()];
        if self
            .signature
            .as_ref()
            .is_some_and(|s| s.convention.has_receiver())
            && params.first().is_some_and(|p| {
                p.size
                    == self.instructions[&self.entry]
                        .context
                        .architecture()
                        .pointer_size()
            })
        {
            inputs[0].space = Hint::One(RAM);
        }
        for (id, v) in ssa.values.iter().enumerate() {
            pass.seed(id, live[id]);
            if v.stack_offset.is_some() {
                pass.pointer(id, RAM, None);
            }
        }
        pass.solve();
        let mut values = Vec::with_capacity(n);
        for (id, v) in ssa.values.iter().enumerate() {
            values.push(v.storage.map(|storage| {
                let fact = pass.facts[id];
                let width = expressions::double_width_div(ssa, id)
                    .map_or(storage.size, |(_, _, _, half)| half);
                if v.definition == Definition::Input {
                    let param_index = by_storage.get(&storage).copied().or_else(|| {
                        (storage.space == super::REGISTER).then(|| {
                            params.iter().find_map(|p| {
                                let ps = p.storage();
                                (ps.space == super::REGISTER
                                    && ps.offset >= storage.offset
                                    && ps.offset + u64::from(ps.size)
                                        <= storage.offset + u64::from(storage.size))
                                .then_some(p.index)
                            })
                        })?
                    });
                    if let Some(i) = param_index {
                        inputs[i].merge(fact);
                        if params[i].size < storage.size {
                            for view in narrow_input_views(ssa, id, params[i].size) {
                                inputs[i].merge(pass.facts[view]);
                            }
                        }
                    } else if let Some((view, size)) = ssa.low_input_view(id)
                        && let Some(&i) = by_storage.get(&super::Varnode { size, ..storage })
                    {
                        inputs[i].merge(pass.facts[view]);
                    } else if storage.space == super::STACK
                        && let Some(i) = params.iter().find_map(|p| {
                            let ps = p.storage();
                            (ps.space == super::STACK
                                && ps.offset == storage.offset
                                && ps.size <= storage.size)
                                .then_some(p.index)
                        })
                    {
                        inputs[i].merge(fact);
                        if params[i].size < storage.size {
                            for view in narrow_input_views(ssa, id, params[i].size) {
                                inputs[i].merge(pass.facts[view]);
                            }
                        }
                    }
                }
                fact.ty(width)
            }));
        }
        let mut result = Fact::default();
        let mut size = None;
        if self.signature.as_ref().is_none_or(|s| s.has_return_value) {
            for &id in ssa.returns.values() {
                if let Some(storage) = ssa.values[id].storage {
                    result.merge(pass.facts[id]);
                    size = Some(storage.size);
                }
            }
        }
        Types {
            values,
            parameters: params.iter().map(|p| inputs[p.index].ty(p.size)).collect(),
            return_type: size.map(|n| result.ty(n)),
        }
    }
}

impl Ssa {
    pub(super) fn live_values(&self, function: &Function) -> Vec<bool> {
        let ssa = self;
        // Dead flag calculations frequently test the same operands for both
        // signed and unsigned overflow. Only live uses constrain their inputs.
        let mut live = vec![false; ssa.values.len()];
        let mut work = Vec::new();
        for (&(pc, index), &id) in &ssa.operations {
            if expressions::is_effect(&function.instructions[&pc].ops[index]) {
                work.push(id);
            }
        }
        // A scratch register used by a void setter is not a live result.
        if function
            .signature
            .as_ref()
            .is_none_or(|sig| sig.has_return_value)
        {
            work.extend(ssa.returns.values().copied());
        }
        work.extend(ssa.call_inputs.values().flatten().copied());
        while let Some(id) = work.pop() {
            if !std::mem::replace(&mut live[id], true) {
                if let Some((_, a, b, _)) = expressions::double_width_div(ssa, id) {
                    work.push(a);
                    work.push(b);
                } else if let Some((a, b)) = narrow_mul_operands(ssa, id) {
                    work.push(a);
                    work.push(b);
                } else if let Some(src) =
                    original_view(ssa, id).or_else(|| expressions::arithmetic_alias(ssa, id))
                {
                    work.push(src);
                } else {
                    work.extend(&ssa.values[id].inputs);
                }
            }
        }

        live
    }
}

// Low-half truncation of an extended multiply (e.g. x86-32 IMUL lifting
// through 64-bit INT_SEXT) does not depend on the extension signedness.
fn narrow_mul_operands(ssa: &Ssa, id: ValueId) -> Option<(ValueId, ValueId)> {
    let value = &ssa.values[id];
    let size = value.storage?.size;
    let src = match (&value.definition, value.inputs.as_slice()) {
        (Definition::Extract { shift: 0 }, &[src]) => src,
        (
            Definition::Op {
                opcode: Opcode::Subpiece,
                ..
            },
            &[src, off],
        ) if ssa.values[off].constant == Some(0) => src,
        _ => return None,
    };
    let mul = &ssa.values[src];
    if !matches!(
        mul.definition,
        Definition::Op {
            opcode: Opcode::IntMult,
            ..
        }
    ) || mul.storage?.size <= size
    {
        return None;
    }
    let &[lhs, rhs] = mul.inputs.as_slice() else {
        return None;
    };
    let unwrap = |ext_id: ValueId| {
        let ext = &ssa.values[ext_id];
        matches!(
            ext.definition,
            Definition::Op {
                opcode: Opcode::IntSext | Opcode::IntZext,
                ..
            }
        )
        .then(|| ext.inputs.first().copied())
        .flatten()
        .filter(|&orig| ssa.values[orig].storage.is_some_and(|s| s.size == size))
    };
    Some((unwrap(lhs)?, unwrap(rhs)?))
}

// Collect zero-offset narrow views of a parameter reached through copies or
// forwarded stack loads so narrowed parameters inherit their narrow-use types.
fn narrow_input_views(ssa: &Ssa, root: ValueId, target_size: u32) -> Vec<ValueId> {
    let mut out = Vec::new();
    let mut work = vec![root];
    let mut seen = std::collections::HashSet::from([root]);
    while let Some(cur) = work.pop() {
        for &user in &ssa.values[cur].users {
            if !seen.insert(user) {
                continue;
            }
            let u = &ssa.values[user];
            match u.definition {
                Definition::Extract { shift: 0 }
                    if u.storage.is_some_and(|s| s.size == target_size) =>
                {
                    out.push(user);
                }
                Definition::Op {
                    opcode: Opcode::Subpiece,
                    ..
                } if u.inputs.first() == Some(&cur)
                    && u.inputs.get(1).and_then(|&o| ssa.values[o].constant) == Some(0)
                    && u.storage.is_some_and(|s| s.size == target_size) =>
                {
                    out.push(user);
                }
                Definition::Op {
                    opcode: Opcode::Copy | Opcode::Cast,
                    ..
                } => work.push(user),
                Definition::Op {
                    opcode: Opcode::Load,
                    ..
                } if u.inputs.get(2) == Some(&cur) => work.push(user),
                _ => {}
            }
        }
    }
    out
}

// A write to a subregister may implicitly extend it to the parent register.
// Reading back just those low bits gives no evidence about signedness.
fn original_view(ssa: &Ssa, id: ValueId) -> Option<ValueId> {
    let value = &ssa.values[id];
    if !matches!(value.definition, Definition::Extract { shift: 0 }) {
        return None;
    }
    let parent = &ssa.values[value.inputs[0]];
    if let Definition::Op {
        opcode: Opcode::IntSext | Opcode::IntZext,
        ..
    } = parent.definition
        && let &[src] = parent.inputs.as_slice()
        && ssa.values[src].storage?.size == value.storage?.size
    {
        return Some(src);
    }
    None
}

impl Inference<'_> {
    fn size(&self, id: ValueId) -> u32 {
        self.ssa.values[id].storage.map_or(0, |s| s.size)
    }

    fn pointer(&mut self, id: ValueId, space: u32, size: Option<u32>) {
        let fact = &mut self.facts[id];
        fact.space = fact.space.join(Hint::One(space));
        if let Some(size) = size {
            fact.access = fact.access.join(Hint::One(size));
        }
    }

    fn address_pair(&mut self, a: ValueId, b: ValueId) {
        if self.size(a) == self.size(b) {
            self.edges[a].push((b, Edge::Address));
            self.edges[b].push((a, Edge::Address));
        }
    }

    fn copy(&mut self, dst: ValueId, src: ValueId) {
        if self.size(dst) == self.size(src) {
            self.edges[src].push((dst, Edge::Copy));
            self.edges[dst].push((src, Edge::Use));
            self.facts[dst].range = Range::Pending;
        }
    }

    fn seed(&mut self, id: ValueId, live: bool) {
        use Opcode::*;
        let v = &self.ssa.values[id];
        let args = v.inputs.as_slice();
        self.facts[id].range = match v.constant {
            Some(0 | 1) => Range::ZeroOrOne,
            _ => Range::Other,
        };
        let op = match v.definition {
            Definition::Phi { .. } => {
                let mut has_zero = false;
                let mut has_one = false;
                let mut all_bool_const = !args.is_empty();
                for &src in args {
                    match self.ssa.values[src].constant {
                        Some(0) => has_zero = true,
                        Some(1) => has_one = true,
                        _ => all_bool_const = false,
                    }
                    self.copy(id, src);
                }
                if all_bool_const && has_zero && has_one {
                    self.facts[id].range = Range::Predicate;
                }
                return;
            }
            Definition::Select { .. } => {
                if let &[_, t, f] = args {
                    let mut has_zero = false;
                    let mut has_one = false;
                    let mut all_bool_const = true;
                    for src in [t, f] {
                        match self.ssa.values[src].constant {
                            Some(0) => has_zero = true,
                            Some(1) => has_one = true,
                            _ => all_bool_const = false,
                        }
                        self.copy(id, src);
                    }
                    if all_bool_const && has_zero && has_one {
                        self.facts[id].range = Range::Predicate;
                    }
                }
                return;
            }
            Definition::Op { opcode, .. } => opcode,
            Definition::Extract { shift: 0 } => {
                if let Some(src) = original_view(self.ssa, id) {
                    self.copy(id, src);
                    return;
                }
                if let Some((div_op, _, _, half)) = expressions::double_width_div(self.ssa, args[0])
                    && self.size(id) == half
                {
                    let signed = matches!(div_op, IntSdiv | IntSrem);
                    self.facts[id].signed = self.facts[id].signed.join(Hint::One(signed));
                    return;
                }
                if let Some((a, b)) = narrow_mul_operands(self.ssa, id) {
                    self.edges[a].push((id, Edge::Arithmetic));
                    self.edges[b].push((id, Edge::Arithmetic));
                    if live && v.constant.is_none() {
                        self.facts[id].default_signed = true;
                    }
                    return;
                }
                self.facts[id].range = Range::Pending;
                self.edges[args[0]].push((id, Edge::Range));
                return;
            }
            _ => return,
        };
        if let Some((div_op, a, b, _)) = expressions::double_width_div(self.ssa, id) {
            let signed = matches!(div_op, IntSdiv | IntSrem);
            self.facts[id].signed = self.facts[id].signed.join(Hint::One(signed));
            if live {
                for input in [a, b] {
                    self.facts[input].signed = self.facts[input].signed.join(Hint::One(signed));
                }
            }
            return;
        }
        if let Some(src) = expressions::identity(op, args, |i| self.ssa.values[i].constant)
            .or_else(|| expressions::arithmetic_alias(self.ssa, id))
            && self.size(id) == self.size(src)
        {
            self.copy(id, src);
            return;
        }
        if predicate_op(op) {
            self.facts[id].range = Range::Predicate;
        }
        match (op, args) {
            (Load | Store, &[space, address, ..]) => {
                if let Some(space) = self.ssa.values[space]
                    .constant
                    .and_then(|n| u32::try_from(n).ok())
                {
                    let size = if op == Store {
                        self.size(args[2])
                    } else {
                        self.size(id)
                    };
                    self.pointer(address, space, Some(size));
                }
                // Memory SSA supplies an exact reaching version as LOAD's
                // third input. STORE's third input is the data, never an alias.
                if op == Load
                    && let Some(&src) = args.get(2)
                {
                    self.copy(id, src);
                }
            }
            (Ptradd | Ptrsub, &[base, ..]) => {
                self.pointer(id, RAM, None);
                self.address_pair(id, base);
            }
            (IntAdd | IntSub, &[a, b]) if v.stack_offset.is_none() => {
                // Ghidra defaults unconstrained sums and differences to
                // signed integers. An address displacement or a dead flags
                // computation is not evidence about the parameter types.
                if live
                    && v.constant.is_none()
                    && args
                        .iter()
                        .all(|&src| self.ssa.values[src].stack_offset.is_none())
                {
                    self.facts[id].default_signed = true;
                    for &src in args {
                        if self.ssa.values[src].constant.is_none() {
                            self.facts[src].default_signed = true;
                        }
                    }
                }
                // Distinct known stack offsets have independent access widths.
                // Propagate an address through a displacement, never into
                // an index or both inputs of an ambiguous sum.
                let offset = |i: ValueId| {
                    let value = &self.ssa.values[i];
                    value.constant.is_some()
                        || matches!(
                            value.definition,
                            Definition::Op {
                                opcode: IntMult | IntLeft | IntZext | IntSext,
                                ..
                            }
                        )
                };
                match (offset(a), offset(b)) {
                    (false, true) => self.address_pair(id, a),
                    (true, false) if op == IntAdd => self.address_pair(id, b),
                    _ => {}
                }
            }
            (Int2Comp, &[a]) if live && v.constant.is_none() => {
                self.facts[id].default_signed = true;
                if self.ssa.values[a].constant.is_none() {
                    self.facts[a].default_signed = true;
                }
            }
            (IntMult, &[a, b])
                if live
                    && v.constant.is_none()
                    && args.iter().all(|&src| {
                        let value = &self.ssa.values[src];
                        value.constant.is_none() && value.stack_offset.is_none()
                    }) =>
            {
                for i in [id, a, b] {
                    self.facts[i].default_signed = true;
                }
            }
            (IntEqual | IntNotequal, &[a, b]) if live => self.address_pair(a, b),
            // An odd mask preserves both possible values of a predicate.
            (IntAnd, &[src, mask])
                if self.ssa.values[mask].constant.is_some_and(|n| n & 1 != 0) =>
            {
                self.facts[id].range = Range::Pending;
                self.edges[src].push((id, Edge::Range));
            }
            (Subpiece, &[src, off]) if self.ssa.values[off].constant == Some(0) => {
                if let Some((div_op, _, _, half)) = expressions::double_width_div(self.ssa, src)
                    && self.size(id) == half
                {
                    let signed = matches!(div_op, IntSdiv | IntSrem);
                    self.facts[id].signed = self.facts[id].signed.join(Hint::One(signed));
                    return;
                }
                if let Some((a, b)) = narrow_mul_operands(self.ssa, id) {
                    self.edges[a].push((id, Edge::Arithmetic));
                    self.edges[b].push((id, Edge::Arithmetic));
                    if live && v.constant.is_none() {
                        self.facts[id].default_signed = true;
                    }
                    return;
                }
                if live
                    && matches!(
                        self.ssa.values[src].definition,
                        Definition::Op {
                            opcode: IntAdd | IntSub | IntMult | Int2Comp,
                            ..
                        }
                    )
                {
                    self.edges[src].push((id, Edge::Arithmetic));
                    if self.ssa.values[src].stack_offset.is_none()
                        && self.ssa.values[src].constant.is_none()
                    {
                        self.facts[id].default_signed = true;
                    }
                }
                self.facts[id].range = Range::Pending;
                self.edges[src].push((id, Edge::Range));
            }
            (IntZext | IntSext, &[src]) => {
                self.facts[id].range = Range::Pending;
                self.edges[src].push((id, Edge::Range));
            }
            _ => {}
        }

        if matches!(op, IntAdd | IntSub | IntMult | Int2Comp) {
            for &src in args {
                if self.size(src) == self.size(id) {
                    self.edges[src].push((id, Edge::Arithmetic));
                }
            }
        }

        if v.constant.is_some() {
            return;
        }
        let signed = match op {
            IntSless | IntSlessequal | IntScarry | IntSborrow | IntSdiv | IntSrem | IntSright
            | IntSext => true,
            IntLess | IntLessequal | IntCarry | IntDiv | IntRem | IntRight | IntZext => false,
            _ => return,
        };
        if self.facts[id].range != Range::Predicate {
            self.facts[id].signed = self.facts[id].signed.join(Hint::One(signed));
        }
        if live {
            for (slot, &input) in args.iter().enumerate() {
                let sign = signed && !(slot == 1 && op == IntSright);
                let hint = &mut self.facts[input].signed;
                *hint = hint.join(Hint::One(sign));
            }
        }
    }

    fn solve(&mut self) {
        // Each field can only move up its finite lattice. Send changes along
        // individual edges so a wide loop phi never rescans all predecessors.
        let mut pending: VecDeque<_> = (0..self.facts.len()).collect();
        while let Some(id) = pending.pop_front() {
            for &(dst, edge) in &self.edges[id] {
                let old = self.facts[dst];
                let update = edge.transfer(self.facts[id]);
                self.facts[dst].merge(update);
                if self.facts[dst] != old {
                    pending.push_back(dst);
                }
            }
        }
    }
}

//! Structured C output over recovered statements and the stabilized CFG.
mod lower;
mod switch;
mod values;

use super::ssa::ValueId;
use super::*;
use std::collections::{BTreeMap, BTreeSet};

// Bound indentation as well as the call stack. Deeper regions remain
// representable with labels and gotos. Straight-line paths are iterative.
const MAX_DEPTH: usize = 32;

#[derive(Default)]
struct Block {
    code: Vec<String>,
    condition: Option<ValueId>,
    inverted: bool,
    taken: Vec<String>,
    indirect: Option<ValueId>,
}

struct Emitter<'a> {
    function: &'a Function,
    structure: ControlFlowStructure<'a>,
    statements: Statements,
    types: Types,
    blocks: BTreeMap<u64, Block>,
    switches: BTreeMap<u64, switch::Dispatch>,
    inlined: BTreeMap<ValueId, String>,
    omitted: BTreeSet<ValueId>,
    seen: BTreeSet<u64>,
    labels: BTreeSet<u64>,
    declarations: Vec<String>,
    lines: Vec<Line>,
}

enum Line {
    Label(usize, u64),
    Code(usize, String),
}

impl Function {
    /// Return the structured C for this function, including its final newline.
    /// Use [`Self::write_c`] to stream the same output to a writer.
    ///
    /// ```
    /// use ferrodora::{analysis::analyze, program::Program};
    ///
    /// let program = Program::from_raw(&[0xb8, 42, 0, 0, 0, 0xc3], 0)?;
    /// let function = analyze(&program, 0)?;
    /// assert!(function.decompile().contains("return 0x2a;"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn decompile(&self) -> String {
        let mut bytes = Vec::new();
        self.write_c(&mut bytes)
            .expect("writing to a Vec cannot fail");
        String::from_utf8(bytes).expect("the C emitter writes UTF-8 text")
    }

    /// Write C using recovered types, fixed-width arithmetic and symbolic helpers
    /// for machine operations without a portable C equivalent.
    pub fn write_c(&self, out: &mut impl Write) -> io::Result<()> {
        let mut c = Emitter {
            function: self,
            structure: self.structure(),
            statements: self.statements(),
            types: self.types(),
            blocks: BTreeMap::new(),
            switches: BTreeMap::new(),
            inlined: BTreeMap::new(),
            omitted: BTreeSet::new(),
            seen: BTreeSet::new(),
            labels: BTreeSet::new(),
            declarations: vec![],
            lines: vec![],
        };
        // A scratch saves the RHS for a single merge destination. It has no
        // SSA definition of its own, but must use the destination's C type.
        for a in c.statements.edges.values().flatten() {
            if c.statements.locals.get(&a.value) == Some(&LocalKind::Scratch) {
                c.types
                    .values
                    .resize(c.types.values.len().max(a.value + 1), None);
                c.types.values[a.value] = c.types.values[a.local];
            }
        }
        c.prepare();
        c.copies(None, self.entry, 1);
        c.path(self.entry, None, 1, false);
        // An unstructured transfer may leave an entire region out of line.
        for &start in self.blocks.keys() {
            if !c.seen.contains(&start) {
                c.path(start, None, 1, false);
            }
        }
        c.write(out)
    }
}

impl Emitter<'_> {
    fn write(&self, out: &mut impl Write) -> io::Result<()> {
        let f = self.function;
        let name = format!("sub_{:x}", f.entry);
        let result = match self.types.return_type {
            Some(ty) => self.declare(ty, &name),
            None => format!("void {name}"),
        };
        let mut params = vec![];
        for (i, &ty) in self.types.parameters.iter().enumerate() {
            params.push(self.declare(ty, &format!("arg{i}")));
        }
        if params.is_empty() {
            params.push("void".into());
        }
        writeln!(out, "{result}({}) {{", params.join(", "))?;
        for &id in self.statements.locals.keys() {
            if !self.omitted.contains(&id) {
                let ty = self.types.values[id].unwrap();
                writeln!(out, "    {};", self.declare(ty, &format!("v{id}")))?;
            }
        }
        for declaration in &self.declarations {
            writeln!(out, "    {declaration}")?;
        }
        if self.uses_sp() {
            let (total, below) = self.stack_frame_layout();
            writeln!(out, "    uint8_t _stack[{total:#x}];")?;
            writeln!(out, "    uintptr_t sp = (uintptr_t)(_stack + {below:#x});")?;
        }
        for line in &self.lines {
            match line {
                Line::Code(depth, code) => writeln!(out, "{}{code}", "    ".repeat(*depth))?,
                Line::Label(depth, pc) if self.labels.contains(pc) => {
                    writeln!(out, "{}L_{pc:x}: ;", "    ".repeat(depth - 1))?
                }
                _ => {}
            }
        }
        writeln!(out, "}}")
    }

    fn uses_sp(&self) -> bool {
        let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        self.lines.iter().any(|line| {
            let Line::Code(_, code) = line else {
                return false;
            };
            let bytes = code.as_bytes();
            let mut pos = 0;
            while let Some(rel) = code[pos..].find("sp") {
                let start = pos + rel;
                let end = start + 2;
                let left_ok = start == 0 || !is_ident(bytes[start - 1]);
                let right_ok = end == bytes.len() || !is_ident(bytes[end]);
                if left_ok && right_ok {
                    return true;
                }
                pos = end;
            }
            false
        })
    }

    fn stack_frame_layout(&self) -> (u64, u64) {
        let mut min_off = self.function.frame.min_offset;
        let mut max_off = self.function.frame.max_offset;
        for node in self.statements.values.values() {
            if let ExpressionKind::StackAddress(off) = node.kind {
                min_off = min_off.min(off);
                max_off = max_off.max(off);
            }
        }
        let below = (min_off.min(0).unsigned_abs().saturating_add(64)).next_multiple_of(16);
        let above = (max_off.max(0) as u64)
            .saturating_add(32)
            .next_multiple_of(16);
        (below.saturating_add(above), below)
    }

    fn line(&mut self, depth: usize, text: impl Into<String>) {
        self.lines.push(Line::Code(depth, text.into()));
    }

    fn body(&mut self, pc: u64, depth: usize) {
        for code in std::mem::take(&mut self.blocks.get_mut(&pc).unwrap().code) {
            self.line(depth, code);
        }
    }

    fn copies(&mut self, from: Option<u64>, to: u64, depth: usize) {
        // A branch-likely delay slot executes only on the taken edge.
        if let Some(start) = from
            && self.function.blocks[&start].jump == Some(to)
        {
            for line in &self.blocks[&start].taken {
                self.lines.push(Line::Code(depth, line.clone()));
            }
        }
        for a in &self.statements.edges[&(from, to)] {
            if !self.omitted.contains(&a.local) {
                self.lines.push(Line::Code(depth, self.assignment(a)));
            }
        }
    }

    fn goto(&mut self, to: u64, depth: usize) {
        self.labels.insert(to);
        self.line(depth, format!("goto L_{to:x};"));
    }

    // Constant propagation can leave a diamond with no surviving work.
    // Skip only single-entry, straight-line arms with no edge copies.
    fn empty_arm(&self, head: u64, arm: u64, join: Option<u64>) -> bool {
        if self.statements.edges[&(Some(head), arm)]
            .iter()
            .any(|a| !self.omitted.contains(&a.local))
            || (self.function.blocks[&head].jump == Some(arm)
                && !self.blocks[&head].taken.is_empty())
        {
            return false;
        }
        if Some(arm) == join {
            return true;
        }
        let Some(end) = join else { return false };
        self.function.ssa.predecessors[&arm] == [head]
            && self.blocks[&arm].code.is_empty()
            && self.function.blocks[&arm].successors().eq([end])
            && self.statements.edges[&(Some(arm), end)]
                .iter()
                .all(|a| self.omitted.contains(&a.local))
    }

    // True means execution can fall through to stop. Every other path
    // ends in a transfer. Labels are printed only for referenced blocks.
    fn path(
        &mut self,
        mut pc: u64,
        stop: Option<u64>,
        depth: usize,
        mut inside_loop: bool,
    ) -> bool {
        loop {
            if !inside_loop && Some(pc) == stop {
                return true;
            }
            if !inside_loop && !self.seen.insert(pc) {
                self.goto(pc, depth);
                return false;
            }
            if !inside_loop {
                self.lines.push(Line::Label(depth, pc));
            }
            if !inside_loop
                && depth < MAX_DEPTH
                && self.structure.loops.contains_key(&pc)
                && let Some(next) = self.emit_loop(pc, depth)
            {
                let Some(next) = next else { return false };
                pc = next;
                continue;
            }
            inside_loop = false;
            self.body(pc, depth);
            let b = &self.function.blocks[&pc];
            if let Some(switch) = self.dispatch(pc) {
                let Some(join) = self.emit_switch(pc, switch, depth) else {
                    return false;
                };
                pc = join;
                continue;
            }
            let next = match (b.jump, b.fallthrough) {
                (Some(t), Some(f)) if t != f => {
                    let cond = self.blocks[&pc].condition;
                    if depth < MAX_DEPTH
                        && let Some(region) = self.structure.conditionals.get(&pc)
                    {
                        let join = region.join;
                        let empty_t = self.empty_arm(pc, t, join);
                        let empty_f = self.empty_arm(pc, f, join);
                        for (arm, empty) in [(t, empty_t), (f, empty_f)] {
                            if empty && Some(arm) != join {
                                self.seen.insert(arm);
                            }
                        }
                        if empty_t && empty_f {
                            pc = join.unwrap();
                            continue;
                        }
                        let (first, second) = if empty_t { (f, t) } else { (t, f) };
                        let test = self.test(pc, cond, empty_t);
                        self.line(depth, format!("if {test} {{"));
                        self.copies(Some(pc), first, depth + 1);
                        self.path(first, join, depth + 1, false);
                        if !empty_t && !empty_f {
                            self.line(depth, "} else {");
                            self.copies(Some(pc), second, depth + 1);
                            self.path(second, join, depth + 1, false);
                        }
                        self.line(depth, "}");
                        let Some(join) = join else { return false };
                        pc = join;
                        continue;
                    }
                    let test = self.test(pc, cond, false);
                    self.line(depth, format!("if {test} {{"));
                    self.copies(Some(pc), t, depth + 1);
                    self.goto(t, depth + 1);
                    self.line(depth, "}");
                    f
                }
                (Some(t), _) | (_, Some(t)) => t,
                (None, None) => {
                    if let Some(id) = self.blocks[&pc].indirect {
                        self.line(depth, format!("jump_indirect({});", self.expr(id)));
                    }
                    return false;
                }
            };
            self.copies(Some(pc), next, depth);
            pc = next;
        }
    }

    fn test(&self, pc: u64, cond: Option<ValueId>, inverted: bool) -> String {
        match cond {
            Some(id) => self.condition(id, inverted ^ self.blocks[&pc].inverted),
            None => format!("({}branch_taken({pc:#x}))", if inverted { "!" } else { "" }),
        }
    }
}

impl Emitter<'_> {
    // Only structure loops with a single test controlling the exit. Other
    // exits keep their original branch targets through the ordinary path walk.
    fn emit_loop(&mut self, head: u64, depth: usize) -> Option<Option<u64>> {
        let mut exits = self.structure.loop_exits(head);
        let first = exits.next();
        if exits.next().is_some() {
            return None;
        }
        drop(exits);
        let Some((test, exit)) = first else {
            self.line(depth, "while (1) {");
            self.path(head, Some(head), depth + 1, true);
            self.line(depth, "}");
            return Some(None);
        };
        let b = &self.function.blocks[&test];
        let (taken, fall) = (b.jump?, b.fallthrough?);
        let inside = if taken == exit { fall } else { taken };
        let cond = self.blocks[&test].condition?;
        let repeat = self.test(test, Some(cond), taken == exit);
        if test == head && inside != head {
            if self.blocks[&head].code.is_empty() {
                self.line(depth, format!("while {repeat} {{"));
            } else {
                self.line(depth, "while (1) {");
                self.body(head, depth + 1);
                let leave = self.test(test, Some(cond), taken != exit);
                self.line(depth + 1, format!("if {leave} break;"));
            }
            self.copies(Some(head), inside, depth + 1);
            self.path(inside, Some(head), depth + 1, false);
            self.line(depth, "}");
        } else if inside == head && self.structure.loops[&head].latches == [test] {
            let copies = self.statements.edges[&(Some(test), head)]
                .iter()
                .any(|a| !self.omitted.contains(&a.local))
                || !self.blocks[&test].taken.is_empty();
            if copies {
                self.declarations.push(format!("_Bool repeat_{head:x};"));
            }
            self.line(depth, "do {");
            if head != test {
                self.path(head, Some(test), depth + 1, true);
                self.seen.insert(test);
                self.lines.push(Line::Label(depth + 1, test));
            }
            self.body(test, depth + 1);
            if copies {
                // The latch condition reads the old values. Do not update
                // loop-carried locals along the exit edge.
                self.line(depth + 1, format!("repeat_{head:x} = {repeat};"));
                self.line(depth + 1, format!("if (repeat_{head:x}) {{"));
                self.copies(Some(test), head, depth + 2);
                self.line(depth + 1, "}");
                self.line(depth, format!("}} while (repeat_{head:x});"));
            } else {
                self.line(depth, format!("}} while {repeat};"));
            }
        } else {
            return None;
        }
        self.copies(Some(test), exit, depth);
        Some(Some(exit))
    }
}

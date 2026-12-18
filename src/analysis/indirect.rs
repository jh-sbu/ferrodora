//! Resolve computed transfers from the SSA operands of CALLIND and BRANCHIND.
//! Raw instruction flow stays intact for callers inspecting the lift.
use super::{Flow, Function, Instruction, JumpTable, LiftContext, ssa};
use crate::pcode::Opcode;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Indirect {
    Unknown,
    Table(JumpTable),
    /// The destination is known but cannot be decoded as part of this function.
    InvalidJump(u64),
    Target {
        address: u64,
        context: LiftContext,
    },
}

impl Indirect {
    pub fn target(&self) -> Option<u64> {
        match self {
            Self::Target { address, .. } => Some(*address),
            _ => None,
        }
    }
}

impl Function {
    pub(super) fn resolve(
        &self,
        program: &crate::program::Program<'_>,
        pc: u64,
        ins: &Instruction,
        visits: &mut usize,
    ) -> Option<Indirect> {
        let arch = ins.context.architecture();
        let mut context = ins.fallthrough_context;
        for (index, op) in ins.ops.iter().enumerate() {
            let operand = |i: usize| {
                let id = self.ssa.operations[&(pc, index)];
                let input = *self.ssa.values[id].inputs.get(i)?;
                self.ssa.values[input].constant
            };
            if ssa::mode_change(arch, op) {
                let alternate = operand(1)? != 0;
                context = LiftContext::new(if arch.is_arm() {
                    arch.arm_with_tmode(alternate)
                } else {
                    arch.mips_with_isa_mode(alternate)
                });
            }
            if matches!(op.opcode, Opcode::Branchind | Opcode::Callind) {
                if op.opcode == Opcode::Branchind && operand(0).is_none() {
                    let id = self.ssa.operations[&(pc, index)];
                    return self
                        .jump_table(program, pc, self.ssa.values[id].inputs[0], visits)
                        .map(Indirect::Table);
                }
                let address = arch.truncate_address(operand(0)?);
                return Some(Indirect::Target { address, context });
            }
        }
        None
    }

    pub(super) fn call(&self, pc: u64, ins: &Instruction) -> Option<(u64, LiftContext)> {
        if !matches!(ins.flow, Flow::Call { .. }) {
            return None;
        }
        if let Some(Indirect::Target { address, context }) = self.indirect.get(&pc) {
            return Some((*address, *context));
        }
        Some((ins.flow.call_target()?, ins.target_context?))
    }

    pub fn unknown_calls(&self) -> impl Iterator<Item = u64> + '_ {
        self.indirect.iter().filter_map(|(&pc, transfer)| {
            (matches!(self.instructions[&pc].flow, Flow::Call { .. })
                && *transfer == Indirect::Unknown)
                .then_some(pc)
        })
    }
}

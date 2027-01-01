//! Reachable basic blocks and constant returns for a known function entry.
use super::{
    Abi, CallingConvention, Flow, FunctionSignature, Indirect, Instruction, LiftContext,
    architecture,
    ssa::{Ssa, StackFrame},
};
use crate::address::AddressSet;
use crate::program::Program;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::{self, Write};

/// A conditional block has both edges, even if their destinations coincide.
/// A return has neither.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BasicBlock {
    /// Inclusive end, including any delay slot.
    pub end: u64,
    /// Known jump destination, taken when a branch condition holds.
    pub jump: Option<u64>,
    /// Sequential destination, after any delay slot.
    pub fallthrough: Option<u64>,
    /// Sorted, distinct dispatch destinations for a jump table.
    pub switch: Vec<u64>,
}

impl BasicBlock {
    /// Distinct successor block starts, jump first.
    pub fn successors(&self) -> impl Iterator<Item = u64> {
        self.jump
            .into_iter()
            .chain(self.fallthrough.filter(|&next| Some(next) != self.jump))
            .chain(self.switch.iter().copied())
    }
}

#[derive(Debug)]
pub struct Function {
    pub entry: u64,
    pub instructions: BTreeMap<u64, Instruction>,
    pub body: AddressSet,
    /// Reachable basic blocks keyed by start address.
    pub blocks: BTreeMap<u64, BasicBlock>,
    /// Computed jumps and calls keyed by instruction address.
    pub indirect: BTreeMap<u64, Indirect>,
    pub ssa: Ssa,
    /// Stack pointer bounds and recovered stack slots.
    pub frame: StackFrame,
    /// Recovered calling convention, parameters, return presence and preserved registers.
    pub signature: Option<FunctionSignature>,
    /// A constant shared by all reachable returns, if known.
    pub return_value: Option<u64>,
}

/// Follow both arms of direct branches and assume calls return.
/// Only the return site is followed for calls. Each reachable instruction
/// must decode in a single context and have supported control flow.
pub fn analyze(program: &Program<'_>, entry: u64) -> Result<Function, Box<dyn Error>> {
    let context = LiftContext::new(architecture(program, entry)?);
    analyze_in_context(program, entry, context, &mut AnalysisState::default())
}

/// Analyze a function and its call sites using an explicit, architecture-compatible ABI.
pub fn analyze_with_convention(
    program: &Program<'_>,
    entry: u64,
    convention: CallingConvention,
) -> Result<Function, Box<dyn Error>> {
    analyze_with_target(
        program,
        entry,
        architecture(program, entry)?,
        Some(convention),
    )
}

/// Select a RISC-V language profile that the ELF machine and class alone
/// cannot distinguish. Reject overrides that change the processor or width.
pub fn analyze_with_language(
    program: &Program<'_>,
    entry: u64,
    language: &str,
    convention: Option<CallingConvention>,
) -> Result<Function, Box<dyn Error>> {
    use super::Architecture::*;
    let arch = match language {
        "RISCV:LE:32:default" => RiscV32,
        "RISCV:LE:32:AndeStar_v5" => RiscV32AndeStarV5,
        "RISCV:LE:32:RV32I" => RiscV32I,
        "RISCV:LE:32:RV32IC" => RiscV32IC,
        "RISCV:LE:32:RV32IMC" => RiscV32IMC,
        "RISCV:LE:32:RV32G" => RiscV32G,
        "RISCV:LE:32:RV32GC" => RiscV32GC,
        "RISCV:LE:64:default" => RiscV64,
        "RISCV:LE:64:RV64I" => RiscV64I,
        "RISCV:LE:64:RV64IC" => RiscV64IC,
        "RISCV:LE:64:RV64G" => RiscV64G,
        "RISCV:LE:64:RV64GC" => RiscV64GC,
        "x86:LE:64:default" => X86_64,
        "x86:LE:64:compat32" => X86_64Compat32,
        "x86:LE:32:default" => X86_32,
        "x86:LE:32:System Management Mode" => X86_32Smm,
        "x86:LE:16:Protected Mode" => X86_16Protected,
        "x86:LE:16:Real Mode" => X86_16Real,
        "AARCH64:LE:64:v8A" => AArch64,
        "AARCH64:BE:64:v8A" => AArch64Be,
        "AARCH64:LE:64:AppleSilicon" => AArch64Apple,
        "AARCH64:LE:32:ilp32" => AArch64LeIlp32,
        "AARCH64:BE:32:ilp32" => AArch64BeIlp32,
        "ARM:LE:32:v8" => Arm32,
        "ARM:LE:32:v8T" => Thumb,
        "ARM:BE:32:v8" => ArmV8Be,
        "ARM:BE:32:v8T" => ArmV8BeThumb,
        "ARM:LEBE:32:v8LEInstruction" => ArmV8LeBe,
        "ARM:LE:32:v8-m" => ArmV8mLe,
        "ARM:BE:32:v8-m" => ArmV8mBe,
        "ARM:LE:32:v7" => ArmV7Le,
        "ARM:BE:32:v7" => ArmV7Be,
        "ARM:LEBE:32:v7LEInstruction" => ArmV7LeBe,
        "ARM:LE:32:Cortex" => ArmCortexLe,
        "ARM:BE:32:Cortex" => ArmCortexBe,
        "ARM:LE:32:v6" => ArmV6Le,
        "ARM:BE:32:v6" => ArmV6Be,
        "ARM:LE:32:v5t" => ArmV5tLe,
        "ARM:BE:32:v5t" => ArmV5tBe,
        "ARM:LE:32:v5" => ArmV5Le,
        "ARM:BE:32:v5" => ArmV5Be,
        "ARM:LE:32:v4t" => ArmV4tLe,
        "ARM:BE:32:v4t" => ArmV4tBe,
        "ARM:LE:32:v4" => ArmV4Le,
        "ARM:BE:32:v4" => ArmV4Be,
        "MIPS:BE:32:default" => Mips32Be,
        "MIPS:LE:32:default" => Mips32Le,
        "MIPS:BE:32:16e" => Mips32Be16e,
        "MIPS:LE:32:16e" => Mips32Le16e,
        "MIPS:BE:32:micro" => Mips32BeMicro,
        "MIPS:LE:32:micro" => Mips32LeMicro,
        "MIPS:BE:32:R6" => Mips32BeR6,
        "MIPS:LE:32:R6" => Mips32LeR6,
        "MIPS:BE:64:default" => Mips64Be,
        "MIPS:LE:64:default" => Mips64Le,
        "MIPS:BE:64:16e" => Mips64Be16e,
        "MIPS:LE:64:16e" => Mips64Le16e,
        "MIPS:BE:64:micro" => Mips64BeMicro,
        "MIPS:LE:64:micro" => Mips64LeMicro,
        "MIPS:BE:64:R6" => Mips64BeR6,
        "MIPS:LE:64:R6" => Mips64LeR6,
        "MIPS:BE:64:64-32addr" => Mips64Be32Addr,
        "MIPS:LE:64:64-32addr" => Mips64Le32Addr,
        "MIPS:BE:64:micro64-32addr" => Mips64BeMicro32Addr,
        "MIPS:LE:64:micro64-32addr" => Mips64LeMicro32Addr,
        "MIPS:BE:64:64-32R6addr" => Mips64BeR632Addr,
        "MIPS:LE:64:64-32R6addr" => Mips64LeR632Addr,
        "PowerPC:BE:32:default" => PowerPC32,
        "PowerPC:LE:32:default" => PowerPC32Le,
        "PowerPC:BE:32:4xx" => PowerPC32Be4xx,
        "PowerPC:LE:32:4xx" => PowerPC32Le4xx,
        "PowerPC:BE:32:MPC8270" => PowerPC32BeMpc8270,
        "PowerPC:BE:32:QUICC" => PowerPC32BeQuicc,
        "PowerPC:LE:32:QUICC" => PowerPC32LeQuicc,
        "PowerPC:BE:32:e500" => PowerPC32BeE500,
        "PowerPC:LE:32:e500" => PowerPC32LeE500,
        "PowerPC:BE:32:e500mc" => PowerPC32BeE500mc,
        "PowerPC:LE:32:e500mc" => PowerPC32LeE500mc,
        "PowerPC:BE:64:default" => PowerPC64,
        "PowerPC:LE:64:default" => PowerPC64Le,
        "PowerPC:BE:64:A2ALT" => PowerPC64BeA2Alt,
        "PowerPC:LE:64:A2ALT" => PowerPC64LeA2Alt,
        "PowerPC:BE:64:64-32addr" => PowerPC64Be32Addr,
        "PowerPC:LE:64:64-32addr" => PowerPC64Le32Addr,
        "PowerPC:BE:64:A2-32addr" => PowerPC64BeA232Addr,
        "PowerPC:LE:64:A2-32addr" => PowerPC64LeA232Addr,
        "PowerPC:BE:64:A2ALT-32addr" => PowerPC64BeA2Alt32Addr,
        "PowerPC:LE:64:A2ALT-32addr" => PowerPC64LeA2Alt32Addr,
        "PowerPC:BE:64:VLE-32addr" => PowerPC64BeVle32Addr,
        "PowerPC:BE:64:VLEALT-32addr" => PowerPC64BeVleAlt32Addr,
        "eBPF:BE:64:default" => EbpfBe,
        "eBPF:LE:64:default" => EbpfLe,
        "SuperH:BE:32:SH-1" => Sh1,
        "SuperH:BE:32:SH-2" => Sh2,
        "SuperH:BE:32:SH-2A" => Sh2a,
        "SuperH4:BE:32:default" => SuperH4Be,
        "SuperH4:LE:32:default" => SuperH4Le,
        "V850:LE:32:default" => V850,
        "V850:LE:32:v850e3v5" => V850e3v5,
        "68000:BE:32:default" => M68000,
        "68000:BE:32:MC68030" => M68030,
        "68000:BE:32:MC68020" => M68020,
        "68000:BE:32:Coldfire" => Coldfire,
        "68000:BE:32:CPU32" => Cpu32,
        "tricore:LE:32:default" => Tricore,
        "tricore:LE:32:tc172x" => TricoreTc172x,
        "tricore:LE:32:tc176x" => TricoreTc176x,
        "tricore:LE:32:tc29x" => TricoreTc29x,
        "Xtensa:BE:32:default" => XtensaBe,
        "Xtensa:LE:32:default" => XtensaLe,
        "NDS32:BE:32:default" => Nds32Be,
        "NDS32:LE:32:default" => Nds32Le,
        "pa-risc:BE:32:default" => PaRisc32Be,
        "Hexagon:LE:32:default" => Hexagon,
        "BPF:LE:32:default" => Bpf,
        "CR16C:LE:16:default" => Cr16C,
        "z80:LE:16:default" => Z80,
        "z8401x:LE:16:default" => Z8401x,
        "z180:LE:16:default" => Z180,
        "z182:LE:16:default" => Z182,
        "6502:LE:16:default" => M6502,
        "65C02:LE:16:default" => M65C02,
        "8085:LE:16:default" => I8085,
        "6805:BE:16:default" => M6805,
        "6809:BE:16:default" => M6809,
        "H6309:BE:16:default" => H6309,
        "HC05:BE:16:default" => Hc05,
        "HC05:BE:16:M68HC05TB" => Hc05M68Hc05Tb,
        "HC08:BE:16:default" => Hc08,
        "HC08:BE:16:MC68HC908QY4" => Hc08Mc68Hc908Qy4,
        "HCS08:BE:16:default" => Hcs08,
        "HCS08:BE:16:MC9S08GB60" => Hcs08Mc9S08Gb60,
        "HC-12:BE:16:default" => Hc12,
        "HCS-12:BE:24:default" => Hcs12,
        "HCS-12X:BE:24:default" => Hcs12X,
        "HCS12:BE:24:default" => Hcs12Legacy,
        "M16C/60:LE:16:default" => M16C60,
        "M16C/80:LE:16:default" => M16C80,
        "MCS96:LE:16:default" => Mcs96,
        "M8C:BE:16:default" => M8C,
        "CP1600:BE:16:default" => Cp1600,
        "avr32:BE:32:default" => Avr32,
        "avr8:LE:16:default" => Avr8,
        "avr8:LE:16:extended" => Avr8Extended,
        "avr8:LE:16:atmega256" => Avr8Atmega256,
        "avr8:LE:24:xmega" => Avr8Xmega,
        "8048:LE:16:default" => I8048,
        "8051:BE:16:default" => I8051,
        "80251:BE:24:default" => I80251,
        "80390:BE:24:default" => I80390,
        "8051:BE:24:cip-51" => Cip51,
        "8051:BE:24:mx51" => Mx51,
        "PIC-12:LE:16:PIC-12C5xx" => Pic12C5xx,
        "PIC-16:LE:16:PIC-16" => Pic16,
        "PIC-16:LE:16:PIC-16C5x" => Pic16C5x,
        "PIC-16:LE:16:PIC-16F" => Pic16F,
        "PIC-17:LE:16:PIC-17C7xx" => Pic17C7xx,
        "PIC-18:LE:24:PIC-18" => Pic18,
        "PIC-24E:LE:24:default" => Pic24E,
        "PIC-24F:LE:24:default" => Pic24F,
        "PIC-24H:LE:24:default" => Pic24H,
        "dsPIC30F:LE:24:default" => DsPic30F,
        "dsPIC33F:LE:24:default" => DsPic33F,
        "dsPIC33E:LE:24:default" => DsPic33E,
        "dsPIC33C:LE:24:default" => DsPic33C,
        "Toy:BE:32:default" => ToyBe32,
        "Toy:BE:32:posStack" => ToyBe32PosStack,
        "Toy:LE:32:default" => ToyLe32,
        "Toy:BE:32:wordSize2" => ToyBe32WordSize2,
        "Toy:LE:32:wordSize2" => ToyLe32WordSize2,
        "Toy:BE:64:default" => ToyBe64,
        "Toy:BE:64:harvard" => ToyBe64Harvard,
        "Toy:BE:64:harvard_rev" => ToyBe64HarvardRev,
        "Toy:LE:64:default" => ToyLe64,
        "Toy:BE:32:builder" => ToyBe32Builder,
        "Toy:LE:32:builder" => ToyLe32Builder,
        "Toy:BE:32:builder.align2" => ToyBe32BuilderAlign2,
        "Toy:LE:32:builder.align2" => ToyLe32BuilderAlign2,
        "Dalvik:LE:32:default" => Dalvik,
        "Dalvik:LE:32:DEX_Base" => DalvikDexBase,
        "Dalvik:LE:32:DEX_KitKat" => DalvikDexKitKat,
        "Dalvik:LE:32:ODEX_KitKat" => DalvikOdexKitKat,
        "Dalvik:LE:32:DEX_Lollipop" => DalvikDexLollipop,
        "Dalvik:LE:32:Marshmallow" => DalvikMarshmallow,
        "Dalvik:LE:32:DEX_Nougat" => DalvikDexNougat,
        "Dalvik:LE:32:DEX_Oreo" => DalvikDexOreo,
        "Dalvik:LE:32:DEX_Pie" => DalvikDexPie,
        "Dalvik:LE:32:DEX_Android10" => DalvikDexAndroid10,
        "Dalvik:LE:32:DEX_Android11" => DalvikDexAndroid11,
        "Dalvik:LE:32:DEX_Android12" => DalvikDexAndroid12,
        "Dalvik:LE:32:DEX_Android13" => DalvikDexAndroid13,
        "JVM:BE:32:default" => Jvm,
        _ => return Err(format!("unsupported language {language}").into()),
    };
    let detected = architecture(program, entry)?;
    let compatible = matches!(program.format, crate::program::Format::Raw)
        || arch.is_riscv32() && detected.is_riscv32()
        || arch.is_riscv64() && detected.is_riscv64()
        || (arch.is_aarch64()
            && detected.is_aarch64()
            && arch.big_endian() == detected.big_endian()
            && arch.pointer_size() == detected.pointer_size())
        || matches!(
            (arch, detected),
            (X86_64Compat32 | X86_32, X86_32 | X86_64Compat32)
                | (X86_64, X86_64)
                | (
                    X86_16Real | X86_16Protected | X86_32Smm,
                    X86_16Real | X86_16Protected | X86_32Smm | X86_32 | X86_64
                )
        )
        || (arch.is_arm() && detected.is_arm())
        || (arch.is_mips()
            && detected.is_mips()
            && arch.big_endian() == detected.big_endian()
            && arch.pointer_size() == detected.pointer_size())
        || ((arch.is_powerpc32_gpr() || arch.is_powerpc64_gpr())
            && (detected.is_powerpc32_gpr() || detected.is_powerpc64_gpr())
            && arch.big_endian() == detected.big_endian()
            && arch.pointer_size() == detected.pointer_size())
        || (arch.is_ebpf() && detected.is_ebpf() && arch.big_endian() == detected.big_endian())
        || (arch.is_superh() && detected.is_superh())
        || (arch.is_superh4()
            && detected.is_superh4()
            && arch.big_endian() == detected.big_endian())
        || (arch.is_v850() && detected.is_v850())
        || (arch.is_m68k() && detected.is_m68k())
        || (arch.is_tricore() && detected.is_tricore())
        || arch == detected;
    if !compatible {
        return Err(format!("language {language} is incompatible with {detected:?}").into());
    }
    analyze_with_target(program, entry, arch, convention)
}

fn analyze_with_target(
    program: &Program<'_>,
    entry: u64,
    arch: super::Architecture,
    convention: Option<CallingConvention>,
) -> Result<Function, Box<dyn Error>> {
    let abi = convention
        .map(|cc| {
            Abi::for_program_with_convention(arch, &program.format, cc)
                .ok_or_else(|| format!("calling convention {cc} is incompatible with {arch:?}"))
        })
        .transpose()?;
    analyze_with_abi(
        program,
        entry,
        LiftContext::new(arch),
        &mut AnalysisState::default(),
        abi,
    )
}

pub(super) const MAX_VISITS: usize = 1_048_576;

/// Shared by all functions in a discovery run. Charge failed decodes too,
/// since many call targets could otherwise each exhaust a fresh budget.
#[derive(Default)]
pub(super) struct AnalysisState {
    attempts: usize,
    visits: usize,
    /// Disjoint inclusive ranges already assigned to other functions.
    claimed: BTreeMap<u64, u64>,
}

impl AnalysisState {
    pub fn over_budget(&self) -> bool {
        self.attempts > 65_536 || self.visits > MAX_VISITS
    }

    /// Reserve the body only after every path has decoded successfully.
    pub fn claim(&mut self, function: &Function) {
        for range in function.body.ranges() {
            self.claimed.insert(range.start(), range.end());
        }
    }
}

pub(super) fn analyze_in_context(
    program: &Program<'_>,
    entry: u64,
    context: LiftContext,
    state: &mut AnalysisState,
) -> Result<Function, Box<dyn Error>> {
    analyze_with_abi(program, entry, context, state, None)
}

fn analyze_with_abi(
    program: &Program<'_>,
    entry: u64,
    context: LiftContext,
    state: &mut AnalysisState,
    abi: Option<Abi>,
) -> Result<Function, Box<dyn Error>> {
    let mut function = Function {
        entry,
        instructions: BTreeMap::new(),
        body: AddressSet::new(),
        blocks: BTreeMap::new(),
        indirect: BTreeMap::new(),
        ssa: Ssa::default(),
        frame: StackFrame::default(),
        signature: None,
        return_value: None,
    };
    function.extend(program, state, vec![(entry, context)])?;
    let mut unstable_sites = BTreeSet::new();
    let mut failed = BTreeSet::new();
    loop {
        // Bound the cost of rebuilding SSA for long chains of computed jumps.
        state.visits += function.instructions.len();
        if state.over_budget() {
            return Err("analysis budget exceeded".into());
        }
        function.partition();
        // Release the previous graph before allocating the next one.
        function.ssa = Ssa::default();
        let (ssa, frame, signature) = Ssa::build(&function, program, abi.clone());
        function.ssa = ssa;
        function.frame = frame;
        function.signature = signature;
        // SLEIGH uses BRANCHIND for an LDR into PC. In a straight-line
        // function a proven reload of the saved link is a return. Rebuild
        // once to collect exit register and stack values at that site.
        if function.blocks.len() == 1
            && let Some((&pc, last)) = function.instructions.last_key_value()
            && last.flow == Flow::Indirect
            && last.context.architecture().is_arm()
            && super::abi::saved_arm_link(&function.ssa, pc).is_some()
        {
            function.instructions.get_mut(&pc).unwrap().flow = Flow::Return;
            continue;
        }
        let mut candidates = Vec::new();
        let mut unstable = false;
        for (&pc, ins) in &function.instructions {
            if !matches!(ins.flow, Flow::Call { target: None, .. } | Flow::Indirect) {
                continue;
            }
            let computed = function
                .resolve(program, pc, ins, &mut state.visits)
                .unwrap_or(Indirect::Unknown);
            if state.over_budget() {
                return Err("analysis budget exceeded".into());
            }
            if matches!(ins.flow, Flow::Call { .. }) {
                function.indirect.insert(pc, computed);
            } else if unstable_sites.contains(&pc) {
                function.indirect.insert(pc, Indirect::Unknown);
            } else if failed.contains(&pc) {
                if let Some(Indirect::InvalidJump(address)) = function.indirect.get(&pc)
                    && computed.target() != Some(*address)
                {
                    function.indirect.insert(pc, Indirect::Unknown);
                }
                function.indirect.entry(pc).or_insert(Indirect::Unknown);
            } else if let Some(previous) = function.indirect.get(&pc)
                && *previous != Indirect::Unknown
            {
                // A new back edge can disprove a previously constant target.
                if *previous != computed {
                    function.indirect.insert(pc, Indirect::Unknown);
                    unstable_sites.insert(pc);
                    unstable = true;
                }
            } else if computed == Indirect::Unknown {
                function.indirect.insert(pc, computed);
            } else {
                candidates.push((pc, computed));
            }
        }
        if unstable {
            function.prune();
            // A failed decode may have overlapped a now-pruned body. Retry
            // those candidates, keeping disproven edges disabled to converge.
            for site in std::mem::take(&mut failed) {
                function.indirect.remove(&site);
            }
            continue;
        }
        let mut changed = false;
        for (pc, computed) in candidates {
            let targets = match &computed {
                Indirect::Target { address, context } => vec![(*address, *context)],
                Indirect::Table(table) => {
                    let context = function.instructions[&pc].fallthrough_context;
                    table
                        .targets
                        .iter()
                        .map(|&target| (target, context))
                        .collect()
                }
                _ => unreachable!(),
            };
            match function.extend(program, state, targets) {
                Ok(()) => {
                    function.indirect.insert(pc, computed);
                    changed = true;
                }
                Err(e) if state.over_budget() => return Err(e),
                Err(_) => {
                    failed.insert(pc);
                    function.indirect.insert(
                        pc,
                        computed
                            .target()
                            .map_or(Indirect::Unknown, Indirect::InvalidJump),
                    );
                }
            }
        }
        if !changed {
            break;
        }
    }
    if !function.indirect.iter().any(|(pc, t)| {
        function.instructions[pc].flow == Flow::Indirect
            && matches!(t, Indirect::Unknown | Indirect::InvalidJump(_))
    }) {
        function.return_value = function.ssa.constant_return();
    }
    Ok(function)
}

impl Function {
    // Decode the direct closure of a candidate atomically. If a speculative
    // path fails, keep all previously accepted instructions and no new ones.
    fn extend(
        &mut self,
        program: &Program<'_>,
        state: &mut AnalysisState,
        mut pending: Vec<(u64, LiftContext)>,
    ) -> Result<(), Box<dyn Error>> {
        let instructions = &mut self.instructions;
        let mut added = Vec::new();
        let result = (|| {
            while let Some((pc, context)) = pending.pop() {
                if let Some(previous) = instructions.get(&pc) {
                    if previous.context != context {
                        return Err(format!("conflicting instruction contexts at {pc:#x}").into());
                    }
                    continue;
                }
                state.attempts += 1;
                if state.over_budget() {
                    return Err("instruction budget exceeded".into());
                }
                let ins = context.lift(program, pc)?;
                let range = ins.execution_range();
                if state
                    .claimed
                    .range(..=range.end())
                    .next_back()
                    .is_some_and(|(_, &end)| end >= pc)
                {
                    return Err(format!("overlapping function bodies at {pc:#x}").into());
                }
                if instructions
                    .range(..=range.end())
                    .next_back()
                    .is_some_and(|(_, prev)| prev.execution_range().intersects(range))
                {
                    return Err(format!("overlapping instructions at {pc:#x}").into());
                }
                if ins.flow == Flow::Complex {
                    return Err(format!("unsupported function control flow at {pc:#x}").into());
                }
                if let Some(target) = ins.flow.jump_target() {
                    pending.push((
                        target,
                        ins.target_context
                            .expect("direct jump has a target context"),
                    ));
                }
                if let Some(next) = ins.flow.fallthrough() {
                    pending.push((next, ins.fallthrough_context));
                }
                added.push(pc);
                instructions.insert(pc, ins);
            }
            Ok(())
        })();
        if result.is_err() {
            for pc in added {
                instructions.remove(&pc);
            }
        }
        result
    }

    fn prune(&mut self) {
        let mut pending = vec![self.entry];
        let mut reachable = BTreeSet::new();
        while let Some(pc) = pending.pop() {
            if !reachable.insert(pc) {
                continue;
            }
            let flow = self.instructions[&pc].flow;
            pending.extend(flow.fallthrough());
            pending.extend(flow.jump_target());
            if flow == Flow::Indirect {
                pending.extend(self.indirect.get(&pc).and_then(Indirect::target));
                if let Some(Indirect::Table(table)) = self.indirect.get(&pc) {
                    pending.extend(&table.targets);
                }
            }
        }
        self.instructions.retain(|pc, _| reachable.contains(pc));
        self.indirect.retain(|pc, _| reachable.contains(pc));
    }

    // A new jump can split an already decoded block.
    fn partition(&mut self) {
        let entry = self.entry;
        let instructions = &self.instructions;
        let jump = |pc: &u64, flow: Flow| {
            if flow == Flow::Indirect {
                self.indirect.get(pc).and_then(Indirect::target)
            } else {
                flow.jump_target()
            }
        };
        let mut leaders = BTreeSet::from([entry]);
        for (pc, ins) in instructions {
            leaders.extend(jump(pc, ins.flow));
            if let Some(Indirect::Table(table)) = self.indirect.get(pc) {
                leaders.insert(*pc);
                leaders.extend(&table.targets);
            }
            if let Some(next) = ins.flow.fallthrough()
                && (matches!(ins.flow, Flow::Conditional { .. }) || next <= *pc)
            {
                leaders.insert(next);
            }
        }
        let mut blocks = BTreeMap::new();
        let mut body = AddressSet::new();
        let mut start = entry;
        for (&pc, ins) in instructions {
            let range = ins.execution_range();
            body.insert(range);
            if leaders.contains(&pc) {
                start = pc;
            }
            // Like Ghidra's BasicBlockModel, keep returning calls inside a block
            // unless their return site is itself a block start.
            let fallthrough = ins.flow.fallthrough();
            if fallthrough.is_some_and(|next| !leaders.contains(&next)) {
                continue;
            }
            blocks.insert(
                start,
                BasicBlock {
                    end: range.end(),
                    jump: jump(&pc, ins.flow),
                    switch: match self.indirect.get(&pc) {
                        Some(Indirect::Table(table)) => {
                            let mut targets = table.targets.clone();
                            targets.sort_unstable();
                            targets.dedup();
                            targets
                        }
                        _ => vec![],
                    },
                    fallthrough,
                },
            );
        }
        self.blocks = blocks;
        self.body = body;
    }

    /// Known (call site, target) references in instruction address order.
    /// Targets need not be mapped and are separate from local CFG successors.
    pub fn calls(&self) -> impl Iterator<Item = (u64, u64)> {
        self.instructions
            .iter()
            .filter_map(|(&pc, ins)| Some((pc, self.call(pc, ins)?.0)))
    }

    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "entry={:x}", self.entry)?;
        for range in self.body.ranges() {
            writeln!(out, "range:{:x}={:x}", range.start(), range.end())?;
        }
        for (&start, block) in &self.blocks {
            writeln!(out, "block:{start:x}={:x}", block.end)?;
            if !block.switch.is_empty() {
                let targets = block
                    .switch
                    .iter()
                    .map(|t| format!("{t:x}"))
                    .collect::<Vec<_>>();
                writeln!(out, "edge:{start:x}:switch={}", targets.join(","))?;
            }
            match (block.jump, block.fallthrough) {
                (Some(target), Some(next)) => {
                    writeln!(out, "edge:{start:x}:taken={target:x}")?;
                    writeln!(out, "edge:{start:x}:fallthrough={next:x}")?;
                }
                (Some(target), None) | (None, Some(target)) => {
                    writeln!(out, "edge:{start:x}={target:x}")?;
                }
                (None, None) => {}
            }
        }
        for &pc in self.instructions.keys() {
            self.write_instruction(pc, out)?;
        }
        if let Some(value) = self.return_value {
            writeln!(out, "statement=return {value:#x};")?;
        }
        Ok(())
    }

    pub(crate) fn write_instruction(&self, pc: u64, out: &mut impl Write) -> io::Result<()> {
        let ins = &self.instructions[&pc];
        ins.write(out)?;
        if let Some(transfer) = self.indirect.get(&pc) {
            let kind = if ins.flow == Flow::Indirect {
                "jump"
            } else {
                "call"
            };
            match transfer {
                Indirect::Target { address, .. } => writeln!(out, "{kind}:{pc:x}={address:x}")?,
                Indirect::Table(table) => {
                    writeln!(
                        out,
                        "table:{pc:x}={:x}:{}:{}",
                        table.address,
                        table.entry_size,
                        table.targets.len()
                    )?;
                    for (index, target) in table.targets.iter().enumerate() {
                        let label = table.case_base.wrapping_add(index as u64);
                        writeln!(out, "case:{pc:x}:{label}={target:x}")?;
                    }
                }
                Indirect::Unknown => writeln!(out, "{kind}:{pc:x}=?")?,
                Indirect::InvalidJump(address) => {
                    writeln!(out, "unresolved-jump:{pc:x}={address:x}")?
                }
            }
        }
        Ok(())
    }

    /// Emit a Graphviz directed graph with one node per basic block.
    pub fn write_dot(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "digraph function_{:x} {{", self.entry)?;
        writeln!(out, "  node [shape=box, fontname=\"monospace\"];")?;
        for (&start, block) in &self.blocks {
            write!(out, "  b{start:x} [")?;
            if start == self.entry {
                write!(out, "penwidth=2, ")?;
            }
            write!(out, "label=<")?;
            for (pc, ins) in self.instructions.range(start..=block.end) {
                // Keep assembly literal inside Graphviz's HTML-like labels.
                let text = ins
                    .text
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                write!(out, "{pc:#x}  {text}<BR ALIGN=\"LEFT\"/>")?;
            }
            writeln!(out, ">];")?;
            if let Some((&pc, ins)) = self.instructions.range(start..=block.end).next_back()
                && ins.flow == Flow::Indirect
                && block.jump.is_none()
            {
                if let Indirect::Table(table) = &self.indirect[&pc] {
                    for (index, target) in table.targets.iter().enumerate() {
                        writeln!(out, "  b{start:x} -> b{target:x} [label=\"case {index}\"];")?;
                    }
                } else {
                    let label = match self.indirect[&pc] {
                        Indirect::InvalidJump(target) => format!("{target:#x} (unresolved)"),
                        _ => "unknown jump".into(),
                    };
                    writeln!(out, "  u{pc:x} [style=dashed, label=\"{label}\"];")?;
                    writeln!(out, "  b{start:x} -> u{pc:x} [style=dashed];")?;
                }
            }
            if let Some(target) = block.jump {
                let label = if block.fallthrough.is_some() {
                    "taken"
                } else {
                    "jump"
                };
                writeln!(out, "  b{start:x} -> b{target:x} [label=\"{label}\"];")?;
            }
            if let Some(next) = block.fallthrough {
                writeln!(out, "  b{start:x} -> b{next:x} [label=\"fallthrough\"];")?;
            }
        }
        writeln!(out, "}}")
    }
}

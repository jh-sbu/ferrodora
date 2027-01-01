//! Calling convention and ABI register metadata grounded in Ghidra's `.cspec`
//! definitions and SLEIGH register offsets.
use super::ssa::{Definition, Ssa, StackFrame, StackSlotKind, ValueId};
use super::{Architecture, Function, RAM, REGISTER, STACK, TypeKind, operand};
use crate::pcode::{Opcode, Varnode};
use crate::program::Format;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::{self, Write};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallingConvention {
    SysVAmd64,
    MsAbi,
    Syscall,
    Win64,
    Win64Thiscall,
    Cdecl,
    X86Cdecl,
    X86Win32Cdecl,
    X86CdeclF,
    X86Stdcall,
    X86Fastcall,
    X86Thiscall,
    X86Win32Auto,
    X86Regparm1,
    X86Regparm2,
    X86Regparm3,
    X86GccThiscall,
    X86BorlandFastcall,
    X86BorlandStdcall,
    X86BorlandCdecl,
    X86BorlandThiscall,
    X86DelphiThiscall,
    X86BorlandAuto,
    X86_16StdcallNear,
    X86_16CdeclNear,
    X86_16StdcallFar,
    X86_16CdeclFar,
    X86_16Regcall,
    X86_16Thiscall,
    /// Ghidra’s __thiscall alias of a register-based default model.
    Thiscall,
    /// Explicit __stdcall alias on models where __stdcall aliases the default.
    Stdcall,
    Aapcs64,
    GoAbiInternal,
    GoThiscall,
    GoAbi0,
    GoGcWriteBatch,
    GoGcWriteBuffered,
    GoDuffZero,
    GoDuffCopy,
    Aapcs,
    AapcsSoftfp,
    AapcsSoftfpThiscall,
    ApcsGnu,
    AapcsWin,
    AapcsWinThiscall,
    ProcessEntry,
    Riscv,
    MipsO32,
    MipsO32Thiscall,
    MipsEabi,
    MipsEabiThiscall,
    MipsO64,
    MipsN32,
    MipsN32Thiscall,
    Mips64,
    PowerPc32,
    PowerPc32Mac,
    PowerPc32MacThiscall,
    PowerPc64,
    PowerPc64Mac,
    PowerPc64MacThiscall,
    Msp430,
    Sparc,
    SparcNonWindow,
    LoongArch,
    Ebpf,
    SuperH,
    SuperH4,
    V850,
    M68k,
    M68kThiscall,
    M68kRegister,
    M68kRegisterThiscall,
    M68kStandard,
    Tricore,
    Xtensa,
    XtensaCall0,
    Nds32,
    PaRisc,
    Hexagon,
    Bpf,
    Cr16Ptrcall2,
    Cr16Ptrcall,
    Cr16Stdcall,
    Cr16Auto,
    Z80AsmA,
    Z80AsmAF,
    Z80Stdcall,
    M6502,
    I8085,
    M6805,
    M6809,
    Hc05,
    Hcs08,
    Hcs12AsmA,
    Hcs12Longcall,
    Hcs12Xgate,
    Hcs12Auto,
    M16c60,
    M16c80,
    Mcs96,
    M8cFastcall,
    M8cStdcall,
    Cp1600,
    Avr32,
    Avr8Gcc,
    Avr8Stackcall,
    Avr8Iar,
    Avr8IarThiscall,
    Avr8Imgcraft,
    Avr8ImgcraftThiscall,
    I8048,
    I8051,
    I8051ArchimedesR7,
    I8051ArchimedesA,
    I80251,
    I80390,
    Cip51,
    Mx51S3,
    Mx51S2p1,
    Pic12,
    Pic16C5x,
    Pic16,
    Pic17,
    Pic18,
    Pic24Fastcall,
    Pic24Stdcall,
    Toy,
    ToyStackcall,
    Dalvik,
    Jvm,
}

impl fmt::Display for CallingConvention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SysVAmd64 => "sysv-amd64",
            Self::MsAbi => "msabi",
            Self::Syscall => "syscall",
            Self::Win64 => "win64",
            Self::Win64Thiscall => "win64-thiscall",
            Self::Cdecl => "cdecl",
            Self::X86Cdecl => "x86-cdecl",
            Self::X86Win32Cdecl => "x86-win32-cdecl",
            Self::X86CdeclF => "x86-cdeclf",
            Self::X86Stdcall => "x86-stdcall",
            Self::X86Fastcall => "x86-fastcall",
            Self::X86Thiscall => "x86-thiscall",
            Self::X86Win32Auto => "x86-win32-auto",
            Self::X86Regparm1 => "x86-regparm1",
            Self::X86Regparm2 => "x86-regparm2",
            Self::X86Regparm3 => "x86-regparm3",
            Self::X86GccThiscall => "x86-gcc-thiscall",
            Self::X86BorlandFastcall => "x86-borland-fastcall",
            Self::X86BorlandStdcall => "x86-borland-stdcall",
            Self::X86BorlandCdecl => "x86-borland-cdecl",
            Self::X86BorlandThiscall => "x86-borland-thiscall",
            Self::X86DelphiThiscall => "x86-delphi-thiscall",
            Self::X86BorlandAuto => "x86-borland-auto",
            Self::X86_16StdcallNear => "x86-16-stdcall-near",
            Self::X86_16CdeclNear => "x86-16-cdecl-near",
            Self::X86_16StdcallFar => "x86-16-stdcall-far",
            Self::X86_16CdeclFar => "x86-16-cdecl-far",
            Self::X86_16Regcall => "x86-16-regcall",
            Self::X86_16Thiscall => "x86-16-thiscall",
            Self::Thiscall => "thiscall",
            Self::Stdcall => "stdcall",
            Self::Aapcs64 => "aapcs64",
            Self::GoAbiInternal => "go-abi-internal",
            Self::GoThiscall => "go-thiscall",
            Self::GoAbi0 => "go-abi0",
            Self::GoGcWriteBatch => "go-gcwrite-batch",
            Self::GoGcWriteBuffered => "go-gcwrite-buffered",
            Self::GoDuffZero => "go-duffzero",
            Self::GoDuffCopy => "go-duffcopy",
            Self::Aapcs => "aapcs",
            Self::AapcsSoftfp => "aapcs-softfp",
            Self::AapcsSoftfpThiscall => "aapcs-softfp-thiscall",
            Self::ApcsGnu => "apcs-gnu",
            Self::AapcsWin => "aapcs-win",
            Self::AapcsWinThiscall => "aapcs-win-thiscall",
            Self::ProcessEntry => "process-entry",
            Self::Riscv => "riscv",
            Self::MipsO32 => "mips-o32",
            Self::MipsO32Thiscall => "mips-o32-thiscall",
            Self::MipsEabi => "mips-eabi",
            Self::MipsEabiThiscall => "mips-eabi-thiscall",
            Self::MipsO64 => "mips-o64",
            Self::MipsN32 => "mips-n32",
            Self::MipsN32Thiscall => "mips-n32-thiscall",
            Self::Mips64 => "mips64",
            Self::PowerPc32 => "ppc32",
            Self::PowerPc32Mac => "ppc32-mac",
            Self::PowerPc32MacThiscall => "ppc32-mac-thiscall",
            Self::PowerPc64 => "ppc64",
            Self::PowerPc64Mac => "ppc64-mac",
            Self::PowerPc64MacThiscall => "ppc64-mac-thiscall",
            Self::Msp430 => "msp430",
            Self::Sparc => "sparc",
            Self::SparcNonWindow => "sparc-nonwindow",
            Self::LoongArch => "loongarch",
            Self::Ebpf => "ebpf",
            Self::SuperH => "superh",
            Self::SuperH4 => "superh4",
            Self::V850 => "v850",
            Self::M68k => "m68k",
            Self::M68kThiscall => "m68k-thiscall",
            Self::M68kRegister => "m68k-register",
            Self::M68kRegisterThiscall => "m68k-register-thiscall",
            Self::M68kStandard => "m68k-standard",
            Self::Tricore => "tricore",
            Self::Xtensa => "xtensa",
            Self::XtensaCall0 => "xtensa-call0",
            Self::Nds32 => "nds32",
            Self::PaRisc => "pa-risc",
            Self::Hexagon => "hexagon",
            Self::Bpf => "bpf",
            Self::Cr16Ptrcall2 => "cr16-ptrcall2",
            Self::Cr16Ptrcall => "cr16-ptrcall",
            Self::Cr16Stdcall => "cr16-stdcall",
            Self::Cr16Auto => "cr16-auto",
            Self::Z80AsmA => "z80-asma",
            Self::Z80AsmAF => "z80-asmaf",
            Self::Z80Stdcall => "z80-stdcall",
            Self::M6502 => "m6502",
            Self::I8085 => "i8085",
            Self::M6805 => "m6805",
            Self::M6809 => "m6809",
            Self::Hc05 => "hc05",
            Self::Hcs08 => "hcs08",
            Self::Hcs12AsmA => "hcs12-asma",
            Self::Hcs12Longcall => "hcs12-longcall",
            Self::Hcs12Xgate => "hcs12-xgate",
            Self::Hcs12Auto => "hcs12-auto",
            Self::M16c60 => "m16c60",
            Self::M16c80 => "m16c80",
            Self::Mcs96 => "mcs96",
            Self::M8cFastcall => "m8c-fastcall",
            Self::M8cStdcall => "m8c-stdcall",
            Self::Cp1600 => "cp1600",
            Self::Avr32 => "avr32",
            Self::Avr8Gcc => "avr8-gcc",
            Self::Avr8Stackcall => "avr8-stackcall",
            Self::Avr8Iar => "avr8-iar",
            Self::Avr8IarThiscall => "avr8-iar-thiscall",
            Self::Avr8Imgcraft => "avr8-imgcraft",
            Self::Avr8ImgcraftThiscall => "avr8-imgcraft-thiscall",
            Self::I8048 => "i8048",
            Self::I8051 => "i8051",
            Self::I8051ArchimedesR7 => "i8051-archimedes-r7",
            Self::I8051ArchimedesA => "i8051-archimedes-a",
            Self::I80251 => "i80251",
            Self::I80390 => "i80390",
            Self::Cip51 => "cip51",
            Self::Mx51S3 => "mx51-s3",
            Self::Mx51S2p1 => "mx51-s2p1",
            Self::Pic12 => "pic12",
            Self::Pic16C5x => "pic16c5x",
            Self::Pic16 => "pic16",
            Self::Pic17 => "pic17",
            Self::Pic18 => "pic18",
            Self::Pic24Fastcall => "pic24-fastcall",
            Self::Pic24Stdcall => "pic24-stdcall",
            Self::Toy => "toy",
            Self::ToyStackcall => "toy-stackcall",
            Self::Dalvik => "dalvik",
            Self::Jvm => "jvm",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedRegister {
    pub varnode: Varnode,
    pub name: &'static str,
}

const UNKNOWN_EXTRAPOP: i64 = i64::MIN;

const fn reg(offset: u64, size: u32, name: &'static str) -> NamedRegister {
    NamedRegister {
        varnode: Varnode {
            space: REGISTER,
            offset,
            size,
        },
        name,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Abi {
    /// Selected convention, including the alias name when requested.
    pub convention: CallingConvention,
    /// The underlying model supplies storage, call effects and preservation rules.
    pub alias_of: Option<CallingConvention>,
    pub stack_pointer: NamedRegister,
    pub return_register: Option<NamedRegister>,
    /// Dedicated link/return-address register when the Ghidra `.cspec` declares `<returnaddress>`.
    pub return_address_register: Option<NamedRegister>,
    pub param_registers: &'static [NamedRegister],
    pub callee_saved: &'static [NamedRegister],
    /// Fixed return stack shift, excluding any variable RET immediate.
    pub extrapop: i64,
    /// First stack parameter offset relative to SP at function entry.
    pub stack_param_offset: i64,
    /// Alignment / slot stride for stack parameters.
    pub stack_param_align: i64,
}

const EBPF_PARAMS: &[NamedRegister] = &[
    reg(0x08, 8, "R1"),
    reg(0x10, 8, "R2"),
    reg(0x18, 8, "R3"),
    reg(0x20, 8, "R4"),
    reg(0x28, 8, "R5"),
];
const EBPF_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x30, 8, "R6"),
    reg(0x38, 8, "R7"),
    reg(0x40, 8, "R8"),
    reg(0x48, 8, "R9"),
    reg(0x50, 8, "R10"),
];

const SUPERH_PARAMS: &[NamedRegister] = &[
    reg(0x10, 4, "r4"),
    reg(0x14, 4, "r5"),
    reg(0x18, 4, "r6"),
    reg(0x1c, 4, "r7"),
];
const SUPERH_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x20, 4, "r8"),
    reg(0x24, 4, "r9"),
    reg(0x28, 4, "r10"),
    reg(0x2c, 4, "r11"),
    reg(0x30, 4, "r12"),
    reg(0x34, 4, "r13"),
    reg(0x38, 4, "r14"),
    reg(0x3c, 4, "r15"),
    reg(0x104, 4, "gbr"),
];
const SUPERH4_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x20, 4, "r8"),
    reg(0x24, 4, "r9"),
    reg(0x28, 4, "r10"),
    reg(0x2c, 4, "r11"),
    reg(0x30, 4, "r12"),
    reg(0x34, 4, "r13"),
    reg(0x38, 4, "r14"),
    reg(0x3c, 4, "r15"),
];

const V850_PARAMS: &[NamedRegister] = &[
    reg(0x18, 4, "r6"),
    reg(0x1c, 4, "r7"),
    reg(0x20, 4, "r8"),
    reg(0x24, 4, "r9"),
];
const V850_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x0c, 4, "sp"),
    reg(0x10, 4, "gp"),
    reg(0x14, 4, "tp"),
    reg(0x50, 4, "r20"),
    reg(0x54, 4, "r21"),
    reg(0x58, 4, "r22"),
    reg(0x5c, 4, "r23"),
    reg(0x60, 4, "r24"),
    reg(0x64, 4, "r25"),
    reg(0x68, 4, "r26"),
    reg(0x6c, 4, "r27"),
    reg(0x70, 4, "r28"),
    reg(0x74, 4, "r29"),
    reg(0x78, 4, "ep"),
    reg(0x7c, 4, "lp"),
];

const M68K_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x08, 4, "D2"),
    reg(0x0c, 4, "D3"),
    reg(0x10, 4, "D4"),
    reg(0x14, 4, "D5"),
    reg(0x18, 4, "D6"),
    reg(0x1c, 4, "D7"),
    reg(0x28, 4, "A2"),
    reg(0x2c, 4, "A3"),
    reg(0x30, 4, "A4"),
    reg(0x34, 4, "A5"),
    reg(0x38, 4, "A6"),
    reg(0x3c, 4, "SP"),
    reg(0x714, 10, "FP2"),
    reg(0x71e, 10, "FP3"),
    reg(0x728, 10, "FP4"),
    reg(0x732, 10, "FP5"),
    reg(0x73c, 10, "FP6"),
    reg(0x746, 10, "FP7"),
];
const M68K_REG_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x08, 4, "D2"),
    reg(0x0c, 4, "D3"),
    reg(0x10, 4, "D4"),
    reg(0x14, 4, "D5"),
    reg(0x18, 4, "D6"),
    reg(0x1c, 4, "D7"),
    reg(0x28, 4, "A2"),
    reg(0x2c, 4, "A3"),
    reg(0x30, 4, "A4"),
    reg(0x34, 4, "A5"),
    reg(0x38, 4, "A6"),
    reg(0x3c, 4, "SP"),
];
const M68K_REG_PTR_PARAMS: &[NamedRegister] = &[reg(0x20, 4, "A0"), reg(0x24, 4, "A1")];
const M68K_REG_INT_PARAMS: &[NamedRegister] = &[reg(0x00, 4, "D0"), reg(0x04, 4, "D1")];

const TRICORE_PTR_PARAMS: &[NamedRegister] = &[
    reg(0xff90, 4, "a4"),
    reg(0xff94, 4, "a5"),
    reg(0xff98, 4, "a6"),
    reg(0xff9c, 4, "a7"),
];
const TRICORE_INT_PARAMS: &[NamedRegister] = &[
    reg(0xff10, 4, "d4"),
    reg(0xff14, 4, "d5"),
    reg(0xff18, 4, "d6"),
    reg(0xff1c, 4, "d7"),
];
const TRICORE_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0xff20, 4, "d8"),
    reg(0xff24, 4, "d9"),
    reg(0xff28, 4, "d10"),
    reg(0xff2c, 4, "d11"),
    reg(0xff30, 4, "d12"),
    reg(0xff34, 4, "d13"),
    reg(0xff38, 4, "d14"),
    reg(0xff3c, 4, "d15"),
    reg(0xff80, 4, "a0"),
    reg(0xff84, 4, "a1"),
    reg(0xffa0, 4, "a8"),
    reg(0xffa4, 4, "a9"),
    reg(0xffa8, 4, "a10"),
    reg(0xffac, 4, "a11"),
    reg(0xffb0, 4, "a12"),
    reg(0xffb4, 4, "a13"),
    reg(0xffb8, 4, "a14"),
    reg(0xffbc, 4, "a15"),
];

const XTENSA_PARAMS: &[NamedRegister] = &[
    reg(0x08, 4, "a2"),
    reg(0x0c, 4, "a3"),
    reg(0x10, 4, "a4"),
    reg(0x14, 4, "a5"),
    reg(0x18, 4, "a6"),
    reg(0x1c, 4, "a7"),
];
const XTENSA_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x00, 4, "a0"),
    reg(0x04, 4, "a1"),
    reg(0x20, 4, "a8"),
    reg(0x24, 4, "a9"),
    reg(0x28, 4, "a10"),
    reg(0x2c, 4, "a11"),
    reg(0x88, 4, "t2"),
    reg(0x8c, 4, "t3"),
    reg(0x90, 4, "t4"),
    reg(0x94, 4, "t5"),
    reg(0x98, 4, "t6"),
    reg(0x9c, 4, "t7"),
];
const XTENSA_CALL0_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x00, 4, "a0"),
    reg(0x04, 4, "a1"),
    reg(0x30, 4, "a12"),
    reg(0x34, 4, "a13"),
    reg(0x38, 4, "a14"),
    reg(0x3c, 4, "a15"),
];

const NDS32_PARAMS: &[NamedRegister] = &[
    reg(0x00, 4, "a0"),
    reg(0x04, 4, "a1"),
    reg(0x08, 4, "a2"),
    reg(0x0c, 4, "a3"),
    reg(0x10, 4, "a4"),
    reg(0x14, 4, "a5"),
];
const NDS32_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x18, 4, "s0"),
    reg(0x1c, 4, "s1"),
    reg(0x20, 4, "s2"),
    reg(0x24, 4, "s3"),
    reg(0x28, 4, "s4"),
    reg(0x2c, 4, "s5"),
    reg(0x30, 4, "s6"),
    reg(0x34, 4, "s7"),
    reg(0x38, 4, "s8"),
    reg(0x68, 4, "p0"),
    reg(0x6c, 4, "p1"),
    reg(0x70, 4, "fp"),
    reg(0x74, 4, "gp"),
    reg(0x78, 4, "lp"),
    reg(0x7c, 4, "sp"),
];

const PARISC_PARAMS: &[NamedRegister] = &[
    reg(0x68, 4, "r26"),
    reg(0x64, 4, "r25"),
    reg(0x60, 4, "r24"),
    reg(0x5c, 4, "r23"),
];
const PARISC_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x00, 4, "r0"),
    reg(0x04, 4, "r1"),
    reg(0x08, 4, "rp"),
    reg(0x0c, 4, "r3"),
    reg(0x10, 4, "r4"),
    reg(0x14, 4, "r5"),
    reg(0x18, 4, "r6"),
    reg(0x1c, 4, "r7"),
    reg(0x20, 4, "r8"),
    reg(0x24, 4, "r9"),
    reg(0x28, 4, "r10"),
    reg(0x2c, 4, "r11"),
    reg(0x30, 4, "r12"),
    reg(0x34, 4, "r13"),
    reg(0x38, 4, "r14"),
    reg(0x3c, 4, "r15"),
    reg(0x40, 4, "r16"),
    reg(0x44, 4, "r17"),
    reg(0x48, 4, "r18"),
    reg(0x4c, 4, "r19"),
    reg(0x50, 4, "r20"),
    reg(0x54, 4, "r21"),
    reg(0x58, 4, "r22"),
    reg(0x6c, 4, "dp"),
    reg(0x78, 4, "sp"),
    reg(0x7c, 4, "r31"),
];

const HEXAGON_PARAMS: &[NamedRegister] = &[
    reg(0x00, 4, "R0"),
    reg(0x04, 4, "R1"),
    reg(0x08, 4, "R2"),
    reg(0x0c, 4, "R3"),
    reg(0x10, 4, "R4"),
    reg(0x14, 4, "R5"),
];
const HEXAGON_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x40, 4, "R16"),
    reg(0x44, 4, "R17"),
    reg(0x48, 4, "R18"),
    reg(0x4c, 4, "R19"),
    reg(0x50, 4, "R20"),
    reg(0x54, 4, "R21"),
    reg(0x58, 4, "R22"),
    reg(0x5c, 4, "R23"),
    reg(0x60, 4, "R24"),
    reg(0x64, 4, "R25"),
    reg(0x68, 4, "R26"),
    reg(0x6c, 4, "R27"),
    reg(0x74, 4, "SP"),
    reg(0x78, 4, "FP"),
    reg(0x200, 4, "SA0"),
    reg(0x204, 4, "LC0"),
    reg(0x208, 4, "SA1"),
    reg(0x20c, 4, "LC1"),
    reg(0x210, 4, "P3P0"),
    reg(0x218, 4, "M0"),
    reg(0x21c, 4, "M1"),
    reg(0x228, 4, "UGP"),
    reg(0x22c, 4, "GP"),
];

const BPF_PARAMS: &[NamedRegister] = &[reg(0x00, 4, "A")];

const CR16_PTRCALL2_PARAMS: &[NamedRegister] = &[reg(0x04, 4, "R3R2"), reg(0x08, 4, "R5R4")];
const CR16_PTRCALL_PARAMS: &[NamedRegister] =
    &[reg(0x04, 4, "R3R2"), reg(0x08, 2, "R4"), reg(0x0a, 2, "R5")];
const CR16_STDCALL_PARAMS: &[NamedRegister] = &[
    reg(0x04, 2, "R2"),
    reg(0x06, 2, "R3"),
    reg(0x08, 2, "R4"),
    reg(0x0a, 2, "R5"),
];
const CR16_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x0e, 2, "R7"),
    reg(0x10, 2, "R8"),
    reg(0x12, 2, "R9"),
    reg(0x14, 2, "R10"),
    reg(0x16, 2, "R11"),
    reg(0x18, 4, "R12"),
    reg(0x1c, 4, "R13"),
    reg(0x20, 4, "RA"),
    reg(0x24, 4, "SP"),
    reg(0x50, 2, "PSR"),
    reg(0x64, 2, "CFG"),
];

const Z80_ASMA_PARAMS: &[NamedRegister] = &[
    reg(0x01, 1, "A"),
    reg(0x02, 2, "BC"),
    reg(0x06, 2, "HL"),
    reg(0x04, 2, "DE"),
    reg(0x48, 2, "IY"),
    reg(0x46, 2, "IX"),
];
const Z80_STDCALL_PARAMS: &[NamedRegister] =
    &[reg(0x01, 1, "A"), reg(0x02, 2, "BC"), reg(0x06, 2, "HL")];
const Z80_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x44, 2, "SP"),
    reg(0x22, 2, "BC_"),
    reg(0x26, 2, "HL_"),
    reg(0x24, 2, "DE_"),
    reg(0x20, 2, "AF_"),
    reg(0x52, 1, "rBBR"),
    reg(0x60, 1, "DECOMPILE_MODE"),
];

const M6502_PARAMS: &[NamedRegister] = &[reg(0x00, 1, "A"), reg(0x01, 1, "X"), reg(0x02, 1, "Y")];
const M6502_CALLEE_SAVED: &[NamedRegister] = &[reg(0x22, 2, "SP")];

const I8085_PARAMS: &[NamedRegister] = &[reg(0x01, 1, "A"), reg(0x03, 1, "B")];

const M6805_PARAMS: &[NamedRegister] = &[reg(0x00, 1, "A")];
const M6809_PARAMS: &[NamedRegister] = &[
    reg(0x00, 1, "A"),
    reg(0x01, 1, "B"),
    reg(0x12, 2, "X"),
    reg(0x14, 2, "Y"),
    reg(0x16, 2, "U"),
];
const M6809_CALLEE_SAVED: &[NamedRegister] = &[reg(0x18, 2, "S")];

const HC05_CALLEE_SAVED: &[NamedRegister] = &[reg(0x22, 2, "SP"), reg(0x10, 1, "X")];
const HCS08_PARAMS: &[NamedRegister] = &[reg(0x00, 1, "A"), reg(0x10, 2, "HIX")];

const HCS12_PARAMS: &[NamedRegister] = &[
    reg(0x00, 1, "A"),
    reg(0x01, 1, "B"),
    reg(0x00, 2, "D"),
    reg(0x12, 2, "IY"),
    reg(0x10, 2, "IX"),
];
const HCS12_CALLEE_SAVED: &[NamedRegister] = &[reg(0x2a, 2, "SP")];
const HCS12_XGATE_PARAMS: &[NamedRegister] = &[
    reg(0x104, 2, "R2"),
    reg(0x106, 2, "R3"),
    reg(0x108, 2, "R4"),
];
const HCS12_XGATE_CALLEE_SAVED: &[NamedRegister] =
    &[reg(0x102, 2, "R1"), reg(0x2a, 2, "SP"), reg(0x10e, 2, "R7")];

const M16C60_PARAMS: &[NamedRegister] =
    &[reg(0x04, 2, "R0"), reg(0x00, 2, "R1"), reg(0x06, 2, "R2")];
const M16C60_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x3000, 2, "SP"),
    reg(0x08, 2, "A0"),
    reg(0x0a, 2, "A1"),
    reg(0x2000, 3, "INTB"),
    reg(0x3002, 2, "FB"),
    reg(0x3004, 2, "SB"),
    reg(0x3006, 2, "FLG"),
];
const M16C80_PARAMS: &[NamedRegister] = &[reg(0x00, 2, "R0")];
const M16C80_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x5000, 3, "SP"),
    reg(0x5003, 3, "FB"),
    reg(0x5006, 3, "SB"),
    reg(0x6000, 2, "FLG"),
];

const MCS96_CALLEE_SAVED: &[NamedRegister] = &[reg(0x18, 2, "SP")];

const M8C_PARAMS: &[NamedRegister] = &[reg(0x00, 1, "A"), reg(0x01, 1, "X")];
const M8C_FASTCALL_SAVED: &[NamedRegister] = &[reg(0x02, 1, "SP")];
const M8C_STDCALL_SAVED: &[NamedRegister] = &[reg(0x02, 1, "SP"), reg(0x01, 1, "X")];

const CP1600_PARAMS: &[NamedRegister] = &[
    reg(0x00, 2, "R0"),
    reg(0x02, 2, "R1"),
    reg(0x04, 2, "R2"),
    reg(0x06, 2, "R3"),
    reg(0x08, 2, "R4"),
    reg(0x0a, 2, "R5"),
];
const CP1600_CALLEE_SAVED: &[NamedRegister] = &[reg(0x0c, 2, "R6")];

const AVR32_PARAMS: &[NamedRegister] = &[
    reg(0x1030, 4, "R12"),
    reg(0x102c, 4, "R11"),
    reg(0x1028, 4, "R10"),
    reg(0x1024, 4, "R9"),
    reg(0x1020, 4, "R8"),
];
const AVR32_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x1034, 4, "SP"),
    reg(0x1038, 4, "LR"),
    reg(0x1000, 4, "R0"),
    reg(0x1004, 4, "R1"),
    reg(0x1008, 4, "R2"),
    reg(0x100c, 4, "R3"),
    reg(0x1010, 4, "R4"),
    reg(0x1014, 4, "R5"),
    reg(0x1018, 4, "R6"),
    reg(0x101c, 4, "R7"),
];

const AVR8_SP_ONLY: &[NamedRegister] = &[reg(0x3d, 2, "SP")];
const AVR8_XMEGA_PARAMS: &[NamedRegister] = &[
    reg(0x19, 1, "R25"),
    reg(0x18, 1, "R24"),
    reg(0x17, 1, "R23"),
    reg(0x16, 1, "R22"),
    reg(0x15, 1, "R21"),
    reg(0x14, 1, "R20"),
    reg(0x13, 1, "R19"),
    reg(0x12, 1, "R18"),
];
const AVR8_XMEGA_SAVED: &[NamedRegister] = &[
    reg(0x3d, 2, "SP"),
    reg(0x01, 1, "R1"),
    reg(0x02, 1, "R2"),
    reg(0x03, 1, "R3"),
    reg(0x04, 1, "R4"),
    reg(0x05, 1, "R5"),
    reg(0x06, 1, "R6"),
    reg(0x07, 1, "R7"),
    reg(0x08, 1, "R8"),
    reg(0x09, 1, "R9"),
    reg(0x0a, 1, "R10"),
    reg(0x0b, 1, "R11"),
    reg(0x0c, 1, "R12"),
    reg(0x0d, 1, "R13"),
    reg(0x0e, 1, "R14"),
    reg(0x0f, 1, "R15"),
    reg(0x10, 1, "R16"),
    reg(0x11, 1, "R17"),
    reg(0x1c, 2, "Y"),
];
const AVR8_Y_MEM: NamedRegister = NamedRegister {
    varnode: Varnode {
        space: 6,
        offset: 0x1c,
        size: 2,
    },
    name: "Y",
};

const I8048_PARAMS: &[NamedRegister] = &[reg(0x00, 1, "A")];
const I8048_CALLEE_SAVED: &[NamedRegister] = &[reg(0x01, 1, "SP")];

const I8051_PARAMS: &[NamedRegister] = &[
    reg(0x0b, 1, "ACC"),
    reg(0x82, 2, "DPTR"),
    reg(0x0a, 1, "B"),
    reg(0x00, 1, "R0"),
    reg(0x01, 1, "R1"),
    reg(0x02, 1, "R2"),
    reg(0x03, 1, "R3"),
    reg(0x04, 1, "R4"),
    reg(0x05, 1, "R5"),
    reg(0x06, 1, "R6"),
    reg(0x07, 1, "R7"),
];
const I8051_ARCH_PARAMS: &[NamedRegister] = &[
    reg(0x01, 1, "R1"),
    reg(0x02, 1, "R2"),
    reg(0x03, 1, "R3"),
    reg(0x04, 1, "R4"),
    reg(0x05, 1, "R5"),
    reg(0x06, 1, "R6"),
    reg(0x07, 1, "R7"),
    reg(0x0b, 1, "ACC"),
];
const I80251_PARAMS: &[NamedRegister] = &[
    reg(0x00, 1, "R0"),
    reg(0x01, 1, "R1"),
    reg(0x02, 1, "R2"),
    reg(0x03, 1, "R3"),
    reg(0x04, 1, "R4"),
    reg(0x05, 1, "R5"),
    reg(0x06, 1, "R6"),
    reg(0x07, 1, "R7"),
    reg(0x0b, 1, "ACC"),
];
const I80390_PARAMS: &[NamedRegister] = &[
    reg(0x0b, 1, "ACC"),
    reg(0x82, 3, "DPTR"),
    reg(0x0a, 1, "B"),
    reg(0x00, 1, "R0"),
    reg(0x01, 1, "R1"),
    reg(0x02, 1, "R2"),
    reg(0x03, 1, "R3"),
    reg(0x04, 1, "R4"),
    reg(0x05, 1, "R5"),
    reg(0x06, 1, "R6"),
    reg(0x07, 1, "R7"),
];
const CIP51_PARAMS: &[NamedRegister] = &[
    reg(0x07, 1, "R7"),
    reg(0x06, 1, "R6"),
    reg(0x05, 1, "R5"),
    reg(0x04, 1, "R4"),
    reg(0x03, 1, "R3"),
];
const CIP51_SAVED: &[NamedRegister] = &[reg(0x40, 1, "SP"), reg(0x48, 1, "PSW")];
const I8051_SP_SAVED: &[NamedRegister] = &[reg(0x40, 1, "SP")];
const I80251_SPX_SAVED: &[NamedRegister] = &[reg(0x3c, 4, "SPX")];
const MX51_SP_SAVED: &[NamedRegister] = &[reg(0x40, 3, "SP")];
const MX51_S3_PARAMS: &[NamedRegister] = &[
    reg(0x06, 2, "R6R7"),
    reg(0x04, 2, "R4R5"),
    reg(0x02, 2, "R2R3"),
];
const MX51_S2P1_PARAMS: &[NamedRegister] = &[
    reg(0x06, 2, "R6R7"),
    reg(0x04, 2, "R4R5"),
    reg(0x01, 3, "R1R2R3"),
];

const PIC_W_PARAMS: &[NamedRegister] = &[reg(0x03, 1, "W")];
const PIC12_SAVED: &[NamedRegister] = &[
    reg(0x06, 1, "STATUS"),
    reg(0x08, 1, "Z"),
    reg(0x09, 1, "DC"),
    reg(0x0a, 1, "C"),
    reg(0x07, 1, "PA"),
    reg(0x00, 2, "PC"),
    reg(0x04, 1, "PCL"),
    reg(0x02, 1, "STKPTR"),
];
const PIC16C5X_SAVED: &[NamedRegister] = &[
    reg(0x06, 1, "STATUS"),
    reg(0x07, 1, "PA"),
    reg(0x00, 2, "PC"),
    reg(0x04, 1, "PCL"),
    reg(0x02, 1, "STKPTR"),
];
const PIC16_SAVED: &[NamedRegister] = &[
    reg(0x07, 1, "IRP"),
    reg(0x08, 1, "RP"),
    reg(0x00, 2, "PC"),
    reg(0x02, 1, "STKPTR"),
];
const PIC17_PARAMS: &[NamedRegister] = &[reg(0x20, 1, "WREG")];
const PIC17_SAVED: &[NamedRegister] = &[
    reg(0x05, 1, "FS32"),
    reg(0x06, 1, "FS10"),
    reg(0x07, 1, "OV"),
    reg(0x08, 1, "Z"),
    reg(0x09, 1, "DC"),
    reg(0x0a, 1, "C"),
    reg(0x00, 2, "PC"),
    reg(0x04, 1, "STKPTR"),
];
const PIC18_SAVED: &[NamedRegister] = &[
    reg(0x05, 1, "N"),
    reg(0x06, 1, "OV"),
    reg(0x07, 1, "Z"),
    reg(0x08, 1, "DC"),
    reg(0x09, 1, "C"),
    reg(0x00, 3, "PC"),
    reg(0x04, 1, "STKPTR"),
];
const PIC24_W15: NamedRegister = NamedRegister {
    varnode: Varnode {
        space: 8,
        offset: 0x1e,
        size: 2,
    },
    name: "W15",
};

const TOY32_PARAMS: &[NamedRegister] = &[
    reg(0x1030, 4, "r12"),
    reg(0x102c, 4, "r11"),
    reg(0x1028, 4, "r10"),
    reg(0x1024, 4, "r9"),
    reg(0x1020, 4, "r8"),
];
const TOY32_SAVED: &[NamedRegister] = &[
    reg(0x1034, 4, "sp"),
    reg(0x1038, 4, "lr"),
    reg(0x1000, 4, "r0"),
    reg(0x1004, 4, "r1"),
    reg(0x1008, 4, "r2"),
    reg(0x100c, 4, "r3"),
    reg(0x1010, 4, "r4"),
    reg(0x1014, 4, "r5"),
    reg(0x1018, 4, "r6"),
    reg(0x101c, 4, "r7"),
];
const TOY32_STACK_SAVED: &[NamedRegister] = &[reg(0x1034, 4, "sp"), reg(0x1038, 4, "lr")];
const TOY64_PARAMS: &[NamedRegister] = &[
    reg(0x1060, 8, "r12"),
    reg(0x1058, 8, "r11"),
    reg(0x1050, 8, "r10"),
    reg(0x1048, 8, "r9"),
    reg(0x1040, 8, "r8"),
];
const TOY64_SAVED: &[NamedRegister] = &[
    reg(0x1068, 8, "sp"),
    reg(0x1070, 8, "lr"),
    reg(0x1000, 8, "r0"),
    reg(0x1008, 8, "r1"),
    reg(0x1010, 8, "r2"),
    reg(0x1018, 8, "r3"),
    reg(0x1020, 8, "r4"),
    reg(0x1028, 8, "r5"),
    reg(0x1030, 8, "r6"),
    reg(0x1038, 8, "r7"),
];
const TOY64_STACK_SAVED: &[NamedRegister] = &[reg(0x1068, 8, "sp"), reg(0x1070, 8, "lr")];

const DALVIK_PARAMS: &[NamedRegister] = &[
    reg(0x100, 4, "iv0"),
    reg(0x104, 4, "iv1"),
    reg(0x108, 4, "iv2"),
    reg(0x10c, 4, "iv3"),
];
const DALVIK_SAVED: &[NamedRegister] = &[reg(0x04, 4, "fp"), reg(0x1000, 0x400, "v0")];

const JVM_SAVED: &[NamedRegister] = &[reg(0x08, 4, "SP")];

const SYSV_AMD64_PARAMS: &[NamedRegister] = &[
    reg(0x38, 8, "RDI"),
    reg(0x30, 8, "RSI"),
    reg(0x10, 8, "RDX"),
    reg(0x08, 8, "RCX"),
    reg(0x80, 8, "R8"),
    reg(0x88, 8, "R9"),
];

const SYSV_AMD64_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x18, 8, "RBX"),
    reg(0x20, 8, "RSP"),
    reg(0x28, 8, "RBP"),
    reg(0xa0, 8, "R12"),
    reg(0xa8, 8, "R13"),
    reg(0xb0, 8, "R14"),
    reg(0xb8, 8, "R15"),
];

const WIN64_PARAMS: &[NamedRegister] = &[
    reg(0x08, 8, "RCX"),
    reg(0x10, 8, "RDX"),
    reg(0x80, 8, "R8"),
    reg(0x88, 8, "R9"),
];

const WIN64_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x18, 8, "RBX"),
    reg(0x20, 8, "RSP"),
    reg(0x28, 8, "RBP"),
    reg(0x30, 8, "RSI"),
    reg(0x38, 8, "RDI"),
    reg(0xa0, 8, "R12"),
    reg(0xa8, 8, "R13"),
    reg(0xb0, 8, "R14"),
    reg(0xb8, 8, "R15"),
    // x86-64-win.cspec also preserves DF, the GS base, and only the low
    // 128 bits of each of these vector registers across calls.
    reg(0x20a, 1, "DF"),
    reg(0x118, 8, "GS_OFFSET"),
    reg(0x1380, 16, "XMM6"),
    reg(0x13c0, 16, "XMM7"),
    reg(0x1400, 16, "XMM8"),
    reg(0x1440, 16, "XMM9"),
    reg(0x1480, 16, "XMM10"),
    reg(0x14c0, 16, "XMM11"),
    reg(0x1500, 16, "XMM12"),
    reg(0x1540, 16, "XMM13"),
    reg(0x1580, 16, "XMM14"),
    reg(0x15c0, 16, "XMM15"),
];

const X86_32_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x0c, 4, "EBX"),
    reg(0x10, 4, "ESP"),
    reg(0x14, 4, "EBP"),
    reg(0x18, 4, "ESI"),
    reg(0x1c, 4, "EDI"),
];
const X86_32_BORLAND_DF_SAVED: &[NamedRegister] = &[
    reg(0x0c, 4, "EBX"),
    reg(0x10, 4, "ESP"),
    reg(0x14, 4, "EBP"),
    reg(0x18, 4, "ESI"),
    reg(0x1c, 4, "EDI"),
    reg(0x20a, 1, "DF"),
];
const X86_32_SYSCALL_PARAMS: &[NamedRegister] = &[
    reg(0x0c, 4, "EBX"),
    reg(0x04, 4, "ECX"),
    reg(0x08, 4, "EDX"),
    reg(0x18, 4, "ESI"),
    reg(0x1c, 4, "EDI"),
    reg(0x14, 4, "EBP"),
];
const X86_32_SYSCALL_SAVED: &[NamedRegister] = &[
    reg(0x04, 4, "ECX"),
    reg(0x08, 4, "EDX"),
    reg(0x0c, 4, "EBX"),
    reg(0x10, 4, "ESP"),
    reg(0x14, 4, "EBP"),
    reg(0x18, 4, "ESI"),
    reg(0x1c, 4, "EDI"),
    reg(0x20a, 1, "DF"),
];
const X86_32_PROCESS_ENTRY_PARAMS: &[NamedRegister] = &[reg(0x08, 4, "EDX")];
const X86_32_PROCESS_ENTRY_SAVED: &[NamedRegister] = &[reg(0x10, 4, "ESP")];
const X86_32_GO_MIN_SAVED: &[NamedRegister] = &[reg(0x10, 4, "ESP"), reg(0x14, 4, "EBP")];
const X86_32_GO_ALL_SAVED: &[NamedRegister] = &[
    reg(0x00, 4, "EAX"),
    reg(0x04, 4, "ECX"),
    reg(0x08, 4, "EDX"),
    reg(0x0c, 4, "EBX"),
    reg(0x10, 4, "ESP"),
    reg(0x14, 4, "EBP"),
    reg(0x18, 4, "ESI"),
];
const X86_32_GO_GCWRITE_BATCH_PARAMS: &[NamedRegister] = &[reg(0x1c, 4, "EDI")];
const X86_32_GO_GCWRITE_BUFFERED_PARAMS: &[NamedRegister] =
    &[reg(0x00, 4, "EAX"), reg(0x1c, 4, "EDI")];
const X86_32_GO_DUFFZERO_PARAMS: &[NamedRegister] = &[reg(0x1c, 4, "EDI"), reg(0x00, 4, "EAX")];
const X86_32_GO_DUFFCOPY_PARAMS: &[NamedRegister] = &[reg(0x1c, 4, "EDI"), reg(0x18, 4, "ESI")];
const X86_64_COMPAT32_SYSCALL_PARAMS: &[NamedRegister] = &[
    reg(0x18, 4, "EBX"),
    reg(0x08, 4, "ECX"),
    reg(0x10, 4, "EDX"),
    reg(0x30, 4, "ESI"),
    reg(0x38, 4, "EDI"),
    reg(0x28, 4, "EBP"),
];
const X86_64_COMPAT32_SYSCALL_SAVED: &[NamedRegister] = &[
    reg(0x08, 4, "ECX"),
    reg(0x10, 4, "EDX"),
    reg(0x18, 4, "EBX"),
    reg(0x20, 4, "ESP"),
    reg(0x28, 4, "EBP"),
    reg(0x30, 4, "ESI"),
    reg(0x38, 4, "EDI"),
    reg(0x20a, 1, "DF"),
];
const X86_64_COMPAT32_PROCESS_ENTRY_PARAMS: &[NamedRegister] = &[reg(0x10, 4, "EDX")];
const X86_64_COMPAT32_PROCESS_ENTRY_SAVED: &[NamedRegister] = &[reg(0x20, 4, "ESP")];

const WIN32_PARAMS: &[NamedRegister] = &[reg(4, 4, "ECX"), reg(8, 4, "EDX")];
const WIN32_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x0c, 4, "EBX"),
    reg(0x10, 4, "ESP"),
    reg(0x14, 4, "EBP"),
    reg(0x18, 4, "ESI"),
    reg(0x1c, 4, "EDI"),
    reg(0x20a, 1, "DF"),
    reg(0x110, 4, "FS_OFFSET"),
];

const X86_64_COMPAT32_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x18, 4, "EBX"),
    reg(0x20, 4, "ESP"),
    reg(0x28, 4, "EBP"),
    reg(0x30, 4, "ESI"),
    reg(0x38, 4, "EDI"),
];
const X86_64_COMPAT32_WIN_PARAMS: &[NamedRegister] = &[reg(0x08, 4, "ECX"), reg(0x10, 4, "EDX")];
const X86_64_COMPAT32_WIN_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x18, 4, "EBX"),
    reg(0x20, 4, "ESP"),
    reg(0x28, 4, "EBP"),
    reg(0x30, 4, "ESI"),
    reg(0x38, 4, "EDI"),
    reg(0x20a, 1, "DF"),
    reg(0x110, 8, "FS_OFFSET"),
];
const X86_64_COMPAT32_REGPARM_PARAMS: &[NamedRegister] = &[
    reg(0x00, 4, "EAX"),
    reg(0x10, 4, "EDX"),
    reg(0x08, 4, "ECX"),
];
const X86_32_REGPARM_PARAMS: &[NamedRegister] = &[
    reg(0x00, 4, "EAX"),
    reg(0x08, 4, "EDX"),
    reg(0x04, 4, "ECX"),
];
const X86_64_MSABI_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x18, 8, "RBX"),
    reg(0x20, 8, "RSP"),
    reg(0x28, 8, "RBP"),
    reg(0x30, 8, "RSI"),
    reg(0x38, 8, "RDI"),
    reg(0xa0, 8, "R12"),
    reg(0xa8, 8, "R13"),
    reg(0xb0, 8, "R14"),
    reg(0xb8, 8, "R15"),
    reg(0x20a, 1, "DF"),
];
const X86_64_SYSCALL_PARAMS: &[NamedRegister] = &[
    reg(0x38, 8, "RDI"),
    reg(0x30, 8, "RSI"),
    reg(0x10, 8, "RDX"),
    reg(0x90, 8, "R10"),
    reg(0x80, 8, "R8"),
    reg(0x88, 8, "R9"),
];
const X86_64_SYSCALL_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x10, 8, "RDX"),
    reg(0x18, 8, "RBX"),
    reg(0x20, 8, "RSP"),
    reg(0x28, 8, "RBP"),
    reg(0x30, 8, "RSI"),
    reg(0x38, 8, "RDI"),
    reg(0x80, 8, "R8"),
    reg(0x88, 8, "R9"),
    reg(0x90, 8, "R10"),
    reg(0xa0, 8, "R12"),
    reg(0xa8, 8, "R13"),
    reg(0xb0, 8, "R14"),
    reg(0xb8, 8, "R15"),
    reg(0x20a, 1, "DF"),
];
const X86_64_PROCESS_ENTRY_PARAMS: &[NamedRegister] = &[reg(0x10, 8, "RDX")];
const X86_64_PROCESS_ENTRY_SAVED: &[NamedRegister] = &[reg(0x20, 8, "RSP")];
const X86_64_GO_ABI_INTERNAL_PARAMS: &[NamedRegister] = &[
    reg(0x00, 8, "RAX"),
    reg(0x18, 8, "RBX"),
    reg(0x08, 8, "RCX"),
    reg(0x38, 8, "RDI"),
    reg(0x30, 8, "RSI"),
    reg(0x80, 8, "R8"),
    reg(0x88, 8, "R9"),
    reg(0x90, 8, "R10"),
    reg(0x98, 8, "R11"),
];
const X86_64_GO_SAVED: &[NamedRegister] = &[
    reg(0x10, 8, "RDX"),
    reg(0x20, 8, "RSP"),
    reg(0x28, 8, "RBP"),
    reg(0xb0, 8, "R14"),
];
const X86_64_GO_GCWRITE_BATCH_PARAMS: &[NamedRegister] = &[reg(0x98, 8, "R11")];
const X86_64_GO_GCWRITE_BUFFERED_PARAMS: &[NamedRegister] =
    &[reg(0x00, 8, "RAX"), reg(0x38, 8, "RDI")];
const X86_64_GO_DUFFZERO_PARAMS: &[NamedRegister] = &[reg(0x38, 8, "RDI")];
const X86_64_GO_DUFFCOPY_PARAMS: &[NamedRegister] = &[reg(0x38, 8, "RDI"), reg(0x30, 8, "RSI")];
const X86_64_GO_GCWRITE_BATCH_SAVED: &[NamedRegister] = &[
    reg(0x00, 8, "RAX"),
    reg(0x08, 8, "RCX"),
    reg(0x10, 8, "RDX"),
    reg(0x18, 8, "RBX"),
    reg(0x20, 8, "RSP"),
    reg(0x28, 8, "RBP"),
    reg(0x30, 8, "RSI"),
    reg(0x80, 8, "R8"),
    reg(0x88, 8, "R9"),
    reg(0x90, 8, "R10"),
    reg(0xb0, 8, "R14"),
];
const X86_64_GO_ALL_SAVED: &[NamedRegister] = &[
    reg(0x00, 8, "RAX"),
    reg(0x08, 8, "RCX"),
    reg(0x10, 8, "RDX"),
    reg(0x18, 8, "RBX"),
    reg(0x20, 8, "RSP"),
    reg(0x28, 8, "RBP"),
    reg(0x30, 8, "RSI"),
    reg(0x80, 8, "R8"),
    reg(0x88, 8, "R9"),
    reg(0x90, 8, "R10"),
    reg(0x98, 8, "R11"),
    reg(0xb0, 8, "R14"),
];
const X86_64_GO_DUFFCOPY_SAVED: &[NamedRegister] = &[
    reg(0x00, 8, "RAX"),
    reg(0x08, 8, "RCX"),
    reg(0x10, 8, "RDX"),
    reg(0x18, 8, "RBX"),
    reg(0x20, 8, "RSP"),
    reg(0x28, 8, "RBP"),
    reg(0x80, 8, "R8"),
    reg(0x88, 8, "R9"),
    reg(0x90, 8, "R10"),
    reg(0x98, 8, "R11"),
    reg(0xb0, 8, "R14"),
];
const X86_16_REGCALL_PARAMS: &[NamedRegister] = &[
    reg(0x00, 2, "AX"),
    reg(0x0c, 2, "BX"),
    reg(0x04, 2, "CX"),
    reg(0x08, 2, "DX"),
];
const X86_16_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x10, 2, "SP"),
    reg(0x14, 2, "BP"),
    reg(0x18, 2, "SI"),
    reg(0x1c, 2, "DI"),
    reg(0x100, 2, "ES"),
    reg(0x102, 2, "CS"),
    reg(0x104, 2, "SS"),
    reg(0x106, 2, "DS"),
    reg(0x20a, 1, "DF"),
];
const X86_16_REGCALL_SAVED: &[NamedRegister] = &[
    reg(0x04, 2, "CX"),
    reg(0x08, 2, "DX"),
    reg(0x10, 2, "SP"),
    reg(0x14, 2, "BP"),
    reg(0x18, 2, "SI"),
    reg(0x1c, 2, "DI"),
    reg(0x100, 2, "ES"),
    reg(0x102, 2, "CS"),
    reg(0x104, 2, "SS"),
    reg(0x106, 2, "DS"),
    reg(0x20a, 1, "DF"),
];

const AARCH64_PARAMS: &[NamedRegister] = &[
    reg(0x4000, 8, "x0"),
    reg(0x4008, 8, "x1"),
    reg(0x4010, 8, "x2"),
    reg(0x4018, 8, "x3"),
    reg(0x4020, 8, "x4"),
    reg(0x4028, 8, "x5"),
    reg(0x4030, 8, "x6"),
    reg(0x4038, 8, "x7"),
];

const AARCH64_GO_ABI_INTERNAL_PARAMS: &[NamedRegister] = &[
    reg(0x4000, 8, "x0"),
    reg(0x4008, 8, "x1"),
    reg(0x4010, 8, "x2"),
    reg(0x4018, 8, "x3"),
    reg(0x4020, 8, "x4"),
    reg(0x4028, 8, "x5"),
    reg(0x4030, 8, "x6"),
    reg(0x4038, 8, "x7"),
    reg(0x4040, 8, "x8"),
    reg(0x4048, 8, "x9"),
    reg(0x4050, 8, "x10"),
    reg(0x4058, 8, "x11"),
    reg(0x4060, 8, "x12"),
    reg(0x4068, 8, "x13"),
    reg(0x4070, 8, "x14"),
    reg(0x4078, 8, "x15"),
];
const AARCH64_GO_GCWRITE_BATCH_PARAMS: &[NamedRegister] = &[reg(0x40c8, 8, "x25")];
const AARCH64_GO_GCWRITE_BUFFERED_PARAMS: &[NamedRegister] =
    &[reg(0x4018, 8, "x3"), reg(0x4010, 8, "x2")];
const AARCH64_GO_DUFFZERO_PARAMS: &[NamedRegister] = &[reg(0x40a0, 8, "x20")];
const AARCH64_GO_DUFFCOPY_PARAMS: &[NamedRegister] =
    &[reg(0x40a8, 8, "x21"), reg(0x40a0, 8, "x20")];
const AARCH64_GO_MIN_SAVED: &[NamedRegister] = &[
    reg(0x08, 8, "sp"),
    reg(0x4080, 8, "x16"),
    reg(0x4088, 8, "x17"),
];
const AARCH64_GO_ALL_SAVED: &[NamedRegister] = &[
    reg(0x08, 8, "sp"),
    reg(0x4000, 8, "x0"),
    reg(0x4008, 8, "x1"),
    reg(0x4010, 8, "x2"),
    reg(0x4018, 8, "x3"),
    reg(0x4020, 8, "x4"),
    reg(0x4028, 8, "x5"),
    reg(0x4030, 8, "x6"),
    reg(0x4038, 8, "x7"),
    reg(0x4040, 8, "x8"),
    reg(0x4048, 8, "x9"),
    reg(0x4050, 8, "x10"),
    reg(0x4058, 8, "x11"),
    reg(0x4060, 8, "x12"),
    reg(0x4068, 8, "x13"),
    reg(0x4070, 8, "x14"),
    reg(0x4078, 8, "x15"),
    reg(0x4080, 8, "x16"),
    reg(0x4088, 8, "x17"),
];

const AARCH64_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x08, 8, "sp"),
    reg(0x4098, 8, "x19"),
    reg(0x40a0, 8, "x20"),
    reg(0x40a8, 8, "x21"),
    reg(0x40b0, 8, "x22"),
    reg(0x40b8, 8, "x23"),
    reg(0x40c0, 8, "x24"),
    reg(0x40c8, 8, "x25"),
    reg(0x40d0, 8, "x26"),
    reg(0x40d8, 8, "x27"),
    reg(0x40e0, 8, "x28"),
    reg(0x40e8, 8, "x29"),
    reg(0x40f0, 8, "x30"),
    // AARCH64.cspec preserves the low 64 bits of v8-v15 (d8-d15).
    reg(0x5100, 8, "d8"),
    reg(0x5120, 8, "d9"),
    reg(0x5140, 8, "d10"),
    reg(0x5160, 8, "d11"),
    reg(0x5180, 8, "d12"),
    reg(0x51a0, 8, "d13"),
    reg(0x51c0, 8, "d14"),
    reg(0x51e0, 8, "d15"),
];

const AARCH64_BE_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x08, 8, "sp"),
    reg(0x4098, 8, "x19"),
    reg(0x40a0, 8, "x20"),
    reg(0x40a8, 8, "x21"),
    reg(0x40b0, 8, "x22"),
    reg(0x40b8, 8, "x23"),
    reg(0x40c0, 8, "x24"),
    reg(0x40c8, 8, "x25"),
    reg(0x40d0, 8, "x26"),
    reg(0x40d8, 8, "x27"),
    reg(0x40e0, 8, "x28"),
    reg(0x40e8, 8, "x29"),
    reg(0x40f0, 8, "x30"),
    reg(0x5118, 8, "d8"),
    reg(0x5138, 8, "d9"),
    reg(0x5158, 8, "d10"),
    reg(0x5178, 8, "d11"),
    reg(0x5198, 8, "d12"),
    reg(0x51b8, 8, "d13"),
    reg(0x51d8, 8, "d14"),
    reg(0x51f8, 8, "d15"),
];

const ARM_PARAMS: &[NamedRegister] = &[
    reg(0x20, 4, "r0"),
    reg(0x24, 4, "r1"),
    reg(0x28, 4, "r2"),
    reg(0x2c, 4, "r3"),
];

// ARM_v45.cspec (v4, v4t, v5, v5t, v6) preserves r4-r11 and sp without VFP.
const ARM_V45_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x30, 4, "r4"),
    reg(0x34, 4, "r5"),
    reg(0x38, 4, "r6"),
    reg(0x3c, 4, "r7"),
    reg(0x40, 4, "r8"),
    reg(0x44, 4, "r9"),
    reg(0x48, 4, "r10"),
    reg(0x4c, 4, "r11"),
    reg(0x54, 4, "sp"),
];

// ARM.cspec (v7, v8, Cortex, v8-m) preserves r4-r11, d8-d15, sp, lr and pc.
// LE and LEBE variants use little-endian .sla files (d0 at 0x300 .. d15 at 0x378).
const ARM_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x30, 4, "r4"),
    reg(0x34, 4, "r5"),
    reg(0x38, 4, "r6"),
    reg(0x3c, 4, "r7"),
    reg(0x40, 4, "r8"),
    reg(0x44, 4, "r9"),
    reg(0x48, 4, "r10"),
    reg(0x4c, 4, "r11"),
    reg(0x54, 4, "sp"),
    reg(0x58, 4, "lr"),
    reg(0x5c, 4, "pc"),
    reg(0x340, 8, "d8"),
    reg(0x348, 8, "d9"),
    reg(0x350, 8, "d10"),
    reg(0x358, 8, "d11"),
    reg(0x360, 8, "d12"),
    reg(0x368, 8, "d13"),
    reg(0x370, 8, "d14"),
    reg(0x378, 8, "d15"),
];

const ARM_WIN_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x30, 4, "r4"),
    reg(0x34, 4, "r5"),
    reg(0x38, 4, "r6"),
    reg(0x3c, 4, "r7"),
    reg(0x40, 4, "r8"),
    reg(0x44, 4, "r9"),
    reg(0x48, 4, "r10"),
    reg(0x4c, 4, "r11"),
    reg(0x54, 4, "sp"),
    reg(0x58, 4, "lr"),
    reg(0x5c, 4, "pc"),
    reg(0x340, 16, "q4"),
    reg(0x350, 16, "q5"),
    reg(0x360, 16, "q6"),
    reg(0x370, 16, "q7"),
];
const ARM_PROCESS_ENTRY_SAVED: &[NamedRegister] = &[reg(0x54, 4, "sp")];

// Big-endian v7/v8/Cortex/v8-m .sla files lay out d31..d0 from 0x300 (d15 at 0x380 .. d8 at 0x3b8).
const ARM_BE_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x30, 4, "r4"),
    reg(0x34, 4, "r5"),
    reg(0x38, 4, "r6"),
    reg(0x3c, 4, "r7"),
    reg(0x40, 4, "r8"),
    reg(0x44, 4, "r9"),
    reg(0x48, 4, "r10"),
    reg(0x4c, 4, "r11"),
    reg(0x54, 4, "sp"),
    reg(0x58, 4, "lr"),
    reg(0x5c, 4, "pc"),
    reg(0x380, 8, "d15"),
    reg(0x388, 8, "d14"),
    reg(0x390, 8, "d13"),
    reg(0x398, 8, "d12"),
    reg(0x3a0, 8, "d11"),
    reg(0x3a8, 8, "d10"),
    reg(0x3b0, 8, "d9"),
    reg(0x3b8, 8, "d8"),
];

const RISCV32_PARAMS: &[NamedRegister] = &[
    reg(0x2028, 4, "a0"),
    reg(0x202c, 4, "a1"),
    reg(0x2030, 4, "a2"),
    reg(0x2034, 4, "a3"),
    reg(0x2038, 4, "a4"),
    reg(0x203c, 4, "a5"),
    reg(0x2040, 4, "a6"),
    reg(0x2044, 4, "a7"),
];

// riscv32.cspec (soft-float RV32I/IC/IMC) preserves sp, gp, tp and s0-s11.
const RISCV32_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x2008, 4, "sp"),
    reg(0x200c, 4, "gp"),
    reg(0x2010, 4, "tp"),
    reg(0x2020, 4, "s0"),
    reg(0x2024, 4, "s1"),
    reg(0x2048, 4, "s2"),
    reg(0x204c, 4, "s3"),
    reg(0x2050, 4, "s4"),
    reg(0x2054, 4, "s5"),
    reg(0x2058, 4, "s6"),
    reg(0x205c, 4, "s7"),
    reg(0x2060, 4, "s8"),
    reg(0x2064, 4, "s9"),
    reg(0x2068, 4, "s10"),
    reg(0x206c, 4, "s11"),
];

// riscv32-fp.cspec (default, AndeStar_v5, RV32G/GC) also preserves fs0-fs11 (FLEN=8).
const RISCV32_FP_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x2008, 4, "sp"),
    reg(0x200c, 4, "gp"),
    reg(0x2010, 4, "tp"),
    reg(0x2020, 4, "s0"),
    reg(0x2024, 4, "s1"),
    reg(0x2048, 4, "s2"),
    reg(0x204c, 4, "s3"),
    reg(0x2050, 4, "s4"),
    reg(0x2054, 4, "s5"),
    reg(0x2058, 4, "s6"),
    reg(0x205c, 4, "s7"),
    reg(0x2060, 4, "s8"),
    reg(0x2064, 4, "s9"),
    reg(0x2068, 4, "s10"),
    reg(0x206c, 4, "s11"),
    reg(0x3040, 8, "fs0"),
    reg(0x3048, 8, "fs1"),
    reg(0x3090, 8, "fs2"),
    reg(0x3098, 8, "fs3"),
    reg(0x30a0, 8, "fs4"),
    reg(0x30a8, 8, "fs5"),
    reg(0x30b0, 8, "fs6"),
    reg(0x30b8, 8, "fs7"),
    reg(0x30c0, 8, "fs8"),
    reg(0x30c8, 8, "fs9"),
    reg(0x30d0, 8, "fs10"),
    reg(0x30d8, 8, "fs11"),
];

const RISCV64_PARAMS: &[NamedRegister] = &[
    reg(0x2050, 8, "a0"),
    reg(0x2058, 8, "a1"),
    reg(0x2060, 8, "a2"),
    reg(0x2068, 8, "a3"),
    reg(0x2070, 8, "a4"),
    reg(0x2078, 8, "a5"),
    reg(0x2080, 8, "a6"),
    reg(0x2088, 8, "a7"),
];

// riscv64.cspec (soft-float RV64I/IC) preserves sp, gp, tp and s0-s11.
const RISCV64_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x2010, 8, "sp"),
    reg(0x2018, 8, "gp"),
    reg(0x2020, 8, "tp"),
    reg(0x2040, 8, "s0"),
    reg(0x2048, 8, "s1"),
    reg(0x2090, 8, "s2"),
    reg(0x2098, 8, "s3"),
    reg(0x20a0, 8, "s4"),
    reg(0x20a8, 8, "s5"),
    reg(0x20b0, 8, "s6"),
    reg(0x20b8, 8, "s7"),
    reg(0x20c0, 8, "s8"),
    reg(0x20c8, 8, "s9"),
    reg(0x20d0, 8, "s10"),
    reg(0x20d8, 8, "s11"),
];

// riscv64-fp.cspec (default, RV64G/GC) also preserves fs0-fs11 (FLEN=8).
const RISCV64_FP_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x2010, 8, "sp"),
    reg(0x2018, 8, "gp"),
    reg(0x2020, 8, "tp"),
    reg(0x2040, 8, "s0"),
    reg(0x2048, 8, "s1"),
    reg(0x2090, 8, "s2"),
    reg(0x2098, 8, "s3"),
    reg(0x20a0, 8, "s4"),
    reg(0x20a8, 8, "s5"),
    reg(0x20b0, 8, "s6"),
    reg(0x20b8, 8, "s7"),
    reg(0x20c0, 8, "s8"),
    reg(0x20c8, 8, "s9"),
    reg(0x20d0, 8, "s10"),
    reg(0x20d8, 8, "s11"),
    reg(0x3040, 8, "fs0"),
    reg(0x3048, 8, "fs1"),
    reg(0x3090, 8, "fs2"),
    reg(0x3098, 8, "fs3"),
    reg(0x30a0, 8, "fs4"),
    reg(0x30a8, 8, "fs5"),
    reg(0x30b0, 8, "fs6"),
    reg(0x30b8, 8, "fs7"),
    reg(0x30c0, 8, "fs8"),
    reg(0x30c8, 8, "fs9"),
    reg(0x30d0, 8, "fs10"),
    reg(0x30d8, 8, "fs11"),
];

const MIPS32_PARAMS: &[NamedRegister] = &[
    reg(0x10, 4, "a0"),
    reg(0x14, 4, "a1"),
    reg(0x18, 4, "a2"),
    reg(0x1c, 4, "a3"),
];

// mips32le.cspec preserves s0-s8, gp, sp and 32-bit FPRs f20-f30.
const MIPS32_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x40, 4, "s0"),
    reg(0x44, 4, "s1"),
    reg(0x48, 4, "s2"),
    reg(0x4c, 4, "s3"),
    reg(0x50, 4, "s4"),
    reg(0x54, 4, "s5"),
    reg(0x58, 4, "s6"),
    reg(0x5c, 4, "s7"),
    reg(0x70, 4, "gp"),
    reg(0x74, 4, "sp"),
    reg(0x78, 4, "s8"),
    reg(0x1050, 4, "f20"),
    reg(0x1054, 4, "f21"),
    reg(0x1058, 4, "f22"),
    reg(0x105c, 4, "f23"),
    reg(0x1060, 4, "f24"),
    reg(0x1064, 4, "f25"),
    reg(0x1068, 4, "f26"),
    reg(0x106c, 4, "f27"),
    reg(0x1070, 4, "f28"),
    reg(0x1074, 4, "f29"),
    reg(0x1078, 4, "f30"),
];

// mips32be.cspec swaps odd/even 32-bit FPR offsets in big-endian mips.sinc.
const MIPS32_BE_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x40, 4, "s0"),
    reg(0x44, 4, "s1"),
    reg(0x48, 4, "s2"),
    reg(0x4c, 4, "s3"),
    reg(0x50, 4, "s4"),
    reg(0x54, 4, "s5"),
    reg(0x58, 4, "s6"),
    reg(0x5c, 4, "s7"),
    reg(0x70, 4, "gp"),
    reg(0x74, 4, "sp"),
    reg(0x78, 4, "s8"),
    reg(0x1054, 4, "f20"),
    reg(0x1050, 4, "f21"),
    reg(0x105c, 4, "f22"),
    reg(0x1058, 4, "f23"),
    reg(0x1064, 4, "f24"),
    reg(0x1060, 4, "f25"),
    reg(0x106c, 4, "f26"),
    reg(0x1068, 4, "f27"),
    reg(0x1074, 4, "f28"),
    reg(0x1070, 4, "f29"),
    reg(0x107c, 4, "f30"),
];

// mips32_fp64.cspec (MIPS32 R6) preserves s0-s8, gp, sp and even 64-bit FPRs f20..f30.
const MIPS32_R6_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x40, 4, "s0"),
    reg(0x44, 4, "s1"),
    reg(0x48, 4, "s2"),
    reg(0x4c, 4, "s3"),
    reg(0x50, 4, "s4"),
    reg(0x54, 4, "s5"),
    reg(0x58, 4, "s6"),
    reg(0x5c, 4, "s7"),
    reg(0x70, 4, "gp"),
    reg(0x74, 4, "sp"),
    reg(0x78, 4, "s8"),
    reg(0x10a0, 8, "f20"),
    reg(0x10b0, 8, "f22"),
    reg(0x10c0, 8, "f24"),
    reg(0x10d0, 8, "f26"),
    reg(0x10e0, 8, "f28"),
    reg(0x10f0, 8, "f30"),
];

const MIPS32_EABI_PARAMS: &[NamedRegister] = &[
    reg(0x10, 4, "a0"),
    reg(0x14, 4, "a1"),
    reg(0x18, 4, "a2"),
    reg(0x1c, 4, "a3"),
    reg(0x20, 4, "t0"),
    reg(0x24, 4, "t1"),
    reg(0x28, 4, "t2"),
    reg(0x2c, 4, "t3"),
];
const MIPS32_EABI_LE_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x40, 4, "s0"),
    reg(0x44, 4, "s1"),
    reg(0x48, 4, "s2"),
    reg(0x4c, 4, "s3"),
    reg(0x50, 4, "s4"),
    reg(0x54, 4, "s5"),
    reg(0x58, 4, "s6"),
    reg(0x5c, 4, "s7"),
    reg(0x70, 4, "gp"),
    reg(0x74, 4, "sp"),
    reg(0x78, 4, "s8"),
    reg(0x1050, 4, "f20"),
    reg(0x1058, 4, "f22"),
    reg(0x1060, 4, "f24"),
    reg(0x1068, 4, "f26"),
    reg(0x1070, 4, "f28"),
    reg(0x1078, 4, "f30"),
];
const MIPS32_EABI_BE_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x40, 4, "s0"),
    reg(0x44, 4, "s1"),
    reg(0x48, 4, "s2"),
    reg(0x4c, 4, "s3"),
    reg(0x50, 4, "s4"),
    reg(0x54, 4, "s5"),
    reg(0x58, 4, "s6"),
    reg(0x5c, 4, "s7"),
    reg(0x70, 4, "gp"),
    reg(0x74, 4, "sp"),
    reg(0x78, 4, "s8"),
    reg(0x1054, 4, "f20"),
    reg(0x105c, 4, "f22"),
    reg(0x1064, 4, "f24"),
    reg(0x106c, 4, "f26"),
    reg(0x1074, 4, "f28"),
    reg(0x107c, 4, "f30"),
];
const MIPS32_PROCESS_ENTRY_PARAMS: &[NamedRegister] = &[reg(0x08, 4, "v0")];
const MIPS32_PROCESS_ENTRY_SAVED: &[NamedRegister] = &[reg(0x74, 4, "sp")];
const MIPS64_O64_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x80, 8, "s0"),
    reg(0x88, 8, "s1"),
    reg(0x90, 8, "s2"),
    reg(0x98, 8, "s3"),
    reg(0xa0, 8, "s4"),
    reg(0xa8, 8, "s5"),
    reg(0xb0, 8, "s6"),
    reg(0xb8, 8, "s7"),
    reg(0xe0, 8, "gp"),
    reg(0xe8, 8, "sp"),
    reg(0xf0, 8, "s8"),
];
const MIPS64_N32_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x80, 8, "s0"),
    reg(0x88, 8, "s1"),
    reg(0x90, 8, "s2"),
    reg(0x98, 8, "s3"),
    reg(0xa0, 8, "s4"),
    reg(0xa8, 8, "s5"),
    reg(0xb0, 8, "s6"),
    reg(0xb8, 8, "s7"),
    reg(0xe0, 8, "gp"),
    reg(0xe8, 8, "sp"),
    reg(0xf0, 8, "s8"),
    reg(0x10a0, 8, "f20"),
    reg(0x10b0, 8, "f22"),
    reg(0x10c0, 8, "f24"),
    reg(0x10d0, 8, "f26"),
    reg(0x10e0, 8, "f28"),
    reg(0x10f0, 8, "f30"),
];

const MIPS64_PARAMS: &[NamedRegister] = &[
    reg(0x20, 8, "a0"),
    reg(0x28, 8, "a1"),
    reg(0x30, 8, "a2"),
    reg(0x38, 8, "a3"),
    reg(0x40, 8, "t0"),
    reg(0x48, 8, "t1"),
    reg(0x50, 8, "t2"),
    reg(0x58, 8, "t3"),
];

// mips64le.cspec / mips64be.cspec preserve s0-s8, gp, sp and 64-bit FPRs f24-f31.
const MIPS64_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x80, 8, "s0"),
    reg(0x88, 8, "s1"),
    reg(0x90, 8, "s2"),
    reg(0x98, 8, "s3"),
    reg(0xa0, 8, "s4"),
    reg(0xa8, 8, "s5"),
    reg(0xb0, 8, "s6"),
    reg(0xb8, 8, "s7"),
    reg(0xe0, 8, "gp"),
    reg(0xe8, 8, "sp"),
    reg(0xf0, 8, "s8"),
    reg(0x10c0, 8, "f24"),
    reg(0x10c8, 8, "f25"),
    reg(0x10d0, 8, "f26"),
    reg(0x10d8, 8, "f27"),
    reg(0x10e0, 8, "f28"),
    reg(0x10e8, 8, "f29"),
    reg(0x10f0, 8, "f30"),
    reg(0x10f8, 8, "f31"),
];

const PPC32_PARAMS: &[NamedRegister] = &[
    reg(0x0c, 4, "r3"),
    reg(0x10, 4, "r4"),
    reg(0x14, 4, "r5"),
    reg(0x18, 4, "r6"),
    reg(0x1c, 4, "r7"),
    reg(0x20, 4, "r8"),
    reg(0x24, 4, "r9"),
    reg(0x28, 4, "r10"),
];

// ppc_32.cspec preserves r1, r2, r13-r31, f14-f31 and cr2-cr4.
// LE ppc_common.sinc lays out fN at 0x4008 + N * 0x10; BE uses 0x4000 + N * 0x10.
const PPC32_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x04, 4, "r1"),
    reg(0x08, 4, "r2"),
    reg(0x34, 4, "r13"),
    reg(0x38, 4, "r14"),
    reg(0x3c, 4, "r15"),
    reg(0x40, 4, "r16"),
    reg(0x44, 4, "r17"),
    reg(0x48, 4, "r18"),
    reg(0x4c, 4, "r19"),
    reg(0x50, 4, "r20"),
    reg(0x54, 4, "r21"),
    reg(0x58, 4, "r22"),
    reg(0x5c, 4, "r23"),
    reg(0x60, 4, "r24"),
    reg(0x64, 4, "r25"),
    reg(0x68, 4, "r26"),
    reg(0x6c, 4, "r27"),
    reg(0x70, 4, "r28"),
    reg(0x74, 4, "r29"),
    reg(0x78, 4, "r30"),
    reg(0x7c, 4, "r31"),
    reg(0x902, 1, "cr2"),
    reg(0x903, 1, "cr3"),
    reg(0x904, 1, "cr4"),
    reg(0x40e8, 8, "f14"),
    reg(0x40f8, 8, "f15"),
    reg(0x4108, 8, "f16"),
    reg(0x4118, 8, "f17"),
    reg(0x4128, 8, "f18"),
    reg(0x4138, 8, "f19"),
    reg(0x4148, 8, "f20"),
    reg(0x4158, 8, "f21"),
    reg(0x4168, 8, "f22"),
    reg(0x4178, 8, "f23"),
    reg(0x4188, 8, "f24"),
    reg(0x4198, 8, "f25"),
    reg(0x41a8, 8, "f26"),
    reg(0x41b8, 8, "f27"),
    reg(0x41c8, 8, "f28"),
    reg(0x41d8, 8, "f29"),
    reg(0x41e8, 8, "f30"),
    reg(0x41f8, 8, "f31"),
];

const PPC32_BE_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x04, 4, "r1"),
    reg(0x08, 4, "r2"),
    reg(0x34, 4, "r13"),
    reg(0x38, 4, "r14"),
    reg(0x3c, 4, "r15"),
    reg(0x40, 4, "r16"),
    reg(0x44, 4, "r17"),
    reg(0x48, 4, "r18"),
    reg(0x4c, 4, "r19"),
    reg(0x50, 4, "r20"),
    reg(0x54, 4, "r21"),
    reg(0x58, 4, "r22"),
    reg(0x5c, 4, "r23"),
    reg(0x60, 4, "r24"),
    reg(0x64, 4, "r25"),
    reg(0x68, 4, "r26"),
    reg(0x6c, 4, "r27"),
    reg(0x70, 4, "r28"),
    reg(0x74, 4, "r29"),
    reg(0x78, 4, "r30"),
    reg(0x7c, 4, "r31"),
    reg(0x902, 1, "cr2"),
    reg(0x903, 1, "cr3"),
    reg(0x904, 1, "cr4"),
    reg(0x40e0, 8, "f14"),
    reg(0x40f0, 8, "f15"),
    reg(0x4100, 8, "f16"),
    reg(0x4110, 8, "f17"),
    reg(0x4120, 8, "f18"),
    reg(0x4130, 8, "f19"),
    reg(0x4140, 8, "f20"),
    reg(0x4150, 8, "f21"),
    reg(0x4160, 8, "f22"),
    reg(0x4170, 8, "f23"),
    reg(0x4180, 8, "f24"),
    reg(0x4190, 8, "f25"),
    reg(0x41a0, 8, "f26"),
    reg(0x41b0, 8, "f27"),
    reg(0x41c0, 8, "f28"),
    reg(0x41d0, 8, "f29"),
    reg(0x41e0, 8, "f30"),
    reg(0x41f0, 8, "f31"),
];

const PPC64_PARAMS: &[NamedRegister] = &[
    reg(0x18, 8, "r3"),
    reg(0x20, 8, "r4"),
    reg(0x28, 8, "r5"),
    reg(0x30, 8, "r6"),
    reg(0x38, 8, "r7"),
    reg(0x40, 8, "r8"),
    reg(0x48, 8, "r9"),
    reg(0x50, 8, "r10"),
];
const PPC32_E500_LE_PARAMS: &[NamedRegister] = &[
    reg(0x18, 4, "_r3"),
    reg(0x20, 4, "_r4"),
    reg(0x28, 4, "_r5"),
    reg(0x30, 4, "_r6"),
    reg(0x38, 4, "_r7"),
    reg(0x40, 4, "_r8"),
    reg(0x48, 4, "_r9"),
    reg(0x50, 4, "_r10"),
];
const PPC32_E500_BE_PARAMS: &[NamedRegister] = &[
    reg(0x1c, 4, "_r3"),
    reg(0x24, 4, "_r4"),
    reg(0x2c, 4, "_r5"),
    reg(0x34, 4, "_r6"),
    reg(0x3c, 4, "_r7"),
    reg(0x44, 4, "_r8"),
    reg(0x4c, 4, "_r9"),
    reg(0x54, 4, "_r10"),
];
const PPC32_MAC_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x04, 4, "r1"),
    reg(0x08, 4, "r2"),
    reg(0x34, 4, "r13"),
    reg(0x38, 4, "r14"),
    reg(0x3c, 4, "r15"),
    reg(0x40, 4, "r16"),
    reg(0x44, 4, "r17"),
    reg(0x48, 4, "r18"),
    reg(0x4c, 4, "r19"),
    reg(0x50, 4, "r20"),
    reg(0x54, 4, "r21"),
    reg(0x58, 4, "r22"),
    reg(0x5c, 4, "r23"),
    reg(0x60, 4, "r24"),
    reg(0x64, 4, "r25"),
    reg(0x68, 4, "r26"),
    reg(0x6c, 4, "r27"),
    reg(0x70, 4, "r28"),
    reg(0x74, 4, "r29"),
    reg(0x78, 4, "r30"),
    reg(0x7c, 4, "r31"),
];
const PPC32_E500MC_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x04, 4, "r1"),
    reg(0x38, 4, "r14"),
    reg(0x3c, 4, "r15"),
    reg(0x40, 4, "r16"),
    reg(0x44, 4, "r17"),
    reg(0x48, 4, "r18"),
    reg(0x4c, 4, "r19"),
    reg(0x50, 4, "r20"),
    reg(0x54, 4, "r21"),
    reg(0x58, 4, "r22"),
    reg(0x5c, 4, "r23"),
    reg(0x60, 4, "r24"),
    reg(0x64, 4, "r25"),
    reg(0x68, 4, "r26"),
    reg(0x6c, 4, "r27"),
    reg(0x70, 4, "r28"),
    reg(0x74, 4, "r29"),
    reg(0x78, 4, "r30"),
    reg(0x7c, 4, "r31"),
    reg(0x904, 1, "cr4"),
];
const PPC32_E500_BE_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x08, 8, "r1"),
    reg(0x10, 8, "r2"),
    reg(0x68, 8, "r13"),
    reg(0x70, 8, "r14"),
    reg(0x78, 8, "r15"),
    reg(0x80, 8, "r16"),
    reg(0x88, 8, "r17"),
    reg(0x90, 8, "r18"),
    reg(0x98, 8, "r19"),
    reg(0xa0, 8, "r20"),
    reg(0xa8, 8, "r21"),
    reg(0xb0, 8, "r22"),
    reg(0xb8, 8, "r23"),
    reg(0xc0, 8, "r24"),
    reg(0xc8, 8, "r25"),
    reg(0xd0, 8, "r26"),
    reg(0xd8, 8, "r27"),
    reg(0xe0, 8, "r28"),
    reg(0xe8, 8, "r29"),
    reg(0xf0, 8, "r30"),
    reg(0xf8, 8, "r31"),
    reg(0x904, 1, "cr4"),
];
const PPC32_E500_LE_CALLEE_SAVED: &[NamedRegister] =
    PPC32_E500_BE_CALLEE_SAVED.split_last().unwrap().1;
const PPC64_MAC_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x08, 8, "r1"),
    reg(0x70, 8, "r14"),
    reg(0x78, 8, "r15"),
    reg(0x80, 8, "r16"),
    reg(0x88, 8, "r17"),
    reg(0x90, 8, "r18"),
    reg(0x98, 8, "r19"),
    reg(0xa0, 8, "r20"),
    reg(0xa8, 8, "r21"),
    reg(0xb0, 8, "r22"),
    reg(0xb8, 8, "r23"),
    reg(0xc0, 8, "r24"),
    reg(0xc8, 8, "r25"),
    reg(0xd0, 8, "r26"),
    reg(0xd8, 8, "r27"),
    reg(0xe0, 8, "r28"),
    reg(0xe8, 8, "r29"),
    reg(0xf0, 8, "r30"),
    reg(0xf8, 8, "r31"),
];
const PPC64_32_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x08, 8, "r1"),
    reg(0x70, 8, "r14"),
    reg(0x78, 8, "r15"),
    reg(0x80, 8, "r16"),
    reg(0x88, 8, "r17"),
    reg(0x90, 8, "r18"),
    reg(0x98, 8, "r19"),
    reg(0xa0, 8, "r20"),
    reg(0xa8, 8, "r21"),
    reg(0xb0, 8, "r22"),
    reg(0xb8, 8, "r23"),
    reg(0xc0, 8, "r24"),
    reg(0xc8, 8, "r25"),
    reg(0xd0, 8, "r26"),
    reg(0xd8, 8, "r27"),
    reg(0xe0, 8, "r28"),
    reg(0xe8, 8, "r29"),
    reg(0xf0, 8, "r30"),
    reg(0xf8, 8, "r31"),
    reg(0x904, 1, "cr4"),
];

// ppc_64_le.cspec / ppc_64_be.cspec preserve r1, r2, r2Save, r14-r31, f14-f31 and cr2-cr4.
const PPC64_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x08, 8, "r1"),
    reg(0x10, 8, "r2"),
    reg(0x70, 8, "r14"),
    reg(0x78, 8, "r15"),
    reg(0x80, 8, "r16"),
    reg(0x88, 8, "r17"),
    reg(0x90, 8, "r18"),
    reg(0x98, 8, "r19"),
    reg(0xa0, 8, "r20"),
    reg(0xa8, 8, "r21"),
    reg(0xb0, 8, "r22"),
    reg(0xb8, 8, "r23"),
    reg(0xc0, 8, "r24"),
    reg(0xc8, 8, "r25"),
    reg(0xd0, 8, "r26"),
    reg(0xd8, 8, "r27"),
    reg(0xe0, 8, "r28"),
    reg(0xe8, 8, "r29"),
    reg(0xf0, 8, "r30"),
    reg(0xf8, 8, "r31"),
    reg(0x902, 1, "cr2"),
    reg(0x903, 1, "cr3"),
    reg(0x904, 1, "cr4"),
    reg(0x988, 8, "r2Save"),
    reg(0x40e8, 8, "f14"),
    reg(0x40f8, 8, "f15"),
    reg(0x4108, 8, "f16"),
    reg(0x4118, 8, "f17"),
    reg(0x4128, 8, "f18"),
    reg(0x4138, 8, "f19"),
    reg(0x4148, 8, "f20"),
    reg(0x4158, 8, "f21"),
    reg(0x4168, 8, "f22"),
    reg(0x4178, 8, "f23"),
    reg(0x4188, 8, "f24"),
    reg(0x4198, 8, "f25"),
    reg(0x41a8, 8, "f26"),
    reg(0x41b8, 8, "f27"),
    reg(0x41c8, 8, "f28"),
    reg(0x41d8, 8, "f29"),
    reg(0x41e8, 8, "f30"),
    reg(0x41f8, 8, "f31"),
];

const PPC64_BE_CALLEE_SAVED: &[NamedRegister] = &[
    reg(0x08, 8, "r1"),
    reg(0x10, 8, "r2"),
    reg(0x70, 8, "r14"),
    reg(0x78, 8, "r15"),
    reg(0x80, 8, "r16"),
    reg(0x88, 8, "r17"),
    reg(0x90, 8, "r18"),
    reg(0x98, 8, "r19"),
    reg(0xa0, 8, "r20"),
    reg(0xa8, 8, "r21"),
    reg(0xb0, 8, "r22"),
    reg(0xb8, 8, "r23"),
    reg(0xc0, 8, "r24"),
    reg(0xc8, 8, "r25"),
    reg(0xd0, 8, "r26"),
    reg(0xd8, 8, "r27"),
    reg(0xe0, 8, "r28"),
    reg(0xe8, 8, "r29"),
    reg(0xf0, 8, "r30"),
    reg(0xf8, 8, "r31"),
    reg(0x902, 1, "cr2"),
    reg(0x903, 1, "cr3"),
    reg(0x904, 1, "cr4"),
    reg(0x988, 8, "r2Save"),
    reg(0x40e0, 8, "f14"),
    reg(0x40f0, 8, "f15"),
    reg(0x4100, 8, "f16"),
    reg(0x4110, 8, "f17"),
    reg(0x4120, 8, "f18"),
    reg(0x4130, 8, "f19"),
    reg(0x4140, 8, "f20"),
    reg(0x4150, 8, "f21"),
    reg(0x4160, 8, "f22"),
    reg(0x4170, 8, "f23"),
    reg(0x4180, 8, "f24"),
    reg(0x4190, 8, "f25"),
    reg(0x41a0, 8, "f26"),
    reg(0x41b0, 8, "f27"),
    reg(0x41c0, 8, "f28"),
    reg(0x41d0, 8, "f29"),
    reg(0x41e0, 8, "f30"),
    reg(0x41f0, 8, "f31"),
];

// Register numbers are shared across word widths in these language families.
const fn gpr(base: u64, index: u64, width: u32, name: &'static str) -> NamedRegister {
    reg(base + index * width as u64, width, name)
}

const fn msp430(width: u32) -> Abi {
    Abi {
        convention: CallingConvention::Msp430,
        alias_of: None,
        stack_pointer: gpr(0, 1, width, "SP"),
        return_register: Some(gpr(0, 12, width, "R12")),
        return_address_register: None,
        param_registers: if width == 2 {
            &MSP_PARAMS
        } else {
            &MSPX_PARAMS
        },
        callee_saved: if width == 2 { &MSP_SAVED } else { &MSPX_SAVED },
        extrapop: width as i64,
        // TI_MSP430X.cspec also starts the stack input list at +2.
        stack_param_offset: 2,
        stack_param_align: (width / 2) as i64,
    }
}
const fn msp_params(w: u32) -> [NamedRegister; 4] {
    [
        gpr(0, 12, w, "R12"),
        gpr(0, 13, w, "R13"),
        gpr(0, 14, w, "R14"),
        gpr(0, 15, w, "R15"),
    ]
}
const fn msp_saved(w: u32) -> [NamedRegister; 10] {
    [
        gpr(0, 1, w, "SP"),
        gpr(0, 2, w, "SR"),
        gpr(0, 3, w, "R3"),
        gpr(0, 4, w, "R4"),
        gpr(0, 5, w, "R5"),
        gpr(0, 6, w, "R6"),
        gpr(0, 8, w, "R8"),
        gpr(0, 9, w, "R9"),
        gpr(0, 10, w, "R10"),
        gpr(0, 11, w, "R11"),
    ]
}
const MSP_PARAMS: [NamedRegister; 4] = msp_params(2);
const MSPX_PARAMS: [NamedRegister; 4] = msp_params(4);
const MSP_SAVED: [NamedRegister; 10] = msp_saved(2);
const MSPX_SAVED: [NamedRegister; 10] = msp_saved(4);

const fn sparc_params(w: u32) -> [NamedRegister; 6] {
    [
        gpr(0, 8, w, "o0"),
        gpr(0, 9, w, "o1"),
        gpr(0, 10, w, "o2"),
        gpr(0, 11, w, "o3"),
        gpr(0, 12, w, "o4"),
        gpr(0, 13, w, "o5"),
    ]
}
const fn sparc_saved(w: u32) -> [NamedRegister; 26] {
    [
        gpr(0, 0, w, "g0"),
        gpr(0, 1, w, "g1"),
        gpr(0, 2, w, "g2"),
        gpr(0, 3, w, "g3"),
        gpr(0, 4, w, "g4"),
        gpr(0, 5, w, "g5"),
        gpr(0, 6, w, "g6"),
        gpr(0, 7, w, "g7"),
        gpr(0, 14, w, "sp"),
        gpr(0, 16, w, "l0"),
        gpr(0, 17, w, "l1"),
        gpr(0, 18, w, "l2"),
        gpr(0, 19, w, "l3"),
        gpr(0, 20, w, "l4"),
        gpr(0, 21, w, "l5"),
        gpr(0, 22, w, "l6"),
        gpr(0, 23, w, "l7"),
        gpr(0, 24, w, "i0"),
        gpr(0, 25, w, "i1"),
        gpr(0, 26, w, "i2"),
        gpr(0, 27, w, "i3"),
        gpr(0, 28, w, "i4"),
        gpr(0, 29, w, "i5"),
        gpr(0, 30, w, "fp"),
        gpr(0, 31, w, "i7"),
        reg(0x5010, 1, "didrestore"),
    ]
}
const SPARC32_PARAMS: [NamedRegister; 6] = sparc_params(4);
const SPARC64_PARAMS: [NamedRegister; 6] = sparc_params(8);
const SPARC64_NONWINDOW_PARAMS: [NamedRegister; 6] = [
    gpr(0, 1, 8, "g1"),
    gpr(0, 2, 8, "g2"),
    gpr(0, 3, 8, "g3"),
    gpr(0, 4, 8, "g4"),
    gpr(0, 5, 8, "g5"),
    gpr(0, 6, 8, "g6"),
];
const SPARC32_SAVED: [NamedRegister; 26] = sparc_saved(4);
const SPARC64_SAVED: [NamedRegister; 26] = sparc_saved(8);
const fn sparc(width: u32) -> Abi {
    Abi {
        convention: CallingConvention::Sparc,
        alias_of: None,
        stack_pointer: gpr(0, 14, width, "sp"),
        return_register: Some(gpr(0, 8, width, "o0")),
        return_address_register: None,
        param_registers: if width == 4 {
            &SPARC32_PARAMS
        } else {
            &SPARC64_PARAMS
        },
        callee_saved: if width == 4 {
            &SPARC32_SAVED
        } else {
            &SPARC64_SAVED
        },
        extrapop: 0,
        // SPARC V9 adds a 2047-byte bias to the 176-byte frame.
        stack_param_offset: if width == 4 { 0x5c } else { 0x8af },
        stack_param_align: width as i64,
    }
}
const fn sparc_nonwindow() -> Abi {
    Abi {
        convention: CallingConvention::SparcNonWindow,
        alias_of: None,
        stack_pointer: gpr(0, 14, 8, "sp"),
        return_register: Some(gpr(0, 0, 8, "g0")),
        return_address_register: None,
        param_registers: &SPARC64_NONWINDOW_PARAMS,
        callee_saved: &SPARC64_SAVED,
        extrapop: 0,
        stack_param_offset: 0x8af,
        stack_param_align: 8,
    }
}

const fn loong_params(w: u32) -> [NamedRegister; 8] {
    [
        gpr(0x100, 4, w, "a0"),
        gpr(0x100, 5, w, "a1"),
        gpr(0x100, 6, w, "a2"),
        gpr(0x100, 7, w, "a3"),
        gpr(0x100, 8, w, "a4"),
        gpr(0x100, 9, w, "a5"),
        gpr(0x100, 10, w, "a6"),
        gpr(0x100, 11, w, "a7"),
    ]
}
const fn loong_saved(w: u32, fp: u32) -> [NamedRegister; 19] {
    [
        gpr(0x100, 3, w, "sp"),
        gpr(0x100, 22, w, "fp"),
        gpr(0x100, 23, w, "s0"),
        gpr(0x100, 24, w, "s1"),
        gpr(0x100, 25, w, "s2"),
        gpr(0x100, 26, w, "s3"),
        gpr(0x100, 27, w, "s4"),
        gpr(0x100, 28, w, "s5"),
        gpr(0x100, 29, w, "s6"),
        gpr(0x100, 30, w, "s7"),
        gpr(0x100, 31, w, "s8"),
        reg(0x1300, fp, "fs0"),
        reg(0x1320, fp, "fs1"),
        reg(0x1340, fp, "fs2"),
        reg(0x1360, fp, "fs3"),
        reg(0x1380, fp, "fs4"),
        reg(0x13a0, fp, "fs5"),
        reg(0x13c0, fp, "fs6"),
        reg(0x13e0, fp, "fs7"),
    ]
}
const LA32_PARAMS: [NamedRegister; 8] = loong_params(4);
const LA64_PARAMS: [NamedRegister; 8] = loong_params(8);
const fn loongarch(width: u32, saved: &'static [NamedRegister]) -> Abi {
    Abi {
        convention: CallingConvention::LoongArch,
        alias_of: None,
        stack_pointer: gpr(0x100, 3, width, "sp"),
        return_register: Some(gpr(0x100, 4, width, "a0")),
        return_address_register: Some(gpr(0x100, 1, width, "ra")),
        param_registers: if width == 4 {
            &LA32_PARAMS
        } else {
            &LA64_PARAMS
        },
        callee_saved: saved,
        extrapop: 0,
        stack_param_offset: 0,
        stack_param_align: width as i64,
    }
}

impl CallingConvention {
    pub(super) fn has_receiver(self) -> bool {
        matches!(
            self,
            Self::X86Thiscall
                | Self::Thiscall
                | Self::Win64Thiscall
                | Self::GoThiscall
                | Self::X86DelphiThiscall
                | Self::M68kRegisterThiscall
                | Self::AapcsSoftfpThiscall
                | Self::AapcsWinThiscall
                | Self::MipsO32Thiscall
                | Self::MipsEabiThiscall
                | Self::MipsN32Thiscall
                | Self::PowerPc32MacThiscall
                | Self::PowerPc64MacThiscall
                | Self::Avr8IarThiscall
                | Self::Avr8ImgcraftThiscall
        )
    }

    pub(super) fn callee_cleanup(self) -> bool {
        matches!(
            self,
            Self::X86Stdcall
                | Self::X86Fastcall
                | Self::X86Thiscall
                | Self::X86Win32Auto
                | Self::X86BorlandFastcall
                | Self::X86BorlandStdcall
                | Self::X86BorlandAuto
                | Self::X86_16StdcallNear
                | Self::X86_16StdcallFar
        )
    }
}

impl Abi {
    pub(super) fn model(&self) -> CallingConvention {
        self.alias_of.unwrap_or(self.convention)
    }

    // A near RET pops the return address and optionally an immediate byte
    // count. Measure only the instruction's SP updates, never a frame imbalance.
    pub(super) fn return_pop(&self, ins: &super::Instruction) -> Option<i64> {
        if self.extrapop == UNKNOWN_EXTRAPOP {
            return None;
        }
        if !self.model().callee_cleanup() {
            return Some(self.extrapop);
        }
        let sp = self.stack_pointer.varnode;
        let mut total = 0;
        for op in ins.ops.iter().filter(|op| op.output == Some(sp)) {
            let [base, amount] = op.inputs.as_slice() else {
                return None;
            };
            if op.opcode != Opcode::IntAdd || *base != sp || amount.space != super::CONSTANT {
                return None;
            }
            total += i64::try_from(amount.offset).ok()?;
        }
        (total >= self.extrapop).then_some(total)
    }

    fn function_pop(&self, f: &Function) -> Option<i64> {
        if self.extrapop == UNKNOWN_EXTRAPOP {
            return None;
        }
        if !self.model().callee_cleanup() {
            return Some(self.extrapop);
        }
        let mut pops = f
            .instructions
            .values()
            .filter(|i| i.flow == super::Flow::Return)
            .map(|i| self.return_pop(i));
        let first = pops.next()??;
        pops.all(|p| p == Some(first)).then_some(first)
    }

    pub fn for_program(arch: Architecture, format: &Format<'_>) -> Option<Self> {
        Self::for_target(arch, matches!(format, Format::Pe(_)))
    }

    /// Select a model without a file format. x86 cdecl uses the GCC register set.
    pub fn for_convention(arch: Architecture, convention: CallingConvention) -> Option<Self> {
        Self::for_program_with_convention(arch, &Format::Raw, convention)
    }

    /// Override the convention while retaining platform-specific register rules.
    pub fn for_program_with_convention(
        arch: Architecture,
        format: &Format<'_>,
        convention: CallingConvention,
    ) -> Option<Self> {
        if matches!(arch, Architecture::X86_32 | Architecture::X86_64Compat32) {
            let compat = arch == Architecture::X86_64Compat32;
            let sp = if compat {
                reg(0x20, 4, "ESP")
            } else {
                reg(0x10, 4, "ESP")
            };
            match convention {
                CallingConvention::Syscall => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: sp,
                        return_register: Some(reg(0, 4, "EAX")),
                        return_address_register: None,
                        param_registers: if compat {
                            X86_64_COMPAT32_SYSCALL_PARAMS
                        } else {
                            X86_32_SYSCALL_PARAMS
                        },
                        callee_saved: if compat {
                            X86_64_COMPAT32_SYSCALL_SAVED
                        } else {
                            X86_32_SYSCALL_SAVED
                        },
                        extrapop: 4,
                        stack_param_offset: 4,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::ProcessEntry => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: sp,
                        return_register: Some(reg(0, 4, "EAX")),
                        return_address_register: Some(if compat {
                            reg(0x28, 4, "EBP")
                        } else {
                            reg(0x14, 4, "EBP")
                        }),
                        param_registers: if compat {
                            X86_64_COMPAT32_PROCESS_ENTRY_PARAMS
                        } else {
                            X86_32_PROCESS_ENTRY_PARAMS
                        },
                        callee_saved: if compat {
                            X86_64_COMPAT32_PROCESS_ENTRY_SAVED
                        } else {
                            X86_32_PROCESS_ENTRY_SAVED
                        },
                        extrapop: 0,
                        stack_param_offset: 0,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::GoAbi0 if !compat => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: sp,
                        return_register: None,
                        return_address_register: None,
                        param_registers: &[],
                        callee_saved: X86_32_GO_MIN_SAVED,
                        extrapop: 4,
                        stack_param_offset: 4,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::GoGcWriteBatch if !compat => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: sp,
                        return_register: Some(reg(0x1c, 4, "EDI")),
                        return_address_register: None,
                        param_registers: X86_32_GO_GCWRITE_BATCH_PARAMS,
                        callee_saved: X86_32_GO_ALL_SAVED,
                        extrapop: 4,
                        stack_param_offset: 4,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::GoGcWriteBuffered if !compat => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: sp,
                        return_register: None,
                        return_address_register: None,
                        param_registers: X86_32_GO_GCWRITE_BUFFERED_PARAMS,
                        callee_saved: X86_32_GO_ALL_SAVED,
                        extrapop: 4,
                        stack_param_offset: 4,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::GoDuffZero if !compat => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: sp,
                        return_register: Some(reg(0x1c, 4, "EDI")),
                        return_address_register: None,
                        param_registers: X86_32_GO_DUFFZERO_PARAMS,
                        callee_saved: X86_32_GO_MIN_SAVED,
                        extrapop: 4,
                        stack_param_offset: 4,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::GoDuffCopy if !compat => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: sp,
                        return_register: None,
                        return_address_register: None,
                        param_registers: X86_32_GO_DUFFCOPY_PARAMS,
                        callee_saved: X86_32_GO_MIN_SAVED,
                        extrapop: 4,
                        stack_param_offset: 4,
                        stack_param_align: 4,
                    });
                }
                _ => {}
            }
            let windows = match convention {
                CallingConvention::X86Cdecl => matches!(format, Format::Pe(_)),
                CallingConvention::X86Win32Cdecl
                | CallingConvention::X86Stdcall
                | CallingConvention::X86Fastcall
                | CallingConvention::X86Thiscall
                | CallingConvention::X86Win32Auto => true,
                CallingConvention::X86CdeclF
                | CallingConvention::X86Regparm1
                | CallingConvention::X86Regparm2
                | CallingConvention::X86Regparm3
                | CallingConvention::X86GccThiscall
                | CallingConvention::X86BorlandFastcall
                | CallingConvention::X86BorlandStdcall
                | CallingConvention::X86BorlandCdecl
                | CallingConvention::X86BorlandThiscall
                | CallingConvention::X86DelphiThiscall
                | CallingConvention::X86BorlandAuto => false,
                _ => return None,
            };
            let mut abi = Self::for_target(arch, windows)?;
            abi.convention = convention;
            if convention == CallingConvention::X86CdeclF {
                abi.return_register = None;
            }
            if convention == CallingConvention::X86DelphiThiscall {
                abi.alias_of = Some(CallingConvention::X86BorlandFastcall);
            }
            if matches!(
                convention,
                CallingConvention::X86BorlandStdcall | CallingConvention::X86BorlandCdecl
            ) && !compat
            {
                abi.callee_saved = X86_32_BORLAND_DF_SAVED;
            }
            if compat && windows {
                abi.callee_saved = X86_64_COMPAT32_WIN_CALLEE_SAVED;
            }
            let win_params = if compat {
                X86_64_COMPAT32_WIN_PARAMS
            } else {
                WIN32_PARAMS
            };
            let regparm = if compat {
                X86_64_COMPAT32_REGPARM_PARAMS
            } else {
                X86_32_REGPARM_PARAMS
            };
            abi.param_registers = match convention {
                CallingConvention::X86Fastcall | CallingConvention::X86Win32Auto => win_params,
                CallingConvention::X86Thiscall => &win_params[..1],
                CallingConvention::X86Regparm1 => &regparm[..1],
                CallingConvention::X86Regparm2 => &regparm[..2],
                CallingConvention::X86Regparm3
                | CallingConvention::X86BorlandFastcall
                | CallingConvention::X86DelphiThiscall
                | CallingConvention::X86BorlandAuto => regparm,
                _ => &[],
            };
            return Some(abi);
        }
        if matches!(
            arch,
            Architecture::X86_16Real | Architecture::X86_16Protected | Architecture::X86_32Smm
        ) {
            return match convention {
                CallingConvention::X86_16StdcallNear | CallingConvention::X86_16CdeclNear => {
                    Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x10, 2, "SP"),
                        return_register: Some(reg(0, 2, "AX")),
                        return_address_register: None,
                        param_registers: &[],
                        callee_saved: X86_16_CALLEE_SAVED,
                        extrapop: 2,
                        stack_param_offset: 2,
                        stack_param_align: 2,
                    })
                }
                CallingConvention::X86_16Thiscall => Some(Self {
                    convention,
                    alias_of: Some(CallingConvention::X86_16StdcallNear),
                    stack_pointer: reg(0x10, 2, "SP"),
                    return_register: Some(reg(0, 2, "AX")),
                    return_address_register: None,
                    param_registers: &[],
                    callee_saved: X86_16_CALLEE_SAVED,
                    extrapop: 2,
                    stack_param_offset: 2,
                    stack_param_align: 2,
                }),
                CallingConvention::X86_16StdcallFar | CallingConvention::X86_16CdeclFar => {
                    Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x10, 2, "SP"),
                        return_register: Some(reg(0, 2, "AX")),
                        return_address_register: None,
                        param_registers: &[],
                        callee_saved: X86_16_CALLEE_SAVED,
                        extrapop: 4,
                        stack_param_offset: 4,
                        stack_param_align: 2,
                    })
                }
                CallingConvention::X86_16Regcall => Some(Self {
                    convention,
                    alias_of: None,
                    stack_pointer: reg(0x10, 2, "SP"),
                    return_register: Some(reg(0, 2, "AX")),
                    return_address_register: None,
                    param_registers: X86_16_REGCALL_PARAMS,
                    callee_saved: X86_16_REGCALL_SAVED,
                    extrapop: 2,
                    stack_param_offset: 2,
                    stack_param_align: 2,
                }),
                _ => None,
            };
        }
        if arch == Architecture::X86_64 {
            match convention {
                CallingConvention::Win64Thiscall => {
                    let mut abi = Self::for_target(arch, true)?;
                    abi.convention = convention;
                    return Some(abi);
                }
                CallingConvention::Cdecl | CallingConvention::Stdcall => {
                    let mut abi = Self::for_target(arch, true)?;
                    abi.alias_of = Some(CallingConvention::Win64);
                    abi.convention = convention;
                    return Some(abi);
                }
                CallingConvention::MsAbi => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x20, 8, "RSP"),
                        return_register: Some(reg(0, 8, "RAX")),
                        return_address_register: None,
                        param_registers: WIN64_PARAMS,
                        callee_saved: X86_64_MSABI_CALLEE_SAVED,
                        extrapop: 8,
                        stack_param_offset: 40,
                        stack_param_align: 8,
                    });
                }
                CallingConvention::Syscall => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x20, 8, "RSP"),
                        return_register: Some(reg(0, 8, "RAX")),
                        return_address_register: None,
                        param_registers: X86_64_SYSCALL_PARAMS,
                        callee_saved: X86_64_SYSCALL_CALLEE_SAVED,
                        extrapop: 8,
                        stack_param_offset: 8,
                        stack_param_align: 8,
                    });
                }
                CallingConvention::ProcessEntry => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x20, 8, "RSP"),
                        return_register: Some(reg(0, 8, "RAX")),
                        return_address_register: Some(reg(0x28, 8, "RBP")),
                        param_registers: X86_64_PROCESS_ENTRY_PARAMS,
                        callee_saved: X86_64_PROCESS_ENTRY_SAVED,
                        extrapop: 0,
                        stack_param_offset: 0,
                        stack_param_align: 8,
                    });
                }
                CallingConvention::GoAbiInternal => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x20, 8, "RSP"),
                        return_register: Some(reg(0, 8, "RAX")),
                        return_address_register: None,
                        param_registers: X86_64_GO_ABI_INTERNAL_PARAMS,
                        callee_saved: X86_64_GO_SAVED,
                        extrapop: 8,
                        stack_param_offset: 8,
                        stack_param_align: 1,
                    });
                }
                CallingConvention::GoThiscall => {
                    return Some(Self {
                        convention,
                        alias_of: Some(CallingConvention::GoAbiInternal),
                        stack_pointer: reg(0x20, 8, "RSP"),
                        return_register: Some(reg(0, 8, "RAX")),
                        return_address_register: None,
                        param_registers: X86_64_GO_ABI_INTERNAL_PARAMS,
                        callee_saved: X86_64_GO_SAVED,
                        extrapop: 8,
                        stack_param_offset: 8,
                        stack_param_align: 1,
                    });
                }
                CallingConvention::GoAbi0 => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x20, 8, "RSP"),
                        return_register: None,
                        return_address_register: None,
                        param_registers: &[],
                        callee_saved: X86_64_GO_SAVED,
                        extrapop: 8,
                        stack_param_offset: 8,
                        stack_param_align: 8,
                    });
                }
                CallingConvention::GoGcWriteBatch => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x20, 8, "RSP"),
                        return_register: Some(reg(0x98, 8, "R11")),
                        return_address_register: None,
                        param_registers: X86_64_GO_GCWRITE_BATCH_PARAMS,
                        callee_saved: X86_64_GO_GCWRITE_BATCH_SAVED,
                        extrapop: 8,
                        stack_param_offset: 8,
                        stack_param_align: 8,
                    });
                }
                CallingConvention::GoGcWriteBuffered => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x20, 8, "RSP"),
                        return_register: None,
                        return_address_register: None,
                        param_registers: X86_64_GO_GCWRITE_BUFFERED_PARAMS,
                        callee_saved: X86_64_GO_ALL_SAVED,
                        extrapop: 8,
                        stack_param_offset: 8,
                        stack_param_align: 8,
                    });
                }
                CallingConvention::GoDuffZero => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x20, 8, "RSP"),
                        return_register: Some(reg(0x38, 8, "RDI")),
                        return_address_register: None,
                        param_registers: X86_64_GO_DUFFZERO_PARAMS,
                        callee_saved: X86_64_GO_ALL_SAVED,
                        extrapop: 8,
                        stack_param_offset: 8,
                        stack_param_align: 8,
                    });
                }
                CallingConvention::GoDuffCopy => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x20, 8, "RSP"),
                        return_register: Some(reg(0x38, 8, "RDI")),
                        return_address_register: None,
                        param_registers: X86_64_GO_DUFFCOPY_PARAMS,
                        callee_saved: X86_64_GO_DUFFCOPY_SAVED,
                        extrapop: 8,
                        stack_param_offset: 8,
                        stack_param_align: 8,
                    });
                }
                _ => {}
            }
        }
        if convention == CallingConvention::Thiscall {
            let mut abi = Self::for_program(arch, format)?;
            // Win64 has a distinct __thiscall prototype. The shared alias
            // requires a register-based parent model that can hold the receiver
            // pointer (or stack fallback), matching Ghidra's ParamListStandard.
            let recv_size = if abi.convention == CallingConvention::Hcs12AsmA {
                2
            } else if matches!(
                abi.convention,
                CallingConvention::Pic12 | CallingConvention::Pic16C5x
            ) {
                1
            } else if abi.convention == CallingConvention::I80390 {
                4
            } else {
                arch.pointer_size()
            };
            let has_slot = abi
                .ptr_param_registers()
                .iter()
                .chain(abi.param_registers.iter())
                .any(|p| p.varnode.size >= recv_size)
                || abi.stack_param_align > 0
                || matches!(
                    abi.convention,
                    CallingConvention::Bpf | CallingConvention::Cip51 | CallingConvention::Jvm
                );
            if abi.convention == CallingConvention::Win64
                || (abi.ptr_param_registers().is_empty()
                    && abi.param_registers.is_empty()
                    && !matches!(
                        abi.convention,
                        CallingConvention::Mcs96
                            | CallingConvention::Avr8Gcc
                            | CallingConvention::Pic24Fastcall
                            | CallingConvention::Jvm
                    ))
                || !has_slot
            {
                return None;
            }
            abi.alias_of = Some(abi.convention);
            abi.convention = convention;
            return Some(abi);
        }
        if convention == CallingConvention::Stdcall && arch == Architecture::AArch64 {
            let mut abi = Self::for_program(arch, format)?;
            abi.alias_of = Some(abi.convention);
            abi.convention = convention;
            return Some(abi);
        }
        if arch.is_aarch64() {
            if let Some(go) = Self::aarch64_golang(convention) {
                return Some(go);
            }
        }
        if arch.is_arm() {
            match convention {
                CallingConvention::AapcsSoftfp
                | CallingConvention::AapcsSoftfpThiscall
                | CallingConvention::ApcsGnu => {
                    return Some(Self {
                        convention,
                        alias_of: (convention == CallingConvention::AapcsSoftfpThiscall)
                            .then_some(CallingConvention::AapcsSoftfp),
                        stack_pointer: reg(0x54, 4, "sp"),
                        return_register: Some(reg(0x20, 4, "r0")),
                        return_address_register: None,
                        param_registers: ARM_PARAMS,
                        callee_saved: ARM_V45_CALLEE_SAVED,
                        extrapop: 0,
                        stack_param_offset: 0,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::AapcsWin | CallingConvention::AapcsWinThiscall => {
                    return Some(Self {
                        convention,
                        alias_of: (convention == CallingConvention::AapcsWinThiscall)
                            .then_some(CallingConvention::AapcsWin),
                        stack_pointer: reg(0x54, 4, "sp"),
                        return_register: Some(reg(0x20, 4, "r0")),
                        return_address_register: None,
                        param_registers: ARM_PARAMS,
                        callee_saved: ARM_WIN_CALLEE_SAVED,
                        extrapop: 0,
                        stack_param_offset: 0,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::ProcessEntry => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x54, 4, "sp"),
                        return_register: Some(reg(0x20, 4, "r0")),
                        return_address_register: None,
                        param_registers: &ARM_PARAMS[..1],
                        callee_saved: ARM_PROCESS_ENTRY_SAVED,
                        extrapop: 0,
                        stack_param_offset: 0,
                        stack_param_align: 4,
                    });
                }
                _ => {}
            }
        }
        if arch.is_mips() && !arch.is_mips64() {
            match convention {
                CallingConvention::MipsEabi | CallingConvention::MipsEabiThiscall => {
                    return Some(Self {
                        convention,
                        alias_of: (convention == CallingConvention::MipsEabiThiscall)
                            .then_some(CallingConvention::MipsEabi),
                        stack_pointer: reg(0x74, 4, "sp"),
                        return_register: Some(reg(0x08, 4, "v0")),
                        return_address_register: Some(reg(0x7c, 4, "ra")),
                        param_registers: MIPS32_EABI_PARAMS,
                        callee_saved: if arch.big_endian() {
                            MIPS32_EABI_BE_CALLEE_SAVED
                        } else {
                            MIPS32_EABI_LE_CALLEE_SAVED
                        },
                        extrapop: 0,
                        stack_param_offset: 0,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::ProcessEntry => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x74, 4, "sp"),
                        return_register: Some(reg(0x08, 4, "v0")),
                        return_address_register: Some(reg(0x7c, 4, "ra")),
                        param_registers: MIPS32_PROCESS_ENTRY_PARAMS,
                        callee_saved: MIPS32_PROCESS_ENTRY_SAVED,
                        extrapop: 0,
                        stack_param_offset: 0,
                        stack_param_align: 4,
                    });
                }
                _ => {}
            }
        }
        if arch.is_mips64() && arch.pointer_size() == 4 {
            match convention {
                CallingConvention::MipsN32 | CallingConvention::MipsN32Thiscall => {
                    return Some(Self {
                        convention,
                        alias_of: (convention == CallingConvention::MipsN32Thiscall)
                            .then_some(CallingConvention::MipsN32),
                        stack_pointer: reg(0xe8, 8, "sp"),
                        return_register: Some(reg(0x10, 8, "v0")),
                        return_address_register: None,
                        param_registers: MIPS64_PARAMS,
                        callee_saved: MIPS64_N32_CALLEE_SAVED,
                        extrapop: 0,
                        stack_param_offset: 0,
                        stack_param_align: 8,
                    });
                }
                CallingConvention::MipsO32 | CallingConvention::MipsO32Thiscall => {
                    return Some(Self {
                        convention,
                        alias_of: (convention == CallingConvention::MipsO32Thiscall)
                            .then_some(CallingConvention::MipsO32),
                        stack_pointer: reg(0xe8, 8, "sp"),
                        return_register: Some(reg(0x10, 8, "v0")),
                        return_address_register: Some(reg(0xf8, 8, "ra")),
                        param_registers: &MIPS64_PARAMS[..4],
                        callee_saved: MIPS64_N32_CALLEE_SAVED,
                        extrapop: 0,
                        stack_param_offset: 16,
                        stack_param_align: 4,
                    });
                }
                _ => {}
            }
        }
        if arch == Architecture::PowerPC32
            && matches!(
                convention,
                CallingConvention::PowerPc32Mac | CallingConvention::PowerPc32MacThiscall
            )
        {
            return Some(Self {
                convention,
                alias_of: (convention == CallingConvention::PowerPc32MacThiscall)
                    .then_some(CallingConvention::PowerPc32Mac),
                stack_pointer: reg(0x04, 4, "r1"),
                return_register: Some(reg(0x0c, 4, "r3")),
                return_address_register: None,
                param_registers: PPC32_PARAMS,
                callee_saved: PPC32_MAC_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 56,
                stack_param_align: 4,
            });
        }
        if arch == Architecture::PowerPC64
            && matches!(
                convention,
                CallingConvention::PowerPc64Mac | CallingConvention::PowerPc64MacThiscall
            )
        {
            return Some(Self {
                convention,
                alias_of: (convention == CallingConvention::PowerPc64MacThiscall)
                    .then_some(CallingConvention::PowerPc64Mac),
                stack_pointer: reg(0x08, 8, "r1"),
                return_register: Some(reg(0x18, 8, "r3")),
                return_address_register: None,
                param_registers: PPC64_PARAMS,
                callee_saved: PPC64_MAC_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 192,
                stack_param_align: 8,
            });
        }
        if arch == Architecture::Sparc64 && convention == CallingConvention::SparcNonWindow {
            return Some(sparc_nonwindow());
        }
        if arch.is_m68k() {
            match convention {
                CallingConvention::M68kThiscall => {
                    return Some(Self {
                        convention,
                        alias_of: Some(CallingConvention::M68k),
                        stack_pointer: reg(0x3c, 4, "SP"),
                        return_register: Some(reg(0x00, 4, "D0")),
                        return_address_register: None,
                        param_registers: &[],
                        callee_saved: M68K_CALLEE_SAVED,
                        extrapop: 4,
                        stack_param_offset: 4,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::M68kRegister | CallingConvention::M68kRegisterThiscall
                    if arch == Architecture::Coldfire =>
                {
                    return Some(Self {
                        convention,
                        alias_of: (convention == CallingConvention::M68kRegisterThiscall)
                            .then_some(CallingConvention::M68kRegister),
                        stack_pointer: reg(0x3c, 4, "SP"),
                        return_register: Some(reg(0x00, 4, "D0")),
                        return_address_register: None,
                        param_registers: M68K_REG_INT_PARAMS,
                        callee_saved: M68K_REG_CALLEE_SAVED,
                        extrapop: 4,
                        stack_param_offset: 4,
                        stack_param_align: 4,
                    });
                }
                CallingConvention::M68kStandard if arch == Architecture::Coldfire => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x3c, 4, "SP"),
                        return_register: Some(reg(0x00, 4, "D0")),
                        return_address_register: None,
                        param_registers: &[],
                        callee_saved: M68K_REG_CALLEE_SAVED,
                        extrapop: 4,
                        stack_param_offset: 4,
                        stack_param_align: 4,
                    });
                }
                _ => {}
            }
        }
        if arch.is_xtensa() && convention == CallingConvention::XtensaCall0 {
            return Some(Self {
                convention,
                alias_of: None,
                stack_pointer: reg(0x04, 4, "a1"),
                return_register: Some(reg(0x08, 4, "a2")),
                return_address_register: Some(reg(0x00, 4, "a0")),
                param_registers: XTENSA_PARAMS,
                callee_saved: XTENSA_CALL0_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 4,
            });
        }
        if arch == Architecture::Cr16C {
            let params = match convention {
                CallingConvention::Cr16Ptrcall => Some(CR16_PTRCALL_PARAMS),
                CallingConvention::Cr16Stdcall | CallingConvention::Cr16Auto => {
                    Some(CR16_STDCALL_PARAMS)
                }
                _ => None,
            };
            if let Some(param_registers) = params {
                return Some(Self {
                    convention,
                    alias_of: None,
                    stack_pointer: reg(0x24, 4, "SP"),
                    return_register: Some(reg(0x00, 2, "R0")),
                    return_address_register: Some(reg(0x20, 4, "RA")),
                    param_registers,
                    callee_saved: CR16_CALLEE_SAVED,
                    extrapop: 0,
                    stack_param_offset: 0,
                    stack_param_align: 1,
                });
            }
        }
        if arch.is_z80() {
            match convention {
                CallingConvention::Z80AsmAF => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x44, 2, "SP"),
                        return_register: Some(reg(0x00, 2, "AF")),
                        return_address_register: None,
                        param_registers: Z80_ASMA_PARAMS,
                        callee_saved: Z80_CALLEE_SAVED,
                        extrapop: 2,
                        stack_param_offset: 2,
                        stack_param_align: 2,
                    });
                }
                CallingConvention::Z80Stdcall => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x44, 2, "SP"),
                        return_register: Some(reg(0x00, 1, "F")),
                        return_address_register: None,
                        param_registers: Z80_STDCALL_PARAMS,
                        callee_saved: Z80_CALLEE_SAVED,
                        extrapop: 2,
                        stack_param_offset: 2,
                        stack_param_align: 2,
                    });
                }
                _ => {}
            }
        }
        if matches!(
            arch,
            Architecture::Hcs12 | Architecture::Hcs12X | Architecture::Hcs12Legacy
        ) {
            match convention {
                CallingConvention::Hcs12Longcall | CallingConvention::Hcs12Auto => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x2a, 2, "SP"),
                        return_register: Some(reg(0x00, 2, "D")),
                        return_address_register: None,
                        param_registers: HCS12_PARAMS,
                        callee_saved: HCS12_CALLEE_SAVED,
                        extrapop: 3,
                        stack_param_offset: 3,
                        stack_param_align: 1,
                    });
                }
                CallingConvention::Hcs12Xgate
                    if matches!(arch, Architecture::Hcs12X | Architecture::Hcs12Legacy) =>
                {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x2a, 2, "SP"),
                        return_register: Some(reg(0x104, 2, "R2")),
                        return_address_register: None,
                        param_registers: HCS12_XGATE_PARAMS,
                        callee_saved: HCS12_XGATE_CALLEE_SAVED,
                        extrapop: 0,
                        stack_param_offset: 2,
                        stack_param_align: 2,
                    });
                }
                _ => {}
            }
        }
        if arch == Architecture::M8C && convention == CallingConvention::M8cStdcall {
            return Some(Self {
                convention,
                alias_of: None,
                stack_pointer: reg(0x02, 1, "SP"),
                return_register: Some(reg(0x00, 1, "A")),
                return_address_register: None,
                param_registers: &[],
                callee_saved: M8C_STDCALL_SAVED,
                extrapop: -2,
                stack_param_offset: 0xee,
                stack_param_align: 1,
            });
        }
        if arch.is_avr8() {
            match convention {
                CallingConvention::Avr8Stackcall => {
                    let pop = if arch == Architecture::Avr8 { 2 } else { 3 };
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x3d, 2, "SP"),
                        return_register: (arch == Architecture::Avr8Xmega)
                            .then_some(reg(0x18, 2, "R25R24")),
                        return_address_register: None,
                        param_registers: &[],
                        callee_saved: if arch == Architecture::Avr8Xmega {
                            AVR8_XMEGA_SAVED
                        } else {
                            AVR8_SP_ONLY
                        },
                        extrapop: pop,
                        stack_param_offset: pop + 1,
                        stack_param_align: 1,
                    });
                }
                CallingConvention::Avr8Iar
                | CallingConvention::Avr8IarThiscall
                | CallingConvention::Avr8Imgcraft
                | CallingConvention::Avr8ImgcraftThiscall
                    if arch == Architecture::Avr8 =>
                {
                    return Some(Self {
                        convention,
                        alias_of: match convention {
                            CallingConvention::Avr8IarThiscall => Some(CallingConvention::Avr8Iar),
                            CallingConvention::Avr8ImgcraftThiscall => {
                                Some(CallingConvention::Avr8Imgcraft)
                            }
                            _ => None,
                        },
                        stack_pointer: AVR8_Y_MEM,
                        return_register: None,
                        return_address_register: None,
                        param_registers: &[],
                        callee_saved: AVR8_SP_ONLY,
                        extrapop: 0,
                        stack_param_offset: 0,
                        stack_param_align: 1,
                    });
                }
                _ => {}
            }
        }
        if arch == Architecture::I8051 {
            match convention {
                CallingConvention::I8051ArchimedesR7 => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x40, 1, "SP"),
                        return_register: Some(reg(0x07, 1, "R7")),
                        return_address_register: None,
                        param_registers: I8051_ARCH_PARAMS,
                        callee_saved: I8051_SP_SAVED,
                        extrapop: -2,
                        stack_param_offset: 0,
                        stack_param_align: 0,
                    });
                }
                CallingConvention::I8051ArchimedesA => {
                    return Some(Self {
                        convention,
                        alias_of: None,
                        stack_pointer: reg(0x40, 1, "SP"),
                        return_register: Some(reg(0x0b, 1, "ACC")),
                        return_address_register: None,
                        param_registers: I8051_ARCH_PARAMS,
                        callee_saved: I8051_SP_SAVED,
                        extrapop: -2,
                        stack_param_offset: 0,
                        stack_param_align: 0,
                    });
                }
                _ => {}
            }
        }
        if arch == Architecture::Mx51 && convention == CallingConvention::Mx51S2p1 {
            return Some(Self {
                convention,
                alias_of: None,
                stack_pointer: reg(0x40, 3, "SP"),
                return_register: Some(reg(0x06, 2, "R6R7")),
                return_address_register: None,
                param_registers: MX51_S2P1_PARAMS,
                callee_saved: MX51_SP_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 0,
            });
        }
        if arch.is_pic24() && convention == CallingConvention::Pic24Stdcall {
            return Some(Self {
                convention,
                alias_of: None,
                stack_pointer: PIC24_W15,
                return_register: None,
                return_address_register: None,
                param_registers: &[],
                callee_saved: &[],
                extrapop: -4,
                stack_param_offset: 0xfe0a,
                stack_param_align: 2,
            });
        }
        if (arch.is_toy32() || arch.is_toy64()) && convention == CallingConvention::ToyStackcall {
            let is64 = arch.is_toy64();
            let pos = arch == Architecture::ToyBe32PosStack;
            return Some(Self {
                convention,
                alias_of: None,
                stack_pointer: if is64 {
                    reg(0x1068, 8, "sp")
                } else {
                    reg(0x1034, 4, "sp")
                },
                return_register: Some(if is64 {
                    reg(0x1060, 8, "r12")
                } else {
                    reg(0x1030, 4, "r12")
                }),
                return_address_register: None,
                param_registers: &[],
                callee_saved: if is64 {
                    TOY64_STACK_SAVED
                } else {
                    TOY32_STACK_SAVED
                },
                extrapop: if is64 || pos { UNKNOWN_EXTRAPOP } else { 4 },
                stack_param_offset: if pos {
                    -0x1f8
                } else if is64 {
                    0
                } else {
                    4
                },
                stack_param_align: 4,
            });
        }
        Self::for_target(arch, convention == CallingConvention::Win64)
            .filter(|abi| abi.convention == convention)
    }

    fn for_target(arch: Architecture, windows: bool) -> Option<Self> {
        Some(match arch {
            Architecture::TiMsp430 => msp430(2),
            Architecture::TiMsp430X => msp430(4),
            Architecture::Sparc32 => sparc(4),
            Architecture::Sparc64 => sparc(8),
            Architecture::LoongArch32Ilp32f => loongarch(4, &const { loong_saved(4, 4) }),
            Architecture::LoongArch32Ilp32d => loongarch(4, &const { loong_saved(4, 8) }),
            Architecture::LoongArch64Lp64f => loongarch(8, &const { loong_saved(8, 4) }),
            Architecture::LoongArch64Lp64d => loongarch(8, &const { loong_saved(8, 8) }),
            a if a.is_ebpf() => Self {
                convention: CallingConvention::Ebpf,
                alias_of: None,
                stack_pointer: reg(0x50, 8, "R10"),
                return_register: Some(reg(0x00, 8, "R0")),
                return_address_register: None,
                param_registers: EBPF_PARAMS,
                callee_saved: EBPF_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            a if a.is_superh() => Self {
                convention: CallingConvention::SuperH,
                alias_of: None,
                stack_pointer: reg(0x3c, 4, "r15"),
                return_register: Some(reg(0x00, 4, "r0")),
                return_address_register: None,
                param_registers: SUPERH_PARAMS,
                callee_saved: SUPERH_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 4,
            },
            a if a.is_superh4() => Self {
                convention: CallingConvention::SuperH4,
                alias_of: None,
                stack_pointer: reg(0x3c, 4, "r15"),
                return_register: Some(reg(0x00, 4, "r0")),
                return_address_register: None,
                param_registers: SUPERH_PARAMS,
                callee_saved: SUPERH4_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 4,
            },
            a if a.is_v850() => Self {
                convention: CallingConvention::V850,
                alias_of: None,
                stack_pointer: reg(0x0c, 4, "sp"),
                return_register: Some(reg(0x28, 4, "r10")),
                return_address_register: None,
                param_registers: V850_PARAMS,
                callee_saved: V850_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 4,
            },
            a if a.is_m68k() => Self {
                convention: CallingConvention::M68k,
                alias_of: None,
                stack_pointer: reg(0x3c, 4, "SP"),
                return_register: Some(reg(0x00, 4, "D0")),
                return_address_register: None,
                param_registers: &[],
                callee_saved: M68K_CALLEE_SAVED,
                extrapop: 4,
                stack_param_offset: 4,
                stack_param_align: 4,
            },
            a if a.is_tricore() => Self {
                convention: CallingConvention::Tricore,
                alias_of: None,
                stack_pointer: reg(0xffa8, 4, "a10"),
                return_register: Some(reg(0xff08, 4, "d2")),
                return_address_register: Some(reg(0xffac, 4, "a11")),
                param_registers: TRICORE_INT_PARAMS,
                callee_saved: TRICORE_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 4,
            },
            a if a.is_xtensa() => Self {
                convention: CallingConvention::Xtensa,
                alias_of: None,
                stack_pointer: reg(0x04, 4, "a1"),
                return_register: Some(reg(0x08, 4, "a2")),
                return_address_register: Some(reg(0x00, 4, "a0")),
                param_registers: XTENSA_PARAMS,
                callee_saved: XTENSA_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 4,
            },
            a if a.is_nds32() => Self {
                convention: CallingConvention::Nds32,
                alias_of: None,
                stack_pointer: reg(0x7c, 4, "sp"),
                return_register: Some(reg(0x00, 4, "a0")),
                return_address_register: Some(reg(0x78, 4, "lp")),
                param_registers: NDS32_PARAMS,
                callee_saved: NDS32_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 4,
            },
            Architecture::PaRisc32Be => Self {
                convention: CallingConvention::PaRisc,
                alias_of: None,
                stack_pointer: reg(0x78, 4, "sp"),
                return_register: Some(reg(0x70, 4, "r28")),
                return_address_register: None,
                param_registers: PARISC_PARAMS,
                callee_saved: PARISC_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: -0x224,
                stack_param_align: 4,
            },
            Architecture::Hexagon => Self {
                convention: CallingConvention::Hexagon,
                alias_of: None,
                stack_pointer: reg(0x74, 4, "SP"),
                return_register: Some(reg(0x00, 4, "R0")),
                return_address_register: None,
                param_registers: HEXAGON_PARAMS,
                callee_saved: HEXAGON_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 1,
            },
            Architecture::Bpf => Self {
                convention: CallingConvention::Bpf,
                alias_of: None,
                stack_pointer: reg(0x08, 4, "RS"),
                return_register: Some(reg(0x0c, 4, "R")),
                return_address_register: None,
                param_registers: BPF_PARAMS,
                callee_saved: &[],
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Cr16C => Self {
                convention: CallingConvention::Cr16Ptrcall2,
                alias_of: None,
                stack_pointer: reg(0x24, 4, "SP"),
                return_register: Some(reg(0x00, 2, "R0")),
                return_address_register: Some(reg(0x20, 4, "RA")),
                param_registers: CR16_PTRCALL2_PARAMS,
                callee_saved: CR16_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 1,
            },
            a if a.is_z80() => Self {
                convention: CallingConvention::Z80AsmA,
                alias_of: None,
                stack_pointer: reg(0x44, 2, "SP"),
                return_register: Some(reg(0x01, 1, "A")),
                return_address_register: None,
                param_registers: Z80_ASMA_PARAMS,
                callee_saved: Z80_CALLEE_SAVED,
                extrapop: 2,
                stack_param_offset: 2,
                stack_param_align: 2,
            },
            a if a.is_m6502() => Self {
                convention: CallingConvention::M6502,
                alias_of: None,
                stack_pointer: reg(0x22, 2, "SP"),
                return_register: Some(reg(0x00, 1, "A")),
                return_address_register: None,
                param_registers: M6502_PARAMS,
                callee_saved: M6502_CALLEE_SAVED,
                extrapop: 2,
                stack_param_offset: 2,
                stack_param_align: 0,
            },
            Architecture::I8085 => Self {
                convention: CallingConvention::I8085,
                alias_of: None,
                stack_pointer: reg(0x22, 2, "SP"),
                return_register: Some(reg(0x01, 1, "A")),
                return_address_register: None,
                param_registers: I8085_PARAMS,
                callee_saved: M6502_CALLEE_SAVED,
                extrapop: 2,
                stack_param_offset: 2,
                stack_param_align: 0,
            },
            Architecture::M6805 => Self {
                convention: CallingConvention::M6805,
                alias_of: None,
                stack_pointer: reg(0x22, 2, "SP"),
                return_register: Some(reg(0x00, 1, "A")),
                return_address_register: None,
                param_registers: M6805_PARAMS,
                callee_saved: M6502_CALLEE_SAVED,
                extrapop: 2,
                stack_param_offset: 2,
                stack_param_align: 0,
            },
            a if a.is_m6809() => Self {
                convention: CallingConvention::M6809,
                alias_of: None,
                stack_pointer: reg(0x18, 2, "S"),
                return_register: Some(reg(0x00, 1, "A")),
                return_address_register: None,
                param_registers: M6809_PARAMS,
                callee_saved: M6809_CALLEE_SAVED,
                extrapop: 2,
                stack_param_offset: 2,
                stack_param_align: 0,
            },
            a if a.is_hc05() => Self {
                convention: CallingConvention::Hc05,
                alias_of: None,
                stack_pointer: reg(0x22, 2, "SP"),
                return_register: Some(reg(0x00, 1, "A")),
                return_address_register: None,
                param_registers: M6805_PARAMS,
                callee_saved: HC05_CALLEE_SAVED,
                extrapop: 2,
                stack_param_offset: 2,
                stack_param_align: 1,
            },
            a if a.is_hcs08_only() => Self {
                convention: CallingConvention::Hcs08,
                alias_of: None,
                stack_pointer: reg(0x22, 2, "SP"),
                return_register: Some(reg(0x00, 1, "A")),
                return_address_register: None,
                param_registers: HCS08_PARAMS,
                callee_saved: M6502_CALLEE_SAVED,
                extrapop: 2,
                stack_param_offset: 3,
                stack_param_align: 1,
            },
            a if a.is_hcs12() => Self {
                convention: CallingConvention::Hcs12AsmA,
                alias_of: None,
                stack_pointer: reg(0x2a, 2, "SP"),
                return_register: Some(reg(0x00, 2, "D")),
                return_address_register: None,
                param_registers: HCS12_PARAMS,
                callee_saved: HCS12_CALLEE_SAVED,
                extrapop: 2,
                stack_param_offset: 2,
                stack_param_align: 1,
            },
            Architecture::M16C60 => Self {
                convention: CallingConvention::M16c60,
                alias_of: None,
                stack_pointer: reg(0x3000, 2, "SP"),
                return_register: Some(reg(0x02, 2, "R3")),
                return_address_register: None,
                param_registers: M16C60_PARAMS,
                callee_saved: M16C60_CALLEE_SAVED,
                extrapop: UNKNOWN_EXTRAPOP,
                stack_param_offset: 0,
                stack_param_align: 2,
            },
            Architecture::M16C80 => Self {
                convention: CallingConvention::M16c80,
                alias_of: None,
                stack_pointer: reg(0x5000, 3, "SP"),
                return_register: Some(reg(0x00, 4, "R2R0")),
                return_address_register: None,
                param_registers: M16C80_PARAMS,
                callee_saved: M16C80_CALLEE_SAVED,
                extrapop: 4,
                stack_param_offset: 4,
                stack_param_align: 4,
            },
            Architecture::Mcs96 => Self {
                convention: CallingConvention::Mcs96,
                alias_of: None,
                stack_pointer: reg(0x18, 2, "SP"),
                return_register: None,
                return_address_register: None,
                param_registers: &[],
                callee_saved: MCS96_CALLEE_SAVED,
                extrapop: 2,
                stack_param_offset: 2,
                stack_param_align: 2,
            },
            Architecture::M8C => Self {
                convention: CallingConvention::M8cFastcall,
                alias_of: None,
                stack_pointer: reg(0x02, 1, "SP"),
                return_register: Some(reg(0x00, 1, "A")),
                return_address_register: None,
                param_registers: M8C_PARAMS,
                callee_saved: M8C_FASTCALL_SAVED,
                extrapop: -2,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Cp1600 => Self {
                convention: CallingConvention::Cp1600,
                alias_of: None,
                stack_pointer: reg(0x0c, 2, "R6"),
                return_register: Some(reg(0x00, 2, "R0")),
                return_address_register: None,
                param_registers: CP1600_PARAMS,
                callee_saved: CP1600_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Avr32 => Self {
                convention: CallingConvention::Avr32,
                alias_of: None,
                stack_pointer: reg(0x1034, 4, "SP"),
                return_register: Some(reg(0x1030, 4, "R12")),
                return_address_register: None,
                param_registers: AVR32_PARAMS,
                callee_saved: AVR32_CALLEE_SAVED,
                extrapop: UNKNOWN_EXTRAPOP,
                stack_param_offset: 0,
                stack_param_align: 4,
            },
            a if a.is_avr8() => {
                let pop = if a == Architecture::Avr8 { 2 } else { 3 };
                let xmega = a == Architecture::Avr8Xmega;
                Self {
                    convention: CallingConvention::Avr8Gcc,
                    alias_of: None,
                    stack_pointer: reg(0x3d, 2, "SP"),
                    return_register: xmega.then_some(reg(0x18, 2, "R25R24")),
                    return_address_register: None,
                    param_registers: if xmega { AVR8_XMEGA_PARAMS } else { &[] },
                    callee_saved: if xmega {
                        AVR8_XMEGA_SAVED
                    } else {
                        AVR8_SP_ONLY
                    },
                    extrapop: pop,
                    stack_param_offset: pop + 1,
                    stack_param_align: 1,
                }
            }
            Architecture::I8048 => Self {
                convention: CallingConvention::I8048,
                alias_of: None,
                stack_pointer: reg(0x01, 1, "SP"),
                return_register: Some(reg(0x00, 1, "A")),
                return_address_register: None,
                param_registers: I8048_PARAMS,
                callee_saved: I8048_CALLEE_SAVED,
                extrapop: -2,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::I8051 => Self {
                convention: CallingConvention::I8051,
                alias_of: None,
                stack_pointer: reg(0x40, 1, "SP"),
                return_register: Some(reg(0x0b, 1, "ACC")),
                return_address_register: None,
                param_registers: I8051_PARAMS,
                callee_saved: I8051_SP_SAVED,
                extrapop: -2,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::I80251 => Self {
                convention: CallingConvention::I80251,
                alias_of: None,
                stack_pointer: reg(0x3c, 4, "SPX"),
                return_register: Some(reg(0x0b, 1, "ACC")),
                return_address_register: None,
                param_registers: I80251_PARAMS,
                callee_saved: I80251_SPX_SAVED,
                extrapop: -2,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::I80390 => Self {
                convention: CallingConvention::I80390,
                alias_of: None,
                stack_pointer: reg(0x40, 1, "SP"),
                return_register: Some(reg(0x0b, 1, "ACC")),
                return_address_register: None,
                param_registers: I80390_PARAMS,
                callee_saved: I8051_SP_SAVED,
                extrapop: -3,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Cip51 => Self {
                convention: CallingConvention::Cip51,
                alias_of: None,
                stack_pointer: reg(0x40, 1, "SP"),
                return_register: Some(reg(0x07, 1, "R7")),
                return_address_register: None,
                param_registers: CIP51_PARAMS,
                callee_saved: CIP51_SAVED,
                extrapop: 2,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Mx51 => Self {
                convention: CallingConvention::Mx51S3,
                alias_of: None,
                stack_pointer: reg(0x40, 3, "SP"),
                return_register: Some(reg(0x06, 2, "R6R7")),
                return_address_register: None,
                param_registers: MX51_S3_PARAMS,
                callee_saved: MX51_SP_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Pic12C5xx => Self {
                convention: CallingConvention::Pic12,
                alias_of: None,
                stack_pointer: reg(0x02, 1, "STKPTR"),
                return_register: Some(reg(0x03, 1, "W")),
                return_address_register: None,
                param_registers: PIC_W_PARAMS,
                callee_saved: PIC12_SAVED,
                extrapop: -2,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Pic16C5x => Self {
                convention: CallingConvention::Pic16C5x,
                alias_of: None,
                stack_pointer: reg(0x02, 1, "STKPTR"),
                return_register: Some(reg(0x03, 1, "W")),
                return_address_register: None,
                param_registers: PIC_W_PARAMS,
                callee_saved: PIC16C5X_SAVED,
                extrapop: -2,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Pic16 | Architecture::Pic16F => Self {
                convention: CallingConvention::Pic16,
                alias_of: None,
                stack_pointer: reg(0x02, 1, "STKPTR"),
                return_register: Some(reg(0x03, 1, "W")),
                return_address_register: None,
                param_registers: PIC_W_PARAMS,
                callee_saved: PIC16_SAVED,
                extrapop: -2,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Pic17C7xx => Self {
                convention: CallingConvention::Pic17,
                alias_of: None,
                stack_pointer: reg(0x04, 1, "STKPTR"),
                return_register: Some(reg(0x20, 1, "WREG")),
                return_address_register: None,
                param_registers: PIC17_PARAMS,
                callee_saved: PIC17_SAVED,
                extrapop: -2,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Pic18 => Self {
                convention: CallingConvention::Pic18,
                alias_of: None,
                stack_pointer: reg(0x04, 1, "STKPTR"),
                return_register: None,
                return_address_register: None,
                param_registers: &[],
                callee_saved: PIC18_SAVED,
                extrapop: -4,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            a if a.is_pic24() => Self {
                convention: CallingConvention::Pic24Fastcall,
                alias_of: None,
                stack_pointer: PIC24_W15,
                return_register: None,
                return_address_register: None,
                param_registers: &[],
                callee_saved: &[],
                extrapop: -4,
                stack_param_offset: 0xfe0a,
                stack_param_align: 2,
            },
            a if a.is_toy32() => Self {
                convention: CallingConvention::Toy,
                alias_of: None,
                stack_pointer: reg(0x1034, 4, "sp"),
                return_register: Some(reg(0x1030, 4, "r12")),
                return_address_register: None,
                param_registers: TOY32_PARAMS,
                callee_saved: TOY32_SAVED,
                extrapop: UNKNOWN_EXTRAPOP,
                stack_param_offset: if a == Architecture::ToyBe32PosStack {
                    -0x1f4
                } else {
                    0
                },
                stack_param_align: 4,
            },
            a if a.is_toy64() => Self {
                convention: CallingConvention::Toy,
                alias_of: None,
                stack_pointer: reg(0x1068, 8, "sp"),
                return_register: Some(reg(0x1060, 8, "r12")),
                return_address_register: None,
                param_registers: TOY64_PARAMS,
                callee_saved: TOY64_SAVED,
                extrapop: UNKNOWN_EXTRAPOP,
                stack_param_offset: 0,
                stack_param_align: 4,
            },
            a if a.is_dalvik() => Self {
                convention: CallingConvention::Dalvik,
                alias_of: None,
                stack_pointer: reg(0x00, 4, "sp"),
                return_register: Some(reg(0x08, 8, "resultregw")),
                return_address_register: None,
                param_registers: DALVIK_PARAMS,
                callee_saved: DALVIK_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::Jvm => Self {
                convention: CallingConvention::Jvm,
                alias_of: None,
                stack_pointer: reg(0x08, 4, "SP"),
                return_register: Some(reg(0x00, 8, "cat2_return_value")),
                return_address_register: None,
                param_registers: &[],
                callee_saved: JVM_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 0,
            },
            Architecture::X86_64 if windows => Self {
                convention: CallingConvention::Win64,
                alias_of: None,
                stack_pointer: reg(0x20, 8, "RSP"),
                return_register: Some(reg(0, 8, "RAX")),
                return_address_register: None,
                param_registers: WIN64_PARAMS,
                callee_saved: WIN64_CALLEE_SAVED,
                extrapop: 8,
                stack_param_offset: 40,
                stack_param_align: 8,
            },
            Architecture::X86_64 => Self {
                convention: CallingConvention::SysVAmd64,
                alias_of: None,
                stack_pointer: reg(0x20, 8, "RSP"),
                return_register: Some(reg(0, 8, "RAX")),
                return_address_register: None,
                param_registers: SYSV_AMD64_PARAMS,
                callee_saved: SYSV_AMD64_CALLEE_SAVED,
                extrapop: 8,
                stack_param_offset: 8,
                stack_param_align: 8,
            },
            Architecture::X86_64Compat32 => Self {
                convention: if windows {
                    CallingConvention::X86Stdcall
                } else {
                    CallingConvention::X86Cdecl
                },
                alias_of: None,
                stack_pointer: reg(0x20, 4, "ESP"),
                return_register: Some(reg(0, 4, "EAX")),
                return_address_register: None,
                param_registers: &[],
                callee_saved: if windows {
                    X86_64_COMPAT32_WIN_CALLEE_SAVED
                } else {
                    X86_64_COMPAT32_CALLEE_SAVED
                },
                extrapop: 4,
                stack_param_offset: 4,
                stack_param_align: 4,
            },
            Architecture::X86_16Real | Architecture::X86_16Protected | Architecture::X86_32Smm => {
                Self {
                    convention: CallingConvention::X86_16StdcallNear,
                    alias_of: None,
                    stack_pointer: reg(0x10, 2, "SP"),
                    return_register: Some(reg(0, 2, "AX")),
                    return_address_register: None,
                    param_registers: &[],
                    callee_saved: X86_16_CALLEE_SAVED,
                    extrapop: 2,
                    stack_param_offset: 2,
                    stack_param_align: 2,
                }
            }
            Architecture::X86_32 => Self {
                convention: if windows {
                    CallingConvention::X86Stdcall
                } else {
                    CallingConvention::X86Cdecl
                },
                alias_of: None,
                stack_pointer: reg(0x10, 4, "ESP"),
                return_register: Some(reg(0, 4, "EAX")),
                return_address_register: None,
                param_registers: &[],
                callee_saved: if windows {
                    WIN32_CALLEE_SAVED
                } else {
                    X86_32_CALLEE_SAVED
                },
                extrapop: 4,
                stack_param_offset: 4,
                stack_param_align: 4,
            },
            a if a.is_aarch64() => Self {
                convention: CallingConvention::Aapcs64,
                alias_of: None,
                stack_pointer: reg(0x08, 8, "sp"),
                return_register: Some(reg(0x4000, 8, "x0")),
                return_address_register: None,
                param_registers: AARCH64_PARAMS,
                callee_saved: if matches!(a, Architecture::AArch64Be | Architecture::AArch64BeIlp32)
                {
                    AARCH64_BE_CALLEE_SAVED
                } else {
                    AARCH64_CALLEE_SAVED
                },
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: if matches!(
                    a,
                    Architecture::AArch64LeIlp32 | Architecture::AArch64BeIlp32
                ) {
                    4
                } else {
                    8
                },
            },
            a if a.is_arm() => Self {
                convention: CallingConvention::Aapcs,
                alias_of: None,
                stack_pointer: reg(0x54, 4, "sp"),
                return_register: Some(reg(0x20, 4, "r0")),
                return_address_register: None,
                param_registers: ARM_PARAMS,
                callee_saved: match a {
                    Architecture::ArmV6Le
                    | Architecture::ArmV6Be
                    | Architecture::ArmV5tLe
                    | Architecture::ArmV5tBe
                    | Architecture::ArmV5Le
                    | Architecture::ArmV5Be
                    | Architecture::ArmV4tLe
                    | Architecture::ArmV4tBe
                    | Architecture::ArmV4Le
                    | Architecture::ArmV4Be => ARM_V45_CALLEE_SAVED,
                    Architecture::ArmV8Be
                    | Architecture::ArmV8BeThumb
                    | Architecture::ArmV7Be
                    | Architecture::ArmCortexBe
                    | Architecture::ArmV8mBe => ARM_BE_CALLEE_SAVED,
                    _ => ARM_CALLEE_SAVED,
                },
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 4,
            },
            a if a.is_riscv32() => Self {
                convention: CallingConvention::Riscv,
                alias_of: None,
                stack_pointer: reg(0x2008, 4, "sp"),
                return_register: Some(reg(0x2028, 4, "a0")),
                return_address_register: Some(reg(0x2004, 4, "ra")),
                param_registers: RISCV32_PARAMS,
                callee_saved: if matches!(
                    a,
                    Architecture::RiscV32I | Architecture::RiscV32IC | Architecture::RiscV32IMC
                ) {
                    RISCV32_CALLEE_SAVED
                } else {
                    RISCV32_FP_CALLEE_SAVED
                },
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 4,
            },
            a if a.is_riscv64() => Self {
                convention: CallingConvention::Riscv,
                alias_of: None,
                stack_pointer: reg(0x2010, 8, "sp"),
                return_register: Some(reg(0x2050, 8, "a0")),
                return_address_register: Some(reg(0x2008, 8, "ra")),
                param_registers: RISCV64_PARAMS,
                callee_saved: if matches!(a, Architecture::RiscV64I | Architecture::RiscV64IC) {
                    RISCV64_CALLEE_SAVED
                } else {
                    RISCV64_FP_CALLEE_SAVED
                },
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 8,
            },
            a if a.is_mips64() && a.pointer_size() == 4 => Self {
                convention: CallingConvention::MipsO64,
                alias_of: None,
                stack_pointer: reg(0xe8, 8, "sp"),
                return_register: Some(reg(0x10, 8, "v0")),
                return_address_register: Some(reg(0xf8, 8, "ra")),
                param_registers: &MIPS64_PARAMS[..4],
                callee_saved: MIPS64_O64_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 32,
                stack_param_align: 8,
            },
            a if a.is_mips64() => Self {
                convention: CallingConvention::Mips64,
                alias_of: None,
                stack_pointer: reg(0xe8, 8, "sp"),
                return_register: Some(reg(0x10, 8, "v0")),
                return_address_register: None,
                param_registers: MIPS64_PARAMS,
                callee_saved: MIPS64_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 0,
                stack_param_align: 8,
            },
            a if a.is_mips() => Self {
                convention: CallingConvention::MipsO32,
                alias_of: None,
                stack_pointer: reg(0x74, 4, "sp"),
                return_register: Some(reg(0x08, 4, "v0")),
                return_address_register: Some(reg(0x7c, 4, "ra")),
                param_registers: MIPS32_PARAMS,
                callee_saved: match a {
                    Architecture::Mips32BeR6 | Architecture::Mips32LeR6 => MIPS32_R6_CALLEE_SAVED,
                    Architecture::Mips32Be
                    | Architecture::Mips32Be16e
                    | Architecture::Mips32BeMicro => MIPS32_BE_CALLEE_SAVED,
                    _ => MIPS32_CALLEE_SAVED,
                },
                extrapop: 0,
                stack_param_offset: 16,
                stack_param_align: 4,
            },
            Architecture::PowerPC32BeE500 => Self {
                convention: CallingConvention::PowerPc32,
                alias_of: None,
                stack_pointer: reg(0x08, 8, "r1"),
                return_register: Some(reg(0x1c, 4, "_r3")),
                return_address_register: None,
                param_registers: PPC32_E500_BE_PARAMS,
                callee_saved: PPC32_E500_BE_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 8,
                stack_param_align: 4,
            },
            Architecture::PowerPC32LeE500 => Self {
                convention: CallingConvention::PowerPc32,
                alias_of: None,
                stack_pointer: reg(0x08, 8, "r1"),
                return_register: Some(reg(0x18, 4, "_r3")),
                return_address_register: None,
                param_registers: PPC32_E500_LE_PARAMS,
                callee_saved: PPC32_E500_LE_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 8,
                stack_param_align: 4,
            },
            a if a.is_powerpc64_gpr() && a.pointer_size() == 4 => Self {
                convention: CallingConvention::PowerPc64,
                alias_of: None,
                stack_pointer: reg(0x08, 8, "r1"),
                return_register: Some(reg(0x18, 8, "r3")),
                return_address_register: None,
                param_registers: PPC64_PARAMS,
                callee_saved: PPC64_32_CALLEE_SAVED,
                extrapop: 0,
                stack_param_offset: 8,
                stack_param_align: 4,
            },
            a if a.is_powerpc64_gpr() => Self {
                convention: CallingConvention::PowerPc64,
                alias_of: None,
                stack_pointer: reg(0x08, 8, "r1"),
                return_register: Some(reg(0x18, 8, "r3")),
                return_address_register: None,
                param_registers: PPC64_PARAMS,
                callee_saved: if matches!(
                    a,
                    Architecture::PowerPC64Le | Architecture::PowerPC64LeA2Alt
                ) {
                    PPC64_CALLEE_SAVED
                } else {
                    PPC64_BE_CALLEE_SAVED
                },
                extrapop: 0,
                stack_param_offset: 112,
                stack_param_align: 8,
            },
            a if a.is_powerpc32_gpr() => Self {
                convention: CallingConvention::PowerPc32,
                alias_of: None,
                stack_pointer: reg(0x04, 4, "r1"),
                return_register: Some(reg(0x0c, 4, "r3")),
                return_address_register: None,
                param_registers: PPC32_PARAMS,
                callee_saved: match a {
                    Architecture::PowerPC32BeE500mc | Architecture::PowerPC32LeE500mc => {
                        PPC32_E500MC_CALLEE_SAVED
                    }
                    Architecture::PowerPC32Le
                    | Architecture::PowerPC32Le4xx
                    | Architecture::PowerPC32LeQuicc => PPC32_CALLEE_SAVED,
                    _ => PPC32_BE_CALLEE_SAVED,
                },
                extrapop: 0,
                stack_param_offset: 8,
                stack_param_align: 4,
            },
            _ => return None,
        })
    }

    fn aarch64_golang(convention: CallingConvention) -> Option<Self> {
        let sp = reg(0x08, 8, "sp");
        Some(match convention {
            CallingConvention::GoAbiInternal | CallingConvention::GoThiscall => Self {
                convention,
                alias_of: (convention == CallingConvention::GoThiscall)
                    .then_some(CallingConvention::GoAbiInternal),
                stack_pointer: sp,
                return_register: Some(reg(0x4000, 8, "x0")),
                return_address_register: None,
                param_registers: AARCH64_GO_ABI_INTERNAL_PARAMS,
                callee_saved: AARCH64_GO_MIN_SAVED,
                extrapop: 8,
                stack_param_offset: 8,
                stack_param_align: 16,
            },
            CallingConvention::GoAbi0 => Self {
                convention,
                alias_of: None,
                stack_pointer: sp,
                return_register: None,
                return_address_register: None,
                param_registers: &[],
                callee_saved: AARCH64_GO_MIN_SAVED,
                extrapop: 8,
                stack_param_offset: 8,
                stack_param_align: 8,
            },
            CallingConvention::GoGcWriteBatch => Self {
                convention,
                alias_of: None,
                stack_pointer: sp,
                return_register: Some(reg(0x40c8, 8, "x25")),
                return_address_register: None,
                param_registers: AARCH64_GO_GCWRITE_BATCH_PARAMS,
                callee_saved: AARCH64_GO_ALL_SAVED,
                extrapop: 8,
                stack_param_offset: 8,
                stack_param_align: 8,
            },
            CallingConvention::GoGcWriteBuffered => Self {
                convention,
                alias_of: None,
                stack_pointer: sp,
                return_register: None,
                return_address_register: None,
                param_registers: AARCH64_GO_GCWRITE_BUFFERED_PARAMS,
                callee_saved: AARCH64_GO_ALL_SAVED,
                extrapop: 8,
                stack_param_offset: 8,
                stack_param_align: 8,
            },
            CallingConvention::GoDuffZero => Self {
                convention,
                alias_of: None,
                stack_pointer: sp,
                return_register: Some(reg(0x40a0, 8, "x20")),
                return_address_register: None,
                param_registers: AARCH64_GO_DUFFZERO_PARAMS,
                callee_saved: AARCH64_GO_MIN_SAVED,
                extrapop: 8,
                stack_param_offset: 8,
                stack_param_align: 8,
            },
            CallingConvention::GoDuffCopy => Self {
                convention,
                alias_of: None,
                stack_pointer: sp,
                return_register: Some(reg(0x40a8, 8, "x21")),
                return_address_register: None,
                param_registers: AARCH64_GO_DUFFCOPY_PARAMS,
                callee_saved: AARCH64_GO_ALL_SAVED,
                extrapop: 8,
                stack_param_offset: 8,
                stack_param_align: 8,
            },
            _ => return None,
        })
    }

    /// Dedicated pointer parameter lane for split address/data ABIs (ColdFire register, TriCore).
    pub fn ptr_param_registers(&self) -> &'static [NamedRegister] {
        match self.model() {
            CallingConvention::M68kRegister => M68K_REG_PTR_PARAMS,
            CallingConvention::Tricore => TRICORE_PTR_PARAMS,
            _ => &[],
        }
    }

    // MIPS N64's aggressive sign-extension trim treats a bare LW of
    // a spilled word as a word result. Keep the full width when the
    // extended value participates in a computation.
    pub(super) fn trim_word_return(&self, ssa: &mut Ssa, big: bool) -> Option<NamedRegister> {
        if self.model() != CallingConvention::Mips64 || ssa.returns.len() != 1 {
            return None;
        }
        let mut reg = self.return_register?;
        let result = ssa.returns.values_mut().next()?;
        let wide = &ssa.values[*result];
        if !matches!(
            wide.definition,
            Definition::Op {
                opcode: Opcode::IntSext,
                ..
            }
        ) || !wide.users.is_empty()
        {
            return None;
        }
        let src = wide.inputs[0];
        let word = &ssa.values[src];
        if word.storage?.size != 4
            || !matches!(
                word.definition,
                Definition::Op {
                    opcode: Opcode::Load,
                    ..
                }
            )
            || word.inputs.len() != 3
            || ssa.values[word.inputs[1]].stack_offset? >= 0
        {
            return None;
        }
        *result = src;
        reg.varnode = low_bytes(reg.varnode, 4, big);
        Some(reg)
    }

    // A SETcc into AL leaves the rest of EAX or RAX undefined as an ABI
    // result. Keep the full register for arbitrary partial writes and
    // mixed exits. Clang can also mask the predicate with one at -O0.
    pub(super) fn predicate_return(&self, ssa: &mut Ssa) -> Option<NamedRegister> {
        if !matches!(
            self.model(),
            // Automatic GCC selection starts with the widest register model.
            CallingConvention::SysVAmd64
                | CallingConvention::X86Cdecl
                | CallingConvention::Win64
                | CallingConvention::X86Regparm1
                | CallingConvention::X86Regparm2
                | CallingConvention::X86Regparm3
        ) || ssa.returns.is_empty()
        {
            return None;
        }
        let al = reg(0, 1, "AL");
        let mut returns = BTreeMap::new();
        for (&pc, &id) in &ssa.returns {
            let wide = &ssa.values[id];
            let (Definition::Clobber { .. }, &[mut byte]) =
                (&wide.definition, wide.inputs.as_slice())
            else {
                return None;
            };
            let value = &ssa.values[byte];
            if value.storage != Some(al.varnode) {
                return None;
            }
            if let Definition::Op {
                opcode: Opcode::IntAnd,
                ..
            } = value.definition
                && ssa.values[value.inputs[1]].constant == Some(1)
            {
                byte = value.inputs[0];
            }
            let copy = &ssa.values[byte];
            if !matches!(
                copy.definition,
                Definition::Op {
                    opcode: Opcode::Copy,
                    ..
                }
            ) || copy.storage != Some(al.varnode)
                || !matches!(ssa.values[copy.inputs[0]].definition,
                    Definition::Op { opcode, .. } if super::types::predicate_op(opcode))
            {
                return None;
            }
            returns.insert(pc, byte);
        }
        // An independent write above AL could be part of a wider result.
        // Allow EAX/RAX scratch writes only if they feed the predicate.
        let full = self.return_register?.varnode;
        let upper = reg(1, full.size - 1, "upper result").varnode;
        let mut work: Vec<_> = returns.values().copied().collect();
        let mut used = vec![false; ssa.values.len()];
        while let Some(id) = work.pop() {
            if !std::mem::replace(&mut used[id], true) {
                work.extend(&ssa.values[id].inputs);
            }
        }
        for &id in ssa.operations.values().rev() {
            let Some(storage) = ssa.values[id].storage else {
                continue;
            };
            if !reg_overlaps(storage, upper) {
                continue;
            }
            if !used[id] {
                return None;
            }
            // In a straight-line leaf a full write kills earlier scratch
            // loads, including Clang's unused -O0 parameter reads.
            if storage == full && ssa.predecessors.len() == 1 && ssa.call_inputs.is_empty() {
                break;
            }
        }
        ssa.returns = returns;
        Some(al)
    }

    // Ghidra's RuleSubvarZext narrows a function's return register when every
    // reachable return writes a non-constant zero extension of the same
    // narrower width (e.g. x86-64 32-bit EAX writes zero-extending into RAX).
    pub(super) fn trim_zext_return(&self, ssa: &mut Ssa, big: bool) -> Option<NamedRegister> {
        if !matches!(
            self.model(),
            CallingConvention::SysVAmd64
                | CallingConvention::Win64
                | CallingConvention::X86Cdecl
                | CallingConvention::X86Win32Cdecl
                | CallingConvention::X86Stdcall
                | CallingConvention::X86Fastcall
                | CallingConvention::X86Thiscall
                | CallingConvention::X86Regparm1
                | CallingConvention::X86Regparm2
                | CallingConvention::X86Regparm3
        ) || ssa.returns.is_empty()
        {
            return None;
        }
        let mut reg = self.return_register?;
        let full = reg.varnode.size;
        let mut common_size: Option<u32> = None;
        let mut saw_nonconst_zext = false;
        let mut work: Vec<ValueId> = ssa.returns.values().copied().collect();
        let mut visited = HashSet::new();
        let mut constants = Vec::new();
        let mut unwrap_map = HashMap::<ValueId, ValueId>::new();
        let mut phis_to_narrow = Vec::<ValueId>::new();
        let mut selects_to_narrow = Vec::<ValueId>::new();
        while let Some(id) = work.pop() {
            if !visited.insert(id) {
                continue;
            }
            let v = &ssa.values[id];
            if let Some(c) = v.constant {
                constants.push((id, c));
                continue;
            }
            match v.definition {
                Definition::Op {
                    opcode: Opcode::IntZext,
                    ..
                } => {
                    let mut src = id;
                    while let Definition::Op {
                        opcode: Opcode::IntZext | Opcode::Copy,
                        ..
                    } = ssa.values[src].definition
                    {
                        let &[inner] = ssa.values[src].inputs.as_slice() else {
                            return None;
                        };
                        src = inner;
                    }
                    let size = ssa.values[src].storage?.size;
                    if size >= full || !matches!(size, 1 | 2 | 4) {
                        return None;
                    }
                    if common_size.replace(size).is_some_and(|prev| prev != size) {
                        return None;
                    }
                    if ssa.values[src].constant.is_none() {
                        saw_nonconst_zext = true;
                    }
                    unwrap_map.insert(id, src);
                }
                Definition::Op {
                    opcode: Opcode::Copy,
                    ..
                } => {
                    let &[src] = v.inputs.as_slice() else {
                        return None;
                    };
                    work.push(src);
                }
                Definition::Phi { .. } => {
                    if v.inputs.is_empty() {
                        return None;
                    }
                    phis_to_narrow.push(id);
                    work.extend(v.inputs.iter().copied());
                }
                Definition::Select { .. } => {
                    let &[_, t, f] = v.inputs.as_slice() else {
                        return None;
                    };
                    selects_to_narrow.push(id);
                    work.push(t);
                    work.push(f);
                }
                _ => return None,
            }
        }
        let size = common_size.filter(|_| saw_nonconst_zext)?;
        let mask = u64::MAX >> (64 - 8 * size);
        if constants.iter().any(|&(_, c)| c > mask) {
            return None;
        }
        let narrow_reg = low_bytes(reg.varnode, size, big);
        let mut narrow_map = unwrap_map;
        let rebuilt =
            !phis_to_narrow.is_empty() || !selects_to_narrow.is_empty() || !constants.is_empty();
        for (cid, c) in constants {
            let lit = ssa.add(
                Some(Varnode {
                    space: super::CONSTANT,
                    offset: c,
                    size,
                }),
                Definition::Literal,
                vec![],
            );
            ssa.values[lit].constant = Some(c);
            narrow_map.insert(cid, lit);
        }
        for &pid in &phis_to_narrow {
            let (block, predecessors, storage) = match &ssa.values[pid].definition {
                Definition::Phi {
                    block,
                    predecessors,
                } => (
                    *block,
                    predecessors.clone(),
                    ssa.values[pid]
                        .storage
                        .map(|s| low_bytes(s, size, big))
                        .unwrap_or(narrow_reg),
                ),
                _ => unreachable!(),
            };
            let new_pid = ssa.add(
                Some(storage),
                Definition::Phi {
                    block,
                    predecessors,
                },
                vec![],
            );
            narrow_map.insert(pid, new_pid);
        }
        for &sid in &selects_to_narrow {
            let (pc, index, storage) = match ssa.values[sid].definition {
                Definition::Select { pc, index } => (
                    pc,
                    index,
                    ssa.values[sid]
                        .storage
                        .map(|s| low_bytes(s, size, big))
                        .unwrap_or(narrow_reg),
                ),
                _ => unreachable!(),
            };
            let new_sid = ssa.add(Some(storage), Definition::Select { pc, index }, vec![]);
            narrow_map.insert(sid, new_sid);
        }
        let resolve = |mut cur: ValueId, ssa: &Ssa| -> ValueId {
            loop {
                if let Some(&mapped) = narrow_map.get(&cur) {
                    return mapped;
                }
                cur = ssa.values[cur].inputs[0];
            }
        };
        for &pid in &phis_to_narrow {
            let new_pid = narrow_map[&pid];
            let inputs: Vec<ValueId> = ssa.values[pid]
                .inputs
                .iter()
                .map(|&i| resolve(i, ssa))
                .collect();
            ssa.values[new_pid].inputs = inputs;
        }
        for &sid in &selects_to_narrow {
            let new_sid = narrow_map[&sid];
            let cond = ssa.values[sid].inputs[0];
            let t = resolve(ssa.values[sid].inputs[1], ssa);
            let f = resolve(ssa.values[sid].inputs[2], ssa);
            ssa.values[new_sid].inputs = vec![cond, t, f];
        }
        let unwrapped: BTreeMap<u64, ValueId> = ssa
            .returns
            .iter()
            .map(|(&pc, &id)| (pc, resolve(id, ssa)))
            .collect();
        ssa.returns = unwrapped;
        if rebuilt {
            ssa.rebuild_users();
        }
        reg.varnode = narrow_reg;
        reg.name = match size {
            1 => "AL",
            2 => "AX",
            4 => "EAX",
            _ => reg.name,
        };
        Some(reg)
    }

    /// Dedicated pointer return register for split address/data ABIs.
    pub fn ptr_return_register(&self) -> Option<NamedRegister> {
        match self.model() {
            CallingConvention::M68kRegister | CallingConvention::M68kStandard => {
                Some(reg(0x20, 4, "A0"))
            }
            CallingConvention::Tricore => Some(reg(0xff88, 4, "a2")),
            _ => None,
        }
    }

    /// Wide paired return register when a single `.cspec` output entry spans
    /// two adjacent registers (e.g. CR16 `R1R0` covering 1..4 bytes).
    pub fn wide_return_register(&self) -> Option<NamedRegister> {
        match self.model() {
            CallingConvention::Cr16Ptrcall2
            | CallingConvention::Cr16Ptrcall
            | CallingConvention::Cr16Stdcall
            | CallingConvention::Cr16Auto => Some(reg(0x00, 4, "R1R0")),
            _ => None,
        }
    }

    /// Include hidden pointer arguments when checking whether the frame escapes.
    /// AAPCS64 passes the indirect result address in x8 outside the x0-x7 list.
    pub(super) fn call_inputs(&self) -> impl Iterator<Item = Varnode> {
        let result =
            (self.model() == CallingConvention::Aapcs64).then_some(reg(0x4040, 8, "x8").varnode);
        self.ptr_param_registers()
            .iter()
            .chain(self.param_registers.iter())
            .map(|r| r.varnode)
            .chain(result)
    }

    /// True if `v` lies wholly within a callee-saved register.
    pub fn is_callee_saved(&self, v: Varnode) -> bool {
        if v.space != REGISTER {
            return false;
        }
        let end = v.offset.saturating_add(u64::from(v.size));
        // Backing slots for the previous SPARC window survive nested calls.
        if matches!(
            self.model(),
            CallingConvention::Sparc | CallingConvention::SparcNonWindow
        ) && v.offset >= 0x500
            && end <= 0x500 + 16 * u64::from(self.stack_pointer.varnode.size)
        {
            return true;
        }
        self.callee_saved.iter().any(|r| {
            v.offset >= r.varnode.offset && end <= r.varnode.offset + u64::from(r.varnode.size)
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParameterLocation {
    Register { varnode: Varnode, name: String },
    Stack { offset: i64, size: u32 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Parameter {
    pub index: usize,
    pub location: ParameterLocation,
    pub size: u32,
}

impl Parameter {
    pub(super) fn storage(&self) -> Varnode {
        match self.location {
            ParameterLocation::Register { varnode, .. } => varnode,
            ParameterLocation::Stack { offset, size } => Varnode {
                space: STACK,
                offset: offset as u64,
                size,
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SavedRegister {
    pub varnode: Varnode,
    pub name: String,
    pub stack_offset: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionSignature {
    pub convention: CallingConvention,
    pub parameters: Vec<Parameter>,
    pub has_return_value: bool,
    pub return_register: Option<NamedRegister>,
    /// Callee-saved registers preserved across all reachable returns (excluding SP).
    pub preserved: Vec<NamedRegister>,
    /// Callee-saved registers saved to the stack and restored before return.
    pub saved_registers: Vec<SavedRegister>,
}

// Narrow integer arguments and predicates occupy the least significant
// bytes. Their address in register space depends on the language byte order.
fn low_bytes(mut reg: Varnode, size: u32, big: bool) -> Varnode {
    if big {
        reg.offset += u64::from(reg.size - size);
    }
    reg.size = size;
    reg
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Resolver {
    Win32,
    GccRegparm,
    Borland,
    Cr16,
    Hcs12,
}

// ScoreProtoModel in Ghidra's fspec.cc charges for missing argument slots
// and inputs outside a model. Keep Ghidra's candidate order on ties.
fn resolve_candidates(
    candidates: &[(CallingConvention, usize)],
    regs: &[Option<u32>],
    stack: &BTreeMap<i64, u32>,
) -> (CallingConvention, usize) {
    // Cumulative gap cost. Large stack offsets must not cause linear scans.
    fn gap_cost(end: u64) -> u64 {
        match end {
            0 => 0,
            1 => 16,
            2 => 26,
            3 => 33,
            _ => 38 + 3 * (end - 4),
        }
    }
    *candidates
        .iter()
        .min_by_key(|&&(_, count)| {
            let mut score = 0;
            let mut next = 0;
            for (index, size) in regs.iter().enumerate() {
                if size.is_none() {
                    continue;
                }
                if index >= count {
                    score += 20;
                } else {
                    score += gap_cost(index as u64) - gap_cost(next);
                    next = index as u64 + 1;
                }
            }
            for (&offset, &size) in stack {
                let slot = count as u64 + (offset as u64 - 4) / 4;
                if slot < next {
                    score += 20;
                } else {
                    score += gap_cost(slot) - gap_cost(next);
                }
                next = next.max(slot + u64::from(size).div_ceil(4));
            }
            score
        })
        .unwrap()
}

fn resolve_convention(
    resolver: Resolver,
    regs: &[Option<u32>],
    stack: &BTreeMap<i64, u32>,
) -> (CallingConvention, usize) {
    use CallingConvention::*;
    match resolver {
        Resolver::Win32 => resolve_candidates(
            &[(X86Stdcall, 0), (X86Fastcall, 2), (X86Thiscall, 1)],
            regs,
            stack,
        ),
        Resolver::GccRegparm => resolve_candidates(
            &[
                (X86Cdecl, 0),
                (X86Regparm3, 3),
                (X86Regparm2, 2),
                (X86Regparm1, 1),
            ],
            regs,
            stack,
        ),
        Resolver::Borland => resolve_candidates(
            &[(X86BorlandStdcall, 0), (X86BorlandFastcall, 3)],
            regs,
            stack,
        ),
        Resolver::Cr16 => unreachable!("CR16 resolver uses resolve_cr16"),
        Resolver::Hcs12 => {
            if stack.contains_key(&2) && !stack.contains_key(&3) {
                (Hcs12AsmA, regs.len())
            } else {
                (Hcs12Longcall, regs.len())
            }
        }
    }
}

fn resolve_cr16(inputs: &[(u64, u32)]) -> (CallingConvention, &'static [NamedRegister]) {
    fn gap_cost(end: u64) -> u64 {
        match end {
            0 => 0,
            1 => 16,
            2 => 26,
            3 => 33,
            _ => 38 + 3 * (end - 4),
        }
    }
    let candidates: [(CallingConvention, &'static [NamedRegister]); 3] = [
        (CallingConvention::Cr16Stdcall, CR16_STDCALL_PARAMS),
        (CallingConvention::Cr16Ptrcall, CR16_PTRCALL_PARAMS),
        (CallingConvention::Cr16Ptrcall2, CR16_PTRCALL2_PARAMS),
    ];
    *candidates
        .iter()
        .min_by_key(|&&(_, params)| {
            let mut score = 0u64;
            let mut used = vec![false; params.len()];
            for &(offset, size) in inputs {
                let matched = params.iter().position(|p| {
                    let min_size = if p.varnode.size == 4 { 3 } else { 1 };
                    offset == p.varnode.offset && size >= min_size && size <= p.varnode.size
                });
                if let Some(slot) = matched {
                    used[slot] = true;
                } else {
                    score += 20;
                }
            }
            let mut next = 0u64;
            for (slot, &hit) in used.iter().enumerate() {
                if hit {
                    score += gap_cost(slot as u64) - gap_cost(next);
                    next = slot as u64 + 1;
                }
            }
            score
        })
        .unwrap()
}

impl FunctionSignature {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn recover(
        abi: &Abi,
        resolver: Option<Resolver>,
        live: &[bool],
        big: bool,
        pointer_size: u32,
        ssa: &Ssa,
        frame: &mut StackFrame,
        written_callee_saved: &HashSet<Varnode>,
        return_callee_saved: &HashMap<Varnode, BTreeMap<u64, ValueId>>,
        active_return_register: Option<NamedRegister>,
    ) -> Self {
        let ptr_params = abi.ptr_param_registers();
        let mut ptr_reg_sizes: Vec<Option<u32>> = vec![None; ptr_params.len()];
        let mut reg_sizes: Vec<Option<u32>> = vec![None; abi.param_registers.len()];
        let mut cr16_inputs: BTreeMap<u64, u32> = BTreeMap::new();
        let mut stack_params: BTreeMap<i64, u32> = BTreeMap::new();
        // ABI results are implicit uses. Exclude untouched return registers,
        // which can also be argument registers (e.g. x0 on AArch64).
        let results: HashSet<_> = active_return_register
            .map(|ret_reg| {
                ssa.returns
                    .values()
                    .copied()
                    .filter(|&id| !is_unmodified_input(ssa, id, ret_reg.varnode))
                    .collect()
            })
            .unwrap_or_default();
        let narrow_x86 = !big
            && matches!(
                abi.model(),
                CallingConvention::SysVAmd64
                    | CallingConvention::Win64
                    | CallingConvention::X86Cdecl
                    | CallingConvention::X86Win32Cdecl
                    | CallingConvention::X86Stdcall
                    | CallingConvention::X86Fastcall
                    | CallingConvention::X86Thiscall
                    | CallingConvention::X86Regparm1
                    | CallingConvention::X86Regparm2
                    | CallingConvention::X86Regparm3
            );
        for (id, v) in ssa.values.iter().enumerate() {
            if v.definition != Definition::Input
                || (resolver.is_some() && !live[id])
                || !has_effective_use(ssa, id, &results, frame.escaped)
            {
                continue;
            }
            let Some(storage) = v.storage else {
                continue;
            };
            if storage.space == REGISTER {
                // CP1600's JR R5 reads R5 (link register) to set PC and dead flags.
                if abi.model() == CallingConvention::Cp1600
                    && storage.offset == 0x0a
                    && storage.size == 2
                    && !results.iter().any(|&r| r == id)
                {
                    continue;
                }
                if resolver == Some(Resolver::Cr16)
                    && storage.offset >= 0x04
                    && storage.offset < 0x0c
                {
                    cr16_inputs
                        .entry(storage.offset)
                        .and_modify(|s| *s = (*s).max(storage.size))
                        .or_insert(storage.size);
                }
                for (i, param) in ptr_params.iter().enumerate() {
                    if reg_overlaps(storage, param.varnode) {
                        let mut size = storage.size.min(param.varnode.size);
                        if size > pointer_size && is_ram_pointer_input(ssa, id) {
                            size = pointer_size;
                        }
                        ptr_reg_sizes[i] =
                            Some(ptr_reg_sizes[i].map_or(size, |prev| prev.max(size)));
                    }
                }
                for (i, param) in abi.param_registers.iter().enumerate() {
                    if reg_overlaps(storage, param.varnode) {
                        let mut size = storage.size.min(param.varnode.size);
                        if abi.model() == CallingConvention::PowerPc64
                            && !big
                            && !frame.escaped
                            && let Some((_, narrow)) = ssa.low_input_view(id)
                        {
                            size = size.min(narrow);
                        } else if narrow_x86
                            && storage.offset == param.varnode.offset
                            && let Some(narrow) = ssa.consumed_input_bytes(id, live, frame.escaped)
                        {
                            size = size.min(narrow);
                        }
                        if size > pointer_size && is_ram_pointer_input(ssa, id) {
                            size = pointer_size;
                        }
                        reg_sizes[i] = Some(reg_sizes[i].map_or(size, |prev| prev.max(size)));
                    }
                }
            } else if storage.space == STACK && abi.stack_param_align > 0 {
                let offset = storage.offset as i64;
                let is_return_addr = frame
                    .slots
                    .iter()
                    .any(|s| s.kind == StackSlotKind::ReturnAddress && s.offset == offset)
                    || (offset == 0
                        && abi.model() == CallingConvention::ProcessEntry
                        && abi.return_address_register.is_some());
                let is_stack_param = if abi.stack_param_offset < 0 {
                    offset >= abi.stack_param_offset && offset < 0
                } else {
                    offset >= abi.stack_param_offset
                };
                if is_stack_param && !is_return_addr {
                    let size = if narrow_x86 {
                        ssa.consumed_input_bytes(id, live, frame.escaped)
                            .or_else(|| ssa.low_input_view(id).map(|(_, size)| size))
                            .unwrap_or(storage.size)
                    } else if !big && abi.model() == CallingConvention::X86Cdecl {
                        ssa.low_input_view(id)
                            .map_or(storage.size, |(_, size)| size)
                    } else {
                        storage.size
                    };
                    stack_params
                        .entry(offset)
                        .and_modify(|s| *s = (*s).max(size))
                        .or_insert(size);
                }
            }
        }

        let mut param_registers = abi.param_registers;
        let convention = if resolver == Some(Resolver::Cr16) {
            let observed: Vec<(u64, u32)> = cr16_inputs.into_iter().collect();
            let (selected, selected_params) = resolve_cr16(&observed);
            param_registers = selected_params;
            reg_sizes = vec![None; param_registers.len()];
            for (offset, size) in observed {
                for (i, param) in param_registers.iter().enumerate() {
                    if reg_overlaps(
                        Varnode {
                            space: REGISTER,
                            offset,
                            size,
                        },
                        param.varnode,
                    ) {
                        let clamped = size.min(param.varnode.size);
                        reg_sizes[i] = Some(reg_sizes[i].map_or(clamped, |prev| prev.max(clamped)));
                    }
                }
            }
            selected
        } else if let Some(kind) = resolver {
            let (selected, count) = resolve_convention(kind, &reg_sizes, &stack_params);
            reg_sizes.truncate(count);
            selected
        } else {
            abi.convention
        };
        let callee_saved = if convention == CallingConvention::X86BorlandStdcall {
            X86_32_BORLAND_DF_SAVED
        } else {
            abi.callee_saved
        };
        if convention.has_receiver()
            && abi.model() != CallingConvention::Bpf
            && !matches!(
                abi.model(),
                CallingConvention::Z80AsmA
                    | CallingConvention::Z80AsmAF
                    | CallingConvention::M6502
                    | CallingConvention::Hc05
                    | CallingConvention::Hcs08
                    | CallingConvention::Hcs12AsmA
                    | CallingConvention::Hcs12Longcall
                    | CallingConvention::Hcs12Xgate
                    | CallingConvention::M8cFastcall
                    | CallingConvention::Cp1600
                    | CallingConvention::I8048
                    | CallingConvention::I8051
                    | CallingConvention::I8051ArchimedesR7
                    | CallingConvention::I8051ArchimedesA
                    | CallingConvention::I80390
                    | CallingConvention::Cip51
                    | CallingConvention::Mx51S3
                    | CallingConvention::Mx51S2p1
                    | CallingConvention::Pic12
                    | CallingConvention::Pic16C5x
                    | CallingConvention::Toy
                    | CallingConvention::Dalvik
                    | CallingConvention::Jvm
            )
        {
            // Reserve an unused receiver when the first parameter register can
            // hold the target pointer size (matching Ghidra's PrototypeModel).
            let recv_size = if matches!(
                abi.model(),
                CallingConvention::Hcs12AsmA | CallingConvention::Hcs12Longcall
            ) {
                2
            } else {
                pointer_size
            };
            if !ptr_params.is_empty() {
                if ptr_params[0].varnode.size >= recv_size {
                    ptr_reg_sizes[0].get_or_insert(recv_size);
                }
            } else if let Some(first) = param_registers.first()
                && first.varnode.size >= recv_size
            {
                reg_sizes[0].get_or_insert(recv_size);
            }
        }
        let ptr_reg_count = if let Some(last) = ptr_reg_sizes.iter().rposition(Option::is_some) {
            last + 1
        } else {
            0
        };
        let register_strategy = matches!(
            abi.model(),
            CallingConvention::Z80AsmA
                | CallingConvention::Z80AsmAF
                | CallingConvention::M6502
                | CallingConvention::Hc05
                | CallingConvention::Hcs08
                | CallingConvention::Hcs12AsmA
                | CallingConvention::Hcs12Longcall
                | CallingConvention::Hcs12Xgate
                | CallingConvention::M8cFastcall
                | CallingConvention::Cp1600
                | CallingConvention::I8048
                | CallingConvention::I8051
                | CallingConvention::I8051ArchimedesR7
                | CallingConvention::I8051ArchimedesA
                | CallingConvention::I80390
                | CallingConvention::Cip51
                | CallingConvention::Mx51S3
                | CallingConvention::Mx51S2p1
        );
        let reg_count = if !stack_params.is_empty() && ptr_params.is_empty() && !register_strategy {
            reg_sizes.len()
        } else if let Some(last) = reg_sizes.iter().rposition(Option::is_some) {
            last + 1
        } else {
            0
        };

        let mut parameters = Vec::new();
        for (i, &size_opt) in ptr_reg_sizes.iter().take(ptr_reg_count).enumerate() {
            let param = ptr_params[i];
            let size = size_opt.unwrap_or(param.varnode.size);
            parameters.push(Parameter {
                index: parameters.len(),
                location: ParameterLocation::Register {
                    varnode: low_bytes(param.varnode, size, big),
                    name: param.name.to_string(),
                },
                size,
            });
        }
        for (i, &size_opt) in reg_sizes.iter().take(reg_count).enumerate() {
            if register_strategy && size_opt.is_none() {
                continue;
            }
            let param = param_registers[i];
            // Skip narrower subregisters when a wider overlapping parameter
            // register (such as HCS12 D covering A and B) is also present.
            if register_strategy
                && reg_sizes.iter().enumerate().any(|(j, s)| {
                    j != i
                        && s.is_some()
                        && param_registers[j].varnode.size > param.varnode.size
                        && reg_overlaps(param.varnode, param_registers[j].varnode)
                })
            {
                continue;
            }
            let size = size_opt.unwrap_or(param.varnode.size);
            parameters.push(Parameter {
                index: parameters.len(),
                location: ParameterLocation::Register {
                    varnode: low_bytes(param.varnode, size, big),
                    name: param.name.to_string(),
                },
                size,
            });
        }
        let ordered_stack: Vec<(i64, u32)> = if abi.stack_param_offset < 0 {
            stack_params.into_iter().rev().collect()
        } else {
            stack_params.into_iter().collect()
        };
        for (offset, size) in ordered_stack {
            parameters.push(Parameter {
                index: parameters.len(),
                location: ParameterLocation::Stack { offset, size },
                size,
            });
        }

        // A reload or separate copy after the store is a new result.
        let store_temporary = matches!(
            convention,
            CallingConvention::SysVAmd64
                | CallingConvention::X86Cdecl
                | CallingConvention::Aapcs64
                | CallingConvention::Aapcs
                | CallingConvention::Riscv
                | CallingConvention::Win64
                | CallingConvention::MipsO32
                | CallingConvention::Mips64
                | CallingConvention::PowerPc32
                | CallingConvention::PowerPc64
        ) && ssa.predecessors.len() == 1
            && ssa.call_inputs.is_empty()
            && results
                .iter()
                .all(|&id| is_store_temporary(ssa, id, convention, &parameters));
        let has_return_value = !results.is_empty() && !store_temporary;

        let mut preserved = Vec::new();
        let mut saved_registers = Vec::new();
        let mut saved_offsets: BTreeSet<(i64, u32)> = BTreeSet::new();
        for &reg in callee_saved {
            if reg.varnode == abi.stack_pointer.varnode {
                continue;
            }
            if !written_callee_saved.contains(&reg.varnode)
                || (matches!(
                    abi.model(),
                    CallingConvention::Aapcs | CallingConvention::AapcsWin
                ) && reg.name == "pc")
                // SLEIGH uses this synthetic flag to mark a completed RESTORE.
                || (matches!(
                    abi.model(),
                    CallingConvention::Sparc | CallingConvention::SparcNonWindow
                ) && reg.name == "didrestore")
                // RETF restores the caller's CS from the far return frame.
                || (matches!(
                    abi.model(),
                    CallingConvention::X86_16StdcallFar | CallingConvention::X86_16CdeclFar
                ) && reg.name == "CS")
                // AVR8 IAR/ImageCraft use Y as the data stack while SP is the
                // hardware call stack unaffected by the data stack pointer.
                || (matches!(
                    abi.model(),
                    CallingConvention::Avr8Iar | CallingConvention::Avr8Imgcraft
                ) && reg.name == "SP")
            {
                preserved.push(reg);
                continue;
            }
            let Some(ret_vals) = return_callee_saved.get(&reg.varnode) else {
                continue;
            };
            if ret_vals.is_empty() {
                continue;
            }
            let mut all_preserved = true;
            let mut saved_slot: Option<i64> = None;
            for (&pc, &id) in ret_vals {
                // POP {...,pc} consumes the saved link without restoring LR itself.
                let id = if abi.model() == CallingConvention::Aapcs && reg.varnode.offset == 0x58 {
                    saved_arm_link(ssa, pc).unwrap_or(id)
                } else {
                    id
                };
                let (ok, slot) = traces_to_input(ssa, id, reg.varnode);
                if !ok {
                    all_preserved = false;
                    break;
                }
                if let Some(off) = slot {
                    saved_slot = Some(off);
                }
            }
            if all_preserved {
                preserved.push(reg);
                if let Some(off) = saved_slot {
                    saved_registers.push(SavedRegister {
                        varnode: reg.varnode,
                        name: reg.name.to_string(),
                        stack_offset: off,
                    });
                    saved_offsets.insert((off, reg.varnode.size));
                }
            }
        }
        for slot in &mut frame.slots {
            if saved_offsets.contains(&(slot.offset, slot.size)) {
                slot.kind = StackSlotKind::SavedRegister;
            }
        }

        Self {
            convention,
            parameters,
            has_return_value,
            return_register: active_return_register.filter(|_| has_return_value),
            preserved,
            saved_registers,
        }
    }

    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "convention={}", self.convention)?;
        match self.return_register {
            Some(r) => writeln!(out, "return={}:{}", r.name, r.varnode.size)?,
            None => writeln!(out, "return=void")?,
        }
        for param in &self.parameters {
            match &param.location {
                ParameterLocation::Register { name, .. } => {
                    writeln!(out, "param:{}={name}:{}", param.index, param.size)?;
                }
                ParameterLocation::Stack { offset, size } => {
                    if *offset < 0 {
                        writeln!(
                            out,
                            "param:{}=stack-{:#x}:{size}",
                            param.index,
                            offset.unsigned_abs()
                        )?;
                    } else {
                        writeln!(out, "param:{}=stack+{offset:#x}:{size}", param.index)?;
                    }
                }
            }
        }
        if !self.preserved.is_empty() {
            let names = self
                .preserved
                .iter()
                .map(|r| r.name)
                .collect::<Vec<_>>()
                .join(",");
            writeln!(out, "preserved={names}")?;
        }
        for saved in &self.saved_registers {
            if saved.stack_offset < 0 {
                writeln!(
                    out,
                    "saved:{}=-{:#x}",
                    saved.name,
                    saved.stack_offset.unsigned_abs()
                )?;
            } else {
                writeln!(out, "saved:{}={:#x}", saved.name, saved.stack_offset)?;
            }
        }
        Ok(())
    }
}

impl Function {
    /// Write the recovered C prototype's physical storage. Offsets are hexadecimal
    /// byte offsets in register space or relative to the stack pointer on entry.
    pub fn write_storage(&self, out: &mut impl Write) -> io::Result<()> {
        let arch = self.instructions[&self.entry].context.architecture();
        let sig = self.signature.as_ref().ok_or_else(|| {
            io::Error::other("no calling convention metadata for this architecture")
        })?;
        let abi = Abi::for_convention(arch, sig.convention)
            .ok_or_else(|| io::Error::other("incompatible calling convention"))?;
        writeln!(out, "convention={}", sig.convention)?;
        match abi.function_pop(self) {
            Some(bytes) => writeln!(out, "extrapop={bytes}")?,
            None => writeln!(out, "extrapop=unknown")?,
        }
        writeln!(out, "sp={}", operand(arch, abi.stack_pointer.varnode))?;
        if let Some(ra) = abi.return_address_register {
            writeln!(out, "return_address={}", operand(arch, ra.varnode))?;
        }
        if !matches!(
            abi.model(),
            CallingConvention::X86BorlandFastcall
                | CallingConvention::X86BorlandStdcall
                | CallingConvention::X86BorlandCdecl
                | CallingConvention::X86BorlandThiscall
                | CallingConvention::X86_16StdcallNear
                | CallingConvention::X86_16CdeclNear
                | CallingConvention::X86_16StdcallFar
                | CallingConvention::X86_16CdeclFar
                | CallingConvention::X86_16Regcall
                | CallingConvention::Ebpf
                | CallingConvention::M68k
                | CallingConvention::M68kRegister
                | CallingConvention::M68kStandard
                | CallingConvention::Z80AsmA
                | CallingConvention::Z80AsmAF
                | CallingConvention::Z80Stdcall
                | CallingConvention::M6502
                | CallingConvention::I8085
                | CallingConvention::M6805
                | CallingConvention::M6809
                | CallingConvention::Hc05
                | CallingConvention::Hcs08
                | CallingConvention::Hcs12AsmA
                | CallingConvention::Hcs12Longcall
                | CallingConvention::Hcs12Xgate
                | CallingConvention::M16c60
                | CallingConvention::M16c80
                | CallingConvention::M8cFastcall
                | CallingConvention::M8cStdcall
                | CallingConvention::Avr32
                | CallingConvention::Avr8Gcc
                | CallingConvention::Avr8Stackcall
                | CallingConvention::I8048
                | CallingConvention::I8051
                | CallingConvention::I8051ArchimedesR7
                | CallingConvention::I8051ArchimedesA
                | CallingConvention::I80251
                | CallingConvention::I80390
                | CallingConvention::Cip51
                | CallingConvention::Mx51S3
                | CallingConvention::Mx51S2p1
                | CallingConvention::Pic12
                | CallingConvention::Pic16C5x
                | CallingConvention::Pic16
                | CallingConvention::Pic17
                | CallingConvention::Pic18
                | CallingConvention::Pic24Fastcall
                | CallingConvention::Pic24Stdcall
                | CallingConvention::Toy
                | CallingConvention::ToyStackcall
        ) {
            for slot in &self.frame.slots {
                if slot.kind == StackSlotKind::ReturnAddress {
                    writeln!(out, "return_address=stack:{:x}:{}", slot.offset, slot.size)?;
                }
            }
        }
        if matches!(
            abi.model(),
            CallingConvention::M6502 | CallingConvention::Hc05 | CallingConvention::Hcs08
        ) {
            writeln!(out, "return_address=stack:1:2")?;
        }
        if matches!(
            abi.model(),
            CallingConvention::M8cFastcall
                | CallingConvention::M8cStdcall
                | CallingConvention::I8048
        ) {
            writeln!(out, "return_address=stack:fffffffffffffffe:2")?;
        }
        for reg in &sig.preserved {
            writeln!(
                out,
                "preserved:{:x}={}",
                reg.varnode.offset,
                operand(arch, reg.varnode)
            )?;
        }
        for param in &sig.parameters {
            let v = param.storage();
            let location = if v.space == STACK {
                format!("stack:{:x}:{}", v.offset, v.size)
            } else {
                operand(arch, v)
            };
            writeln!(out, "param:{}={location}", param.index)?;
        }
        if let Some(reg) = sig.return_register {
            let mut v = reg.varnode;
            // A proven C predicate occupies the low byte of the return register
            // even when the machine code widens it into the full SSA register.
            if self
                .types()
                .return_type
                .is_some_and(|ty| ty.kind == TypeKind::Bool)
            {
                v = low_bytes(v, 1, arch.big_endian());
            }
            writeln!(out, "return={}", operand(arch, v))
        } else {
            writeln!(out, "return=void")
        }
    }
}

// ARM interworking returns mask bit zero of a saved LR before writing PC.
// Require memory SSA to prove the stack load came from the incoming LR.
pub(super) fn saved_arm_link(ssa: &Ssa, pc: u64) -> Option<ValueId> {
    let (_, &transfer) = ssa
        .operations
        .range((pc, 0)..=(pc, usize::MAX))
        .next_back()?;
    let op = &ssa.values[transfer];
    if !matches!(
        op.definition,
        Definition::Op {
            opcode: Opcode::Branchind | Opcode::Return,
            ..
        }
    ) {
        return None;
    }
    let target = &ssa.values[*op.inputs.first()?];
    if !matches!(
        target.definition,
        Definition::Op {
            opcode: Opcode::IntAnd,
            ..
        }
    ) {
        return None;
    }
    let &[src, mask] = target.inputs.as_slice() else {
        return None;
    };
    let lr = reg(0x58, 4, "lr").varnode;
    (ssa.values[mask].constant == Some(0xffff_fffe)
        && matches!(traces_to_input(ssa, src, lr), (true, Some(_))))
    .then_some(src)
}

fn is_ram_pointer_input(ssa: &Ssa, root: ValueId) -> bool {
    let mut stack = vec![root];
    let mut seen = HashSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        for &user in &ssa.values[id].users {
            match ssa.values[user].definition {
                Definition::Op {
                    opcode: Opcode::Copy | Opcode::IntAdd,
                    ..
                } => stack.push(user),
                Definition::Op {
                    opcode: Opcode::Load | Opcode::Store,
                    ..
                } if ssa.values[user].inputs.get(1) == Some(&id) => return true,
                _ => {}
            }
        }
    }
    false
}

fn reg_overlaps(a: Varnode, b: Varnode) -> bool {
    a.space == b.space
        && a.offset <= b.offset.saturating_add(u64::from(b.size.saturating_sub(1)))
        && b.offset <= a.offset.saturating_add(u64::from(a.size.saturating_sub(1)))
}

pub(super) fn has_effective_use(
    ssa: &Ssa,
    input_id: ValueId,
    results: &HashSet<ValueId>,
    frame_escaped: bool,
) -> bool {
    let mut stack = vec![input_id];
    let mut visited = HashSet::new();
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        if results.contains(&cur) {
            return true;
        }
        for &user in &ssa.values[cur].users {
            let u = &ssa.values[user];
            match u.definition {
                Definition::Extract { .. } | Definition::Phi { .. } | Definition::Select { .. } => {
                    stack.push(user)
                }
                // Dead stack-allocation pushes (e.g. Clang `push eax`) store to
                // an unescaped local slot without any memory-SSA load consumer.
                Definition::Op {
                    opcode: Opcode::Store,
                    ..
                } if !frame_escaped
                    && u.inputs.get(2) == Some(&cur)
                    && u.inputs.get(1) != Some(&cur)
                    && u.inputs
                        .get(1)
                        .is_some_and(|&a| ssa.values[a].stack_offset.is_some_and(|o| o < 0)) => {}
                Definition::Op {
                    opcode: Opcode::Copy | Opcode::Cast | Opcode::IntLeft,
                    ..
                } if !u.storage.is_some_and(|v| v.space == RAM) => stack.push(user),
                Definition::Op {
                    opcode: Opcode::IntOr,
                    ..
                } if u.inputs[0] == u.inputs[1] || ssa.values[u.inputs[1]].constant == Some(0) => {
                    stack.push(user)
                }
                Definition::Op { opcode, .. }
                    if is_value_independent_use(ssa, opcode, &u.inputs, cur) => {}
                _ => return true,
            }
        }
    }
    false
}

fn is_value_independent_use(ssa: &Ssa, opcode: Opcode, inputs: &[ValueId], cur: ValueId) -> bool {
    if inputs.len() == 2 && inputs[0] == cur && inputs[1] == cur {
        return matches!(
            opcode,
            Opcode::IntXor
                | Opcode::IntSub
                | Opcode::IntEqual
                | Opcode::IntNotequal
                | Opcode::IntLess
                | Opcode::IntSless
                | Opcode::IntLessequal
                | Opcode::IntSlessequal
                | Opcode::IntSborrow
        );
    }
    if opcode == Opcode::IntAnd && inputs.len() == 2 {
        let other = if inputs[0] == cur {
            inputs[1]
        } else {
            inputs[0]
        };
        return ssa.values[other].constant == Some(0);
    }
    false
}

pub(super) fn is_unmodified_input(ssa: &Ssa, id: ValueId, target: Varnode) -> bool {
    let (ok, slot) = traces_to_input(ssa, id, target);
    ok && slot.is_none()
}

// A setter may reload either operand from a spill into the result
// register. A zero displacement can be explicit in the store address.
// Follow a single use through an optional p-code temporary.
fn is_store_temporary(
    ssa: &Ssa,
    id: ValueId,
    convention: CallingConvention,
    parameters: &[Parameter],
) -> bool {
    let &[mut user] = ssa.values[id].users.as_slice() else {
        return false;
    };
    let mut operand = id;
    let mut source = id;
    // RV64 LW extends to XLEN. SW reads only the original low word.
    // Require a single use and a matching extract before discarding it.
    if matches!(
        ssa.values[id].definition,
        Definition::Op {
            opcode: Opcode::IntSext | Opcode::IntZext,
            ..
        }
    ) && matches!(
        ssa.values[user].definition,
        Definition::Extract { shift: 0 }
    ) && ssa.values[user].storage.map(|s| s.size)
        == ssa.values[ssa.values[id].inputs[0]].storage.map(|s| s.size)
    {
        let &[store] = ssa.values[user].users.as_slice() else {
            return false;
        };
        source = ssa.values[id].inputs[0];
        operand = user;
        user = store;
    }
    // Address generation can include both an add-zero and a copy.
    while let Definition::Op { opcode, .. } = ssa.values[user].definition {
        let temp = &ssa.values[user];
        if !temp.storage.is_some_and(|v| {
            v.space == super::UNIQUE
                && Some(v.size) == ssa.values[operand].storage.map(|src| src.size)
        }) || super::expressions::identity(opcode, &temp.inputs, |i| ssa.values[i].constant)
            != Some(operand)
        {
            break;
        }
        let &[next] = temp.users.as_slice() else {
            return false;
        };
        operand = user;
        user = next;
    }
    let store = &ssa.values[user];
    if !matches!(
        store.definition,
        Definition::Op {
            opcode: Opcode::Store,
            ..
        }
    ) || ssa.values[store.inputs[0]].constant != Some(u64::from(RAM))
        || !store.inputs[1..=2].contains(&operand)
    {
        return false;
    }
    let cdecl = convention == CallingConvention::X86Cdecl;
    let from_argument = |mut value: ValueId| {
        let v = &ssa.values[value];
        if matches!(
            v.definition,
            Definition::Op {
                opcode: Opcode::IntAdd,
                ..
            }
        ) && ssa.values[v.inputs[1]].constant == Some(0)
        {
            value = v.inputs[0];
        }
        // A narrowed register parameter may be spilled again as a word.
        // Require the exact memory-SSA source and the same exclusive view
        // that established its parameter width.
        let reload = &ssa.values[value];
        if convention == CallingConvention::PowerPc64
            && matches!(
                reload.definition,
                Definition::Op {
                    opcode: Opcode::Load,
                    ..
                }
            )
            && let Some(&view) = reload.inputs.get(2)
            && let Definition::Extract { shift: 0 } = ssa.values[view].definition
            && let Some(&input) = ssa.values[ssa.values[view].inputs[0]].inputs.get(2)
            && let Some((found, size)) = ssa.low_input_view(input)
            && found == view
            && let Some(reg) = ssa.values[input].storage
            && reg.space == super::REGISTER
        {
            let narrow = Varnode { size, ..reg };
            return parameters.iter().any(|p| p.storage() == narrow);
        }
        parameters.iter().any(|p| {
            matches!(p.location, ParameterLocation::Stack { .. }) == cdecl
                && matches!(traces_to_input(ssa, value, p.storage()), (true, Some(_)))
        })
    };
    from_argument(source) && (store.inputs[1] == operand || from_argument(store.inputs[1]))
}

/// Returns `(true, saved_stack_offset)` when `id` is guaranteed to hold the
/// function-entry `Definition::Input` of `target` (possibly via copies, phis,
/// or a stack save/restore pair). Uses an explicit worklist so long chains
/// cannot overflow the call stack.
fn traces_to_input(ssa: &Ssa, id: ValueId, target: Varnode) -> (bool, Option<i64>) {
    let mut stack = vec![id];
    let mut visited = HashSet::new();
    let mut saw_input = false;
    let mut slot = None;
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        let v = &ssa.values[cur];
        match &v.definition {
            Definition::Input => {
                if v.storage != Some(target) {
                    return (false, None);
                }
                saw_input = true;
            }
            Definition::Extract { shift: 0 }
                if v.inputs.len() == 1
                    && v.storage.is_some_and(|r| r.size == target.size)
                    && ssa.values[v.inputs[0]]
                        .storage
                        .is_some_and(|r| r.size == target.size) =>
            {
                stack.push(v.inputs[0])
            }
            Definition::Op {
                opcode: Opcode::IntOr,
                ..
            } if v.inputs[0] == v.inputs[1] || ssa.values[v.inputs[1]].constant == Some(0) => {
                stack.push(v.inputs[0]);
            }
            Definition::Op {
                opcode: Opcode::Copy | Opcode::Cast,
                ..
            } => {
                let Some(&src) = v.inputs.first() else {
                    return (false, None);
                };
                stack.push(src);
            }
            Definition::Op {
                opcode: Opcode::Load,
                ..
            } => {
                if v.inputs.len() >= 3
                    && ssa.values[v.inputs[0]].constant == Some(u64::from(RAM))
                    && let Some(off) = ssa.values[v.inputs[1]].stack_offset
                {
                    if slot.is_none() {
                        slot = Some(off);
                    }
                    stack.push(v.inputs[2]);
                } else {
                    return (false, None);
                }
            }
            Definition::Phi { .. } => {
                if v.inputs.is_empty() {
                    return (false, None);
                }
                stack.extend(v.inputs.iter().copied());
            }
            _ => return (false, None),
        }
    }
    (saw_input, slot)
}

/// ABI return register for constant return analysis, including 16-bit x86 modes
/// that do not yet have full calling convention descriptors.
pub(super) fn return_register(arch: Architecture) -> Option<Varnode> {
    if let Some(abi) = Abi::for_program(arch, &Format::Raw) {
        return abi.return_register.map(|r| r.varnode);
    }
    match arch {
        Architecture::X86_32Smm | Architecture::X86_16Protected | Architecture::X86_16Real => {
            Some(Varnode {
                space: REGISTER,
                offset: 0,
                size: 2,
            })
        }
        _ => None,
    }
}

/// Stack pointer register for stack-offset tracking.
pub(super) fn stack_pointer(arch: Architecture) -> Option<Varnode> {
    if let Some(abi) = Abi::for_program(arch, &Format::Raw) {
        return Some(abi.stack_pointer.varnode);
    }
    match arch {
        Architecture::X86_32Smm | Architecture::X86_16Protected | Architecture::X86_16Real => {
            Some(Varnode {
                space: REGISTER,
                offset: 0x10,
                size: 2,
            })
        }
        _ => None,
    }
}

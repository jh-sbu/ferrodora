//! Native SLEIGH lifting and single-successor function analysis.
mod packed;
mod riscv_csr;
mod sleigh;
use crate::address::{AddressRange, AddressSet};
use crate::binary::Endian;
use crate::elf::Class;
use crate::pcode::{Opcode, PcodeOp, Varnode};
use crate::program::{Format, Program};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{self, Write};

// LOAD and STORE use these local space IDs as their first constant operand.
pub const RAM: u32 = 0;
pub const REGISTER: u32 = 1;
pub const CONSTANT: u32 = 2;
pub const UNIQUE: u32 = 3;
pub const CSREG: u32 = 4;
pub const EXEC_TABLE: u32 = 5;
pub const MEM: u32 = 6;
pub const CODEBYTE: u32 = 7;
pub const DATA: u32 = 8;
pub const HWSTACK: u32 = 9;
pub const INTMEM: u32 = 10;
pub const EXTMEM: u32 = 11;
pub const PORT: u32 = 12;
pub const SFR: u32 = 13;
pub const ESFR: u32 = 14;
pub const BITS: u32 = 15;
pub const EBITS: u32 = 16;
pub const IFLASH: u32 = 17;
pub const XRAM: u32 = 18;
pub const IO: u32 = 19;
pub const PACKET: u32 = 20;
pub const CONSTANT_POOL: u32 = 21;
pub const LOCAL_VARIABLE_ARRAY: u32 = 22;
pub const PARAMETER_SPACE: u32 = 23;
pub const IOCSR: u32 = 24;
pub const BANK0: u32 = 25;
pub const BANK1: u32 = 26;
pub const SYSCALL: u32 = 27;
pub const SYSREG: u32 = 28;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flow {
    Next(u64),
    Jump(u64),
    Return,
    Conditional {
        target: u64,
        fallthrough: u64,
    },
    Call {
        target: Option<u64>,
        fallthrough: u64,
    },
    Indirect,
    /// Unknown semantics or multiple transfers, e.g. a repeat prefix with an early exit.
    Complex,
}

#[derive(Debug)]
pub struct Instruction {
    pub range: AddressRange,
    pub text: String,
    pub ops: Vec<PcodeOp>,
    pub flow: Flow,
    /// Number of sequential instruction slots that execute before a MIPS
    /// control transfer takes effect. Other supported architectures use zero.
    pub delay_slots: u8,
    /// Total byte length of any trailing delay slots.
    pub delay_slot_bytes: u8,
    /// Context for the sequential instruction (including a call's return site).
    pub fallthrough_context: LiftContext,
    /// Context for a direct branch or call destination.
    pub target_context: Option<LiftContext>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Architecture {
    #[default]
    X86_64,
    X86_64Compat32,
    X86_32,
    X86_32Smm,
    X86_16Protected,
    X86_16Real,
    AArch64,
    AArch64Be,
    AArch64LeIlp32,
    AArch64BeIlp32,
    AArch64Apple,
    Arm32,
    Thumb,
    ArmV8Be,
    ArmV8BeThumb,
    ArmV8LeBe,
    ArmV8mLe,
    ArmV8mBe,
    ArmV7Le,
    ArmV7Be,
    ArmV7LeBe,
    ArmCortexLe,
    ArmCortexBe,
    ArmV6Le,
    ArmV6Be,
    ArmV5tLe,
    ArmV5tBe,
    ArmV5Le,
    ArmV5Be,
    ArmV4tLe,
    ArmV4tBe,
    ArmV4Le,
    ArmV4Be,
    PowerPC32,
    PowerPC32Le,
    PowerPC32Be4xx,
    PowerPC32Le4xx,
    PowerPC32BeMpc8270,
    PowerPC32BeQuicc,
    PowerPC32LeQuicc,
    PowerPC32BeE500,
    PowerPC32LeE500,
    PowerPC32BeE500mc,
    PowerPC32LeE500mc,
    PowerPC64,
    PowerPC64Le,
    PowerPC64Be32Addr,
    PowerPC64Le32Addr,
    PowerPC64BeA232Addr,
    PowerPC64LeA232Addr,
    PowerPC64BeA2Alt,
    PowerPC64LeA2Alt,
    PowerPC64BeA2Alt32Addr,
    PowerPC64LeA2Alt32Addr,
    PowerPC64BeVle32Addr,
    PowerPC64BeVleAlt32Addr,
    RiscV32,
    RiscV32AndeStarV5,
    RiscV32I,
    RiscV32IC,
    RiscV32IMC,
    RiscV32G,
    RiscV32GC,
    RiscV64,
    RiscV64I,
    RiscV64IC,
    RiscV64G,
    RiscV64GC,
    Mips32Be,
    Mips32Le,
    Mips32Be16e,
    Mips32Le16e,
    Mips32BeR6,
    Mips32LeR6,
    Mips32BeMicro,
    Mips32LeMicro,
    Mips64Be,
    Mips64Le,
    Mips64Be16e,
    Mips64Le16e,
    Mips64BeMicro,
    Mips64LeMicro,
    Mips64BeR6,
    Mips64LeR6,
    Mips64Be32Addr,
    Mips64Le32Addr,
    Mips64BeMicro32Addr,
    Mips64LeMicro32Addr,
    Mips64BeR632Addr,
    Mips64LeR632Addr,
    TiMsp430,
    TiMsp430X,
    Avr32,
    Avr8,
    Avr8Extended,
    Avr8Atmega256,
    Avr8Xmega,
    Pic12C5xx,
    Pic16,
    Pic16C5x,
    Pic16F,
    Pic17C7xx,
    Pic18,
    Pic24E,
    Pic24F,
    Pic24H,
    DsPic30F,
    DsPic33F,
    DsPic33E,
    DsPic33C,
    M6502,
    M65C02,
    M68000,
    M68030,
    M68020,
    Coldfire,
    Cpu32,
    I8048,
    I8051,
    I80251,
    I80390,
    Mx51,
    Cip51,
    I8085,
    Bpf,
    Cp1600,
    Cr16C,
    DataLe,
    DataBe,
    Dalvik,
    DalvikDexBase,
    DalvikDexKitKat,
    DalvikOdexKitKat,
    DalvikDexLollipop,
    DalvikMarshmallow,
    DalvikDexNougat,
    DalvikDexOreo,
    DalvikDexPie,
    DalvikDexAndroid10,
    DalvikDexAndroid11,
    DalvikDexAndroid12,
    DalvikDexAndroid13,
    Hc05,
    Hc05M68Hc05Tb,
    Hc08,
    Hc08Mc68Hc908Qy4,
    Hcs08,
    Hcs08Mc9S08Gb60,
    Hc12,
    Hcs12,
    Hcs12X,
    Hcs12Legacy,
    Hexagon,
    Jvm,
    LoongArch32Ilp32f,
    LoongArch32Ilp32d,
    LoongArch64Lp64f,
    LoongArch64Lp64d,
    M16C60,
    M16C80,
    M8C,
    M6805,
    M6809,
    H6309,
    Mcs96,
    Nds32Be,
    Nds32Le,
    PaRisc32Be,
    Sparc32,
    Sparc64,
    Sh1,
    Sh2,
    Sh2a,
    SuperH4Be,
    SuperH4Le,
    EbpfBe,
    EbpfLe,
    V850,
    V850e3v5,
    XtensaBe,
    XtensaLe,
    Z80,
    Z8401x,
    Z180,
    Z182,
    Tricore,
    TricoreTc172x,
    TricoreTc176x,
    TricoreTc29x,
    ToyBe32,
    ToyBe32PosStack,
    ToyLe32,
    ToyBe32WordSize2,
    ToyLe32WordSize2,
    ToyBe64,
    ToyBe64Harvard,
    ToyBe64HarvardRev,
    ToyLe64,
    ToyBe32Builder,
    ToyLe32Builder,
    ToyBe32BuilderAlign2,
    ToyLe32BuilderAlign2,
}

impl Architecture {
    pub(crate) fn is_x86(self) -> bool {
        matches!(
            self,
            Self::X86_64
                | Self::X86_64Compat32
                | Self::X86_32
                | Self::X86_32Smm
                | Self::X86_16Protected
                | Self::X86_16Real
        )
    }

    pub(crate) fn is_arm(self) -> bool {
        matches!(
            self,
            Self::Arm32
                | Self::Thumb
                | Self::ArmV8Be
                | Self::ArmV8BeThumb
                | Self::ArmV8LeBe
                | Self::ArmV8mLe
                | Self::ArmV8mBe
                | Self::ArmV7Le
                | Self::ArmV7Be
                | Self::ArmV7LeBe
                | Self::ArmCortexLe
                | Self::ArmCortexBe
                | Self::ArmV6Le
                | Self::ArmV6Be
                | Self::ArmV5tLe
                | Self::ArmV5tBe
                | Self::ArmV5Le
                | Self::ArmV5Be
                | Self::ArmV4tLe
                | Self::ArmV4tBe
                | Self::ArmV4Le
                | Self::ArmV4Be
        )
    }

    pub(crate) fn is_arm_thumb_default(self) -> bool {
        matches!(
            self,
            Self::Thumb
                | Self::ArmV8BeThumb
                | Self::ArmV8mLe
                | Self::ArmV8mBe
                | Self::ArmCortexLe
                | Self::ArmCortexBe
        )
    }

    pub(crate) fn arm_with_tmode(self, thumb: bool) -> Self {
        match self {
            Self::Arm32 | Self::Thumb => {
                if thumb {
                    Self::Thumb
                } else {
                    Self::Arm32
                }
            }
            Self::ArmV8Be | Self::ArmV8BeThumb => {
                if thumb {
                    Self::ArmV8BeThumb
                } else {
                    Self::ArmV8Be
                }
            }
            other => other,
        }
    }

    pub(crate) fn is_mips(self) -> bool {
        matches!(
            self,
            Self::Mips32Be
                | Self::Mips32Le
                | Self::Mips32Be16e
                | Self::Mips32Le16e
                | Self::Mips32BeR6
                | Self::Mips32LeR6
                | Self::Mips32BeMicro
                | Self::Mips32LeMicro
                | Self::Mips64Be
                | Self::Mips64Le
                | Self::Mips64Be16e
                | Self::Mips64Le16e
                | Self::Mips64BeMicro
                | Self::Mips64LeMicro
                | Self::Mips64BeR6
                | Self::Mips64LeR6
                | Self::Mips64Be32Addr
                | Self::Mips64Le32Addr
                | Self::Mips64BeMicro32Addr
                | Self::Mips64LeMicro32Addr
                | Self::Mips64BeR632Addr
                | Self::Mips64LeR632Addr
        )
    }

    pub(crate) fn is_mips64(self) -> bool {
        matches!(
            self,
            Self::Mips64Be
                | Self::Mips64Le
                | Self::Mips64Be16e
                | Self::Mips64Le16e
                | Self::Mips64BeMicro
                | Self::Mips64LeMicro
                | Self::Mips64BeR6
                | Self::Mips64LeR6
                | Self::Mips64Be32Addr
                | Self::Mips64Le32Addr
                | Self::Mips64BeMicro32Addr
                | Self::Mips64LeMicro32Addr
                | Self::Mips64BeR632Addr
                | Self::Mips64LeR632Addr
        )
    }

    pub(crate) fn mips_with_isa_mode(self, alt: bool) -> Self {
        match self {
            Self::Mips32Be | Self::Mips32Be16e => {
                if alt {
                    Self::Mips32Be16e
                } else {
                    Self::Mips32Be
                }
            }
            Self::Mips32Le | Self::Mips32Le16e => {
                if alt {
                    Self::Mips32Le16e
                } else {
                    Self::Mips32Le
                }
            }
            Self::Mips64Be | Self::Mips64Be16e => {
                if alt {
                    Self::Mips64Be16e
                } else {
                    Self::Mips64Be
                }
            }
            Self::Mips64Le | Self::Mips64Le16e => {
                if alt {
                    Self::Mips64Le16e
                } else {
                    Self::Mips64Le
                }
            }
            other => other,
        }
    }

    pub(crate) fn is_powerpc32_gpr(self) -> bool {
        matches!(
            self,
            Self::PowerPC32
                | Self::PowerPC32Le
                | Self::PowerPC32Be4xx
                | Self::PowerPC32Le4xx
                | Self::PowerPC32BeMpc8270
                | Self::PowerPC32BeQuicc
                | Self::PowerPC32LeQuicc
                | Self::PowerPC32BeE500mc
                | Self::PowerPC32LeE500mc
        )
    }

    pub(crate) fn is_powerpc64_gpr(self) -> bool {
        matches!(
            self,
            Self::PowerPC32BeE500
                | Self::PowerPC32LeE500
                | Self::PowerPC64
                | Self::PowerPC64Le
                | Self::PowerPC64Be32Addr
                | Self::PowerPC64Le32Addr
                | Self::PowerPC64BeA232Addr
                | Self::PowerPC64LeA232Addr
                | Self::PowerPC64BeA2Alt
                | Self::PowerPC64LeA2Alt
                | Self::PowerPC64BeA2Alt32Addr
                | Self::PowerPC64LeA2Alt32Addr
                | Self::PowerPC64BeVle32Addr
                | Self::PowerPC64BeVleAlt32Addr
        )
    }

    pub(crate) fn is_aarch64(self) -> bool {
        matches!(
            self,
            Self::AArch64
                | Self::AArch64Be
                | Self::AArch64LeIlp32
                | Self::AArch64BeIlp32
                | Self::AArch64Apple
        )
    }

    pub(crate) fn is_riscv32(self) -> bool {
        matches!(
            self,
            Self::RiscV32
                | Self::RiscV32AndeStarV5
                | Self::RiscV32I
                | Self::RiscV32IC
                | Self::RiscV32IMC
                | Self::RiscV32G
                | Self::RiscV32GC
        )
    }

    pub(crate) fn is_riscv64(self) -> bool {
        matches!(
            self,
            Self::RiscV64 | Self::RiscV64I | Self::RiscV64IC | Self::RiscV64G | Self::RiscV64GC
        )
    }

    pub(crate) fn is_riscv(self) -> bool {
        self.is_riscv32() || self.is_riscv64()
    }

    pub(crate) fn is_msp430(self) -> bool {
        matches!(self, Self::TiMsp430 | Self::TiMsp430X)
    }

    pub(crate) fn is_avr8(self) -> bool {
        matches!(
            self,
            Self::Avr8 | Self::Avr8Extended | Self::Avr8Atmega256 | Self::Avr8Xmega
        )
    }

    pub(crate) fn is_pic(self) -> bool {
        matches!(
            self,
            Self::Pic12C5xx
                | Self::Pic16
                | Self::Pic16C5x
                | Self::Pic16F
                | Self::Pic17C7xx
                | Self::Pic18
                | Self::Pic24E
                | Self::Pic24F
                | Self::Pic24H
                | Self::DsPic30F
                | Self::DsPic33F
                | Self::DsPic33E
                | Self::DsPic33C
        )
    }

    pub(crate) fn is_pic24(self) -> bool {
        matches!(
            self,
            Self::Pic24E
                | Self::Pic24F
                | Self::Pic24H
                | Self::DsPic30F
                | Self::DsPic33F
                | Self::DsPic33E
                | Self::DsPic33C
        )
    }

    pub(crate) fn is_m68k(self) -> bool {
        matches!(
            self,
            Self::M68000 | Self::M68030 | Self::M68020 | Self::Coldfire | Self::Cpu32
        )
    }

    pub(crate) fn is_dalvik(self) -> bool {
        matches!(
            self,
            Self::Dalvik
                | Self::DalvikDexBase
                | Self::DalvikDexKitKat
                | Self::DalvikOdexKitKat
                | Self::DalvikDexLollipop
                | Self::DalvikMarshmallow
                | Self::DalvikDexNougat
                | Self::DalvikDexOreo
                | Self::DalvikDexPie
                | Self::DalvikDexAndroid10
                | Self::DalvikDexAndroid11
                | Self::DalvikDexAndroid12
                | Self::DalvikDexAndroid13
        )
    }

    pub(crate) fn is_hcs08(self) -> bool {
        matches!(
            self,
            Self::Hc05
                | Self::Hc05M68Hc05Tb
                | Self::Hc08
                | Self::Hc08Mc68Hc908Qy4
                | Self::Hcs08
                | Self::Hcs08Mc9S08Gb60
        )
    }

    pub(crate) fn is_hcs12(self) -> bool {
        matches!(
            self,
            Self::Hc12 | Self::Hcs12 | Self::Hcs12X | Self::Hcs12Legacy
        )
    }

    fn pointer_size(self) -> u32 {
        match self {
            Self::TiMsp430
            | Self::Avr8
            | Self::Pic12C5xx
            | Self::Pic16
            | Self::Pic16C5x
            | Self::Pic16F
            | Self::Pic17C7xx
            | Self::M6502
            | Self::M65C02
            | Self::I8048
            | Self::I8051
            | Self::Cip51
            | Self::I8085
            | Self::Cp1600
            | Self::Hc05
            | Self::Hc05M68Hc05Tb
            | Self::Hc08
            | Self::Hc08Mc68Hc908Qy4
            | Self::Hcs08
            | Self::Hcs08Mc9S08Gb60
            | Self::Hc12
            | Self::M8C
            | Self::M6805
            | Self::M6809
            | Self::H6309
            | Self::Mcs96
            | Self::Z80
            | Self::Z8401x
            | Self::Z180
            | Self::Z182 => 2,
            Self::Avr8Extended
            | Self::Avr8Atmega256
            | Self::Avr8Xmega
            | Self::Pic18
            | Self::Pic24E
            | Self::Pic24F
            | Self::Pic24H
            | Self::DsPic30F
            | Self::DsPic33F
            | Self::DsPic33E
            | Self::DsPic33C
            | Self::I80251
            | Self::I80390
            | Self::Mx51
            | Self::Hcs12
            | Self::Hcs12X
            | Self::Hcs12Legacy
            | Self::M16C60
            | Self::M16C80 => 3,
            Self::TiMsp430X
            | Self::Avr32
            | Self::M68000
            | Self::M68030
            | Self::M68020
            | Self::Coldfire
            | Self::Cpu32
            | Self::Bpf
            | Self::Cr16C
            | Self::Hexagon
            | Self::Jvm
            | Self::LoongArch32Ilp32f
            | Self::LoongArch32Ilp32d
            | Self::Nds32Be
            | Self::Nds32Le
            | Self::PaRisc32Be
            | Self::Sparc32
            | Self::Sh1
            | Self::Sh2
            | Self::Sh2a
            | Self::SuperH4Be
            | Self::SuperH4Le
            | Self::V850
            | Self::V850e3v5
            | Self::XtensaBe
            | Self::XtensaLe
            | Self::Tricore
            | Self::TricoreTc172x
            | Self::TricoreTc176x
            | Self::TricoreTc29x
            | Self::ToyBe32
            | Self::ToyBe32PosStack
            | Self::ToyLe32
            | Self::ToyBe32WordSize2
            | Self::ToyLe32WordSize2
            | Self::ToyBe32Builder
            | Self::ToyLe32Builder
            | Self::ToyBe32BuilderAlign2
            | Self::ToyLe32BuilderAlign2 => 4,
            Self::X86_32
            | Self::X86_32Smm
            | Self::X86_16Protected
            | Self::X86_16Real
            | Self::AArch64LeIlp32
            | Self::AArch64BeIlp32
            | Self::PowerPC32
            | Self::PowerPC32Le
            | Self::PowerPC32Be4xx
            | Self::PowerPC32Le4xx
            | Self::PowerPC32BeMpc8270
            | Self::PowerPC32BeQuicc
            | Self::PowerPC32LeQuicc
            | Self::PowerPC32BeE500
            | Self::PowerPC32LeE500
            | Self::PowerPC32BeE500mc
            | Self::PowerPC32LeE500mc
            | Self::PowerPC64Be32Addr
            | Self::PowerPC64Le32Addr
            | Self::PowerPC64BeA232Addr
            | Self::PowerPC64LeA232Addr
            | Self::PowerPC64BeA2Alt32Addr
            | Self::PowerPC64LeA2Alt32Addr
            | Self::PowerPC64BeVle32Addr
            | Self::PowerPC64BeVleAlt32Addr
            | Self::Mips32Be
            | Self::Mips32Le
            | Self::Mips32Be16e
            | Self::Mips32Le16e
            | Self::Mips32BeR6
            | Self::Mips32LeR6
            | Self::Mips32BeMicro
            | Self::Mips32LeMicro
            | Self::Mips64Be32Addr
            | Self::Mips64Le32Addr
            | Self::Mips64BeMicro32Addr
            | Self::Mips64LeMicro32Addr
            | Self::Mips64BeR632Addr
            | Self::Mips64LeR632Addr => 4,
            a if a.is_arm() || a.is_riscv32() || a.is_dalvik() => 4,
            _ => 8,
        }
    }

    fn max_address(self) -> u64 {
        match self {
            Self::X86_16Real => 0x10_ffef,
            _ => {
                let space = self.space_info(RAM);
                let limit = (1u128 << (8 * self.pointer_size())) * u128::from(space.wordsize) - 1;
                limit.min(u128::from(u64::MAX)) as u64
            }
        }
    }

    fn truncate_address(self, offset: u64) -> u64 {
        match self {
            // SegmentedAddressSpace uses REALMODE_MAXOFFSET = 0x10ffef (size 0x10fff0).
            Self::X86_16Real => (offset as i64).rem_euclid(0x10_fff0) as u64,
            _ => offset & self.max_address(),
        }
    }

    fn truncate_space(self, local_space: u32, offset: u64) -> u64 {
        if local_space == RAM {
            return self.truncate_address(offset);
        }
        let space = self.space_info(local_space);
        if space.size == 0 || space.size >= 8 {
            return offset;
        }
        let limit = (1u128 << (8 * space.size)) * u128::from(space.wordsize) - 1;
        offset & (limit.min(u128::from(u64::MAX)) as u64)
    }
}

/// SLEIGH context at one instruction boundary. Pass the appropriate successor
/// context from an instruction to lift a sequence or follow a direct BLX.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiftContext {
    arch: Architecture,
    bits: u64,
}

impl LiftContext {
    pub fn new(arch: Architecture) -> Self {
        let bits = match arch {
            // x86-64.pspec longMode=1, addrsize=2, opsize=1.
            Architecture::X86_64 => 0x8900_0000_0000_0000,
            // x86-64-compat32.pspec and x86.pspec set addrsize=1, opsize=1.
            Architecture::X86_64Compat32 | Architecture::X86_32 => 0x0500_0000_0000_0000,
            // x86-16.pspec sets addrsize=0, opsize=0, protectedMode=1.
            Architecture::X86_32Smm | Architecture::X86_16Protected => 0x0010_0000_0000_0000,
            // x86-16-real.pspec sets addrsize=0, opsize=0, protectedMode=0.
            Architecture::X86_16Real => 0,
            // ARMtTHUMB.pspec and ARMCortex.pspec set TMode, the top context bit.
            a if a.is_arm_thumb_default() => 1 << 63,
            // RV32.pspec and RV64.pspec set MXL in context bits 4..5.
            a if a.is_riscv32() => 1 << 58,
            a if a.is_riscv64() => 2 << 58,
            // MIPS pspecs set ISA_MODE (SLA bit 1 -> 62), RELP (SLA bit 28 -> 35),
            // and REL6 (SLA bit 29 -> 34).
            Architecture::Mips32Be
            | Architecture::Mips32Le
            | Architecture::Mips64Be
            | Architecture::Mips64Le
            | Architecture::Mips64Be32Addr
            | Architecture::Mips64Le32Addr => 1 << 35,
            Architecture::Mips32Be16e
            | Architecture::Mips32Le16e
            | Architecture::Mips64Be16e
            | Architecture::Mips64Le16e => (1 << 62) | (1 << 35),
            Architecture::Mips32BeR6
            | Architecture::Mips32LeR6
            | Architecture::Mips64BeR6
            | Architecture::Mips64LeR6
            | Architecture::Mips64BeR632Addr
            | Architecture::Mips64LeR632Addr => 1 << 34,
            // TI_MSP430.pspec sets ctx_isHi=1 on 0x0000..=0xFFFF (SLA bit 0 -> 63).
            Architecture::TiMsp430 => 1 << 63,
            // z182.pspec sets assume8bitIOSpace=1 (SLA bit 0 -> 63).
            Architecture::Z182 => 1 << 63,
            _ => 0,
        };
        Self { arch, bits }
    }

    pub fn architecture(self) -> Architecture {
        self.arch
    }

    /// Resolve an ARM interworking pointer, e.g. a known BX register value.
    pub fn arm_pointer(pointer: u32) -> (Self, u64) {
        let arch = if pointer & 1 == 0 {
            Architecture::Arm32
        } else {
            Architecture::Thumb
        };
        (Self::new(arch), u64::from(pointer & !1))
    }
}

// Mapping symbols apply only within their own section. In ET_REL the
// symbol value is an offset from the section's synthetic load address.
fn arm_elf_mode(
    program: &Program<'_>,
    elf: &crate::elf::Elf<'_>,
    pc: u64,
) -> Result<Architecture, Box<dyn Error>> {
    let (arm_arch, thumb_arch) = match elf.header.endian {
        Endian::Little => (Architecture::Arm32, Architecture::Thumb),
        Endian::Big => (Architecture::ArmV8Be, Architecture::ArmV8BeThumb),
    };
    let block = program
        .memory
        .blocks()
        .iter()
        .find(|b| b.range.contains(pc));
    let relocatable = elf.header.file_type == crate::elf_layout::ET_REL;
    let section = elf
        .sections
        .iter()
        .enumerate()
        .find_map(|(index, section)| {
            if section.flags & 4 == 0 {
                return None;
            }
            let base = if relocatable {
                let block = block?;
                if section.offset != block.file_offset {
                    return None;
                }
                block.range.start()
            } else {
                section.address
            };
            let offset = pc.checked_sub(base)?;
            (offset < section.size).then_some((index as u32, if relocatable { offset } else { pc }))
        });
    if let Some((index, address)) = section {
        let mut mapping = None;
        let mut function = None;
        for sym in crate::symbol::elf_symbols(elf)? {
            if sym.section_index != index {
                continue;
            }
            if sym.symbol_type == 2 {
                let start = sym.value & !1;
                if address == start || address.checked_sub(start).is_some_and(|d| d < sym.size) {
                    function = Some(if sym.value & 1 != 0 {
                        thumb_arch
                    } else {
                        arm_arch
                    });
                }
            } else if sym.symbol_type == 0 && sym.binding == 0 && sym.value <= address {
                let name = sym.name.split(|&b| b == b'.').next().unwrap();
                if matches!(name, b"$a" | b"$t" | b"$d")
                    && mapping.is_none_or(|(at, _)| at < sym.value)
                {
                    mapping = Some((sym.value, name));
                }
            }
        }
        match mapping {
            Some((_, b"$d")) => return Err(format!("ARM data mapping at {pc:#x}").into()),
            Some((_, b"$t")) => return Ok(thumb_arch),
            Some(_) => return Ok(arm_arch),
            None => {
                if let Some(arch) = function {
                    return Ok(arch);
                }
            }
        }
    }
    Ok(if elf.header.entry & 1 == 1 {
        thumb_arch
    } else {
        arm_arch
    })
}

fn architecture(program: &Program<'_>, pc: u64) -> Result<Architecture, Box<dyn Error>> {
    use Architecture::*;
    let arch = match &program.format {
        Format::Elf(e) => match (e.header.machine, e.header.class, e.header.endian) {
            (3, Class::Elf32, Endian::Little) => Some(X86_32),
            (4, Class::Elf32, Endian::Big) => Some(M68000),
            (8, Class::Elf32, Endian::Big) => Some(Mips32Be),
            (8, Class::Elf32, Endian::Little) => Some(Mips32Le),
            (8, Class::Elf64, Endian::Big) => Some(Mips64Be),
            (8, Class::Elf64, Endian::Little) => Some(Mips64Le),
            (20, Class::Elf32, Endian::Big) => Some(PowerPC32),
            (20, Class::Elf32, Endian::Little) => Some(PowerPC32Le),
            (21, Class::Elf64, Endian::Big) => Some(PowerPC64),
            (21, Class::Elf64, Endian::Little) => Some(PowerPC64Le),
            (40, Class::Elf32, Endian::Little | Endian::Big) => {
                return arm_elf_mode(program, e, pc);
            }
            (62, Class::Elf64, Endian::Little) => Some(X86_64),
            (83, Class::Elf32, Endian::Little) => Some(Avr8),
            (105, Class::Elf32, Endian::Little) => Some(TiMsp430),
            (118, Class::Elf32, Endian::Little) => Some(DsPic30F),
            (183, Class::Elf64, Endian::Little) => Some(AArch64),
            (185, Class::Elf32, Endian::Big) => Some(Avr32),
            (183, Class::Elf64, Endian::Big) => Some(AArch64Be),
            (183, Class::Elf32, Endian::Little) => Some(AArch64LeIlp32),
            (183, Class::Elf32, Endian::Big) => Some(AArch64BeIlp32),
            (243, Class::Elf32, Endian::Little) => Some(RiscV32),
            (243, Class::Elf64, Endian::Little) => Some(RiscV64),
            _ => None,
        },
        Format::Pe(p) if p.width == crate::pe::PeWidth::Pe32 => match p.machine {
            0x14c => Some(X86_32),
            0x166 => Some(Mips32Le),
            0x1c0 => Some(Arm32),
            0x1c2 | 0x1c4 => Some(Thumb),
            _ => None,
        },
        Format::Pe(p) if p.width == crate::pe::PeWidth::Pe32Plus => match p.machine {
            0x8664 => Some(X86_64),
            0xaa64 => Some(AArch64),
            _ => None,
        },
        Format::MachO(m) if m.endian == Endian::Little => match m.cpu_type {
            7 => Some(X86_32),
            12 => Some(Arm32),
            0x1000007 => Some(X86_64),
            0x100000c => Some(AArch64),
            _ => None,
        },
        Format::Raw => Some(X86_64),
        _ => None,
    };
    arch.ok_or_else(|| "unsupported processor, width or byte order for lifting".into())
}

/// Lift one instruction in default context. Raw programs default to x86-64.
pub fn lift(program: &Program<'_>, pc: u64) -> Result<Instruction, Box<dyn Error>> {
    LiftContext::new(architecture(program, pc)?).lift(program, pc)
}

/// Select the instruction set explicitly for raw bytes.
pub fn lift_raw(
    program: &Program<'_>,
    pc: u64,
    arch: Architecture,
) -> Result<Instruction, Box<dyn Error>> {
    if !matches!(program.format, Format::Raw) {
        return Err("lift_raw requires a raw program".into());
    }
    LiftContext::new(arch).lift(program, pc)
}

impl LiftContext {
    /// Lift at a physical instruction address using this explicit context.
    pub fn lift(self, program: &Program<'_>, pc: u64) -> Result<Instruction, Box<dyn Error>> {
        let arch = self.arch;
        let alignment = match arch {
            a if a.is_x86()
                || a.is_dalvik()
                || a.is_hcs08()
                || a.is_hcs12()
                || matches!(
                    a,
                    Architecture::M6502
                        | Architecture::M65C02
                        | Architecture::I8048
                        | Architecture::I8051
                        | Architecture::I80251
                        | Architecture::I80390
                        | Architecture::Mx51
                        | Architecture::Cip51
                        | Architecture::I8085
                        | Architecture::Bpf
                        | Architecture::DataLe
                        | Architecture::DataBe
                        | Architecture::Jvm
                        | Architecture::M16C60
                        | Architecture::M16C80
                        | Architecture::M8C
                        | Architecture::M6805
                        | Architecture::M6809
                        | Architecture::H6309
                        | Architecture::Mcs96
                        | Architecture::Sh1
                        | Architecture::Sh2
                        | Architecture::Sh2a
                        | Architecture::EbpfBe
                        | Architecture::EbpfLe
                        | Architecture::XtensaBe
                        | Architecture::XtensaLe
                        | Architecture::Z80
                        | Architecture::Z8401x
                        | Architecture::Z180
                        | Architecture::Z182
                        | Architecture::ToyBe32
                        | Architecture::ToyBe32PosStack
                        | Architecture::ToyLe32
                        | Architecture::ToyBe64
                        | Architecture::ToyBe64Harvard
                        | Architecture::ToyBe64HarvardRev
                        | Architecture::ToyLe64
                        | Architecture::ToyBe32Builder
                        | Architecture::ToyLe32Builder
                ) =>
            {
                1
            }
            a if a.is_arm() && self.bits >> 63 == 1 => 2,
            a if a.is_mips() && (self.bits >> 62) & 1 == 1 => 2,
            a if a.is_riscv()
                || a.is_msp430()
                || a.is_avr8()
                || a == Architecture::Avr32
                || a.is_pic()
                || a.is_m68k()
                || a == Architecture::Cp1600
                || a == Architecture::Cr16C
                || matches!(
                    a,
                    Architecture::Nds32Be
                        | Architecture::Nds32Le
                        | Architecture::SuperH4Be
                        | Architecture::SuperH4Le
                        | Architecture::V850
                        | Architecture::V850e3v5
                        | Architecture::Tricore
                        | Architecture::TricoreTc172x
                        | Architecture::TricoreTc176x
                        | Architecture::TricoreTc29x
                        | Architecture::ToyBe32WordSize2
                        | Architecture::ToyLe32WordSize2
                        | Architecture::ToyBe32BuilderAlign2
                        | Architecture::ToyLe32BuilderAlign2
                ) =>
            {
                2
            }
            _ => 4,
        };
        if pc > arch.max_address() || !pc.is_multiple_of(alignment) {
            return Err(format!("invalid {arch:?} instruction at {pc:#x}").into());
        }
        let block = program
            .memory
            .blocks()
            .iter()
            .find(|b| {
                b.range.contains(pc)
                    && (b.permissions.execute || matches!(program.format, Format::Raw))
            })
            .ok_or_else(|| format!("instruction outside executable block at {pc:#x}"))?;
        let limit = match arch {
            a if a.is_m68k()
                || a.is_dalvik()
                || matches!(
                    a,
                    Architecture::ToyBe32Builder
                        | Architecture::ToyLe32Builder
                        | Architecture::ToyBe32BuilderAlign2
                        | Architecture::ToyLe32BuilderAlign2
                ) =>
            {
                24
            }
            a if a.is_hcs12()
                || matches!(
                    a,
                    Architecture::Jvm
                        | Architecture::M16C60
                        | Architecture::M16C80
                        | Architecture::EbpfBe
                        | Architecture::EbpfLe
                        | Architecture::V850
                        | Architecture::V850e3v5
                        | Architecture::ToyBe32
                        | Architecture::ToyBe32PosStack
                        | Architecture::ToyLe32
                        | Architecture::ToyBe32WordSize2
                        | Architecture::ToyLe32WordSize2
                        | Architecture::ToyBe64
                        | Architecture::ToyBe64Harvard
                        | Architecture::ToyBe64HarvardRev
                        | Architecture::ToyLe64
                ) =>
            {
                16
            }
            a if a.is_x86() => 15,
            a if a.is_mips()
                || a.is_msp430()
                || a.is_pic24()
                || a.is_hcs08()
                || matches!(
                    a,
                    Architecture::I80251
                        | Architecture::I80390
                        | Architecture::Mx51
                        | Architecture::Bpf
                        | Architecture::Cp1600
                        | Architecture::Cr16C
                        | Architecture::M6805
                        | Architecture::M6809
                        | Architecture::H6309
                        | Architecture::Mcs96
                        | Architecture::Sparc32
                        | Architecture::Sparc64
                        | Architecture::Sh1
                        | Architecture::Sh2
                        | Architecture::Sh2a
                ) =>
            {
                8
            }
            _ => 4,
        };
        let available =
            1 + (block.range.end().min(arch.max_address()) - pc).min(limit - 1) as usize;
        let bytes = program.memory.read(pc, available)?;
        let decoded = sleigh::decode(self, &bytes, pc)
            .ok_or_else(|| format!("invalid or truncated instruction at {pc:#x}"))?;
        let sleigh::Decoded {
            len,
            delay_slots,
            delay_slot_bytes,
            text,
            ops,
            fallthrough_context,
            target,
        } = decoded;
        let range =
            AddressRange::from_start_len(pc, len as u64).ok_or("instruction address overflow")?;
        let next = arch.truncate_address(pc.wrapping_add(len as u64 + u64::from(delay_slot_bytes)));
        let flow = instruction_flow(&ops, next, delay_slots != 0);
        Ok(Instruction {
            range,
            text,
            ops,
            flow,
            delay_slots,
            delay_slot_bytes,
            fallthrough_context,
            target_context: matches!(
                flow,
                Flow::Call {
                    target: Some(_),
                    ..
                } | Flow::Jump(_)
                    | Flow::Conditional { .. }
            )
            .then_some(target),
        })
    }
}

// Relative p-code labels are local to one instruction. A conditional skip
// to inst_next (e.g. CMOV) can also be local, unless followed by a transfer.
fn instruction_flow(ops: &[PcodeOp], next: u64, delayed: bool) -> Flow {
    let mut flow = Flow::Next(next);
    let mut skip = false;
    for (index, op) in ops.iter().enumerate() {
        let transfer = match op.opcode {
            Opcode::Unimplemented => Flow::Complex,
            Opcode::Branch if op.inputs[0].space == RAM => Flow::Jump(op.inputs[0].offset),
            Opcode::Cbranch if op.inputs[0].space == RAM => {
                if op.inputs[0].offset == next && index + 1 < ops.len() {
                    skip = true;
                    continue;
                }
                Flow::Conditional {
                    target: op.inputs[0].offset,
                    fallthrough: next,
                }
            }
            Opcode::Call | Opcode::Callind => Flow::Call {
                target: (op.opcode == Opcode::Call).then_some(op.inputs[0].offset),
                fallthrough: next,
            },
            Opcode::Branchind => Flow::Indirect,
            Opcode::Return => Flow::Return,
            _ => continue,
        };
        // Branch-likely skips the slot and the final branch when false.
        flow = if delayed
            && skip
            && matches!(flow, Flow::Next(_))
            && let Flow::Jump(target) = transfer
        {
            Flow::Conditional {
                target,
                fallthrough: next,
            }
        } else if !skip && matches!(flow, Flow::Next(_)) {
            transfer
        } else {
            Flow::Complex
        };
    }
    flow
}

#[derive(Debug)]
pub struct Function {
    pub entry: u64,
    pub instructions: BTreeMap<u64, Instruction>,
    pub body: AddressSet,
    /// Basic block start to inclusive end and optional successor.
    pub blocks: BTreeMap<u64, (u64, Option<u64>)>,
    pub return_value: Option<u64>,
}

pub fn analyze(program: &Program<'_>, entry: u64) -> Result<Function, Box<dyn Error>> {
    let mut f = Function {
        entry,
        instructions: BTreeMap::new(),
        body: AddressSet::new(),
        blocks: BTreeMap::new(),
        return_value: None,
    };
    let mut pc = entry;
    let arch = architecture(program, pc)?;
    let mut context = LiftContext::new(arch);
    // ABI return registers in the corresponding SLEIGH register spaces.
    let return_offset = match arch {
        Architecture::X86_64
        | Architecture::X86_64Compat32
        | Architecture::X86_32
        | Architecture::X86_32Smm
        | Architecture::X86_16Protected
        | Architecture::X86_16Real => 0,
        a if a.is_aarch64() => 0x4000,
        Architecture::Arm32
        | Architecture::Thumb
        | Architecture::ArmV8Be
        | Architecture::ArmV8BeThumb
        | Architecture::ArmV8LeBe
        | Architecture::ArmV8mLe
        | Architecture::ArmV8mBe
        | Architecture::ArmV7Le
        | Architecture::ArmV7Be
        | Architecture::ArmV7LeBe
        | Architecture::ArmCortexLe
        | Architecture::ArmCortexBe
        | Architecture::ArmV6Le
        | Architecture::ArmV6Be
        | Architecture::ArmV5tLe
        | Architecture::ArmV5tBe
        | Architecture::ArmV5Le
        | Architecture::ArmV5Be
        | Architecture::ArmV4tLe
        | Architecture::ArmV4tBe
        | Architecture::ArmV4Le
        | Architecture::ArmV4Be => 0x20,
        a if a.is_powerpc32_gpr() => 0xc,
        a if a.is_powerpc64_gpr() => 0x18,
        a if a.is_riscv32() => 0x2028,
        a if a.is_riscv64() => 0x2050,
        a if a.is_mips64() => 0x10,
        a if a.is_mips() => 8,
        _ => unreachable!(),
    };
    let return_size = match arch {
        Architecture::X86_32Smm | Architecture::X86_16Protected | Architecture::X86_16Real => 2,
        a if a.is_aarch64() || a.is_mips64() || a.is_powerpc64_gpr() => 8,
        _ => arch.pointer_size(),
    };
    let mut result = None;
    let mut leaders = std::collections::BTreeSet::from([entry]);
    while !f.instructions.contains_key(&pc) {
        if f.instructions.len() >= 65536 {
            return Err("instruction budget exceeded".into());
        }
        let ins = context.lift(program, pc)?;
        if f.instructions
            .range(..=ins.execution_range().end())
            .next_back()
            .is_some_and(|(_, prev)| prev.execution_range().intersects(ins.execution_range()))
        {
            return Err(format!("overlapping instructions at {pc:#x}").into());
        }
        let mut conditional = false;
        // RISC-V li copies an immediate into a unique temporary, then
        // copies it into the destination. Follow consecutive copies only,
        // since temporary storage can be reused within an instruction.
        let mut temporary = None;
        for op in &ins.ops {
            let copied = match (op.opcode, op.inputs.as_slice()) {
                (Opcode::Copy, [src]) if src.space == CONSTANT => Some(src.offset),
                (Opcode::Copy, [src]) if src.space == UNIQUE => {
                    temporary.filter(|(v, _)| v == src).map(|(_, value)| value)
                }
                _ => None,
            };
            temporary = op.output.filter(|v| v.space == UNIQUE).zip(copied);
            if let Some(v) = op.output
                && v.space == REGISTER
                && (return_offset..return_offset + u64::from(return_size)).contains(&v.offset)
            {
                result = if !conditional && v.offset == return_offset && v.size == return_size {
                    copied
                } else {
                    None
                };
            }
            conditional |= matches!(op.opcode, Opcode::Cbranch | Opcode::Branch);
            // SetThumbMode and setISAMode update ISA state on a return
            // without changing the ABI return register.
            let set_mode = op.inputs.first().is_some_and(|v| {
                v.space == CONSTANT
                    && match arch {
                        a if a.is_arm() => v.offset == 0x3e,
                        a if a.is_mips() => v.offset == 0,
                        _ => false,
                    }
            });
            if op.opcode == Opcode::Callother && !set_mode {
                result = None;
            }
        }
        let flow = ins.flow;
        context = ins.target_context.unwrap_or(ins.fallthrough_context);
        f.instructions.insert(pc, ins);
        match flow {
            Flow::Next(next) => pc = next,
            Flow::Jump(target) => {
                leaders.insert(target);
                pc = target;
            }
            Flow::Conditional { .. } | Flow::Call { .. } | Flow::Indirect | Flow::Complex => {
                return Err(format!("unsupported function control flow at {pc:#x}").into());
            }
            Flow::Return => {
                f.return_value = result;
                break;
            }
        }
    }
    let mut start = entry;
    for (&address, ins) in &f.instructions {
        f.body.insert(ins.execution_range());
        if leaders.contains(&address) {
            start = address;
        }
        let successor = match ins.flow {
            Flow::Next(n) if !leaders.contains(&n) => continue,
            Flow::Next(n) | Flow::Jump(n) => Some(n),
            Flow::Return => None,
            _ => unreachable!(),
        };
        f.blocks
            .insert(start, (ins.execution_range().end(), successor));
    }
    Ok(f)
}

fn operand(arch: Architecture, v: Varnode) -> String {
    let name = arch.space_info(v.space).name;
    format!("{name}:{:x}:{}", v.offset, v.size)
}

impl Instruction {
    // The slot's p-code is already in the transfer. Account for its bytes
    // exactly once while keeping the reported instruction length unchanged.
    fn execution_range(&self) -> AddressRange {
        AddressRange::new(
            self.range.start(),
            self.range.end() + u64::from(self.delay_slot_bytes),
        )
        .expect("the entire delay slot was read from the executable block")
    }

    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        self.write_ops(out)?;
        if let Flow::Jump(target) = self.flow {
            writeln!(out, "jump:{:x}={target:x}", self.range.start())?;
        }
        Ok(())
    }

    /// Write instruction length, assembly and raw p-code without analysis facts.
    pub fn write_lift(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "len:{:x}={}",
            self.range.start(),
            self.range.end() - self.range.start() + 1
        )?;
        self.write_ops(out)
    }

    fn write_ops(&self, out: &mut impl Write) -> io::Result<()> {
        let arch = self.fallthrough_context.arch;
        let pc = self.range.start();
        writeln!(out, "ins:{pc:x}={}", self.text)?;
        for (index, op) in self.ops.iter().enumerate() {
            let dst = op
                .output
                .map(|v| operand(arch, v))
                .unwrap_or_else(|| "-".into());
            write!(out, "op:{pc:x}:{index}={dst} {}", op.opcode)?;
            for &v in &op.inputs {
                write!(out, " {}", operand(arch, v))?;
            }
            writeln!(out)?;
        }
        Ok(())
    }
}

impl Function {
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "entry={:x}", self.entry)?;
        for range in self.body.ranges() {
            writeln!(out, "range:{:x}={:x}", range.start(), range.end())?;
        }
        for (&start, &(end, next)) in &self.blocks {
            writeln!(out, "block:{start:x}={end:x}")?;
            if let Some(target) = next {
                writeln!(out, "edge:{start:x}={target:x}")?;
            }
        }
        for ins in self.instructions.values() {
            ins.write(out)?;
        }
        if let Some(value) = self.return_value {
            writeln!(out, "statement=return {value:#x};")?;
        }
        Ok(())
    }
}

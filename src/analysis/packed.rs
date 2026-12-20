//! Read trusted, uncompressed SLA v4 resources embedded in Ferrodora.
//! Ferrodora adapted a subset of the element and attribute IDs from Ghidra's
//! `slaformat.cc` into Rust constants. The record layout follows `PackedFormat`
//! in `marshal.hh`. Never parse bytes from an imported program here.
use super::{
    Architecture, BANK0, BANK1, BITS, CODEBYTE, CONSTANT, CONSTANT_POOL, CSREG, DATA, EBITS, ESFR,
    EXEC_TABLE, EXTMEM, HWSTACK, IFLASH, INTMEM, IO, IOCSR, LOCAL_VARIABLE_ARRAY, MEM, PACKET,
    PARAMETER_SPACE, PORT, RAM, REGISTER, SFR, SYSCALL, SYSREG, UNIQUE, XRAM,
};
use std::collections::HashMap;
use std::sync::LazyLock;

impl Architecture {
    fn data(self) -> &'static [u8] {
        match self {
            Self::X86_64 | Self::X86_64Compat32 => include_bytes!("x86-64.packed"),
            Self::X86_32 | Self::X86_32Smm | Self::X86_16Protected | Self::X86_16Real => {
                include_bytes!("x86.packed")
            }
            Self::Arm32 | Self::Thumb | Self::ArmV8LeBe => include_bytes!("arm32.packed"),
            Self::ArmV8Be | Self::ArmV8BeThumb => include_bytes!("arm8_be.packed"),
            Self::ArmV8mLe => include_bytes!("arm8m_le.packed"),
            Self::ArmV8mBe => include_bytes!("arm8m_be.packed"),
            Self::ArmV7Le | Self::ArmV7LeBe | Self::ArmCortexLe => include_bytes!("arm7_le.packed"),
            Self::ArmV7Be | Self::ArmCortexBe => include_bytes!("arm7_be.packed"),
            Self::ArmV6Le => include_bytes!("arm6_le.packed"),
            Self::ArmV6Be => include_bytes!("arm6_be.packed"),
            Self::ArmV5tLe => include_bytes!("arm5t_le.packed"),
            Self::ArmV5tBe => include_bytes!("arm5t_be.packed"),
            Self::ArmV5Le => include_bytes!("arm5_le.packed"),
            Self::ArmV5Be => include_bytes!("arm5_be.packed"),
            Self::ArmV4tLe => include_bytes!("arm4t_le.packed"),
            Self::ArmV4tBe => include_bytes!("arm4t_be.packed"),
            Self::ArmV4Le => include_bytes!("arm4_le.packed"),
            Self::ArmV4Be => include_bytes!("arm4_be.packed"),
            Self::AArch64 | Self::AArch64LeIlp32 => include_bytes!("aarch64.packed"),
            Self::AArch64Be | Self::AArch64BeIlp32 => include_bytes!("aarch64_be.packed"),
            Self::AArch64Apple => include_bytes!("aarch64_apple.packed"),
            Self::PowerPC32 => include_bytes!("powerpc32.packed"),
            Self::PowerPC32Le => include_bytes!("powerpc32_le.packed"),
            Self::PowerPC32Be4xx => include_bytes!("powerpc32_4xx_be.packed"),
            Self::PowerPC32Le4xx => include_bytes!("powerpc32_4xx_le.packed"),
            Self::PowerPC32BeMpc8270 | Self::PowerPC32BeQuicc => {
                include_bytes!("powerpc32_quicciii_be.packed")
            }
            Self::PowerPC32LeQuicc => include_bytes!("powerpc32_quicciii_le.packed"),
            Self::PowerPC32BeE500 => include_bytes!("powerpc32_e500_be.packed"),
            Self::PowerPC32LeE500 => include_bytes!("powerpc32_e500_le.packed"),
            Self::PowerPC32BeE500mc => include_bytes!("powerpc32_e500mc_be.packed"),
            Self::PowerPC32LeE500mc => include_bytes!("powerpc32_e500mc_le.packed"),
            Self::PowerPC64 | Self::PowerPC64Be32Addr => include_bytes!("powerpc64.packed"),
            Self::PowerPC64Le | Self::PowerPC64Le32Addr => include_bytes!("powerpc64_le.packed"),
            Self::PowerPC64BeA232Addr => include_bytes!("powerpc64_isa_be.packed"),
            Self::PowerPC64LeA232Addr => include_bytes!("powerpc64_isa_le.packed"),
            Self::PowerPC64BeA2Alt | Self::PowerPC64BeA2Alt32Addr => {
                include_bytes!("powerpc64_isa_altivec_be.packed")
            }
            Self::PowerPC64LeA2Alt | Self::PowerPC64LeA2Alt32Addr => {
                include_bytes!("powerpc64_isa_altivec_le.packed")
            }
            Self::PowerPC64BeVle32Addr => include_bytes!("powerpc64_isa_vle_be.packed"),
            Self::PowerPC64BeVleAlt32Addr => include_bytes!("powerpc64_isa_altivec_vle_be.packed"),
            Self::RiscV32
            | Self::RiscV32I
            | Self::RiscV32IC
            | Self::RiscV32IMC
            | Self::RiscV32G
            | Self::RiscV32GC => include_bytes!("riscv32.packed"),
            Self::RiscV32AndeStarV5 => include_bytes!("andestar_v5.packed"),
            Self::RiscV64 | Self::RiscV64I | Self::RiscV64IC | Self::RiscV64G | Self::RiscV64GC => {
                include_bytes!("riscv64.packed")
            }
            Self::Mips32Be | Self::Mips32Be16e | Self::Mips32BeMicro => {
                include_bytes!("mips32be.packed")
            }
            Self::Mips32Le | Self::Mips32Le16e | Self::Mips32LeMicro => {
                include_bytes!("mips32le.packed")
            }
            Self::Mips32BeR6 => include_bytes!("mips32r6be.packed"),
            Self::Mips32LeR6 => include_bytes!("mips32r6le.packed"),
            Self::Mips64Be
            | Self::Mips64Be16e
            | Self::Mips64BeMicro
            | Self::Mips64BeR6
            | Self::Mips64Be32Addr
            | Self::Mips64BeMicro32Addr
            | Self::Mips64BeR632Addr => include_bytes!("mips64be.packed"),
            Self::Mips64Le
            | Self::Mips64Le16e
            | Self::Mips64LeMicro
            | Self::Mips64LeR6
            | Self::Mips64Le32Addr
            | Self::Mips64LeMicro32Addr
            | Self::Mips64LeR632Addr => include_bytes!("mips64le.packed"),
            Self::TiMsp430 => include_bytes!("ti_msp430.packed"),
            Self::TiMsp430X => include_bytes!("ti_msp430x.packed"),
            Self::Avr32 => include_bytes!("avr32a.packed"),
            Self::Avr8 => include_bytes!("avr8.packed"),
            Self::Avr8Extended | Self::Avr8Atmega256 => include_bytes!("avr8eind.packed"),
            Self::Avr8Xmega => include_bytes!("avr8xmega.packed"),
            Self::Pic12C5xx => include_bytes!("pic12c5xx.packed"),
            Self::Pic16 => include_bytes!("pic16.packed"),
            Self::Pic16C5x => include_bytes!("pic16c5x.packed"),
            Self::Pic16F => include_bytes!("pic16f.packed"),
            Self::Pic17C7xx => include_bytes!("pic17c7xx.packed"),
            Self::Pic18 => include_bytes!("pic18.packed"),
            Self::Pic24E => include_bytes!("pic24e.packed"),
            Self::Pic24F | Self::Pic24H => include_bytes!("pic24f.packed"),
            Self::DsPic30F => include_bytes!("dspic30f.packed"),
            Self::DsPic33F => include_bytes!("dspic33f.packed"),
            Self::DsPic33E => include_bytes!("dspic33e.packed"),
            Self::DsPic33C => include_bytes!("dspic33c.packed"),
            Self::M6502 => include_bytes!("6502.packed"),
            Self::M65C02 => include_bytes!("65c02.packed"),
            Self::M68000 => include_bytes!("m68040.packed"),
            Self::M68030 => include_bytes!("m68030.packed"),
            Self::M68020 => include_bytes!("m68020.packed"),
            Self::Coldfire => include_bytes!("coldfire.packed"),
            Self::Cpu32 => include_bytes!("cpu32.packed"),
            Self::I8048 => include_bytes!("8048.packed"),
            Self::I8051 => include_bytes!("8051.packed"),
            Self::I80251 => include_bytes!("80251.packed"),
            Self::I80390 => include_bytes!("80390.packed"),
            Self::Mx51 => include_bytes!("mx51.packed"),
            Self::Cip51 => include_bytes!("cip51.packed"),
            Self::I8085 => include_bytes!("8085.packed"),
            Self::Bpf => include_bytes!("bpf.packed"),
            Self::Cp1600 => include_bytes!("cp1600.packed"),
            Self::Cr16C => include_bytes!("cr16c.packed"),
            Self::DataLe => include_bytes!("data_le.packed"),
            Self::DataBe => include_bytes!("data_be.packed"),
            Self::Dalvik | Self::DalvikDexBase => include_bytes!("dalvik_base.packed"),
            Self::DalvikDexKitKat | Self::DalvikDexLollipop => {
                include_bytes!("dalvik_dex_kitkat.packed")
            }
            Self::DalvikOdexKitKat => include_bytes!("dalvik_odex_kitkat.packed"),
            Self::DalvikMarshmallow => include_bytes!("dalvik_dex_marshmallow.packed"),
            Self::DalvikDexNougat => include_bytes!("dalvik_dex_nougat.packed"),
            Self::DalvikDexOreo => include_bytes!("dalvik_dex_oreo.packed"),
            Self::DalvikDexPie | Self::DalvikDexAndroid10 | Self::DalvikDexAndroid11 => {
                include_bytes!("dalvik_dex_pie.packed")
            }
            Self::DalvikDexAndroid12 | Self::DalvikDexAndroid13 => {
                include_bytes!("dalvik_dex_android12.packed")
            }
            Self::Hc05 | Self::Hc05M68Hc05Tb => include_bytes!("hc05.packed"),
            Self::Hc08 | Self::Hc08Mc68Hc908Qy4 => include_bytes!("hc08.packed"),
            Self::Hcs08 | Self::Hcs08Mc9S08Gb60 => include_bytes!("hcs08.packed"),
            Self::Hc12 => include_bytes!("hc12.packed"),
            Self::Hcs12 => include_bytes!("hcs12.packed"),
            Self::Hcs12X | Self::Hcs12Legacy => include_bytes!("hcs12x.packed"),
            Self::Hexagon => include_bytes!("hexagon.packed"),
            Self::Jvm => include_bytes!("jvm.packed"),
            Self::LoongArch32Ilp32f => include_bytes!("loongarch32_f32.packed"),
            Self::LoongArch32Ilp32d => include_bytes!("loongarch32_f64.packed"),
            Self::LoongArch64Lp64f => include_bytes!("loongarch64_f32.packed"),
            Self::LoongArch64Lp64d => include_bytes!("loongarch64_f64.packed"),
            Self::M16C60 => include_bytes!("m16c_60.packed"),
            Self::M16C80 => include_bytes!("m16c_80.packed"),
            Self::M8C => include_bytes!("m8c.packed"),
            Self::M6805 => include_bytes!("m6805.packed"),
            Self::M6809 => include_bytes!("m6809.packed"),
            Self::H6309 => include_bytes!("h6309.packed"),
            Self::Mcs96 => include_bytes!("mcs96.packed"),
            Self::Nds32Be => include_bytes!("nds32be.packed"),
            Self::Nds32Le => include_bytes!("nds32le.packed"),
            Self::PaRisc32Be => include_bytes!("pa_risc32be.packed"),
            Self::Sparc32 => include_bytes!("sparcv9_32.packed"),
            Self::Sparc64 => include_bytes!("sparcv9_64.packed"),
            Self::Sh1 => include_bytes!("sh1.packed"),
            Self::Sh2 => include_bytes!("sh2.packed"),
            Self::Sh2a => include_bytes!("sh2a.packed"),
            Self::SuperH4Be => include_bytes!("superh4_be.packed"),
            Self::SuperH4Le => include_bytes!("superh4_le.packed"),
            Self::EbpfBe => include_bytes!("ebpf_be.packed"),
            Self::EbpfLe => include_bytes!("ebpf_le.packed"),
            Self::V850 => include_bytes!("v850.packed"),
            Self::V850e3v5 => include_bytes!("v850e3.packed"),
            Self::XtensaBe => include_bytes!("xtensa_be.packed"),
            Self::XtensaLe => include_bytes!("xtensa_le.packed"),
            Self::Z80 | Self::Z8401x => include_bytes!("z80.packed"),
            Self::Z180 | Self::Z182 => include_bytes!("z180.packed"),
            Self::Tricore | Self::TricoreTc172x | Self::TricoreTc176x | Self::TricoreTc29x => {
                include_bytes!("tricore.packed")
            }
            Self::ToyBe32 => include_bytes!("toy_be.packed"),
            Self::ToyBe32PosStack => include_bytes!("toy_be_pos_stack.packed"),
            Self::ToyLe32 => include_bytes!("toy_le.packed"),
            Self::ToyBe32WordSize2 => include_bytes!("toy_wsz_be.packed"),
            Self::ToyLe32WordSize2 => include_bytes!("toy_wsz_le.packed"),
            Self::ToyBe64 => include_bytes!("toy64_be.packed"),
            Self::ToyBe64Harvard => include_bytes!("toy64_be_harvard.packed"),
            Self::ToyBe64HarvardRev => include_bytes!("toy64_be_harvard_rev.packed"),
            Self::ToyLe64 => include_bytes!("toy64_le.packed"),
            Self::ToyBe32Builder => include_bytes!("toy_builder_be.packed"),
            Self::ToyLe32Builder => include_bytes!("toy_builder_le.packed"),
            Self::ToyBe32BuilderAlign2 => include_bytes!("toy_builder_be_align2.packed"),
            Self::ToyLe32BuilderAlign2 => include_bytes!("toy_builder_le_align2.packed"),
        }
    }

    fn language(self) -> &'static Language {
        static X86_64: LazyLock<Language> = LazyLock::new(|| parse(Architecture::X86_64));
        static X86: LazyLock<Language> = LazyLock::new(|| parse(Architecture::X86_32));
        static ARM32: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Arm32));
        static ARM8_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV8Be));
        static ARM8M_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV8mLe));
        static ARM8M_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV8mBe));
        static ARM7_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV7Le));
        static ARM7_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV7Be));
        static ARM6_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV6Le));
        static ARM6_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV6Be));
        static ARM5T_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV5tLe));
        static ARM5T_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV5tBe));
        static ARM5_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV5Le));
        static ARM5_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV5Be));
        static ARM4T_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV4tLe));
        static ARM4T_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV4tBe));
        static ARM4_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV4Le));
        static ARM4_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ArmV4Be));
        static ARM64: LazyLock<Language> = LazyLock::new(|| parse(Architecture::AArch64));
        static ARM64_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::AArch64Be));
        static ARM64_APPLE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::AArch64Apple));
        static PPC32: LazyLock<Language> = LazyLock::new(|| parse(Architecture::PowerPC32));
        static PPC32_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::PowerPC32Le));
        static PPC32_4XX_BE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC32Be4xx));
        static PPC32_4XX_LE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC32Le4xx));
        static PPC32_QUICC_BE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC32BeQuicc));
        static PPC32_QUICC_LE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC32LeQuicc));
        static PPC32_E500_BE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC32BeE500));
        static PPC32_E500_LE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC32LeE500));
        static PPC32_E500MC_BE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC32BeE500mc));
        static PPC32_E500MC_LE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC32LeE500mc));
        static PPC64: LazyLock<Language> = LazyLock::new(|| parse(Architecture::PowerPC64));
        static PPC64_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::PowerPC64Le));
        static PPC64_ISA_BE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC64BeA232Addr));
        static PPC64_ISA_LE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC64LeA232Addr));
        static PPC64_ISA_ALT_BE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC64BeA2Alt));
        static PPC64_ISA_ALT_LE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC64LeA2Alt));
        static PPC64_ISA_VLE_BE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC64BeVle32Addr));
        static PPC64_ISA_VLE_ALT_BE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::PowerPC64BeVleAlt32Addr));
        static RISCV32: LazyLock<Language> = LazyLock::new(|| parse(Architecture::RiscV32));
        static ANDESTAR_V5: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::RiscV32AndeStarV5));
        static RISCV64: LazyLock<Language> = LazyLock::new(|| parse(Architecture::RiscV64));
        static MIPS32BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Mips32Be));
        static MIPS32LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Mips32Le));
        static MIPS32R6BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Mips32BeR6));
        static MIPS32R6LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Mips32LeR6));
        static MIPS64BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Mips64Be));
        static MIPS64LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Mips64Le));
        static TI_MSP430: LazyLock<Language> = LazyLock::new(|| parse(Architecture::TiMsp430));
        static TI_MSP430X: LazyLock<Language> = LazyLock::new(|| parse(Architecture::TiMsp430X));
        static AVR32: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Avr32));
        static AVR8: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Avr8));
        static AVR8EIND: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Avr8Extended));
        static AVR8XMEGA: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Avr8Xmega));
        static PIC12C5XX: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Pic12C5xx));
        static PIC16: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Pic16));
        static PIC16C5X: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Pic16C5x));
        static PIC16F: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Pic16F));
        static PIC17C7XX: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Pic17C7xx));
        static PIC18: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Pic18));
        static PIC24E: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Pic24E));
        static PIC24F: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Pic24F));
        static DSPIC30F: LazyLock<Language> = LazyLock::new(|| parse(Architecture::DsPic30F));
        static DSPIC33F: LazyLock<Language> = LazyLock::new(|| parse(Architecture::DsPic33F));
        static DSPIC33E: LazyLock<Language> = LazyLock::new(|| parse(Architecture::DsPic33E));
        static DSPIC33C: LazyLock<Language> = LazyLock::new(|| parse(Architecture::DsPic33C));
        static M6502: LazyLock<Language> = LazyLock::new(|| parse(Architecture::M6502));
        static M65C02: LazyLock<Language> = LazyLock::new(|| parse(Architecture::M65C02));
        static M68000: LazyLock<Language> = LazyLock::new(|| parse(Architecture::M68000));
        static M68030: LazyLock<Language> = LazyLock::new(|| parse(Architecture::M68030));
        static M68020: LazyLock<Language> = LazyLock::new(|| parse(Architecture::M68020));
        static COLDFIRE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Coldfire));
        static CPU32: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Cpu32));
        static I8048: LazyLock<Language> = LazyLock::new(|| parse(Architecture::I8048));
        static I8051: LazyLock<Language> = LazyLock::new(|| parse(Architecture::I8051));
        static I80251: LazyLock<Language> = LazyLock::new(|| parse(Architecture::I80251));
        static I80390: LazyLock<Language> = LazyLock::new(|| parse(Architecture::I80390));
        static MX51: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Mx51));
        static CIP51: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Cip51));
        static I8085: LazyLock<Language> = LazyLock::new(|| parse(Architecture::I8085));
        static BPF: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Bpf));
        static CP1600: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Cp1600));
        static CR16C: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Cr16C));
        static DATA_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::DataLe));
        static DATA_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::DataBe));
        static DALVIK_BASE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Dalvik));
        static DALVIK_DEX_KITKAT: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::DalvikDexKitKat));
        static DALVIK_ODEX_KITKAT: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::DalvikOdexKitKat));
        static DALVIK_DEX_MARSHMALLOW: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::DalvikMarshmallow));
        static DALVIK_DEX_NOUGAT: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::DalvikDexNougat));
        static DALVIK_DEX_OREO: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::DalvikDexOreo));
        static DALVIK_DEX_PIE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::DalvikDexPie));
        static DALVIK_DEX_ANDROID12: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::DalvikDexAndroid12));
        static HC05: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Hc05));
        static HC08: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Hc08));
        static HCS08: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Hcs08));
        static HC12: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Hc12));
        static HCS12: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Hcs12));
        static HCS12X: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Hcs12X));
        static HEXAGON: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Hexagon));
        static JVM: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Jvm));
        static LOONGARCH32_F32: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::LoongArch32Ilp32f));
        static LOONGARCH32_F64: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::LoongArch32Ilp32d));
        static LOONGARCH64_F32: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::LoongArch64Lp64f));
        static LOONGARCH64_F64: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::LoongArch64Lp64d));
        static M16C60: LazyLock<Language> = LazyLock::new(|| parse(Architecture::M16C60));
        static M16C80: LazyLock<Language> = LazyLock::new(|| parse(Architecture::M16C80));
        static M8C: LazyLock<Language> = LazyLock::new(|| parse(Architecture::M8C));
        static M6805: LazyLock<Language> = LazyLock::new(|| parse(Architecture::M6805));
        static M6809: LazyLock<Language> = LazyLock::new(|| parse(Architecture::M6809));
        static H6309: LazyLock<Language> = LazyLock::new(|| parse(Architecture::H6309));
        static MCS96: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Mcs96));
        static NDS32BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Nds32Be));
        static NDS32LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Nds32Le));
        static PARISC32BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::PaRisc32Be));
        static SPARC32: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Sparc32));
        static SPARC64: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Sparc64));
        static SH1: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Sh1));
        static SH2: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Sh2));
        static SH2A: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Sh2a));
        static SUPERH4_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::SuperH4Be));
        static SUPERH4_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::SuperH4Le));
        static EBPF_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::EbpfBe));
        static EBPF_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::EbpfLe));
        static V850: LazyLock<Language> = LazyLock::new(|| parse(Architecture::V850));
        static V850E3: LazyLock<Language> = LazyLock::new(|| parse(Architecture::V850e3v5));
        static XTENSA_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::XtensaBe));
        static XTENSA_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::XtensaLe));
        static Z80: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Z80));
        static Z180: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Z180));
        static TRICORE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::Tricore));
        static TOY_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ToyBe32));
        static TOY_BE_POS_STACK: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::ToyBe32PosStack));
        static TOY_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ToyLe32));
        static TOY_WSZ_BE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::ToyBe32WordSize2));
        static TOY_WSZ_LE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::ToyLe32WordSize2));
        static TOY64_BE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ToyBe64));
        static TOY64_BE_HARVARD: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::ToyBe64Harvard));
        static TOY64_BE_HARVARD_REV: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::ToyBe64HarvardRev));
        static TOY64_LE: LazyLock<Language> = LazyLock::new(|| parse(Architecture::ToyLe64));
        static TOY_BUILDER_BE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::ToyBe32Builder));
        static TOY_BUILDER_LE: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::ToyLe32Builder));
        static TOY_BUILDER_BE_ALIGN2: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::ToyBe32BuilderAlign2));
        static TOY_BUILDER_LE_ALIGN2: LazyLock<Language> =
            LazyLock::new(|| parse(Architecture::ToyLe32BuilderAlign2));
        match self {
            Self::X86_64 | Self::X86_64Compat32 => &X86_64,
            Self::X86_32 | Self::X86_32Smm | Self::X86_16Protected | Self::X86_16Real => &X86,
            Self::AArch64 | Self::AArch64LeIlp32 => &ARM64,
            Self::AArch64Be | Self::AArch64BeIlp32 => &ARM64_BE,
            Self::AArch64Apple => &ARM64_APPLE,
            Self::Arm32 | Self::Thumb | Self::ArmV8LeBe => &ARM32,
            Self::ArmV8Be | Self::ArmV8BeThumb => &ARM8_BE,
            Self::ArmV8mLe => &ARM8M_LE,
            Self::ArmV8mBe => &ARM8M_BE,
            Self::ArmV7Le | Self::ArmV7LeBe | Self::ArmCortexLe => &ARM7_LE,
            Self::ArmV7Be | Self::ArmCortexBe => &ARM7_BE,
            Self::ArmV6Le => &ARM6_LE,
            Self::ArmV6Be => &ARM6_BE,
            Self::ArmV5tLe => &ARM5T_LE,
            Self::ArmV5tBe => &ARM5T_BE,
            Self::ArmV5Le => &ARM5_LE,
            Self::ArmV5Be => &ARM5_BE,
            Self::ArmV4tLe => &ARM4T_LE,
            Self::ArmV4tBe => &ARM4T_BE,
            Self::ArmV4Le => &ARM4_LE,
            Self::ArmV4Be => &ARM4_BE,
            Self::Mips32Be | Self::Mips32Be16e | Self::Mips32BeMicro => &MIPS32BE,
            Self::Mips32Le | Self::Mips32Le16e | Self::Mips32LeMicro => &MIPS32LE,
            Self::Mips32BeR6 => &MIPS32R6BE,
            Self::Mips32LeR6 => &MIPS32R6LE,
            Self::Mips64Be
            | Self::Mips64Be16e
            | Self::Mips64BeMicro
            | Self::Mips64BeR6
            | Self::Mips64Be32Addr
            | Self::Mips64BeMicro32Addr
            | Self::Mips64BeR632Addr => &MIPS64BE,
            Self::Mips64Le
            | Self::Mips64Le16e
            | Self::Mips64LeMicro
            | Self::Mips64LeR6
            | Self::Mips64Le32Addr
            | Self::Mips64LeMicro32Addr
            | Self::Mips64LeR632Addr => &MIPS64LE,
            Self::RiscV32
            | Self::RiscV32I
            | Self::RiscV32IC
            | Self::RiscV32IMC
            | Self::RiscV32G
            | Self::RiscV32GC => &RISCV32,
            Self::RiscV32AndeStarV5 => &ANDESTAR_V5,
            Self::RiscV64 | Self::RiscV64I | Self::RiscV64IC | Self::RiscV64G | Self::RiscV64GC => {
                &RISCV64
            }
            Self::PowerPC32 => &PPC32,
            Self::PowerPC32Le => &PPC32_LE,
            Self::PowerPC32Be4xx => &PPC32_4XX_BE,
            Self::PowerPC32Le4xx => &PPC32_4XX_LE,
            Self::PowerPC32BeMpc8270 | Self::PowerPC32BeQuicc => &PPC32_QUICC_BE,
            Self::PowerPC32LeQuicc => &PPC32_QUICC_LE,
            Self::PowerPC32BeE500 => &PPC32_E500_BE,
            Self::PowerPC32LeE500 => &PPC32_E500_LE,
            Self::PowerPC32BeE500mc => &PPC32_E500MC_BE,
            Self::PowerPC32LeE500mc => &PPC32_E500MC_LE,
            Self::PowerPC64 | Self::PowerPC64Be32Addr => &PPC64,
            Self::PowerPC64Le | Self::PowerPC64Le32Addr => &PPC64_LE,
            Self::PowerPC64BeA232Addr => &PPC64_ISA_BE,
            Self::PowerPC64LeA232Addr => &PPC64_ISA_LE,
            Self::PowerPC64BeA2Alt | Self::PowerPC64BeA2Alt32Addr => &PPC64_ISA_ALT_BE,
            Self::PowerPC64LeA2Alt | Self::PowerPC64LeA2Alt32Addr => &PPC64_ISA_ALT_LE,
            Self::PowerPC64BeVle32Addr => &PPC64_ISA_VLE_BE,
            Self::PowerPC64BeVleAlt32Addr => &PPC64_ISA_VLE_ALT_BE,
            Self::TiMsp430 => &TI_MSP430,
            Self::TiMsp430X => &TI_MSP430X,
            Self::Avr32 => &AVR32,
            Self::Avr8 => &AVR8,
            Self::Avr8Extended | Self::Avr8Atmega256 => &AVR8EIND,
            Self::Avr8Xmega => &AVR8XMEGA,
            Self::Pic12C5xx => &PIC12C5XX,
            Self::Pic16 => &PIC16,
            Self::Pic16C5x => &PIC16C5X,
            Self::Pic16F => &PIC16F,
            Self::Pic17C7xx => &PIC17C7XX,
            Self::Pic18 => &PIC18,
            Self::Pic24E => &PIC24E,
            Self::Pic24F | Self::Pic24H => &PIC24F,
            Self::DsPic30F => &DSPIC30F,
            Self::DsPic33F => &DSPIC33F,
            Self::DsPic33E => &DSPIC33E,
            Self::DsPic33C => &DSPIC33C,
            Self::M6502 => &M6502,
            Self::M65C02 => &M65C02,
            Self::M68000 => &M68000,
            Self::M68030 => &M68030,
            Self::M68020 => &M68020,
            Self::Coldfire => &COLDFIRE,
            Self::Cpu32 => &CPU32,
            Self::I8048 => &I8048,
            Self::I8051 => &I8051,
            Self::I80251 => &I80251,
            Self::I80390 => &I80390,
            Self::Mx51 => &MX51,
            Self::Cip51 => &CIP51,
            Self::I8085 => &I8085,
            Self::Bpf => &BPF,
            Self::Cp1600 => &CP1600,
            Self::Cr16C => &CR16C,
            Self::DataLe => &DATA_LE,
            Self::DataBe => &DATA_BE,
            Self::Dalvik | Self::DalvikDexBase => &DALVIK_BASE,
            Self::DalvikDexKitKat | Self::DalvikDexLollipop => &DALVIK_DEX_KITKAT,
            Self::DalvikOdexKitKat => &DALVIK_ODEX_KITKAT,
            Self::DalvikMarshmallow => &DALVIK_DEX_MARSHMALLOW,
            Self::DalvikDexNougat => &DALVIK_DEX_NOUGAT,
            Self::DalvikDexOreo => &DALVIK_DEX_OREO,
            Self::DalvikDexPie | Self::DalvikDexAndroid10 | Self::DalvikDexAndroid11 => {
                &DALVIK_DEX_PIE
            }
            Self::DalvikDexAndroid12 | Self::DalvikDexAndroid13 => &DALVIK_DEX_ANDROID12,
            Self::Hc05 | Self::Hc05M68Hc05Tb => &HC05,
            Self::Hc08 | Self::Hc08Mc68Hc908Qy4 => &HC08,
            Self::Hcs08 | Self::Hcs08Mc9S08Gb60 => &HCS08,
            Self::Hc12 => &HC12,
            Self::Hcs12 => &HCS12,
            Self::Hcs12X | Self::Hcs12Legacy => &HCS12X,
            Self::Hexagon => &HEXAGON,
            Self::Jvm => &JVM,
            Self::LoongArch32Ilp32f => &LOONGARCH32_F32,
            Self::LoongArch32Ilp32d => &LOONGARCH32_F64,
            Self::LoongArch64Lp64f => &LOONGARCH64_F32,
            Self::LoongArch64Lp64d => &LOONGARCH64_F64,
            Self::M16C60 => &M16C60,
            Self::M16C80 => &M16C80,
            Self::M8C => &M8C,
            Self::M6805 => &M6805,
            Self::M6809 => &M6809,
            Self::H6309 => &H6309,
            Self::Mcs96 => &MCS96,
            Self::Nds32Be => &NDS32BE,
            Self::Nds32Le => &NDS32LE,
            Self::PaRisc32Be => &PARISC32BE,
            Self::Sparc32 => &SPARC32,
            Self::Sparc64 => &SPARC64,
            Self::Sh1 => &SH1,
            Self::Sh2 => &SH2,
            Self::Sh2a => &SH2A,
            Self::SuperH4Be => &SUPERH4_BE,
            Self::SuperH4Le => &SUPERH4_LE,
            Self::EbpfBe => &EBPF_BE,
            Self::EbpfLe => &EBPF_LE,
            Self::V850 => &V850,
            Self::V850e3v5 => &V850E3,
            Self::XtensaBe => &XTENSA_BE,
            Self::XtensaLe => &XTENSA_LE,
            Self::Z80 | Self::Z8401x => &Z80,
            Self::Z180 | Self::Z182 => &Z180,
            Self::Tricore | Self::TricoreTc172x | Self::TricoreTc176x | Self::TricoreTc29x => {
                &TRICORE
            }
            Self::ToyBe32 => &TOY_BE,
            Self::ToyBe32PosStack => &TOY_BE_POS_STACK,
            Self::ToyLe32 => &TOY_LE,
            Self::ToyBe32WordSize2 => &TOY_WSZ_BE,
            Self::ToyLe32WordSize2 => &TOY_WSZ_LE,
            Self::ToyBe64 => &TOY64_BE,
            Self::ToyBe64Harvard => &TOY64_BE_HARVARD,
            Self::ToyBe64HarvardRev => &TOY64_BE_HARVARD_REV,
            Self::ToyLe64 => &TOY64_LE,
            Self::ToyBe32Builder => &TOY_BUILDER_BE,
            Self::ToyLe32Builder => &TOY_BUILDER_LE,
            Self::ToyBe32BuilderAlign2 => &TOY_BUILDER_BE_ALIGN2,
            Self::ToyLe32BuilderAlign2 => &TOY_BUILDER_LE_ALIGN2,
        }
    }

    fn register_alias(self, name: &'static str) -> &'static str {
        fn parse(text: &'static str) -> HashMap<&'static str, &'static str> {
            text.lines()
                .filter(|line| !line.starts_with('#'))
                .map(|line| line.split_once('=').expect("invalid register alias"))
                .collect()
        }
        static PPC32: LazyLock<HashMap<&'static str, &'static str>> =
            LazyLock::new(|| parse(include_str!("powerpc32.aliases")));
        static PPC32_MPC8270: LazyLock<HashMap<&'static str, &'static str>> =
            LazyLock::new(|| parse(include_str!("powerpc32_mpc8270.aliases")));
        static PPC64: LazyLock<HashMap<&'static str, &'static str>> =
            LazyLock::new(|| parse(include_str!("powerpc64.aliases")));
        static HEXAGON: LazyLock<HashMap<&'static str, &'static str>> =
            LazyLock::new(|| parse(include_str!("hexagon.aliases")));
        match self {
            Self::Hexagon => HEXAGON.get(name).copied().unwrap_or(name),
            Self::PowerPC32BeMpc8270 => PPC32_MPC8270.get(name).copied().unwrap_or(name),
            Self::PowerPC32
            | Self::PowerPC32Le
            | Self::PowerPC32Be4xx
            | Self::PowerPC32Le4xx
            | Self::PowerPC32BeQuicc
            | Self::PowerPC32LeQuicc
            | Self::PowerPC32BeE500
            | Self::PowerPC32LeE500
            | Self::PowerPC32BeE500mc
            | Self::PowerPC32LeE500mc => PPC32.get(name).copied().unwrap_or(name),
            Self::PowerPC64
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
            | Self::PowerPC64BeVleAlt32Addr => PPC64.get(name).copied().unwrap_or(name),
            _ => name,
        }
    }

    pub(super) fn root(self) -> Node {
        self.language().symbols[0]
    }

    pub(super) fn big_endian(self) -> bool {
        self.language().big_endian
    }

    pub(super) fn unique_mask(self) -> u64 {
        self.language().unique_mask
    }

    pub(super) fn space_from_sla(self, sla_id: u64) -> SpaceInfo {
        self.language().sla_spaces[sla_id as usize]
    }

    pub(super) fn space_info(self, local_id: u32) -> SpaceInfo {
        self.language().local_spaces[local_id as usize]
    }

    pub(super) fn mapped_register(
        self,
        space: u32,
        offset: u64,
        size: u32,
    ) -> Option<&'static str> {
        self.language()
            .mapped_registers
            .get(&(space, offset, size))
            .copied()
    }
}

#[derive(Clone, Copy)]
pub struct SpaceInfo {
    pub local_id: u32,
    pub name: &'static str,
    pub size: u32,
    pub wordsize: u32,
}

// Element and attribute IDs used by the interpreter.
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
const SPACES: u8 = 34;
pub const END_SYM: u8 = 43;
pub const COMMIT: u8 = 79;
pub const AND: u8 = 47;
pub const DIV: u8 = 48;
pub const LSHIFT: u8 = 49;
pub const MINUS: u8 = 50;
pub const MULT: u8 = 51;
pub const NOT: u8 = 52;
pub const OR: u8 = 53;
pub const PLUS_EXP: u8 = 54;
pub const RSHIFT: u8 = 55;
pub const SUB: u8 = 56;
pub const XOR: u8 = 57;
pub const INT: u8 = 58;
pub const END_EXP: u8 = 59;
pub const START_EXP: u8 = 61;
pub const NAME_SYM: u8 = 64;
pub const SUBTABLE: u8 = 71;
pub const VALUE_MAP: u8 = 73;
pub const VAR_LIST: u8 = 76;
pub const START: u8 = 80;
pub const NEXT: u8 = 81;
pub const NEXT2: u8 = 82;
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
pub const NAME: u8 = 12;
pub const START_BIT: u8 = 14;
pub const SIZE: u8 = 15;
pub const MIN_LEN: u8 = 18;
pub const BASE: u8 = 19;
pub const NUMBER: u8 = 20;
pub const CONTEXT: u8 = 21;
pub const SUBSYM: u8 = 23;
pub const LENGTH: u8 = 26;
pub const PLUS: u8 = 28;
pub const SHIFT: u8 = 29;
pub const END_BIT: u8 = 30;
pub const SIGN_BIT: u8 = 31;
pub const END_BYTE: u8 = 32;
pub const START_BYTE: u8 = 33;
pub const BIG_ENDIAN: u8 = 35;
const UNIQUE_BASE: u8 = 37;
const UNIQUE_MASK: u8 = 39;
const DEFAULT_SPACE: u8 = 41;
pub const DELAY: u8 = 42;
const WORDSIZE: u8 = 43;
const SYMBOL_SIZE: u8 = 46;
pub const WORD: u8 = 52;
pub const SECTION: u8 = 54;

#[derive(Clone, Copy, Default)]
pub struct Node {
    pub kind: u8,
    arch: Architecture,
    attrs: u32,
    first: u32,
    count: u16,
}

struct Reader {
    pos: usize,
    arch: Architecture,
}
impl Reader {
    fn byte(&mut self) -> u8 {
        self.pos += 1;
        self.arch.data()[self.pos - 1]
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
            7 => self.pos += v as usize,
            _ => {}
        }
        (id, v)
    }

    // Store siblings contiguously for constant-time decision and constructor lookup.
    fn element(&mut self, arena: &mut Vec<Node>, stack: &mut Vec<Node>) -> Node {
        let kind = self.tag();
        let attrs = self.pos as u32;
        while self.arch.data()[self.pos] >= 192 {
            self.attr();
        }
        let base = stack.len();
        while self.arch.data()[self.pos] < 128 {
            let child = self.element(arena, stack);
            stack.push(child);
        }
        assert_eq!(self.tag(), kind);
        let first = arena.len() as u32;
        let count = (stack.len() - base).try_into().unwrap();
        arena.extend(stack.drain(base..));
        Node {
            arch: self.arch,
            kind,
            attrs,
            first,
            count,
        }
    }
}

struct Language {
    big_endian: bool,
    arena: Vec<Node>,
    symbols: Vec<Node>,
    names: Vec<&'static str>,
    unique_base: u64,
    unique_mask: u64,
    sla_spaces: Vec<SpaceInfo>,
    local_spaces: [SpaceInfo; 29],
    mapped_registers: HashMap<(u32, u64, u32), &'static str>,
}

impl Node {
    fn slice(self, arena: &[Node]) -> &[Node] {
        let i = self.first as usize;
        &arena[i..i + self.count as usize]
    }

    pub fn children(self) -> &'static [Node] {
        self.slice(&self.arch.language().arena)
    }

    pub fn find(self, id: u8) -> Option<u64> {
        let mut r = Reader {
            pos: self.attrs as usize,
            arch: self.arch,
        };
        while self.arch.data()[r.pos] >= 192 {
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
        let mut r = Reader {
            pos: self.attrs as usize,
            arch: self.arch,
        };
        while self.arch.data()[r.pos] >= 192 {
            let (k, n) = r.attr();
            if k == id {
                return std::str::from_utf8(&self.arch.data()[r.pos - n as usize..r.pos]).unwrap();
            }
        }
        unreachable!("missing SLA string")
    }
}

fn parse(arch: Architecture) -> Language {
    let mut arena = Vec::new();
    const NOTICE: &[u8] = b"Ferrodora removed the SLA v4 header and decompressed Ghidra's SLEIGH payload. See NOTICE.\n";
    assert!(
        arch.data().starts_with(NOTICE),
        "missing SLA modification notice"
    );
    let root = Reader {
        pos: NOTICE.len(),
        arch,
    }
    .element(&mut arena, &mut Vec::new());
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
    let spaces = *root
        .slice(&arena)
        .iter()
        .find(|n| n.kind == SPACES)
        .unwrap();
    let default_space_name = spaces.string(DEFAULT_SPACE);
    let unknown = SpaceInfo {
        local_id: u32::MAX,
        name: "unknown",
        size: 0,
        wordsize: 1,
    };
    let const_info = SpaceInfo {
        local_id: CONSTANT,
        name: "const",
        size: 0,
        wordsize: 1,
    };
    let mut sla_spaces = vec![unknown; 16];
    sla_spaces[0] = const_info;
    let mut local_spaces = [unknown; 29];
    local_spaces[CONSTANT as usize] = const_info;
    for &s in spaces.slice(&arena) {
        let idx = s.get(INDEX) as usize;
        if idx >= sla_spaces.len() {
            sla_spaces.resize(idx + 1, unknown);
        }
        let name = s.string(NAME);
        let size = s.get(SIZE) as u32;
        let wordsize = s.find(WORDSIZE).unwrap_or(1) as u32;
        let local_id = if name == default_space_name {
            RAM
        } else {
            match name {
                "register" => REGISTER,
                "const" => CONSTANT,
                "unique" => UNIQUE,
                "csreg" => CSREG,
                "ExecTable" => EXEC_TABLE,
                "mem" => MEM,
                "codebyte" => CODEBYTE,
                "ram" | "RAM" | "DATA" | "data" => DATA,
                "HWSTACK" => HWSTACK,
                "INTMEM" => INTMEM,
                "EXTMEM" => EXTMEM,
                "PORT" => PORT,
                "SFR" => SFR,
                "ESFR" => ESFR,
                "BITS" => BITS,
                "EBITS" => EBITS,
                "IFLASH" => IFLASH,
                "XRAM" => XRAM,
                "io" => IO,
                "packet" => PACKET,
                "constantPool" => CONSTANT_POOL,
                "localVariableArray" => LOCAL_VARIABLE_ARRAY,
                "parameterSpace" => PARAMETER_SPACE,
                "iocsr" => IOCSR,
                "BANK0" => BANK0,
                "BANK1" => BANK1,
                "syscall" => SYSCALL,
                "sysreg" => SYSREG,
                _ => u32::MAX,
            }
        };
        let info = SpaceInfo {
            local_id,
            name,
            size,
            wordsize,
        };
        if idx >= sla_spaces.len() {
            sla_spaces.resize(idx + 1, unknown);
        }
        sla_spaces[idx] = info;
        if (local_id as usize) < local_spaces.len() {
            local_spaces[local_id as usize] = info;
        }
    }
    let big_endian = root.get(BIG_ENDIAN) != 0;
    let mut regs = Vec::new();
    for (i, &sym) in symbols.iter().enumerate() {
        if sym.kind == VARNODE {
            let space = sla_spaces[sym.get(SPACE) as usize].local_id;
            if space != UNIQUE && space != CONSTANT && space != u32::MAX {
                regs.push((space, sym.get(OFF), sym.get(SIZE) as u32, names[i]));
            }
        }
    }
    regs.sort_by_key(|reg| std::cmp::Reverse(reg.2));
    let mut mapped_registers = HashMap::new();
    for (space, offset, size, name) in regs {
        mapped_registers.entry((space, offset, 0)).or_insert(name);
        for i in 1..=size {
            let addr = if big_endian {
                offset + u64::from(size - i)
            } else {
                offset
            };
            mapped_registers.insert((space, addr, i), name);
        }
    }
    Language {
        big_endian,
        arena,
        symbols,
        names,
        unique_base: root.get(UNIQUE_BASE),
        unique_mask: root.find(UNIQUE_MASK).unwrap_or(0),
        sla_spaces,
        local_spaces,
        mapped_registers,
    }
}

impl Node {
    pub fn symbol(self, id: u64) -> Node {
        self.arch.language().symbols[id as usize]
    }

    pub fn name(self, arch: Architecture, id: u64) -> &'static str {
        arch.register_alias(self.arch.language().names[id as usize])
    }

    pub fn bitrange_temp(self) -> u64 {
        self.arch.language().unique_base + 0x100
    }
}

// Exercise the pinned A64 decision tree independently of the decoder's
// constructor selection. Each leaf contains single-word instruction masks.
#[test]
#[ignore = "run with python3 tests/parity/lifting.py"]
fn aarch64_patterns() {
    fn walk(d: Node, words: &mut std::collections::BTreeSet<u32>) {
        if d.get(SIZE) != 0 {
            for &child in d.children() {
                walk(child, words)
            }
            return;
        }
        for pair in d.children() {
            let mut pat = pair.children()[0];
            if pat.kind == COMBINE_PAT {
                pat = *pat
                    .children()
                    .iter()
                    .find(|x| x.kind != CONTEXT_PAT)
                    .unwrap()
            }
            let block = pat.children()[0];
            let [w] = block.children() else {
                panic!("expected a single A64 pattern word")
            };
            let shift = 8 * block.get(OFF);
            let mask = (w.get(MASK) >> shift) as u32;
            let v = (w.get(VAL) >> shift) as u32;
            for fill in [0, u32::MAX, 0x55555555, 0xaaaaaaaa, 0x217cbfe9, 0x0fac1573] {
                words.insert((v | (fill & !mask)).swap_bytes());
            }
        }
    }
    let arch = match std::env::var("FERRODORA_ARCH").as_deref() {
        Ok("aarch64-be") | Ok("aarch64-be-ilp32") => Architecture::AArch64Be,
        Ok("aarch64-apple") => Architecture::AArch64Apple,
        _ => Architecture::AArch64,
    };
    let mut words = std::collections::BTreeSet::new();
    walk(*arch.root().children().last().unwrap(), &mut words);
    let mut data = vec![];
    for w in words {
        data.extend(w.to_le_bytes());
        data.extend([0; 12])
    }
    std::fs::write(std::env::var_os("FERRODORA_PATTERNS").unwrap(), data).unwrap();
}

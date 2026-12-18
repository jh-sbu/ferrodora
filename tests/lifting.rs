use ferrodora::analysis::{Architecture, Flow, analyze, lift, lift_raw};
use ferrodora::program::Program;
use std::fmt::Write;

const BASE: u64 = 0x401000;
const REAL_BASE: u64 = 0x10000;
const MSP430_BASE: u64 = 0x1000;
const AVR8_BASE: u64 = 0x2000;
const PIC12_16_BASE: u64 = 0x0400;

fn default_base(arch: Architecture) -> u64 {
    match arch {
        Architecture::X86_16Real => REAL_BASE,
        Architecture::TiMsp430
        | Architecture::M6502
        | Architecture::M65C02
        | Architecture::I8051
        | Architecture::Cip51
        | Architecture::I8085
        | Architecture::Hc12
        | Architecture::M8C
        | Architecture::M6805
        | Architecture::M6809
        | Architecture::H6309
        | Architecture::Mcs96
        | Architecture::Z80
        | Architecture::Z8401x
        | Architecture::Z180
        | Architecture::Z182 => MSP430_BASE,
        Architecture::Avr8
        | Architecture::Avr8Extended
        | Architecture::Avr8Atmega256
        | Architecture::Avr8Xmega
        | Architecture::Pic17C7xx
        | Architecture::Cp1600
        | Architecture::Hc05
        | Architecture::Hc05M68Hc05Tb
        | Architecture::Hc08
        | Architecture::Hc08Mc68Hc908Qy4
        | Architecture::Hcs08
        | Architecture::Hcs08Mc9S08Gb60 => AVR8_BASE,
        Architecture::Pic12C5xx
        | Architecture::Pic16
        | Architecture::Pic16C5x
        | Architecture::Pic16F
        | Architecture::I8048 => PIC12_16_BASE,
        _ => BASE,
    }
}

// Each input starts a new instruction in default context, even after a branch
// or a failed decode. Match the complete record including op order and arity.
fn compare(arch: Architecture, bytes: &[u8], expected: &str) {
    assert!(!bytes.is_empty() && bytes.len().is_multiple_of(16));
    let base = default_base(arch);
    let p = Program::from_raw(bytes, base).unwrap();
    let mut lines = expected.lines().peekable();
    for (i, slot) in bytes.as_chunks::<16>().0.iter().enumerate() {
        let pc = base + 16 * i as u64;
        let mut record = String::new();
        writeln!(record, "{}", lines.next().unwrap()).unwrap();
        while lines
            .peek()
            .is_some_and(|s| s.starts_with("ins:") || s.starts_with("op:"))
        {
            writeln!(record, "{}", lines.next().unwrap()).unwrap();
        }
        let mut actual = vec![];
        match lift_raw(&p, pc, arch) {
            Ok(ins) => ins.write_lift(&mut actual).unwrap(),
            Err(_) => actual = format!("invalid:{pc:x}\n").into_bytes(),
        }
        assert_eq!(
            String::from_utf8(actual).unwrap(),
            record,
            "input {slot:02x?}"
        );
    }
    assert_eq!(lines.next(), Some("END"));
    assert_eq!(lines.next(), None);
}

#[test]
fn ghidra_arm_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Arm32,
            include_str!("parity/fixtures/arm32.hex"),
            include_str!("parity/fixtures/arm32.facts"),
        ),
        (
            Thumb,
            include_str!("parity/fixtures/thumb.hex"),
            include_str!("parity/fixtures/thumb.facts"),
        ),
        (
            ArmV8Be,
            include_str!("parity/fixtures/arm-v8-be.hex"),
            include_str!("parity/fixtures/arm-v8-be.facts"),
        ),
        (
            ArmV8BeThumb,
            include_str!("parity/fixtures/arm-v8t-be.hex"),
            include_str!("parity/fixtures/arm-v8t-be.facts"),
        ),
        (
            ArmV8LeBe,
            include_str!("parity/fixtures/arm-v8-lebe.hex"),
            include_str!("parity/fixtures/arm-v8-lebe.facts"),
        ),
        (
            ArmV8mLe,
            include_str!("parity/fixtures/arm-v8m-le.hex"),
            include_str!("parity/fixtures/arm-v8m-le.facts"),
        ),
        (
            ArmV8mBe,
            include_str!("parity/fixtures/arm-v8m-be.hex"),
            include_str!("parity/fixtures/arm-v8m-be.facts"),
        ),
        (
            ArmV7Le,
            include_str!("parity/fixtures/arm-v7-le.hex"),
            include_str!("parity/fixtures/arm-v7-le.facts"),
        ),
        (
            ArmV7Be,
            include_str!("parity/fixtures/arm-v7-be.hex"),
            include_str!("parity/fixtures/arm-v7-be.facts"),
        ),
        (
            ArmV7LeBe,
            include_str!("parity/fixtures/arm-v7-lebe.hex"),
            include_str!("parity/fixtures/arm-v7-lebe.facts"),
        ),
        (
            ArmCortexLe,
            include_str!("parity/fixtures/arm-cortex-le.hex"),
            include_str!("parity/fixtures/arm-cortex-le.facts"),
        ),
        (
            ArmCortexBe,
            include_str!("parity/fixtures/arm-cortex-be.hex"),
            include_str!("parity/fixtures/arm-cortex-be.facts"),
        ),
        (
            ArmV6Le,
            include_str!("parity/fixtures/arm-v6-le.hex"),
            include_str!("parity/fixtures/arm-v6-le.facts"),
        ),
        (
            ArmV6Be,
            include_str!("parity/fixtures/arm-v6-be.hex"),
            include_str!("parity/fixtures/arm-v6-be.facts"),
        ),
        (
            ArmV5tLe,
            include_str!("parity/fixtures/arm-v5t-le.hex"),
            include_str!("parity/fixtures/arm-v5t-le.facts"),
        ),
        (
            ArmV5tBe,
            include_str!("parity/fixtures/arm-v5t-be.hex"),
            include_str!("parity/fixtures/arm-v5t-be.facts"),
        ),
        (
            ArmV5Le,
            include_str!("parity/fixtures/arm-v5-le.hex"),
            include_str!("parity/fixtures/arm-v5-le.facts"),
        ),
        (
            ArmV5Be,
            include_str!("parity/fixtures/arm-v5-be.hex"),
            include_str!("parity/fixtures/arm-v5-be.facts"),
        ),
        (
            ArmV4tLe,
            include_str!("parity/fixtures/arm-v4t-le.hex"),
            include_str!("parity/fixtures/arm-v4t-le.facts"),
        ),
        (
            ArmV4tBe,
            include_str!("parity/fixtures/arm-v4t-be.hex"),
            include_str!("parity/fixtures/arm-v4t-be.facts"),
        ),
        (
            ArmV4Le,
            include_str!("parity/fixtures/arm-v4-le.hex"),
            include_str!("parity/fixtures/arm-v4-le.facts"),
        ),
        (
            ArmV4Be,
            include_str!("parity/fixtures/arm-v4-be.hex"),
            include_str!("parity/fixtures/arm-v4-be.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_long_mode_examples() {
    examples(
        Architecture::X86_64,
        include_str!("parity/fixtures/lift.hex"),
        include_str!("parity/fixtures/lift.facts"),
    );
}

#[test]
fn ghidra_x86_variant_examples() {
    examples(
        Architecture::X86_64Compat32,
        include_str!("parity/fixtures/x86-64-compat32.hex"),
        include_str!("parity/fixtures/x86-64-compat32.facts"),
    );
    examples(
        Architecture::X86_32,
        include_str!("parity/fixtures/x86-32.hex"),
        include_str!("parity/fixtures/x86-32.facts"),
    );
    examples(
        Architecture::X86_32Smm,
        include_str!("parity/fixtures/x86-32-smm.hex"),
        include_str!("parity/fixtures/x86-32-smm.facts"),
    );
    examples(
        Architecture::X86_16Protected,
        include_str!("parity/fixtures/x86-16-protected.hex"),
        include_str!("parity/fixtures/x86-16-protected.facts"),
    );
    examples(
        Architecture::X86_16Real,
        include_str!("parity/fixtures/x86-16-real.hex"),
        include_str!("parity/fixtures/x86-16-real.facts"),
    );
}

#[test]
fn x86_32_pe_autodetection_and_segmented_bounds() {
    let pe = Program::from_bytes(include_bytes!("parity/fixtures/sample.pe")).unwrap();
    let ins = lift(&pe, 0x401000).unwrap();
    assert_eq!(ins.fallthrough_context.architecture(), Architecture::X86_32);

    // Real mode caps at 0x10ffef and formats addresses above 0xfffff in segment 0xffff.
    let high = Program::from_raw(&[0xeb, 0x10], 0x10_0000).unwrap();
    let jmp = lift_raw(&high, 0x10_0000, Architecture::X86_16Real).unwrap();
    assert_eq!(jmp.text, "JMP 0xffff:0022");
    assert_eq!(jmp.flow, Flow::Jump(0x10_0012));

    let edge = Program::from_raw(&[0x90], 0x10_ffef).unwrap();
    let nop = lift_raw(&edge, 0x10_ffef, Architecture::X86_16Real).unwrap();
    assert_eq!(nop.flow, Flow::Next(0));
    let oob = Program::from_raw(&[0x90], 0x10_fff0).unwrap();
    assert!(lift_raw(&oob, 0x10_fff0, Architecture::X86_16Real).is_err());

    // Protected mode and SMM encode segment in the high 16 bits.
    let prot = Program::from_raw(&[0xeb, 0x05], 0x40_1020).unwrap();
    for arch in [Architecture::X86_16Protected, Architecture::X86_32Smm] {
        let ins = lift_raw(&prot, 0x40_1020, arch).unwrap();
        assert_eq!(ins.text, "JMP 0x0040:1027");
        assert_eq!(ins.flow, Flow::Jump(0x40_1027));
    }
}

#[test]
fn ghidra_aarch64_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            AArch64,
            include_str!("parity/fixtures/aarch64.hex"),
            include_str!("parity/fixtures/aarch64.facts"),
        ),
        (
            AArch64Be,
            include_str!("parity/fixtures/aarch64-be.hex"),
            include_str!("parity/fixtures/aarch64-be.facts"),
        ),
        (
            AArch64LeIlp32,
            include_str!("parity/fixtures/aarch64-le-ilp32.hex"),
            include_str!("parity/fixtures/aarch64-le-ilp32.facts"),
        ),
        (
            AArch64BeIlp32,
            include_str!("parity/fixtures/aarch64-be-ilp32.hex"),
            include_str!("parity/fixtures/aarch64-be-ilp32.facts"),
        ),
        (
            AArch64Apple,
            include_str!("parity/fixtures/aarch64-apple.hex"),
            include_str!("parity/fixtures/aarch64-apple.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn aarch64_variant_differences_and_ilp32_wraparound() {
    // Apple Silicon AMX instruction decodes on AArch64Apple but not on generic v8A.
    let amx = Program::from_raw(&[0x20, 0x12, 0x20, 0x00], BASE).unwrap();
    assert_eq!(
        lift_raw(&amx, BASE, Architecture::AArch64Apple)
            .unwrap()
            .text,
        "__amxenable"
    );
    assert!(lift_raw(&amx, BASE, Architecture::AArch64).is_err());

    // ILP32 truncates ram addresses to 32 bits, while 64-bit variants continue past 2^32.
    let nop = [0x1f, 0x20, 0x03, 0xd5];
    let edge = 0xffff_fffcu64;
    let p_edge = Program::from_raw(&nop, edge).unwrap();
    for arch in [Architecture::AArch64LeIlp32, Architecture::AArch64BeIlp32] {
        assert_eq!(lift_raw(&p_edge, edge, arch).unwrap().flow, Flow::Next(0));
    }
    for arch in [
        Architecture::AArch64,
        Architecture::AArch64Be,
        Architecture::AArch64Apple,
    ] {
        assert_eq!(
            lift_raw(&p_edge, edge, arch).unwrap().flow,
            Flow::Next(0x1_0000_0000)
        );
    }
}

#[test]
fn ghidra_powerpc_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            PowerPC32,
            include_str!("parity/fixtures/powerpc32.hex"),
            include_str!("parity/fixtures/powerpc32.facts"),
        ),
        (
            PowerPC32Le,
            include_str!("parity/fixtures/powerpc32-le.hex"),
            include_str!("parity/fixtures/powerpc32-le.facts"),
        ),
        (
            PowerPC32Be4xx,
            include_str!("parity/fixtures/powerpc32-be-4xx.hex"),
            include_str!("parity/fixtures/powerpc32-be-4xx.facts"),
        ),
        (
            PowerPC32Le4xx,
            include_str!("parity/fixtures/powerpc32-le-4xx.hex"),
            include_str!("parity/fixtures/powerpc32-le-4xx.facts"),
        ),
        (
            PowerPC32BeMpc8270,
            include_str!("parity/fixtures/powerpc32-be-mpc8270.hex"),
            include_str!("parity/fixtures/powerpc32-be-mpc8270.facts"),
        ),
        (
            PowerPC32BeQuicc,
            include_str!("parity/fixtures/powerpc32-be-quicc.hex"),
            include_str!("parity/fixtures/powerpc32-be-quicc.facts"),
        ),
        (
            PowerPC32LeQuicc,
            include_str!("parity/fixtures/powerpc32-le-quicc.hex"),
            include_str!("parity/fixtures/powerpc32-le-quicc.facts"),
        ),
        (
            PowerPC32BeE500,
            include_str!("parity/fixtures/powerpc32-be-e500.hex"),
            include_str!("parity/fixtures/powerpc32-be-e500.facts"),
        ),
        (
            PowerPC32LeE500,
            include_str!("parity/fixtures/powerpc32-le-e500.hex"),
            include_str!("parity/fixtures/powerpc32-le-e500.facts"),
        ),
        (
            PowerPC32BeE500mc,
            include_str!("parity/fixtures/powerpc32-be-e500mc.hex"),
            include_str!("parity/fixtures/powerpc32-be-e500mc.facts"),
        ),
        (
            PowerPC32LeE500mc,
            include_str!("parity/fixtures/powerpc32-le-e500mc.hex"),
            include_str!("parity/fixtures/powerpc32-le-e500mc.facts"),
        ),
        (
            PowerPC64,
            include_str!("parity/fixtures/powerpc64.hex"),
            include_str!("parity/fixtures/powerpc64.facts"),
        ),
        (
            PowerPC64Le,
            include_str!("parity/fixtures/powerpc64-le.hex"),
            include_str!("parity/fixtures/powerpc64-le.facts"),
        ),
        (
            PowerPC64Be32Addr,
            include_str!("parity/fixtures/powerpc64-be-32addr.hex"),
            include_str!("parity/fixtures/powerpc64-be-32addr.facts"),
        ),
        (
            PowerPC64Le32Addr,
            include_str!("parity/fixtures/powerpc64-le-32addr.hex"),
            include_str!("parity/fixtures/powerpc64-le-32addr.facts"),
        ),
        (
            PowerPC64BeA232Addr,
            include_str!("parity/fixtures/powerpc64-be-a2-32addr.hex"),
            include_str!("parity/fixtures/powerpc64-be-a2-32addr.facts"),
        ),
        (
            PowerPC64LeA232Addr,
            include_str!("parity/fixtures/powerpc64-le-a2-32addr.hex"),
            include_str!("parity/fixtures/powerpc64-le-a2-32addr.facts"),
        ),
        (
            PowerPC64BeA2Alt,
            include_str!("parity/fixtures/powerpc64-be-a2alt.hex"),
            include_str!("parity/fixtures/powerpc64-be-a2alt.facts"),
        ),
        (
            PowerPC64LeA2Alt,
            include_str!("parity/fixtures/powerpc64-le-a2alt.hex"),
            include_str!("parity/fixtures/powerpc64-le-a2alt.facts"),
        ),
        (
            PowerPC64BeA2Alt32Addr,
            include_str!("parity/fixtures/powerpc64-be-a2alt-32addr.hex"),
            include_str!("parity/fixtures/powerpc64-be-a2alt-32addr.facts"),
        ),
        (
            PowerPC64LeA2Alt32Addr,
            include_str!("parity/fixtures/powerpc64-le-a2alt-32addr.hex"),
            include_str!("parity/fixtures/powerpc64-le-a2alt-32addr.facts"),
        ),
        (
            PowerPC64BeVle32Addr,
            include_str!("parity/fixtures/powerpc64-be-vle-32addr.hex"),
            include_str!("parity/fixtures/powerpc64-be-vle-32addr.facts"),
        ),
        (
            PowerPC64BeVleAlt32Addr,
            include_str!("parity/fixtures/powerpc64-be-vlealt-32addr.hex"),
            include_str!("parity/fixtures/powerpc64-be-vlealt-32addr.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn powerpc_register_aliases_follow_the_processor_spec() {
    let bytes = 0x7c333386u32.to_be_bytes();
    let program = Program::from_raw(&bytes, BASE).unwrap();
    for arch in [Architecture::PowerPC32, Architecture::PowerPC64] {
        assert_eq!(
            lift_raw(&program, BASE, arch).unwrap().text,
            "mtdcr DMASA2,r1"
        );
    }

    // MPC8270 shares the QUICC-III SLA table but uses ppc_32_mpc8270.pspec.
    let spr30 = 0x7c700aa6u32.to_be_bytes();
    let p30 = Program::from_raw(&spr30, BASE).unwrap();
    assert_eq!(
        lift_raw(&p30, BASE, Architecture::PowerPC32BeMpc8270)
            .unwrap()
            .text,
        "mfspr r3,PID0"
    );
    assert_eq!(
        lift_raw(&p30, BASE, Architecture::PowerPC32BeQuicc)
            .unwrap()
            .text,
        "mfspr r3,spr030"
    );

    let spr50 = 0x7c7012a6u32.to_be_bytes();
    let p50 = Program::from_raw(&spr50, BASE).unwrap();
    assert_eq!(
        lift_raw(&p50, BASE, Architecture::PowerPC32BeMpc8270)
            .unwrap()
            .text,
        "mfspr r3,spr050"
    );
    assert_eq!(
        lift_raw(&p50, BASE, Architecture::PowerPC32BeQuicc)
            .unwrap()
            .text,
        "mfspr r3,EIE"
    );
}

#[test]
fn powerpc_variants_distinguish_extensions_endianness_and_address_width() {
    // Little-endian li r3, 0x2a.
    let li_le = 0x3860002au32.to_le_bytes();
    let p_le = Program::from_raw(&li_le, BASE).unwrap();
    for arch in [
        Architecture::PowerPC32Le,
        Architecture::PowerPC32Le4xx,
        Architecture::PowerPC32LeQuicc,
        Architecture::PowerPC32LeE500,
        Architecture::PowerPC32LeE500mc,
        Architecture::PowerPC64Le,
        Architecture::PowerPC64Le32Addr,
        Architecture::PowerPC64LeA232Addr,
        Architecture::PowerPC64LeA2Alt,
        Architecture::PowerPC64LeA2Alt32Addr,
    ] {
        assert_eq!(lift_raw(&p_le, BASE, arch).unwrap().text, "li r3,0x2a");
    }

    // EVX (evaddw) vs Altivec (vaddubm) on e500 / A2 / A2ALT.
    let evaddw = 0x10642a00u32.to_be_bytes();
    let p_evx = Program::from_raw(&evaddw, BASE).unwrap();
    for arch in [
        Architecture::PowerPC32BeE500,
        Architecture::PowerPC64BeA232Addr,
        Architecture::PowerPC64BeVle32Addr,
    ] {
        assert_eq!(
            lift_raw(&p_evx, BASE, arch).unwrap().text,
            "evaddw r3,r4,r5"
        );
    }

    let vaddubm = 0x10221800u32.to_be_bytes();
    let p_alt = Program::from_raw(&vaddubm, BASE).unwrap();
    for arch in [
        Architecture::PowerPC64BeA2Alt,
        Architecture::PowerPC64BeA2Alt32Addr,
        Architecture::PowerPC64BeVleAlt32Addr,
    ] {
        assert_eq!(
            lift_raw(&p_alt, BASE, arch).unwrap().text,
            "vaddubm v1,v2,v3"
        );
    }

    // 32-bit address truncation wraps at 2^32, whereas 64-bit addressing continues.
    let nop_be = 0x60000000u32.to_be_bytes();
    let edge = 0xffff_fffcu64;
    let p_edge = Program::from_raw(&nop_be, edge).unwrap();
    for arch in [
        Architecture::PowerPC32BeE500,
        Architecture::PowerPC64Be32Addr,
        Architecture::PowerPC64BeA232Addr,
        Architecture::PowerPC64BeA2Alt32Addr,
        Architecture::PowerPC64BeVle32Addr,
        Architecture::PowerPC64BeVleAlt32Addr,
    ] {
        assert_eq!(lift_raw(&p_edge, edge, arch).unwrap().flow, Flow::Next(0));
    }
    for arch in [Architecture::PowerPC64, Architecture::PowerPC64BeA2Alt] {
        assert_eq!(
            lift_raw(&p_edge, edge, arch).unwrap().flow,
            Flow::Next(0x1_0000_0000)
        );
    }
}

#[test]
fn powerpc_elf_class_and_endian_select_the_matching_language() {
    for bytes in [
        include_bytes!("parity/fixtures/powerpc32.o").as_slice(),
        include_bytes!("parity/fixtures/powerpc64.o").as_slice(),
    ] {
        let program = Program::from_elf(bytes).unwrap();
        let instruction = lift(&program, 0x10000).unwrap();
        assert_eq!(instruction.range.end() + 1, 0x10004);
        assert_eq!(instruction.text, "li r3,0x2a");
    }
}

#[test]
fn ghidra_riscv_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            RiscV32,
            include_str!("parity/fixtures/riscv32.hex"),
            include_str!("parity/fixtures/riscv32.facts"),
        ),
        (
            RiscV32AndeStarV5,
            include_str!("parity/fixtures/riscv32-andestar-v5.hex"),
            include_str!("parity/fixtures/riscv32-andestar-v5.facts"),
        ),
        (
            RiscV32I,
            include_str!("parity/fixtures/riscv32-i.hex"),
            include_str!("parity/fixtures/riscv32-i.facts"),
        ),
        (
            RiscV32IC,
            include_str!("parity/fixtures/riscv32-ic.hex"),
            include_str!("parity/fixtures/riscv32-ic.facts"),
        ),
        (
            RiscV32IMC,
            include_str!("parity/fixtures/riscv32-imc.hex"),
            include_str!("parity/fixtures/riscv32-imc.facts"),
        ),
        (
            RiscV32G,
            include_str!("parity/fixtures/riscv32-g.hex"),
            include_str!("parity/fixtures/riscv32-g.facts"),
        ),
        (
            RiscV32GC,
            include_str!("parity/fixtures/riscv32-gc.hex"),
            include_str!("parity/fixtures/riscv32-gc.facts"),
        ),
        (
            RiscV64,
            include_str!("parity/fixtures/riscv64.hex"),
            include_str!("parity/fixtures/riscv64.facts"),
        ),
        (
            RiscV64I,
            include_str!("parity/fixtures/riscv64-i.hex"),
            include_str!("parity/fixtures/riscv64-i.facts"),
        ),
        (
            RiscV64IC,
            include_str!("parity/fixtures/riscv64-ic.hex"),
            include_str!("parity/fixtures/riscv64-ic.facts"),
        ),
        (
            RiscV64G,
            include_str!("parity/fixtures/riscv64-g.hex"),
            include_str!("parity/fixtures/riscv64-g.facts"),
        ),
        (
            RiscV64GC,
            include_str!("parity/fixtures/riscv64-gc.hex"),
            include_str!("parity/fixtures/riscv64-gc.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn riscv_andestar_custom_instructions() {
    // AndeStar v5 CoDense exec.it decodes on AndeStar_v5 and targets ExecTable, not on default RV32.
    let exec_it = Program::from_raw(&[0x10, 0x81], BASE).unwrap();
    let ins = lift_raw(&exec_it, BASE, Architecture::RiscV32AndeStarV5).unwrap();
    assert_eq!(ins.text, "exec.it 0x0804");
    assert!(lift_raw(&exec_it, BASE, Architecture::RiscV32).is_err());
}

#[test]
fn riscv_elf_classes_select_the_matching_lifter() {
    for (image, arch) in [
        (
            include_bytes!("parity/fixtures/riscv32.o").as_slice(),
            Architecture::RiscV32,
        ),
        (
            include_bytes!("parity/fixtures/riscv64.o").as_slice(),
            Architecture::RiscV64,
        ),
    ] {
        let program = Program::from_bytes(image).unwrap();
        let ins = lift(&program, 0x1_0000).unwrap();
        assert_eq!(ins.fallthrough_context.architecture(), arch);
        assert_eq!(ins.text, "c.nop");
        assert_eq!(ins.range.end() + 1, 0x1_0002);
    }
}

#[test]
fn riscv_analysis_tracks_the_integer_return_register() {
    for (image, entry) in [
        (
            include_bytes!("parity/fixtures/riscv32.o").as_slice(),
            0x1_0044,
        ),
        (
            include_bytes!("parity/fixtures/riscv64.o").as_slice(),
            0x1_0046,
        ),
    ] {
        let program = Program::from_bytes(image).unwrap();
        assert_eq!(analyze(&program, entry).unwrap().return_value, Some(42));
    }
}

#[test]
fn riscv_compressed_alignment_and_32_bit_wraparound() {
    for arch in [Architecture::RiscV32, Architecture::RiscV64] {
        let program = Program::from_raw(&[0x01, 0x00], BASE).unwrap();
        assert_eq!(lift_raw(&program, BASE, arch).unwrap().text, "c.nop");
        assert!(lift_raw(&program, BASE + 1, arch).is_err());
    }
    let pc = 0xffff_fffe;
    let program = Program::from_raw(&[0x01, 0x00], pc).unwrap();
    assert_eq!(
        lift_raw(&program, pc, Architecture::RiscV32).unwrap().flow,
        Flow::Next(0)
    );
}

#[test]
fn ghidra_mips_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Mips32Be,
            include_str!("parity/fixtures/mips32-be.hex"),
            include_str!("parity/fixtures/mips32-be.facts"),
        ),
        (
            Mips32Le,
            include_str!("parity/fixtures/mips32-le.hex"),
            include_str!("parity/fixtures/mips32-le.facts"),
        ),
        (
            Mips32Be16e,
            include_str!("parity/fixtures/mips32-be-16e.hex"),
            include_str!("parity/fixtures/mips32-be-16e.facts"),
        ),
        (
            Mips32Le16e,
            include_str!("parity/fixtures/mips32-le-16e.hex"),
            include_str!("parity/fixtures/mips32-le-16e.facts"),
        ),
        (
            Mips32BeR6,
            include_str!("parity/fixtures/mips32-be-r6.hex"),
            include_str!("parity/fixtures/mips32-be-r6.facts"),
        ),
        (
            Mips32LeR6,
            include_str!("parity/fixtures/mips32-le-r6.hex"),
            include_str!("parity/fixtures/mips32-le-r6.facts"),
        ),
        (
            Mips32BeMicro,
            include_str!("parity/fixtures/mips32-be-micro.hex"),
            include_str!("parity/fixtures/mips32-be-micro.facts"),
        ),
        (
            Mips32LeMicro,
            include_str!("parity/fixtures/mips32-le-micro.hex"),
            include_str!("parity/fixtures/mips32-le-micro.facts"),
        ),
        (
            Mips64Be,
            include_str!("parity/fixtures/mips64-be.hex"),
            include_str!("parity/fixtures/mips64-be.facts"),
        ),
        (
            Mips64Le,
            include_str!("parity/fixtures/mips64-le.hex"),
            include_str!("parity/fixtures/mips64-le.facts"),
        ),
        (
            Mips64Be16e,
            include_str!("parity/fixtures/mips64-be-16e.hex"),
            include_str!("parity/fixtures/mips64-be-16e.facts"),
        ),
        (
            Mips64Le16e,
            include_str!("parity/fixtures/mips64-le-16e.hex"),
            include_str!("parity/fixtures/mips64-le-16e.facts"),
        ),
        (
            Mips64BeMicro,
            include_str!("parity/fixtures/mips64-be-micro.hex"),
            include_str!("parity/fixtures/mips64-be-micro.facts"),
        ),
        (
            Mips64LeMicro,
            include_str!("parity/fixtures/mips64-le-micro.hex"),
            include_str!("parity/fixtures/mips64-le-micro.facts"),
        ),
        (
            Mips64BeR6,
            include_str!("parity/fixtures/mips64-be-r6.hex"),
            include_str!("parity/fixtures/mips64-be-r6.facts"),
        ),
        (
            Mips64LeR6,
            include_str!("parity/fixtures/mips64-le-r6.hex"),
            include_str!("parity/fixtures/mips64-le-r6.facts"),
        ),
        (
            Mips64Be32Addr,
            include_str!("parity/fixtures/mips64-be-32addr.hex"),
            include_str!("parity/fixtures/mips64-be-32addr.facts"),
        ),
        (
            Mips64Le32Addr,
            include_str!("parity/fixtures/mips64-le-32addr.hex"),
            include_str!("parity/fixtures/mips64-le-32addr.facts"),
        ),
        (
            Mips64BeMicro32Addr,
            include_str!("parity/fixtures/mips64-be-micro-32addr.hex"),
            include_str!("parity/fixtures/mips64-be-micro-32addr.facts"),
        ),
        (
            Mips64LeMicro32Addr,
            include_str!("parity/fixtures/mips64-le-micro-32addr.hex"),
            include_str!("parity/fixtures/mips64-le-micro-32addr.facts"),
        ),
        (
            Mips64BeR632Addr,
            include_str!("parity/fixtures/mips64-be-r6-32addr.hex"),
            include_str!("parity/fixtures/mips64-be-r6-32addr.facts"),
        ),
        (
            Mips64LeR632Addr,
            include_str!("parity/fixtures/mips64-le-r6-32addr.hex"),
            include_str!("parity/fixtures/mips64-le-r6-32addr.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn mips_delay_slot_flow() {
    use Architecture::*;
    for arch in [Mips32Be, Mips32Le, Mips64Be, Mips64Le] {
        let encode = |word: u32| match arch {
            Mips32Be | Mips64Be => word.to_be_bytes(),
            _ => word.to_le_bytes(),
        };
        for (word, expected) in [
            (
                0x10850002u32,
                Flow::Conditional {
                    target: BASE + 12,
                    fallthrough: BASE + 8,
                },
            ),
            (
                0x50850002,
                Flow::Conditional {
                    target: BASE + 12,
                    fallthrough: BASE + 8,
                },
            ),
            (
                0x0c000408,
                Flow::Call {
                    target: Some(0x1020),
                    fallthrough: BASE + 8,
                },
            ),
            (
                0x0320f809,
                Flow::Call {
                    target: None,
                    fallthrough: BASE + 8,
                },
            ),
        ] {
            let bytes = [encode(word), encode(0x24420001)].concat();
            let p = Program::from_raw(&bytes, BASE).unwrap();
            let ins = lift_raw(&p, BASE, arch).unwrap();
            assert_eq!(ins.flow, expected);
            assert_eq!(ins.delay_slots, 1);
            assert_eq!(ins.range.end(), BASE + 3);
        }
        let nested = [encode(0x03e00008); 3].concat();
        let p = Program::from_raw(&nested, BASE).unwrap();
        assert!(lift_raw(&p, BASE, arch).is_err());
    }
}

#[test]
fn mips_variants_16e_r6_and_truncated_addresses() {
    use ferrodora::analysis::LiftContext;

    // MIPS16e: 2-byte alignment, 2-byte delay slots, ext_delay, and JALX interworking.
    let m16_jalx = Program::from_raw(&[0x1c, 0x00, 0x04, 0x08, 0x65, 0x00], BASE).unwrap();
    let ins = lift_raw(&m16_jalx, BASE, Architecture::Mips32Be16e).unwrap();
    assert_eq!(ins.text, "jalx 0x00001020");
    assert_eq!(ins.delay_slots, 1);
    assert_eq!(ins.delay_slot_bytes, 2);
    assert_eq!(
        ins.flow,
        Flow::Call {
            target: Some(0x1020),
            fallthrough: BASE + 6,
        }
    );
    assert_eq!(
        ins.fallthrough_context,
        LiftContext::new(Architecture::Mips32Be16e)
    );
    assert_eq!(
        ins.target_context,
        Some(LiftContext::new(Architecture::Mips32Be))
    );

    // Standard MIPS32 JALX switches target context to MIPS16e.
    let m32_jalx =
        Program::from_raw(&[0x74, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00], BASE).unwrap();
    let ins = lift_raw(&m32_jalx, BASE, Architecture::Mips32Be).unwrap();
    assert_eq!(
        ins.target_context,
        Some(LiftContext::new(Architecture::Mips32Be16e))
    );

    // Reject odd addresses and nested MIPS16e delay slots.
    let nested_16e = Program::from_raw(&[0xe8, 0x20, 0xe8, 0x20, 0x65, 0x00], BASE).unwrap();
    assert!(lift_raw(&nested_16e, BASE, Architecture::Mips32Be16e).is_err());
    let odd = Program::from_raw(&[0x65, 0x00], BASE + 1).unwrap();
    assert!(lift_raw(&odd, BASE + 1, Architecture::Mips32Be16e).is_err());

    // R6 compact branches have no delay slot, and R6-only encodings are rejected in pre-R6.
    let bc_bytes = 0xc800_0002u32.to_be_bytes();
    let bc = Program::from_raw(&bc_bytes, BASE).unwrap();
    let ins = lift_raw(&bc, BASE, Architecture::Mips32BeR6).unwrap();
    assert_eq!(ins.delay_slots, 0);
    assert_eq!(ins.flow, Flow::Jump(BASE + 12));
    let seleqz_bytes = 0x0085_1035u32.to_be_bytes();
    let seleqz = Program::from_raw(&seleqz_bytes, BASE).unwrap();
    assert_eq!(
        lift_raw(&seleqz, BASE, Architecture::Mips32BeR6)
            .unwrap()
            .text,
        "seleqz v0,a0,a1"
    );
    assert!(lift_raw(&seleqz, BASE, Architecture::Mips32Be).is_err());

    // 64-32addr variants truncate ram to 32 bits while full MIPS64 accepts 64-bit addresses.
    let high_pc = 0x1_0000_0000u64;
    let nop = Program::from_raw(&[0, 0, 0, 0], high_pc).unwrap();
    assert!(lift_raw(&nop, high_pc, Architecture::Mips64Be).is_ok());
    assert!(lift_raw(&nop, high_pc, Architecture::Mips64Be32Addr).is_err());
    let wrap_pc = 0xffff_fffcu64;
    let wrap = Program::from_raw(&[0, 0, 0, 0], wrap_pc).unwrap();
    assert_eq!(
        lift_raw(&wrap, wrap_pc, Architecture::Mips64Be32Addr)
            .unwrap()
            .flow,
        Flow::Next(0)
    );
}

#[test]
fn mips_elf_analysis_accounts_for_the_slot_once() {
    use Architecture::*;
    for (image, arch) in [
        (
            include_bytes!("parity/fixtures/mips-delay.o").as_slice(),
            Mips32Be,
        ),
        (
            include_bytes!("parity/fixtures/mipsel-delay.o").as_slice(),
            Mips32Le,
        ),
        (
            include_bytes!("parity/fixtures/mips64-delay.o").as_slice(),
            Mips64Be,
        ),
        (
            include_bytes!("parity/fixtures/mips64el-delay.o").as_slice(),
            Mips64Le,
        ),
    ] {
        let program = Program::from_bytes(image).unwrap();
        for (entry, expected) in [(0x10000, 43), (0x1000c, 42)] {
            let f = analyze(&program, entry).unwrap();
            assert_eq!(f.return_value, Some(expected));
            assert_eq!(f.blocks[&entry].end, entry + 11);
            assert_eq!(f.blocks[&entry].successors().next(), None);
            assert_eq!(f.instructions.len(), 2);
            let ret = &f.instructions[&(entry + 4)];
            assert_eq!(ret.fallthrough_context.architecture(), arch);
            assert_eq!(ret.range.end(), entry + 7);
            assert_eq!(ret.flow, Flow::Return);
            assert_eq!(ret.delay_slots, 1);
            assert!(f.body.contains(entry + 11));
        }
    }
}

fn examples(arch: Architecture, hexes: &str, facts: &str) {
    let mut bytes = vec![];
    for hex in hexes.split_whitespace() {
        let mut slot = [0; 16];
        let len = hex.len() / 2;
        for (i, b) in slot[..len].iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        // The oracle uses padded slots. Also require decoding to work with
        // exactly the instruction bytes and reject every truncated prefix.
        let pc = default_base(arch) + bytes.len() as u64;
        let ins = lift_raw(&Program::from_raw(&slot[..len], pc).unwrap(), pc, arch).unwrap();
        assert_eq!(
            ins.range.end() + 1 + u64::from(ins.delay_slot_bytes),
            pc + len as u64,
            "{hex}"
        );
        for n in 1..len {
            assert!(
                lift_raw(&Program::from_raw(&slot[..n], pc).unwrap(), pc, arch).is_err(),
                "{hex} prefix {n}"
            );
        }
        bytes.extend(slot);
    }
    compare(arch, &bytes, facts);
}

#[test]
#[ignore = "run with python3 tests/parity/lifting.py"]
fn live_ghidra_comparison() {
    let dir = std::path::PathBuf::from(std::env::var_os("FERRODORA_LIFT_DIR").unwrap());
    let arch = match std::env::var("FERRODORA_ARCH").unwrap().as_str() {
        "x86-64" => Architecture::X86_64,
        "x86-64-compat32" => Architecture::X86_64Compat32,
        "x86-32" => Architecture::X86_32,
        "x86-32-smm" => Architecture::X86_32Smm,
        "x86-16-protected" => Architecture::X86_16Protected,
        "x86-16-real" => Architecture::X86_16Real,
        "aarch64" => Architecture::AArch64,
        "aarch64-be" => Architecture::AArch64Be,
        "aarch64-le-ilp32" => Architecture::AArch64LeIlp32,
        "aarch64-be-ilp32" => Architecture::AArch64BeIlp32,
        "aarch64-apple" => Architecture::AArch64Apple,
        "arm32" => Architecture::Arm32,
        "thumb" => Architecture::Thumb,
        "arm-v8-be" => Architecture::ArmV8Be,
        "arm-v8t-be" => Architecture::ArmV8BeThumb,
        "arm-v8-lebe" => Architecture::ArmV8LeBe,
        "arm-v8m-le" => Architecture::ArmV8mLe,
        "arm-v8m-be" => Architecture::ArmV8mBe,
        "arm-v7-le" => Architecture::ArmV7Le,
        "arm-v7-be" => Architecture::ArmV7Be,
        "arm-v7-lebe" => Architecture::ArmV7LeBe,
        "arm-cortex-le" => Architecture::ArmCortexLe,
        "arm-cortex-be" => Architecture::ArmCortexBe,
        "arm-v6-le" => Architecture::ArmV6Le,
        "arm-v6-be" => Architecture::ArmV6Be,
        "arm-v5t-le" => Architecture::ArmV5tLe,
        "arm-v5t-be" => Architecture::ArmV5tBe,
        "arm-v5-le" => Architecture::ArmV5Le,
        "arm-v5-be" => Architecture::ArmV5Be,
        "arm-v4t-le" => Architecture::ArmV4tLe,
        "arm-v4t-be" => Architecture::ArmV4tBe,
        "arm-v4-le" => Architecture::ArmV4Le,
        "arm-v4-be" => Architecture::ArmV4Be,
        "powerpc32" => Architecture::PowerPC32,
        "powerpc32-le" => Architecture::PowerPC32Le,
        "powerpc32-be-4xx" => Architecture::PowerPC32Be4xx,
        "powerpc32-le-4xx" => Architecture::PowerPC32Le4xx,
        "powerpc32-be-mpc8270" => Architecture::PowerPC32BeMpc8270,
        "powerpc32-be-quicc" => Architecture::PowerPC32BeQuicc,
        "powerpc32-le-quicc" => Architecture::PowerPC32LeQuicc,
        "powerpc32-be-e500" => Architecture::PowerPC32BeE500,
        "powerpc32-le-e500" => Architecture::PowerPC32LeE500,
        "powerpc32-be-e500mc" => Architecture::PowerPC32BeE500mc,
        "powerpc32-le-e500mc" => Architecture::PowerPC32LeE500mc,
        "powerpc64" => Architecture::PowerPC64,
        "powerpc64-le" => Architecture::PowerPC64Le,
        "powerpc64-be-32addr" => Architecture::PowerPC64Be32Addr,
        "powerpc64-le-32addr" => Architecture::PowerPC64Le32Addr,
        "powerpc64-be-a2-32addr" => Architecture::PowerPC64BeA232Addr,
        "powerpc64-le-a2-32addr" => Architecture::PowerPC64LeA232Addr,
        "powerpc64-be-a2alt" => Architecture::PowerPC64BeA2Alt,
        "powerpc64-le-a2alt" => Architecture::PowerPC64LeA2Alt,
        "powerpc64-be-a2alt-32addr" => Architecture::PowerPC64BeA2Alt32Addr,
        "powerpc64-le-a2alt-32addr" => Architecture::PowerPC64LeA2Alt32Addr,
        "powerpc64-be-vle-32addr" => Architecture::PowerPC64BeVle32Addr,
        "powerpc64-be-vlealt-32addr" => Architecture::PowerPC64BeVleAlt32Addr,
        "riscv32" => Architecture::RiscV32,
        "riscv32-andestar-v5" => Architecture::RiscV32AndeStarV5,
        "riscv32-i" => Architecture::RiscV32I,
        "riscv32-ic" => Architecture::RiscV32IC,
        "riscv32-imc" => Architecture::RiscV32IMC,
        "riscv32-g" => Architecture::RiscV32G,
        "riscv32-gc" => Architecture::RiscV32GC,
        "riscv64" => Architecture::RiscV64,
        "riscv64-i" => Architecture::RiscV64I,
        "riscv64-ic" => Architecture::RiscV64IC,
        "riscv64-g" => Architecture::RiscV64G,
        "riscv64-gc" => Architecture::RiscV64GC,
        "mips32-be" => Architecture::Mips32Be,
        "mips32-le" => Architecture::Mips32Le,
        "mips32-be-16e" => Architecture::Mips32Be16e,
        "mips32-le-16e" => Architecture::Mips32Le16e,
        "mips32-be-r6" => Architecture::Mips32BeR6,
        "mips32-le-r6" => Architecture::Mips32LeR6,
        "mips32-be-micro" => Architecture::Mips32BeMicro,
        "mips32-le-micro" => Architecture::Mips32LeMicro,
        "mips64-be" => Architecture::Mips64Be,
        "mips64-le" => Architecture::Mips64Le,
        "mips64-be-16e" => Architecture::Mips64Be16e,
        "mips64-le-16e" => Architecture::Mips64Le16e,
        "mips64-be-micro" => Architecture::Mips64BeMicro,
        "mips64-le-micro" => Architecture::Mips64LeMicro,
        "mips64-be-r6" => Architecture::Mips64BeR6,
        "mips64-le-r6" => Architecture::Mips64LeR6,
        "mips64-be-32addr" => Architecture::Mips64Be32Addr,
        "mips64-le-32addr" => Architecture::Mips64Le32Addr,
        "mips64-be-micro-32addr" => Architecture::Mips64BeMicro32Addr,
        "mips64-le-micro-32addr" => Architecture::Mips64LeMicro32Addr,
        "mips64-be-r6-32addr" => Architecture::Mips64BeR632Addr,
        "mips64-le-r6-32addr" => Architecture::Mips64LeR632Addr,
        "ti-msp430" => Architecture::TiMsp430,
        "ti-msp430x" => Architecture::TiMsp430X,
        "avr32" => Architecture::Avr32,
        "avr8" => Architecture::Avr8,
        "avr8-extended" => Architecture::Avr8Extended,
        "avr8-atmega256" => Architecture::Avr8Atmega256,
        "avr8-xmega" => Architecture::Avr8Xmega,
        "pic12c5xx" => Architecture::Pic12C5xx,
        "pic16" => Architecture::Pic16,
        "pic16c5x" => Architecture::Pic16C5x,
        "pic16f" => Architecture::Pic16F,
        "pic17c7xx" => Architecture::Pic17C7xx,
        "pic18" => Architecture::Pic18,
        "pic24e" => Architecture::Pic24E,
        "pic24f" => Architecture::Pic24F,
        "pic24h" => Architecture::Pic24H,
        "dspic30f" => Architecture::DsPic30F,
        "dspic33f" => Architecture::DsPic33F,
        "dspic33e" => Architecture::DsPic33E,
        "dspic33c" => Architecture::DsPic33C,
        "6502" => Architecture::M6502,
        "65c02" => Architecture::M65C02,
        "68000" => Architecture::M68000,
        "68030" => Architecture::M68030,
        "68020" => Architecture::M68020,
        "coldfire" => Architecture::Coldfire,
        "cpu32" => Architecture::Cpu32,
        "8048" => Architecture::I8048,
        "8051" => Architecture::I8051,
        "80251" => Architecture::I80251,
        "80390" => Architecture::I80390,
        "mx51" => Architecture::Mx51,
        "cip51" => Architecture::Cip51,
        "8085" => Architecture::I8085,
        "bpf" => Architecture::Bpf,
        "cp1600" => Architecture::Cp1600,
        "cr16c" => Architecture::Cr16C,
        "data-le" => Architecture::DataLe,
        "data-be" => Architecture::DataBe,
        "dalvik" => Architecture::Dalvik,
        "dalvik-dex-base" => Architecture::DalvikDexBase,
        "dalvik-dex-kitkat" => Architecture::DalvikDexKitKat,
        "dalvik-odex-kitkat" => Architecture::DalvikOdexKitKat,
        "dalvik-dex-lollipop" => Architecture::DalvikDexLollipop,
        "dalvik-marshmallow" => Architecture::DalvikMarshmallow,
        "dalvik-dex-nougat" => Architecture::DalvikDexNougat,
        "dalvik-dex-oreo" => Architecture::DalvikDexOreo,
        "dalvik-dex-pie" => Architecture::DalvikDexPie,
        "dalvik-dex-android10" => Architecture::DalvikDexAndroid10,
        "dalvik-dex-android11" => Architecture::DalvikDexAndroid11,
        "dalvik-dex-android12" => Architecture::DalvikDexAndroid12,
        "dalvik-dex-android13" => Architecture::DalvikDexAndroid13,
        "hc05" => Architecture::Hc05,
        "hc05-m68hc05tb" => Architecture::Hc05M68Hc05Tb,
        "hc08" => Architecture::Hc08,
        "hc08-mc68hc908qy4" => Architecture::Hc08Mc68Hc908Qy4,
        "hcs08" => Architecture::Hcs08,
        "hcs08-mc9s08gb60" => Architecture::Hcs08Mc9S08Gb60,
        "hc12" => Architecture::Hc12,
        "hcs12" => Architecture::Hcs12,
        "hcs12x" => Architecture::Hcs12X,
        "hcs12-legacy" => Architecture::Hcs12Legacy,
        "hexagon" => Architecture::Hexagon,
        "jvm" => Architecture::Jvm,
        "loongarch32-ilp32f" => Architecture::LoongArch32Ilp32f,
        "loongarch32-ilp32d" => Architecture::LoongArch32Ilp32d,
        "loongarch64-lp64f" => Architecture::LoongArch64Lp64f,
        "loongarch64-lp64d" => Architecture::LoongArch64Lp64d,
        "m16c60" => Architecture::M16C60,
        "m16c80" => Architecture::M16C80,
        "m8c" => Architecture::M8C,
        "6805" => Architecture::M6805,
        "6809" => Architecture::M6809,
        "h6309" => Architecture::H6309,
        "mcs96" => Architecture::Mcs96,
        "nds32-be" => Architecture::Nds32Be,
        "nds32-le" => Architecture::Nds32Le,
        "pa-risc" => Architecture::PaRisc32Be,
        "sparc32" => Architecture::Sparc32,
        "sparc64" => Architecture::Sparc64,
        "sh-1" => Architecture::Sh1,
        "sh-2" => Architecture::Sh2,
        "sh-2a" => Architecture::Sh2a,
        "superh4-be" => Architecture::SuperH4Be,
        "superh4-le" => Architecture::SuperH4Le,
        "ebpf-be" => Architecture::EbpfBe,
        "ebpf-le" => Architecture::EbpfLe,
        "v850" => Architecture::V850,
        "v850e3v5" => Architecture::V850e3v5,
        "xtensa-be" => Architecture::XtensaBe,
        "xtensa-le" => Architecture::XtensaLe,
        "z80" => Architecture::Z80,
        "z8401x" => Architecture::Z8401x,
        "z180" => Architecture::Z180,
        "z182" => Architecture::Z182,
        "tricore" => Architecture::Tricore,
        "tricore-tc172x" => Architecture::TricoreTc172x,
        "tricore-tc176x" => Architecture::TricoreTc176x,
        "tricore-tc29x" => Architecture::TricoreTc29x,
        "toy-be-32" => Architecture::ToyBe32,
        "toy-be-32-posstack" => Architecture::ToyBe32PosStack,
        "toy-le-32" => Architecture::ToyLe32,
        "toy-be-32-wordsize2" => Architecture::ToyBe32WordSize2,
        "toy-le-32-wordsize2" => Architecture::ToyLe32WordSize2,
        "toy-be-64" => Architecture::ToyBe64,
        "toy-be-64-harvard" => Architecture::ToyBe64Harvard,
        "toy-be-64-harvard-rev" => Architecture::ToyBe64HarvardRev,
        "toy-le-64" => Architecture::ToyLe64,
        "toy-be-32-builder" => Architecture::ToyBe32Builder,
        "toy-le-32-builder" => Architecture::ToyLe32Builder,
        "toy-be-32-builder-align2" => Architecture::ToyBe32BuilderAlign2,
        "toy-le-32-builder-align2" => Architecture::ToyLe32BuilderAlign2,
        other => panic!("unknown architecture {other}"),
    };
    compare(
        arch,
        &std::fs::read(dir.join("lift.bin")).unwrap(),
        &std::fs::read_to_string(dir.join("lift.facts")).unwrap(),
    );
}

#[test]
fn ghidra_msp430_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            TiMsp430,
            include_str!("parity/fixtures/ti-msp430.hex"),
            include_str!("parity/fixtures/ti-msp430.facts"),
        ),
        (
            TiMsp430X,
            include_str!("parity/fixtures/ti-msp430x.hex"),
            include_str!("parity/fixtures/ti-msp430x.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_atmel_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Avr32,
            include_str!("parity/fixtures/avr32.hex"),
            include_str!("parity/fixtures/avr32.facts"),
        ),
        (
            Avr8,
            include_str!("parity/fixtures/avr8.hex"),
            include_str!("parity/fixtures/avr8.facts"),
        ),
        (
            Avr8Extended,
            include_str!("parity/fixtures/avr8-extended.hex"),
            include_str!("parity/fixtures/avr8-extended.facts"),
        ),
        (
            Avr8Atmega256,
            include_str!("parity/fixtures/avr8-atmega256.hex"),
            include_str!("parity/fixtures/avr8-atmega256.facts"),
        ),
        (
            Avr8Xmega,
            include_str!("parity/fixtures/avr8-xmega.hex"),
            include_str!("parity/fixtures/avr8-xmega.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_pic_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Pic12C5xx,
            include_str!("parity/fixtures/pic12c5xx.hex"),
            include_str!("parity/fixtures/pic12c5xx.facts"),
        ),
        (
            Pic16,
            include_str!("parity/fixtures/pic16.hex"),
            include_str!("parity/fixtures/pic16.facts"),
        ),
        (
            Pic16C5x,
            include_str!("parity/fixtures/pic16c5x.hex"),
            include_str!("parity/fixtures/pic16c5x.facts"),
        ),
        (
            Pic16F,
            include_str!("parity/fixtures/pic16f.hex"),
            include_str!("parity/fixtures/pic16f.facts"),
        ),
        (
            Pic17C7xx,
            include_str!("parity/fixtures/pic17c7xx.hex"),
            include_str!("parity/fixtures/pic17c7xx.facts"),
        ),
        (
            Pic18,
            include_str!("parity/fixtures/pic18.hex"),
            include_str!("parity/fixtures/pic18.facts"),
        ),
        (
            Pic24E,
            include_str!("parity/fixtures/pic24e.hex"),
            include_str!("parity/fixtures/pic24e.facts"),
        ),
        (
            Pic24F,
            include_str!("parity/fixtures/pic24f.hex"),
            include_str!("parity/fixtures/pic24f.facts"),
        ),
        (
            Pic24H,
            include_str!("parity/fixtures/pic24h.hex"),
            include_str!("parity/fixtures/pic24h.facts"),
        ),
        (
            DsPic30F,
            include_str!("parity/fixtures/dspic30f.hex"),
            include_str!("parity/fixtures/dspic30f.facts"),
        ),
        (
            DsPic33F,
            include_str!("parity/fixtures/dspic33f.hex"),
            include_str!("parity/fixtures/dspic33f.facts"),
        ),
        (
            DsPic33E,
            include_str!("parity/fixtures/dspic33e.hex"),
            include_str!("parity/fixtures/dspic33e.facts"),
        ),
        (
            DsPic33C,
            include_str!("parity/fixtures/dspic33c.hex"),
            include_str!("parity/fixtures/dspic33c.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_6502_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            M6502,
            include_str!("parity/fixtures/6502.hex"),
            include_str!("parity/fixtures/6502.facts"),
        ),
        (
            M65C02,
            include_str!("parity/fixtures/65c02.hex"),
            include_str!("parity/fixtures/65c02.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_68000_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            M68000,
            include_str!("parity/fixtures/68000.hex"),
            include_str!("parity/fixtures/68000.facts"),
        ),
        (
            M68030,
            include_str!("parity/fixtures/68030.hex"),
            include_str!("parity/fixtures/68030.facts"),
        ),
        (
            M68020,
            include_str!("parity/fixtures/68020.hex"),
            include_str!("parity/fixtures/68020.facts"),
        ),
        (
            Coldfire,
            include_str!("parity/fixtures/coldfire.hex"),
            include_str!("parity/fixtures/coldfire.facts"),
        ),
        (
            Cpu32,
            include_str!("parity/fixtures/cpu32.hex"),
            include_str!("parity/fixtures/cpu32.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_8048_examples() {
    examples(
        Architecture::I8048,
        include_str!("parity/fixtures/8048.hex"),
        include_str!("parity/fixtures/8048.facts"),
    );
}

#[test]
fn ghidra_8051_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            I8051,
            include_str!("parity/fixtures/8051.hex"),
            include_str!("parity/fixtures/8051.facts"),
        ),
        (
            I80251,
            include_str!("parity/fixtures/80251.hex"),
            include_str!("parity/fixtures/80251.facts"),
        ),
        (
            I80390,
            include_str!("parity/fixtures/80390.hex"),
            include_str!("parity/fixtures/80390.facts"),
        ),
        (
            Mx51,
            include_str!("parity/fixtures/mx51.hex"),
            include_str!("parity/fixtures/mx51.facts"),
        ),
        (
            Cip51,
            include_str!("parity/fixtures/cip51.hex"),
            include_str!("parity/fixtures/cip51.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_8085_examples() {
    examples(
        Architecture::I8085,
        include_str!("parity/fixtures/8085.hex"),
        include_str!("parity/fixtures/8085.facts"),
    );
}

#[test]
fn ghidra_bpf_examples() {
    examples(
        Architecture::Bpf,
        include_str!("parity/fixtures/bpf.hex"),
        include_str!("parity/fixtures/bpf.facts"),
    );
}

#[test]
fn ghidra_cp1600_examples() {
    examples(
        Architecture::Cp1600,
        include_str!("parity/fixtures/cp1600.hex"),
        include_str!("parity/fixtures/cp1600.facts"),
    );
}

#[test]
fn ghidra_cr16c_examples() {
    examples(
        Architecture::Cr16C,
        include_str!("parity/fixtures/cr16c.hex"),
        include_str!("parity/fixtures/cr16c.facts"),
    );
}

// DATA's only constructor requires context test=1, which data.pspec never
// sets, so Ghidra rejects every input in both byte orders.
#[test]
fn ghidra_data_rejects_every_input() {
    for arch in [Architecture::DataLe, Architecture::DataBe] {
        let mut bytes = vec![];
        for hex in include_str!("parity/fixtures/data.hex").split_whitespace() {
            let mut slot = [0; 16];
            for (i, b) in slot[..hex.len() / 2].iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
            bytes.extend(slot);
        }
        compare(arch, &bytes, include_str!("parity/fixtures/data.facts"));
    }
}

#[test]
fn ghidra_dalvik_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Dalvik,
            include_str!("parity/fixtures/dalvik.hex"),
            include_str!("parity/fixtures/dalvik.facts"),
        ),
        (
            DalvikDexBase,
            include_str!("parity/fixtures/dalvik.hex"),
            include_str!("parity/fixtures/dalvik.facts"),
        ),
        (
            DalvikDexKitKat,
            include_str!("parity/fixtures/dalvik-dex-kitkat.hex"),
            include_str!("parity/fixtures/dalvik-dex-kitkat.facts"),
        ),
        (
            DalvikOdexKitKat,
            include_str!("parity/fixtures/dalvik-odex-kitkat.hex"),
            include_str!("parity/fixtures/dalvik-odex-kitkat.facts"),
        ),
        (
            DalvikDexLollipop,
            include_str!("parity/fixtures/dalvik-dex-kitkat.hex"),
            include_str!("parity/fixtures/dalvik-dex-kitkat.facts"),
        ),
        (
            DalvikMarshmallow,
            include_str!("parity/fixtures/dalvik-marshmallow.hex"),
            include_str!("parity/fixtures/dalvik-marshmallow.facts"),
        ),
        (
            DalvikDexNougat,
            include_str!("parity/fixtures/dalvik-dex-nougat.hex"),
            include_str!("parity/fixtures/dalvik-dex-nougat.facts"),
        ),
        (
            DalvikDexOreo,
            include_str!("parity/fixtures/dalvik-dex-oreo.hex"),
            include_str!("parity/fixtures/dalvik-dex-oreo.facts"),
        ),
        (
            DalvikDexPie,
            include_str!("parity/fixtures/dalvik-dex-pie.hex"),
            include_str!("parity/fixtures/dalvik-dex-pie.facts"),
        ),
        (
            DalvikDexAndroid10,
            include_str!("parity/fixtures/dalvik-dex-pie.hex"),
            include_str!("parity/fixtures/dalvik-dex-pie.facts"),
        ),
        (
            DalvikDexAndroid11,
            include_str!("parity/fixtures/dalvik-dex-pie.hex"),
            include_str!("parity/fixtures/dalvik-dex-pie.facts"),
        ),
        (
            DalvikDexAndroid12,
            include_str!("parity/fixtures/dalvik-dex-android12.hex"),
            include_str!("parity/fixtures/dalvik-dex-android12.facts"),
        ),
        (
            DalvikDexAndroid13,
            include_str!("parity/fixtures/dalvik-dex-android12.hex"),
            include_str!("parity/fixtures/dalvik-dex-android12.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_hcs08_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Hc05,
            include_str!("parity/fixtures/hc05.hex"),
            include_str!("parity/fixtures/hc05.facts"),
        ),
        (
            Hc05M68Hc05Tb,
            include_str!("parity/fixtures/hc05.hex"),
            include_str!("parity/fixtures/hc05.facts"),
        ),
        (
            Hc08,
            include_str!("parity/fixtures/hc08.hex"),
            include_str!("parity/fixtures/hc08.facts"),
        ),
        (
            Hc08Mc68Hc908Qy4,
            include_str!("parity/fixtures/hc08.hex"),
            include_str!("parity/fixtures/hc08.facts"),
        ),
        (
            Hcs08,
            include_str!("parity/fixtures/hcs08.hex"),
            include_str!("parity/fixtures/hcs08.facts"),
        ),
        (
            Hcs08Mc9S08Gb60,
            include_str!("parity/fixtures/hcs08.hex"),
            include_str!("parity/fixtures/hcs08.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_hcs12_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Hc12,
            include_str!("parity/fixtures/hc12.hex"),
            include_str!("parity/fixtures/hc12.facts"),
        ),
        (
            Hcs12,
            include_str!("parity/fixtures/hcs12.hex"),
            include_str!("parity/fixtures/hcs12.facts"),
        ),
        (
            Hcs12X,
            include_str!("parity/fixtures/hcs12x.hex"),
            include_str!("parity/fixtures/hcs12x.facts"),
        ),
        (
            Hcs12Legacy,
            include_str!("parity/fixtures/hcs12x.hex"),
            include_str!("parity/fixtures/hcs12x.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_hexagon_examples() {
    examples(
        Architecture::Hexagon,
        include_str!("parity/fixtures/hexagon.hex"),
        include_str!("parity/fixtures/hexagon.facts"),
    );
}

#[test]
fn ghidra_jvm_examples() {
    examples(
        Architecture::Jvm,
        include_str!("parity/fixtures/jvm.hex"),
        include_str!("parity/fixtures/jvm.facts"),
    );
}

#[test]
fn ghidra_loongarch_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            LoongArch32Ilp32f,
            include_str!("parity/fixtures/loongarch32-ilp32f.hex"),
            include_str!("parity/fixtures/loongarch32-ilp32f.facts"),
        ),
        (
            LoongArch32Ilp32d,
            include_str!("parity/fixtures/loongarch32-ilp32d.hex"),
            include_str!("parity/fixtures/loongarch32-ilp32d.facts"),
        ),
        (
            LoongArch64Lp64f,
            include_str!("parity/fixtures/loongarch64-lp64f.hex"),
            include_str!("parity/fixtures/loongarch64-lp64f.facts"),
        ),
        (
            LoongArch64Lp64d,
            include_str!("parity/fixtures/loongarch64-lp64d.hex"),
            include_str!("parity/fixtures/loongarch64-lp64d.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_m16c_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            M16C60,
            include_str!("parity/fixtures/m16c60.hex"),
            include_str!("parity/fixtures/m16c60.facts"),
        ),
        (
            M16C80,
            include_str!("parity/fixtures/m16c80.hex"),
            include_str!("parity/fixtures/m16c80.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_m8c_examples() {
    examples(
        Architecture::M8C,
        include_str!("parity/fixtures/m8c.hex"),
        include_str!("parity/fixtures/m8c.facts"),
    );
}

#[test]
fn ghidra_mc6800_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            M6805,
            include_str!("parity/fixtures/6805.hex"),
            include_str!("parity/fixtures/6805.facts"),
        ),
        (
            M6809,
            include_str!("parity/fixtures/6809.hex"),
            include_str!("parity/fixtures/6809.facts"),
        ),
        (
            H6309,
            include_str!("parity/fixtures/h6309.hex"),
            include_str!("parity/fixtures/h6309.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_mcs96_examples() {
    examples(
        Architecture::Mcs96,
        include_str!("parity/fixtures/mcs96.hex"),
        include_str!("parity/fixtures/mcs96.facts"),
    );
}

#[test]
fn ghidra_nds32_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Nds32Be,
            include_str!("parity/fixtures/nds32-be.hex"),
            include_str!("parity/fixtures/nds32-be.facts"),
        ),
        (
            Nds32Le,
            include_str!("parity/fixtures/nds32-le.hex"),
            include_str!("parity/fixtures/nds32-le.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_pa_risc_examples() {
    examples(
        Architecture::PaRisc32Be,
        include_str!("parity/fixtures/pa-risc.hex"),
        include_str!("parity/fixtures/pa-risc.facts"),
    );
}

#[test]
fn ghidra_sparc_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Sparc32,
            include_str!("parity/fixtures/sparc32.hex"),
            include_str!("parity/fixtures/sparc32.facts"),
        ),
        (
            Sparc64,
            include_str!("parity/fixtures/sparc64.hex"),
            include_str!("parity/fixtures/sparc64.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_superh_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Sh1,
            include_str!("parity/fixtures/sh-1.hex"),
            include_str!("parity/fixtures/sh-1.facts"),
        ),
        (
            Sh2,
            include_str!("parity/fixtures/sh-2.hex"),
            include_str!("parity/fixtures/sh-2.facts"),
        ),
        (
            Sh2a,
            include_str!("parity/fixtures/sh-2a.hex"),
            include_str!("parity/fixtures/sh-2a.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_superh4_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            SuperH4Be,
            include_str!("parity/fixtures/superh4-be.hex"),
            include_str!("parity/fixtures/superh4-be.facts"),
        ),
        (
            SuperH4Le,
            include_str!("parity/fixtures/superh4-le.hex"),
            include_str!("parity/fixtures/superh4-le.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_ebpf_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            EbpfBe,
            include_str!("parity/fixtures/ebpf-be.hex"),
            include_str!("parity/fixtures/ebpf-be.facts"),
        ),
        (
            EbpfLe,
            include_str!("parity/fixtures/ebpf-le.hex"),
            include_str!("parity/fixtures/ebpf-le.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_v850_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            V850,
            include_str!("parity/fixtures/v850.hex"),
            include_str!("parity/fixtures/v850.facts"),
        ),
        (
            V850e3v5,
            include_str!("parity/fixtures/v850e3v5.hex"),
            include_str!("parity/fixtures/v850e3v5.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_xtensa_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            XtensaBe,
            include_str!("parity/fixtures/xtensa-be.hex"),
            include_str!("parity/fixtures/xtensa-be.facts"),
        ),
        (
            XtensaLe,
            include_str!("parity/fixtures/xtensa-le.hex"),
            include_str!("parity/fixtures/xtensa-le.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_z80_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Z80,
            include_str!("parity/fixtures/z80.hex"),
            include_str!("parity/fixtures/z80.facts"),
        ),
        (
            Z8401x,
            include_str!("parity/fixtures/z8401x.hex"),
            include_str!("parity/fixtures/z8401x.facts"),
        ),
        (
            Z180,
            include_str!("parity/fixtures/z180.hex"),
            include_str!("parity/fixtures/z180.facts"),
        ),
        (
            Z182,
            include_str!("parity/fixtures/z182.hex"),
            include_str!("parity/fixtures/z182.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_tricore_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            Tricore,
            include_str!("parity/fixtures/tricore.hex"),
            include_str!("parity/fixtures/tricore.facts"),
        ),
        (
            TricoreTc172x,
            include_str!("parity/fixtures/tricore-tc172x.hex"),
            include_str!("parity/fixtures/tricore-tc172x.facts"),
        ),
        (
            TricoreTc176x,
            include_str!("parity/fixtures/tricore-tc176x.hex"),
            include_str!("parity/fixtures/tricore-tc176x.facts"),
        ),
        (
            TricoreTc29x,
            include_str!("parity/fixtures/tricore-tc29x.hex"),
            include_str!("parity/fixtures/tricore-tc29x.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn ghidra_toy_examples() {
    use Architecture::*;
    for (arch, hex, facts) in [
        (
            ToyBe32,
            include_str!("parity/fixtures/toy-be-32.hex"),
            include_str!("parity/fixtures/toy-be-32.facts"),
        ),
        (
            ToyBe32PosStack,
            include_str!("parity/fixtures/toy-be-32-posstack.hex"),
            include_str!("parity/fixtures/toy-be-32-posstack.facts"),
        ),
        (
            ToyLe32,
            include_str!("parity/fixtures/toy-le-32.hex"),
            include_str!("parity/fixtures/toy-le-32.facts"),
        ),
        (
            ToyBe32WordSize2,
            include_str!("parity/fixtures/toy-be-32-wordsize2.hex"),
            include_str!("parity/fixtures/toy-be-32-wordsize2.facts"),
        ),
        (
            ToyLe32WordSize2,
            include_str!("parity/fixtures/toy-le-32-wordsize2.hex"),
            include_str!("parity/fixtures/toy-le-32-wordsize2.facts"),
        ),
        (
            ToyBe64,
            include_str!("parity/fixtures/toy-be-64.hex"),
            include_str!("parity/fixtures/toy-be-64.facts"),
        ),
        (
            ToyBe64Harvard,
            include_str!("parity/fixtures/toy-be-64-harvard.hex"),
            include_str!("parity/fixtures/toy-be-64-harvard.facts"),
        ),
        (
            ToyBe64HarvardRev,
            include_str!("parity/fixtures/toy-be-64-harvard-rev.hex"),
            include_str!("parity/fixtures/toy-be-64-harvard-rev.facts"),
        ),
        (
            ToyLe64,
            include_str!("parity/fixtures/toy-le-64.hex"),
            include_str!("parity/fixtures/toy-le-64.facts"),
        ),
        (
            ToyBe32Builder,
            include_str!("parity/fixtures/toy-be-32-builder.hex"),
            include_str!("parity/fixtures/toy-be-32-builder.facts"),
        ),
        (
            ToyLe32Builder,
            include_str!("parity/fixtures/toy-le-32-builder.hex"),
            include_str!("parity/fixtures/toy-le-32-builder.facts"),
        ),
        (
            ToyBe32BuilderAlign2,
            include_str!("parity/fixtures/toy-be-32-builder-align2.hex"),
            include_str!("parity/fixtures/toy-be-32-builder-align2.facts"),
        ),
        (
            ToyLe32BuilderAlign2,
            include_str!("parity/fixtures/toy-le-32-builder-align2.hex"),
            include_str!("parity/fixtures/toy-le-32-builder-align2.facts"),
        ),
    ] {
        examples(arch, hex, facts);
    }
}

#[test]
fn flow_separates_local_pcode_from_external_transfers() {
    for (code, flow) in [
        (
            &[0x74, 0xfc][..],
            Flow::Conditional {
                target: BASE - 2,
                fallthrough: BASE + 2,
            },
        ),
        (
            &[0xe8, 1, 0, 0, 0],
            Flow::Call {
                target: Some(BASE + 6),
                fallthrough: BASE + 5,
            },
        ),
        (
            &[0xff, 0xd0],
            Flow::Call {
                target: None,
                fallthrough: BASE + 2,
            },
        ),
        (&[0xff, 0x20], Flow::Indirect),
        (&[0xf3, 0xa4], Flow::Complex),
        (&[0x48, 0x0f, 0x44, 0xc1], Flow::Next(BASE + 4)),
    ] {
        let p = Program::from_raw(code, BASE).unwrap();
        assert_eq!(lift(&p, BASE).unwrap().flow, flow);
        let reason = match flow {
            Flow::Call { target: None, .. } | Flow::Indirect | Flow::Complex => "control flow",
            // The direct call is valid, but its return site is missing.
            Flow::Call { .. } => "outside executable block",
            _ => continue,
        };
        assert!(analyze(&p, BASE).unwrap_err().to_string().contains(reason));
    }
}

#[test]
fn return_value_invalidated_by_aliases_and_non_constant_copies() {
    for middle in [
        &[0xb4, 0xff][..],
        &[0x48, 0x89, 0xd8],
        &[0x31, 0xc0],
        &[0x48, 0x8b, 0x03],
    ] {
        let code = [&[0xb8, 42, 0, 0, 0][..], middle, &[0xc3]].concat();
        assert_eq!(
            analyze(&Program::from_raw(&code, 0).unwrap(), 0)
                .unwrap()
                .return_value,
            None
        );
    }
}

#[test]
fn prefix_limit_and_address_wrap() {
    let mut code = [0x66; 16];
    code[15] = 0x90;
    let p = Program::from_raw(&code, 0).unwrap();
    assert!(lift(&p, 0).is_err());
    assert_eq!(lift(&p, 1).unwrap().range.end(), 15);
    let p = Program::from_raw(&[0xeb, 1], u64::MAX - 1).unwrap();
    assert_eq!(lift(&p, u64::MAX - 1).unwrap().flow, Flow::Jump(1));
}

#[test]
fn aarch64_executable_formats_and_return_register() {
    use ferrodora::macho_universal::Universal;
    // Reuse the executable mappings with an ARM64 machine ID and mov w0,#42; ret.
    let code = [0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];
    let mut elf = include_bytes!("parity/fixtures/flow.elf").to_vec();
    elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    elf[0x1000..0x1008].copy_from_slice(&code);
    let mut pe = include_bytes!("parity/fixtures/tables.pe").to_vec();
    pe[0x84..0x86].copy_from_slice(&0xaa64u16.to_le_bytes());
    pe[0x200..0x208].copy_from_slice(&code);
    for (image, pc) in [(&elf, BASE), (&pe, 0x140001000)] {
        let program = Program::from_bytes(image).unwrap();
        assert_eq!(lift(&program, pc).unwrap().text, "mov w0,#0x2a");
        assert_eq!(analyze(&program, pc).unwrap().return_value, Some(42));
        assert!(lift_raw(&program, pc, Architecture::X86_64).is_err());
    }
    let fat = Universal::parse(include_bytes!("parity/fixtures/sample.fat")).unwrap();
    let arm = Program::from_macho_slice(&fat, 1).unwrap();
    assert_eq!(lift(&arm, 0x3000).unwrap().flow, Flow::Return);
    assert!(lift(&arm, 0x3004).is_err());
    assert!(lift(&Program::from_bytes(&elf).unwrap(), BASE + 8).is_err());
    assert!(lift(&Program::from_bytes(&elf).unwrap(), 0x400000).is_err());
}

#[test]
fn aarch64_flow_and_alignment() {
    for (word, flow) in [
        (0x17ffffffu32, Flow::Jump(BASE - 4)),
        (
            0x54000040,
            Flow::Conditional {
                target: BASE + 8,
                fallthrough: BASE + 4,
            },
        ),
        (
            0x94000002,
            Flow::Call {
                target: Some(BASE + 8),
                fallthrough: BASE + 4,
            },
        ),
        (
            0xd63f0000,
            Flow::Call {
                target: None,
                fallthrough: BASE + 4,
            },
        ),
        (0xd61f0000, Flow::Indirect),
        (0xd65f03c0, Flow::Return),
        (0x252c9000, Flow::Complex), // setffr is unimplemented in the pinned language
    ] {
        let bytes = word.to_le_bytes();
        let p = Program::from_raw(&bytes, BASE).unwrap();
        assert_eq!(
            lift_raw(&p, BASE, Architecture::AArch64).unwrap().flow,
            flow
        );
    }
    for (bytes, pc) in [([0xff; 4], BASE), ([0x1f, 0x20, 0x03, 0xd5], BASE + 1)] {
        let p = Program::from_raw(&bytes, pc).unwrap();
        assert!(lift_raw(&p, pc, Architecture::AArch64).is_err());
    }
    let pc = u64::MAX - 3;
    let p = Program::from_raw(&[1, 0, 0, 0x14], pc).unwrap();
    assert_eq!(
        lift_raw(&p, pc, Architecture::AArch64).unwrap().flow,
        Flow::Jump(0)
    );
}

#[test]
fn arm_interworking() {
    use ferrodora::analysis::LiftContext;
    for (arch, bytes, dest, offset) in [
        (Architecture::Arm32, [0, 0, 0, 0xfa], Architecture::Thumb, 8),
        (
            Architecture::Thumb,
            [0, 0xf0, 0, 0xe8],
            Architecture::Arm32,
            4,
        ),
    ] {
        let program = Program::from_raw(&bytes, BASE).unwrap();
        let ins = lift_raw(&program, BASE, arch).unwrap();
        assert_eq!(
            ins.flow,
            Flow::Call {
                target: Some(BASE + offset),
                fallthrough: BASE + 4
            }
        );
        assert_eq!(ins.fallthrough_context, LiftContext::new(arch));
        assert_eq!(ins.target_context, Some(LiftContext::new(dest)));
    }
    let (ctx, pc) = LiftContext::arm_pointer(BASE as u32 + 1);
    assert_eq!(ctx.architecture(), Architecture::Thumb);
    assert_eq!(pc, BASE);
}

#[test]
fn thumb_it_context() {
    use ferrodora::analysis::LiftContext;
    let p = Program::from_raw(&[0x0c, 0xbf, 1, 0x20, 2, 0x20, 3, 0x20], BASE).unwrap();
    let mut ctx = LiftContext::new(Architecture::Thumb);
    for (i, expected) in ["ite eq", "mov.eq r0,#0x1", "mov.ne r0,#0x2", "movs r0,#0x3"]
        .into_iter()
        .enumerate()
    {
        let ins = ctx.lift(&p, BASE + 2 * i as u64).unwrap();
        assert_eq!(ins.text, expected);
        assert_eq!(
            ins.ops
                .iter()
                .any(|op| op.opcode == ferrodora::pcode::Opcode::Cbranch),
            i == 1 || i == 2
        );
        ctx = ins.fallthrough_context;
    }
}

#[test]
fn arm_pe_return_values() {
    for (machine, code) in [
        (0x1c0u16, &[0x2a, 0, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1][..]),
        (0x1c4, &[0x2a, 0x20, 0x70, 0x47]),
    ] {
        let mut image = include_bytes!("parity/fixtures/config32.pe").to_vec();
        image[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        image[0x200..0x200 + code.len()].copy_from_slice(code);
        let program = Program::from_bytes(&image).unwrap();
        assert_eq!(analyze(&program, BASE).unwrap().return_value, Some(42));
    }
}

#[test]
fn arm_elf_mapping_symbols() {
    let image = include_bytes!("parity/fixtures/interwork.o");
    for base in [0x10000, BASE] {
        let p = Program::from_elf_at(image, base).unwrap();
        for (offset, expected) in [(0, 42), (12, 7), (16, 9)] {
            assert_eq!(
                analyze(&p, base + offset).unwrap().return_value,
                Some(expected)
            );
        }
        assert!(lift(&p, base + 8).is_err());
        assert_eq!(lift(&p, base + 14).unwrap().flow, Flow::Return);
    }
}

#[test]
fn arm_alignment_and_address_width() {
    for (arch, code, pc) in [
        (Architecture::Arm32, &[0, 0, 0xa0, 0xe1][..], 0xfffffffc),
        (Architecture::Thumb, &[0, 0xbf], 0xfffffffe),
    ] {
        let p = Program::from_raw(code, pc).unwrap();
        assert_eq!(lift_raw(&p, pc, arch).unwrap().flow, Flow::Next(0));
        for bad in [pc / 2, 1 << 32] {
            assert!(lift_raw(&Program::from_raw(code, bad).unwrap(), bad, arch).is_err());
        }
    }
    let p = Program::from_raw(&[0, 0xf0, 0, 0xf8], 0xfffffffe).unwrap();
    assert!(lift_raw(&p, 0xfffffffe, Architecture::Thumb).is_err());
}

#[test]
fn arm_link_register_context_lasts_one_instruction() {
    let p = Program::from_raw(&[0x0f, 0xe0, 0xa0, 0xe1, 0x10, 0xff, 0x2f, 0xe1], BASE).unwrap();
    let first = lift_raw(&p, BASE, Architecture::Arm32).unwrap();
    let bx = first.fallthrough_context.lift(&p, BASE + 4).unwrap();
    assert_eq!(
        bx.flow,
        Flow::Call {
            target: None,
            fallthrough: BASE + 8
        }
    );
    assert_eq!(
        lift_raw(&p, BASE + 4, Architecture::Arm32).unwrap().flow,
        Flow::Indirect
    );
}

#[test]
fn arm_big_endian_interworking_and_version_differences() {
    use ferrodora::analysis::LiftContext;
    for (arch, bytes, dest, offset) in [
        (
            Architecture::ArmV8Be,
            [0xfa, 0, 0, 0],
            Architecture::ArmV8BeThumb,
            8,
        ),
        (
            Architecture::ArmV8BeThumb,
            [0xf0, 0, 0xe8, 0],
            Architecture::ArmV8Be,
            4,
        ),
    ] {
        let program = Program::from_raw(&bytes, BASE).unwrap();
        let ins = lift_raw(&program, BASE, arch).unwrap();
        assert_eq!(
            ins.flow,
            Flow::Call {
                target: Some(BASE + offset),
                fallthrough: BASE + 4
            }
        );
        assert_eq!(ins.fallthrough_context, LiftContext::new(arch));
        assert_eq!(ins.target_context, Some(LiftContext::new(dest)));
    }

    // bx lr is invalid on non-T ARMv4, valid on ARMv4t.
    let bx_lr = Program::from_raw(&[0x1e, 0xff, 0x2f, 0xe1], BASE).unwrap();
    assert!(lift_raw(&bx_lr, BASE, Architecture::ArmV4Le).is_err());
    assert_eq!(
        lift_raw(&bx_lr, BASE, Architecture::ArmV4tLe).unwrap().flow,
        Flow::Return
    );

    // ARMv8-M CDE cx1 is decoded on v8-m, not on Cortex (v7).
    let cx1 = Program::from_raw(&[0x00, 0xee, 0x00, 0x00], BASE).unwrap();
    assert_eq!(
        lift_raw(&cx1, BASE, Architecture::ArmV8mLe).unwrap().text,
        "cx1 p0,r0,0x0"
    );
    assert_ne!(
        lift_raw(&cx1, BASE, Architecture::ArmCortexLe)
            .unwrap()
            .text,
        "cx1 p0,r0,0x0"
    );
}

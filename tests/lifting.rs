use ferrodora::analysis::{Architecture, Flow, analyze, lift, lift_raw};
use ferrodora::program::Program;
use std::fmt::Write;

const BASE: u64 = 0x401000;

// Each input starts a new instruction in default context, even after a branch
// or a failed decode. Match the complete record including op order and arity.
fn compare(arch: Architecture, bytes: &[u8], expected: &str) {
    assert!(!bytes.is_empty() && bytes.len().is_multiple_of(16));
    let p = Program::from_raw(bytes, BASE).unwrap();
    let mut lines = expected.lines().peekable();
    for (i, slot) in bytes.as_chunks::<16>().0.iter().enumerate() {
        let pc = BASE + 16 * i as u64;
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
fn ghidra_long_mode_examples() {
    examples(
        Architecture::X86_64,
        include_str!("parity/fixtures/lift.hex"),
        include_str!("parity/fixtures/lift.facts"),
    );
}

#[test]
fn ghidra_aarch64_examples() {
    examples(
        Architecture::AArch64,
        include_str!("parity/fixtures/aarch64.hex"),
        include_str!("parity/fixtures/aarch64.facts"),
    );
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
        let pc = BASE + bytes.len() as u64;
        let ins = lift_raw(&Program::from_raw(&slot[..len], pc).unwrap(), pc, arch).unwrap();
        assert_eq!(ins.range.end() + 1, pc + len as u64, "{hex}");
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
        "aarch64" => Architecture::AArch64,
        other => panic!("unknown architecture {other}"),
    };
    compare(
        arch,
        &std::fs::read(dir.join("lift.bin")).unwrap(),
        &std::fs::read_to_string(dir.join("lift.facts")).unwrap(),
    );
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
        if !matches!(flow, Flow::Next(_)) {
            assert!(
                analyze(&p, BASE)
                    .unwrap_err()
                    .to_string()
                    .contains("control flow")
            );
        }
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

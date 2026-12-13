use ferrodora::analysis::{Flow, analyze, lift};
use ferrodora::program::Program;
use std::fmt::Write;

const BASE: u64 = 0x401000;

// Each input starts a new instruction in default context, even after a branch
// or a failed decode. Match the complete record including op order and arity.
fn compare(bytes: &[u8], expected: &str) {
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
        match lift(&p, pc) {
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
    let mut bytes = vec![];
    for hex in include_str!("parity/fixtures/lift.hex").split_whitespace() {
        let mut slot = [0; 16];
        let len = hex.len() / 2;
        for (i, b) in slot[..len].iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        // The oracle uses padded slots. Also require decoding to work with
        // exactly the instruction bytes and reject every truncated prefix.
        let pc = BASE + bytes.len() as u64;
        let ins = lift(&Program::from_raw(&slot[..len], pc).unwrap(), pc).unwrap();
        assert_eq!(ins.range.end() + 1, pc + len as u64, "{hex}");
        for n in 1..len {
            assert!(
                lift(&Program::from_raw(&slot[..n], pc).unwrap(), pc).is_err(),
                "{hex} prefix {n}"
            );
        }
        bytes.extend(slot);
    }
    compare(&bytes, include_str!("parity/fixtures/lift.facts"));
}

#[test]
#[ignore = "run with python3 tests/parity/lifting.py"]
fn live_ghidra_comparison() {
    let dir = std::path::PathBuf::from(std::env::var_os("FERRODORA_LIFT_DIR").unwrap());
    compare(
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

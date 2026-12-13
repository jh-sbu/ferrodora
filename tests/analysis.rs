use ferrodora::analysis::{Flow, RAM, REGISTER, analyze, lift};
use ferrodora::pcode::Opcode;
use ferrodora::program::Program;
use ferrodora::project::Project;
use std::io::Write;

const FLOW: &[u8] = include_bytes!("parity/fixtures/flow.elf");
const ENTRY: u64 = 0x401000;

#[test]
fn follows_reachable_code_and_normalizes_stack_load() {
    let f = analyze(&Program::from_bytes(FLOW).unwrap(), ENTRY).unwrap();
    assert_eq!(f.return_value, Some(42));
    assert_eq!(f.body.ranges().len(), 2);
    assert!(!f.body.contains(ENTRY + 7));
    assert_eq!(f.blocks[&ENTRY], (ENTRY + 6, Some(ENTRY + 8)));
    let ops = &f.instructions[&(ENTRY + 8)].ops;
    assert_eq!(ops[0].opcode, Opcode::Load);
    assert_eq!(ops[0].inputs[0].offset, u64::from(RAM));
    assert_eq!(ops[0].inputs[1].space, REGISTER);
    assert_eq!(ops[0].inputs[1].offset, 0x20);
    assert_eq!(ops[0].output.unwrap(), ops[2].inputs[0]);
}

#[test]
fn rex_width_is_local_and_eax_writes_zero_extend() {
    let code = [
        0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3,
    ];
    let p = Program::from_raw(&code, 0).unwrap();
    let f = analyze(&p, 0).unwrap();
    assert_eq!(
        f.instructions[&0].ops[0].inputs[0].offset,
        0x0807060504030201
    );
    assert_eq!(f.return_value, Some(0xffffffff));
    assert_eq!(f.instructions[&10].text, "MOV EAX,0xffffffff");
    for len in 1..10 {
        assert!(lift(&Program::from_raw(&code[..len], 0).unwrap(), 0).is_err());
    }
}

#[test]
fn backward_edges_split_blocks_and_stop_revisits() {
    let p = Program::from_raw(&[0x90, 0x90, 0xeb, 0xfd], 0).unwrap();
    let f = analyze(&p, 0).unwrap();
    assert_eq!(f.blocks[&0], (0, Some(1)));
    assert_eq!(f.blocks[&1], (3, Some(1)));
    assert_eq!(f.return_value, None);
    let p = Program::from_raw(&[0xe9, 0xfb, 0xff, 0xff, 0xff], 0).unwrap();
    assert_eq!(lift(&p, 0).unwrap().flow, Flow::Jump(0));
}

#[test]
fn rejects_unknown_overlapping_unmapped_or_wrong_architecture() {
    for code in [
        &[0xff][..],
        &[0xeb, 0x10],
        &[0xb8, 0x90, 0, 0, 0, 0xeb, 0xfa],
    ] {
        assert!(analyze(&Program::from_raw(code, 0).unwrap(), 0).is_err());
    }
    assert!(
        lift(
            &Program::from_bytes(include_bytes!("parity/fixtures/msp430.o")).unwrap(),
            0x1000
        )
        .is_ok()
    );
    let mut unsupported = include_bytes!("parity/fixtures/msp430.o").to_vec();
    unsupported[18..20].copy_from_slice(&0x00ffu16.to_le_bytes());
    assert!(lift(&Program::from_bytes(&unsupported).unwrap(), 0x1000).is_err());
    assert!(lift(&Program::from_bytes(FLOW).unwrap(), 0x400000).is_err());
}

#[test]
fn migrates_snapshots_and_preserves_navigation_and_analysis() {
    let mut old = b"FRD1".to_vec();
    old.extend(ENTRY.to_le_bytes());
    old.extend(FLOW);
    let mut project = Project::open(&old).unwrap();
    let mut before = vec![];
    project.function().write(&mut before).unwrap();
    let mut out = vec![];
    project
        .navigate(
            &b"next\nnext\naddress\nquit\nhome\n"[..],
            &mut out,
            false,
            |p, cmd, w| {
                assert_eq!(cmd, "address");
                writeln!(w, "{:x}", p.current().range.start())?;
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(out, b"401008\n");
    let mut bytes = vec![];
    project.save(&mut bytes).unwrap();
    assert_eq!(&bytes[..4], b"FRD2");
    let mut reopened = Project::open(&bytes).unwrap();
    let mut after = vec![];
    reopened.function().write(&mut after).unwrap();
    assert_eq!(before, after);
    assert_eq!(reopened.current().text, "RET");
    assert!(reopened.go(ENTRY + 7).is_err());
    assert_eq!(reopened.current().text, "RET");
    for len in [0, 3, 7, 12, 20, bytes.len() - 1] {
        assert!(Project::open(&bytes[..len]).is_err());
    }
    bytes[12..20].fill(0);
    assert!(Project::open(&bytes).is_err());
    bytes[3] = b'3';
    assert!(Project::open(&bytes).is_err());
}

#[test]
fn scripts_stop_on_errors_but_terminal_recovers() {
    let mut p = Project::new(FLOW.to_vec(), ENTRY).unwrap();
    let script = &b"go 0x401007\ngo 0x401008\nshow\n"[..];
    let mut out = vec![];
    assert!(
        p.navigate(script, &mut out, false, |_, _, _| unreachable!())
            .is_err()
    );
    assert!(out.is_empty());
    p.navigate(script, &mut out, true, |_, _, _| unreachable!())
        .unwrap();
    let output = String::from_utf8(out).unwrap();
    assert!(output.contains("no reachable instruction"));
    assert!(output.contains("ins:401008=RET"));
}

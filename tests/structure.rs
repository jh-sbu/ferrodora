use ferrodora::analysis::{Conditional, Function, analyze};
use ferrodora::program::Program;
use std::process::Command;

const ENTRY: u64 = 0x401000;

fn fixture(image: &[u8]) -> Function {
    analyze(&Program::from_bytes(image).unwrap(), ENTRY).unwrap()
}

#[test]
fn diamond_has_two_arms_and_a_shared_return() {
    let f = fixture(include_bytes!("parity/fixtures/diamond.elf"));
    let s = f.structure();
    assert_eq!(s.dominators.parent(ENTRY), None);
    assert_eq!(s.post_dominators.parent(ENTRY + 17), None);
    for offset in [4, 12, 17] {
        assert_eq!(s.dominators.parent(ENTRY + offset), Some(ENTRY));
    }
    for offset in [0, 4, 12] {
        assert_eq!(s.post_dominators.parent(ENTRY + offset), Some(ENTRY + 17));
    }
    assert_eq!(
        s.conditionals[&ENTRY],
        Conditional {
            taken: Some(ENTRY + 12),
            fallthrough: Some(ENTRY + 4),
            join: Some(ENTRY + 17),
        }
    );
    assert_eq!(s.dominators.subtree(ENTRY + 12), [ENTRY + 12]);
    assert!(!s.dominators.contains(ENTRY + 4, ENTRY + 17));
    assert!(s.loops.is_empty());
}

#[test]
fn call_targets_are_outside_the_one_sided_conditional() {
    let f = fixture(include_bytes!("parity/fixtures/calls.elf"));
    let s = f.structure();
    assert_eq!(
        s.conditionals[&ENTRY],
        Conditional {
            taken: None,
            fallthrough: Some(ENTRY + 9),
            join: Some(ENTRY + 14),
        }
    );
    assert!(!s.dominators.contains(ENTRY, ENTRY + 20));
    let cli = Command::new(env!("CARGO_BIN_EXE_ferrodora"))
        .args([
            "analyze",
            "--structure",
            "tests/parity/fixtures/calls.elf",
            "0x401000",
        ])
        .output()
        .unwrap();
    assert!(cli.status.success());
    assert_eq!(
        String::from_utf8(cli.stdout).unwrap(),
        "ipdom:401000=40100e\nif:401000:fallthrough=401009\nif:401000:join=40100e\n\
         idom:401009=401000\nipdom:401009=40100e\nidom:40100e=401000\n"
    );
}

#[test]
fn countdown_is_a_single_block_loop() {
    let f = fixture(include_bytes!("parity/fixtures/loop.elf"));
    let s = f.structure();
    let head = ENTRY + 5;
    assert_eq!(s.loops[&head].latches, [head]);
    assert_eq!(s.loop_body(head), [head]);
    assert_eq!(s.loop_exits(head).collect::<Vec<_>>(), [(head, ENTRY + 9)]);
    assert!(s.loop_body(ENTRY).is_empty());
    assert!(s.conditionals.is_empty());
    assert!(s.post_dominators.contains(ENTRY + 9, ENTRY));
    assert_eq!(s.post_dominators.parent(ENTRY), Some(head));
}

#[test]
fn switch_dispatch_dominates_distinct_cases_inside_the_guard() {
    for (bytes, offset) in [
        (include_bytes!("parity/fixtures/switch.elf").as_slice(), 7),
        (
            include_bytes!("parity/fixtures/relative.elf").as_slice(),
            21,
        ),
    ] {
        let f = fixture(bytes);
        let s = f.structure();
        let dispatch = ENTRY + offset;
        assert_eq!(s.conditionals.len(), 1);
        assert_eq!(s.conditionals[&ENTRY].join, None);
        assert_eq!(s.post_dominators.parent(dispatch), None);
        assert_eq!(s.dominators.subtree(dispatch).len(), 4);
        for &case in &f.blocks[&dispatch].switch {
            assert_eq!(s.dominators.parent(case), Some(dispatch));
            assert!(
                s.dominators
                    .contains(s.conditionals[&ENTRY].fallthrough.unwrap(), case)
            );
        }
    }
}

#[test]
fn coincident_edges_and_unresolved_jumps() {
    let f = analyze(&Program::from_raw(&[0x74, 0, 0xc3], 0).unwrap(), 0).unwrap();
    let s = f.structure();
    assert_eq!(s.post_dominators.parent(0), Some(2));
    assert!(s.conditionals.is_empty());

    // JZ to RET, otherwise JMP RAX. The unknown destination ends the local path.
    let f = analyze(
        &Program::from_raw(&[0x74, 2, 0xff, 0xe0, 0xc3], 0).unwrap(),
        0,
    )
    .unwrap();
    let s = f.structure();
    assert_eq!(s.post_dominators.parent(0), None);
    assert_eq!(s.conditionals[&0].join, None);
}

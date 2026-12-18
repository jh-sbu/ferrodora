use ferrodora::analysis::{Architecture, Flow, Function, Indirect, analyze, discover};
use ferrodora::program::Program;
use ferrodora::project::Project;

fn raw(bytes: &[u8]) -> Function {
    analyze(&Program::from_raw(bytes, 0).unwrap(), 0).unwrap()
}

#[test]
fn unknown_calls_return_and_unknown_jumps_do_not() {
    let program = Program::from_raw(
        &[0xff, 0xd0, 0xb8, 42, 0, 0, 0, 0x74, 2, 0xff, 0xe1, 0xc3],
        0,
    )
    .unwrap();
    let graph = discover(&program, 0).unwrap();
    assert_eq!(graph.unknown_calls().collect::<Vec<_>>(), [(0, 0)]);
    assert_eq!(graph.calls().count(), 0);
    let f = &graph.functions[&0];
    assert_eq!(f.indirect[&9], Indirect::Unknown);
    assert_eq!(f.return_value, None);
    assert_eq!(f.blocks[&9].successors().count(), 0);
    let mut out = vec![];
    graph.write(&mut out).unwrap();
    graph.write_dot(&mut out).unwrap();
    f.write(&mut out).unwrap();
    f.write_dot(&mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    for expected in [
        "call:0:0=?",
        "call:0=?",
        "jump:9=?",
        "unknown callee",
        "unknown jump",
    ] {
        assert!(out.contains(expected), "{out}");
    }
    assert_eq!(
        raw(&[0xff, 0xd0, 0xb8, 42, 0, 0, 0, 0xc3]).return_value,
        Some(42)
    );
}

#[test]
fn computed_jump_can_skip_padding_and_split_a_block() {
    // LEA RCX,[RIP+3] / JMP RCX / NOP / MOV EAX,42 / RET
    let code = [
        0x48, 0x8d, 0x0d, 3, 0, 0, 0, 0xff, 0xe1, 0x90, 0xb8, 42, 0, 0, 0, 0xc3,
    ];
    let f = raw(&code);
    assert_eq!(f.instructions[&7].flow, Flow::Indirect);
    assert_eq!(f.blocks[&0].jump, Some(10));
    assert!(!f.body.contains(9));
    assert_eq!(f.return_value, Some(42));
    let f = raw(&[0xb8, 5, 0, 0, 0, 0x90, 0xff, 0xe0]);
    assert_eq!(f.blocks[&0].fallthrough, Some(5));
    assert_eq!(f.blocks[&5].jump, Some(5));

    let mut image = include_bytes!("parity/fixtures/calls.elf").to_vec();
    image[0x1000..0x1010].copy_from_slice(&code);
    let mut p = Project::new(image, 0x401000).unwrap();
    let mut out = vec![];
    p.navigate(
        &b"next\nshow\nnext\n"[..],
        &mut out,
        false,
        |_, _, _| unreachable!(),
    )
    .unwrap();
    assert_eq!(p.current().range.start(), 0x40100a);
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("jump:401007=40100a")
    );
}

#[test]
fn invalid_targets_and_retracted_back_edges_leave_no_partial_body() {
    for target in [1, 7, 20] {
        let f = raw(&[0xb8, target, 0, 0, 0, 0xff, 0xe0, 0x90, 0xff]);
        assert_eq!(f.indirect[&5], Indirect::InvalidJump(target.into()));
        assert_eq!(f.instructions.len(), 2);
    }
    // RAX initially points at 7. Following that edge changes RAX at the join.
    let f = raw(&[
        0xb8, 7, 0, 0, 0, 0xff, 0xe0, 0xb8, 14, 0, 0, 0, 0xeb, 0xf7, 0xc3,
    ]);
    assert_eq!(f.indirect[&5], Indirect::Unknown);
    assert!(!f.body.contains(7));
    assert_eq!(f.blocks[&0].jump, None);
}

#[test]
fn computed_calls_follow_constants_and_read_only_pointer_slots() {
    let image = include_bytes!("parity/fixtures/indirect.elf");
    let graph = discover(&Program::from_bytes(image).unwrap(), 0x401000).unwrap();
    assert_eq!(
        graph.calls().collect::<Vec<_>>(),
        [(0x401000, 0x401007, 0x40100f)]
    );
    assert_eq!(graph.functions[&0x40100f].return_value, Some(7));
    // CALL [RIP+1] / RET / pointer / RET
    let mut bytes = vec![0xff, 0x15, 1, 0, 0, 0, 0xc3];
    bytes.extend(15u64.to_le_bytes());
    bytes.push(0xc3);
    assert_eq!(raw(&bytes).calls().collect::<Vec<_>>(), [(0, 15)]);
    assert_eq!(raw(&bytes[..14]).unknown_calls().next(), Some(0));
    let program = Program::from_raw(&[0xb8, 42, 0, 0, 0, 0xff, 0xd0, 0xff, 0xd0, 0xc3], 0).unwrap();
    let graph = discover(&program, 0).unwrap();
    assert!(graph.unresolved.contains_key(&42));
    assert_eq!(graph.unknown_calls().next(), Some((0, 7)));
}

#[test]
fn computed_arm_blx_uses_the_target_mode() {
    let mut image = include_bytes!("parity/fixtures/config32.pe").to_vec();
    image[0x84..0x86].copy_from_slice(&0x1c0u16.to_le_bytes());
    // ADD r0,pc,#5 / BLX r0 / BX lr / Thumb MOVS r0,#42 / BX lr
    let words = [0xe28f0005u32, 0xe12fff30, 0xe12fff1e, 0x4770202a];
    image[0x200..0x210].copy_from_slice(&words.map(u32::to_le_bytes).concat());
    let graph = discover(&Program::from_bytes(&image).unwrap(), 0x401000).unwrap();
    let callee = &graph.functions[&0x40100c];
    assert_eq!(
        callee.instructions[&callee.entry].context.architecture(),
        Architecture::Thumb
    );
    assert_eq!(callee.return_value, Some(42));
}

#[test]
fn pruning_an_unstable_jump_releases_an_overlapping_target() {
    let f = raw(&[
        0x74, 7, // JE 9
        0xb8, 16, 0, 0, 0, // MOV EAX,16
        0xff, 0xe0, // 7: JMP RAX
        0xb9, 17, 0, 0, 0, // 9: MOV ECX,17
        0xff, 0xe1, // 14: JMP RCX
        0xb8, 0xc3, 0, 0, 0, // 16: MOV EAX,195 (RET at 17)
        0xeb, 0xf0, // JMP 7 invalidates the first jump
    ]);
    assert_eq!(f.indirect[&7], Indirect::Unknown);
    assert!(!f.body.contains(16));
    assert_eq!(f.indirect[&14].target(), Some(17));
    assert_eq!(f.blocks[&9].jump, Some(17));
    assert_eq!(f.instructions[&17].flow, Flow::Return);
}

use ferrodora::analysis::{BasicBlock, Flow, Function, RAM, REGISTER, analyze, lift};
use ferrodora::pcode::Opcode;
use ferrodora::program::Program;
use ferrodora::project::Project;
use std::io::Write;

const FLOW: &[u8] = include_bytes!("parity/fixtures/flow.elf");
const DIAMOND: &[u8] = include_bytes!("parity/fixtures/diamond.elf");
const CALLS: &[u8] = include_bytes!("parity/fixtures/calls.elf");
const ENTRY: u64 = 0x401000;

fn block(end: u64, jump: Option<u64>, fallthrough: Option<u64>) -> BasicBlock {
    BasicBlock {
        end,
        jump,
        fallthrough,
        switch: vec![],
    }
}

fn raw(code: &[u8]) -> Function {
    analyze(&Program::from_raw(code, 0).unwrap(), 0).unwrap()
}

#[test]
fn follows_reachable_code_and_normalizes_stack_load() {
    let f = analyze(&Program::from_bytes(FLOW).unwrap(), ENTRY).unwrap();
    assert_eq!(f.return_value, Some(42));
    assert_eq!(f.body.ranges().len(), 2);
    assert!(!f.body.contains(ENTRY + 7));
    assert_eq!(f.blocks[&ENTRY], block(ENTRY + 6, Some(ENTRY + 8), None));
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
    assert_eq!(f.blocks[&0], block(0, None, Some(1)));
    assert_eq!(f.blocks[&1], block(3, Some(1), None));
    assert_eq!(f.return_value, None);
    let p = Program::from_raw(&[0xe9, 0xfb, 0xff, 0xff, 0xff], 0).unwrap();
    assert_eq!(lift(&p, 0).unwrap().flow, Flow::Jump(0));
}

#[test]
fn dot_escapes_instruction_text_and_preserves_label_markup() {
    let mut f = raw(&[0xc3]);
    f.instructions.get_mut(&0).unwrap().text = "RET <a&b>".into();
    let mut out = Vec::new();
    f.write_dot(&mut out).unwrap();
    let graph = String::from_utf8(out).unwrap();
    assert!(graph.contains("RET &lt;a&amp;b&gt;<BR "));
}

#[test]
fn direct_calls_preserve_caller_blocks_and_references_per_site() {
    let program = Program::from_bytes(CALLS).unwrap();
    let f = analyze(&program, ENTRY).unwrap();
    let helper = ENTRY + 20;
    assert_eq!(
        f.calls().collect::<Vec<_>>(),
        [(ENTRY, helper), (ENTRY + 9, helper)]
    );
    assert_eq!(f.instructions.len(), 6);
    assert!(!f.body.contains(helper));
    // The first call is inside the branch block. The second returns to a join.
    assert_eq!(f.blocks.len(), 3);
    assert_eq!(
        f.blocks[&ENTRY],
        block(ENTRY + 8, Some(ENTRY + 14), Some(ENTRY + 9))
    );
    assert_eq!(
        f.blocks[&(ENTRY + 9)],
        block(ENTRY + 13, None, Some(ENTRY + 14))
    );
    assert_eq!(f.blocks[&(ENTRY + 14)], block(ENTRY + 19, None, None));
    assert_eq!(f.return_value, Some(42));
    let callee = analyze(&program, helper).unwrap();
    assert_eq!(callee.return_value, Some(7));
    assert_eq!(callee.calls().next(), None);
}

#[test]
fn calls_clobber_constants_even_on_one_arm_and_do_not_follow_targets() {
    // MOV EAX,42 then two calls in one block, to self and an unmapped address.
    let f = raw(&[
        0xb8, 42, 0, 0, 0, 0xe8, 0xf6, 0xff, 0xff, 0xff, 0xe8, 1, 0, 0, 0, 0xc3,
    ]);
    assert_eq!(f.calls().collect::<Vec<_>>(), [(5, 0), (10, 16)]);
    assert_eq!(f.blocks.len(), 1);
    assert_eq!(f.blocks[&0], block(15, None, None));
    assert_eq!(f.return_value, None);
    let mut out = vec![];
    f.write(&mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("call:5=0\n"));
    assert!(text.contains("call:a=10\n"));
    assert!(!text.contains("statement="));

    // JZ can skip the call, so the value is unknown at the shared RET.
    let f = raw(&[0xb8, 42, 0, 0, 0, 0x74, 5, 0xe8, 1, 0, 0, 0, 0xc3]);
    assert_eq!(f.return_value, None);
}

#[test]
fn conditional_diamond_splits_at_the_join_and_skips_padding() {
    let f = analyze(&Program::from_bytes(DIAMOND).unwrap(), ENTRY).unwrap();
    assert_eq!(f.instructions.len(), 6);
    assert_eq!(f.body.ranges().len(), 2);
    assert!(!f.body.contains(ENTRY + 11));
    assert_eq!(f.blocks.len(), 4);
    assert_eq!(
        f.blocks[&ENTRY],
        block(ENTRY + 3, Some(ENTRY + 12), Some(ENTRY + 4))
    );
    assert_eq!(
        f.blocks[&(ENTRY + 4)],
        block(ENTRY + 10, Some(ENTRY + 17), None)
    );
    assert_eq!(
        f.blocks[&(ENTRY + 12)],
        block(ENTRY + 16, None, Some(ENTRY + 17))
    );
    assert_eq!(f.blocks[&(ENTRY + 17)], block(ENTRY + 17, None, None));
    assert_eq!(f.return_value, Some(42));
    let mut out = Vec::new();
    f.write(&mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("edge:401000:taken=40100c\nedge:401000:fallthrough=401004\n"));
    assert!(text.contains("edge:401004=401011\n"));
    assert!(text.contains("jump:401002=40100c\n"));
}

#[test]
fn conditional_loop_splits_a_previously_decoded_block() {
    let program = Program::from_bytes(include_bytes!("parity/fixtures/loop.elf")).unwrap();
    let f = analyze(&program, ENTRY).unwrap();
    assert_eq!(f.blocks.len(), 3);
    assert_eq!(f.blocks[&ENTRY], block(ENTRY + 4, None, Some(ENTRY + 5)));
    let head = &f.blocks[&(ENTRY + 5)];
    assert_eq!(head.end, ENTRY + 8);
    assert_eq!(
        head.successors().collect::<Vec<_>>(),
        [ENTRY + 5, ENTRY + 9]
    );
    assert_eq!(f.return_value, Some(42));

    // The exit initially sees 42, but the back edge sets EAX to 7.
    let f = raw(&[
        0xb8, 42, 0, 0, 0, 0x74, 1, 0xc3, 0xb8, 7, 0, 0, 0, 0xeb, 0xf6,
    ]);
    assert_eq!(f.return_value, None);
    // Both paths loop, so no return is reachable.
    let f = raw(&[0x74, 0xfe, 0xeb, 0xfc]);
    assert_eq!(f.blocks.len(), 2);
    assert_eq!(f.return_value, None);
}

#[test]
fn coincident_edges_have_distinct_roles_and_one_destination() {
    let f = raw(&[0x74, 0, 0xc3]);
    assert_eq!(f.blocks.len(), 2);
    assert_eq!(f.blocks[&0], block(1, Some(2), Some(2)));
    assert_eq!(f.blocks[&0].successors().collect::<Vec<_>>(), [2]);
    let mut out = Vec::new();
    f.write(&mut out).unwrap();
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("edge:0:taken=2\nedge:0:fallthrough=2\n")
    );
}

#[test]
fn return_constants_require_agreement_across_joins_and_exits() {
    // Separate returns after MOV EAX on each arm.
    let mut exits = [0x74, 6, 0xb8, 42, 0, 0, 0, 0xc3, 0xb8, 42, 0, 0, 0, 0xc3];
    assert_eq!(raw(&exits).return_value, Some(42));
    exits[9] = 7;
    assert_eq!(raw(&exits).return_value, None);
    // A branch can bypass the assignment entirely.
    assert_eq!(raw(&[0x74, 5, 0xb8, 42, 0, 0, 0, 0xc3]).return_value, None);
    // A partial write on just one path kills the incoming constant.
    let mut join = vec![0xb8, 42, 0, 0, 0, 0x74, 2, 0xb4, 1, 0xc3];
    assert_eq!(raw(&join).return_value, None);
    // A full write after the join restores a constant for all paths.
    join.pop();
    join.extend([0xb8, 7, 0, 0, 0, 0xc3]);
    assert_eq!(raw(&join).return_value, Some(7));
}

#[test]
fn rejects_invalid_code_on_either_arm_and_overlapping_targets() {
    for (code, reason) in [
        (&[0x74, 1, 0xc3][..], "outside executable block"),
        (&[0x74, 1, 0xc3, 0xff, 0xd0], "outside executable block"),
        (&[0x74, 2, 0xf3, 0xa4, 0xc3], "control flow"),
        (&[0x74, 1, 0xb8, 0xc3, 0, 0, 0, 0xc3], "overlapping"),
    ] {
        let error = analyze(&Program::from_raw(code, 0).unwrap(), 0).unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
    }
}

#[test]
fn mips_branches_include_the_delay_slot_once() {
    let mut image = include_bytes!("parity/fixtures/mips-delay.o").to_vec();
    // BEQ or BEQL, ADDIU v0,zero,42 in the slot, NOP, JR ra, NOP.
    // Only BEQ executes the assignment on both paths.
    for (branch, expected) in [(0x10850002u32, Some(42)), (0x50850002, None)] {
        let words = [branch, 0x2402002a, 0, 0x03e00008, 0];
        image[0x40..0x54].copy_from_slice(&words.map(u32::to_be_bytes).concat());
        let f = analyze(&Program::from_bytes(&image).unwrap(), 0x10000).unwrap();
        assert_eq!(
            f.blocks[&0x10000],
            block(0x10007, Some(0x1000c), Some(0x10008))
        );
        assert_eq!(f.blocks[&0x1000c], block(0x10013, None, None));
        assert_eq!(f.instructions.len(), 3);
        assert!(f.body.contains(0x10004));
        assert!(!f.instructions.contains_key(&0x10004));
        assert_eq!(f.return_value, expected);
    }
    // A branch into its own delay slot would lift those bytes twice.
    image[0x40..0x44].copy_from_slice(&0x10850000u32.to_be_bytes());
    let error = analyze(&Program::from_bytes(&image).unwrap(), 0x10000).unwrap_err();
    assert!(error.to_string().contains("overlapping"));
}

#[test]
fn mips_call_returns_after_the_slot_in_the_caller_mode() {
    use ferrodora::analysis::Architecture;

    let mut image = include_bytes!("parity/fixtures/mips-delay.o").to_vec();
    // JALX to MIPS16e, ADDIU v0,zero,42 in its delay slot, JR ra, NOP.
    let words = [0x74000408u32, 0x2402002a, 0x03e00008, 0];
    image[0x40..0x50].copy_from_slice(&words.map(u32::to_be_bytes).concat());
    let f = analyze(&Program::from_bytes(&image).unwrap(), 0x10000).unwrap();
    assert_eq!(f.calls().collect::<Vec<_>>(), [(0x10000, 0x1020)]);
    assert_eq!(
        f.instructions[&0x10000]
            .target_context
            .unwrap()
            .architecture(),
        Architecture::Mips32Be16e
    );
    assert_eq!(
        f.instructions[&0x10008].context.architecture(),
        Architecture::Mips32Be
    );
    assert_eq!(f.instructions.len(), 2);
    assert_eq!(f.blocks[&0x10000], block(0x1000f, None, None));
    assert_eq!(f.return_value, None);
}

#[test]
fn thumb_join_requires_compatible_decode_contexts() {
    let mut image = include_bytes!("parity/fixtures/config32.pe").to_vec();
    image[0x84..0x86].copy_from_slice(&0x1c4u16.to_le_bytes());
    // BEQ skips MOVS r1,#1. Both arms reach MOVS r0,#42 and BX lr.
    image[0x200..0x208].copy_from_slice(&[0, 0xd0, 1, 0x21, 42, 0x20, 0x70, 0x47]);
    let f = analyze(&Program::from_bytes(&image).unwrap(), ENTRY).unwrap();
    assert_eq!(
        f.blocks[&ENTRY],
        block(ENTRY + 1, Some(ENTRY + 4), Some(ENTRY + 2))
    );
    assert_eq!(f.return_value, Some(42));

    // Replacing the skipped instruction with IT EQ would predicate the
    // assignment only on the fallthrough path.
    image[0x202..0x204].copy_from_slice(&[8, 0xbf]);
    let error = analyze(&Program::from_bytes(&image).unwrap(), ENTRY).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("conflicting instruction contexts")
    );
}

#[test]
fn navigation_shows_a_call_and_steps_over_it() {
    let mut project = Project::new(CALLS.to_vec(), ENTRY).unwrap();
    let mut out = vec![];
    project
        .navigate(
            &b"show\nnext\nshow\nnext\nnext\nnext\n"[..],
            &mut out,
            false,
            |_, _, _| unreachable!(),
        )
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("call:401000=401014\n"));
    assert!(text.contains("ins:401005=TEST EAX,EAX\n"));
    assert!(project.go(ENTRY + 20).is_err());
    assert_eq!(project.current().range.start(), ENTRY + 14);
}

#[test]
fn navigation_can_follow_either_arm_and_reopen_at_a_branch_target() {
    let mut project = Project::new(DIAMOND.to_vec(), ENTRY).unwrap();
    let mut out = vec![];
    project
        .navigate(
            &b"next\nnext\nshow\nhome\nnext\ntaken\nshow\n"[..],
            &mut out,
            false,
            |_, _, _| unreachable!(),
        )
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("ins:401004=MOV"));
    assert!(text.contains("ins:40100c=MOV"));
    let mut bytes = vec![];
    project.save(&mut bytes).unwrap();
    let mut reopened = Project::open(&bytes).unwrap();
    assert_eq!(reopened.current().range.start(), ENTRY + 12);
    assert_eq!(reopened.function().blocks, project.function().blocks);
    assert!(
        reopened
            .navigate(
                &b"taken\n"[..],
                &mut vec![],
                false,
                |_, _, _| unreachable!()
            )
            .is_err()
    );
    assert_eq!(reopened.current().range.start(), ENTRY + 12);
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

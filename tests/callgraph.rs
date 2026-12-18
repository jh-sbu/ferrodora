use ferrodora::analysis::{Architecture, CallGraph, discover};
use ferrodora::program::Program;

const ENTRY: u64 = 0x401000;
const CALLS: &[u8] = include_bytes!("parity/fixtures/calls.elf");

fn raw(code: &[u8]) -> CallGraph {
    discover(&Program::from_raw(code, 0).unwrap(), 0).unwrap()
}

#[test]
fn repeated_targets_share_one_function_but_keep_both_sites() {
    let graph = discover(&Program::from_bytes(CALLS).unwrap(), ENTRY).unwrap();
    let helper = ENTRY + 20;
    assert_eq!(graph.root, ENTRY);
    assert!(graph.unresolved.is_empty());
    assert_eq!(graph.functions.len(), 2);
    let caller = &graph.functions[&ENTRY];
    assert_eq!(caller.return_value, Some(42));
    assert!(!caller.body.contains(helper));
    assert_eq!(graph.functions[&helper].return_value, Some(7));
    assert_eq!(
        graph.calls().collect::<Vec<_>>(),
        [(ENTRY, ENTRY, helper), (ENTRY, ENTRY + 9, helper)]
    );
}

#[test]
fn discovers_transitive_shared_and_recursive_targets_without_symbols() {
    let program = Program::from_bytes(include_bytes!("parity/fixtures/recursive.elf")).unwrap();
    let graph = discover(&program, ENTRY).unwrap();
    let (left, right, shared) = (ENTRY + 11, ENTRY + 28, ENTRY + 40);
    assert_eq!(
        graph.functions.keys().copied().collect::<Vec<_>>(),
        [ENTRY, left, right, shared]
    );
    assert!(graph.unresolved.is_empty());
    assert_eq!(
        graph.calls().collect::<Vec<_>>(),
        [
            (ENTRY, ENTRY, left),
            (ENTRY, ENTRY + 5, shared),
            (left, left + 6, right),
            (left, left + 11, shared),
            (right, right + 6, left),
            (shared, shared + 6, shared),
        ]
    );
    // Starting inside the cycle must not pull in callers outside it.
    let graph = discover(&program, right).unwrap();
    assert_eq!(graph.functions.len(), 3);
    assert!(!graph.functions.contains_key(&ENTRY));
    assert_eq!(graph.calls().count(), 4);
}

#[test]
fn preserves_unresolved_calls_and_continues_with_other_callees() {
    let graph = raw(&[
        0xe8, 11, 0, 0, 0, // call 16 (unsupported indirect jump)
        0xe8, 9, 0, 0, 0, // call 19 (unmapped)
        0xe8, 3, 0, 0, 0, // call 18 (valid leaf)
        0xc3, 0xff, 0xe0, 0xc3,
    ]);
    assert_eq!(graph.functions.keys().copied().collect::<Vec<_>>(), [0, 18]);
    assert_eq!(graph.unresolved.len(), 2);
    assert!(graph.unresolved[&16].contains("unsupported function control flow"));
    assert!(graph.unresolved[&19].contains("outside executable block"));
    assert_eq!(
        graph.calls().collect::<Vec<_>>(),
        [(0, 0, 16), (0, 5, 19), (0, 10, 18)]
    );
    let mut text = Vec::new();
    graph.write(&mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("unresolved:13=instruction outside executable block at 0x13\n"));
    assert!(text.contains("call:0:5=13\n"));
    let mut dot = Vec::new();
    graph.write_dot(&mut dot).unwrap();
    let dot = String::from_utf8(dot).unwrap();
    assert!(dot.contains("f13 [style=dashed"));
    assert!(dot.contains("f0 -> f13 [label=\"0x5\"]"));
    assert_eq!(dot.matches(" -> ").count(), 3);
}

#[test]
fn non_executable_targets_remain_references_and_invalid_roots_fail() {
    // Redirect the first call to the mapped ELF headers.
    let mut image = CALLS.to_vec();
    image[0x1001..0x1005].copy_from_slice(&(-0x1005i32).to_le_bytes());
    let program = Program::from_bytes(&image).unwrap();
    let graph = discover(&program, ENTRY).unwrap();
    assert!(graph.unresolved[&0x400000].contains("outside executable block"));
    assert!(!graph.functions.contains_key(&0x400000));
    assert_eq!(graph.calls().next(), Some((ENTRY, ENTRY, 0x400000)));
    assert!(discover(&program, 0x400000).is_err());
}

#[test]
fn overlapping_candidates_leave_no_partial_bodies() {
    // The first callee jumps into the second and then back to the caller's
    // RET. Neither overlapping candidate should become a function.
    let graph = raw(&[
        0xe8, 6, 0, 0, 0, 0xe8, 3, 0, 0, 0, 0xc3, 0xeb, 0, 0xeb, 0xfb,
    ]);
    assert_eq!(graph.functions.len(), 1);
    for entry in [11, 13] {
        assert_eq!(
            graph.unresolved[&entry],
            "overlapping function bodies at 0xa"
        );
    }
}

#[test]
fn mips_jalx_accounts_for_delay_slots_in_each_mode() {
    let mut image = include_bytes!("parity/fixtures/mips-delay.o").to_vec();
    // JALX 0x10010, NOP, JR ra, NOP in MIPS32. The callee's JR ra
    // and NOP delay slot are both two-byte MIPS16e instructions.
    let words = [0x74004004u32, 0, 0x03e00008, 0, 0xe8206500];
    image[0x40..0x54].copy_from_slice(&words.map(u32::to_be_bytes).concat());
    let graph = discover(&Program::from_bytes(&image).unwrap(), 0x10000).unwrap();
    assert_eq!(
        graph.calls().collect::<Vec<_>>(),
        [(0x10000, 0x10000, 0x10010)]
    );
    let caller = &graph.functions[&0x10000];
    assert_eq!(caller.blocks[&caller.entry].end, 0x1000f);
    assert_eq!(caller.instructions.len(), 2);
    let callee = &graph.functions[&0x10010];
    assert_eq!(callee.blocks[&callee.entry].end, 0x10013);
    assert_eq!(callee.instructions.len(), 1);
    assert_eq!(
        callee.instructions[&callee.entry].context.architecture(),
        Architecture::Mips32Be16e
    );
}

#[test]
fn arm_blx_discovers_a_thumb_body_and_rejects_conflicting_entry_modes() {
    let mut image = include_bytes!("parity/fixtures/config32.pe").to_vec();
    image[0x84..0x86].copy_from_slice(&0x1c0u16.to_le_bytes());
    image[0x200..0x20c].copy_from_slice(&[
        0, 0, 0, 0xfa, // BLX entry+8
        0x1e, 0xff, 0x2f, 0xe1, // BX lr
        42, 0x20, 0x70, 0x47, // Thumb MOVS r0,#42 and BX lr
    ]);
    let graph = discover(&Program::from_bytes(&image).unwrap(), ENTRY).unwrap();
    let thumb = &graph.functions[&(ENTRY + 8)];
    assert_eq!(
        thumb.instructions[&thumb.entry].context.architecture(),
        Architecture::Thumb
    );
    assert_eq!(thumb.return_value, Some(42));
    assert_eq!(
        graph.functions[&ENTRY].instructions[&(ENTRY + 4)]
            .context
            .architecture(),
        Architecture::Arm32
    );

    // BLX and BL specify different modes at the same physical entry.
    // Thumb sees BX lr. A32 sees a MOV followed by BX lr.
    image[0x200..0x20c].copy_from_slice(&[1, 0, 0, 0xfa, 0, 0, 0, 0xeb, 0x1e, 0xff, 0x2f, 0xe1]);
    image[0x20c..0x214].copy_from_slice(&[0x70, 0x47, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1]);
    let error = discover(&Program::from_bytes(&image).unwrap(), ENTRY).unwrap_err();
    assert_eq!(
        error.to_string(),
        "conflicting function contexts at 0x40100c"
    );
}

#[test]
fn unresolved_targets_keep_calls_in_different_modes() {
    let mut image = include_bytes!("parity/fixtures/config32.pe").to_vec();
    image[0x84..0x86].copy_from_slice(&0x1c0u16.to_le_bytes());
    let words = [
        0xfa0003feu32, // BLX 0x402000 (unmapped)
        0xfafffbfd,    // BLX 0x400000 (non-executable headers)
        0xebfffbfc,    // BL to the headers while the first call is still queued
        0xeb000000,    // BL helper
        0xe12fff1e,    // BX lr
        0xeb0003f9,    // helper: BL 0x402000 after the first attempt failed
        0xe12fff1e,    // BX lr
    ];
    image[0x200..0x21c].copy_from_slice(&words.map(u32::to_le_bytes).concat());
    let graph = discover(&Program::from_bytes(&image).unwrap(), ENTRY).unwrap();
    assert_eq!(graph.unresolved.len(), 2);
    for target in [0x400000, 0x402000] {
        assert!(graph.unresolved[&target].contains("outside executable block"));
    }
    let helper = ENTRY + 20;
    assert_eq!(
        graph.calls().collect::<Vec<_>>(),
        [
            (ENTRY, ENTRY, 0x402000),
            (ENTRY, ENTRY + 4, 0x400000),
            (ENTRY, ENTRY + 8, 0x400000),
            (ENTRY, ENTRY + 12, helper),
            (helper, helper, 0x402000),
        ]
    );
}

#[test]
fn deep_call_chains_use_an_iterative_worklist() {
    let mut code = [0xe8, 1, 0, 0, 0, 0xc3].repeat(1024);
    code.push(0xc3);
    let graph = raw(&code);
    assert_eq!(graph.functions.len(), 1025);
    assert_eq!(graph.calls().count(), 1024);
    assert!(graph.unresolved.is_empty());
}

#[test]
fn budget_is_shared_across_the_caller_and_callee() {
    // Each function fits independently. Together they need 65,537 lifts.
    let mut code = vec![0xe8, 1, 0, 0, 0, 0xc3];
    code.extend(std::iter::repeat_n(0x90, 65_534));
    code.push(0xc3);
    let error = discover(&Program::from_raw(&code, 0).unwrap(), 0).unwrap_err();
    assert_eq!(error.to_string(), "instruction budget exceeded");
}

use ferrodora::analysis::{
    ExpressionKind::*, Function, LocalKind, STACK, StatementKind, Statements, analyze,
};
use ferrodora::pcode::Opcode::*;
use ferrodora::program::Program;
use std::process::Command;

fn raw(code: &[u8]) -> Statements {
    analyze(&Program::from_raw(code, 0).unwrap(), 0)
        .unwrap()
        .statements()
}

fn fixture(image: &[u8]) -> Function {
    analyze(&Program::from_bytes(image).unwrap(), 0x401000).unwrap()
}

fn render(s: &Statements) -> String {
    let mut bytes = vec![];
    s.write(&mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn critical_edge_updates_only_the_selected_path() {
    // mov rax,rdi / jz join / mov rax,rsi / join: ret
    let s = raw(&[0x48, 0x89, 0xf8, 0x74, 3, 0x48, 0x89, 0xf0, 0xc3]);
    assert!(s.edges[&(Some(0), 5)].is_empty());
    let taken = s.edges[&(Some(0), 8)][0];
    let other = s.edges[&(Some(5), 8)][0];
    assert_eq!(taken.local, other.local);
    assert_eq!(s.locals[&taken.local], LocalKind::Merge);
    assert_eq!(s.values[&taken.local].storage.size, 8);
    assert_eq!(s.values[&taken.value].kind, Parameter(0));
    assert_eq!(s.values[&other.value].kind, Parameter(1));
    assert!(s.values.values().all(|e| !matches!(e.kind, Phi { .. })));
    assert!(matches!(s.blocks[&8].last().unwrap().kind,
        StatementKind::Return { value: Some(id), .. } if id == taken.local));
}

#[test]
fn stack_phi_is_lowered_without_removing_memory_effects() {
    // Two stores to [rsp-8] followed by a forwarded load at the join.
    let s = raw(&[
        0x74, 0x0a, 0xc7, 0x44, 0x24, 0xf8, 42, 0, 0, 0, 0xeb, 0x08, 0xc7, 0x44, 0x24, 0xf8, 7, 0,
        0, 0, 0x8b, 0x44, 0x24, 0xf8, 0xc3,
    ]);
    let a = s.edges[&(Some(2), 20)][0];
    let b = s.edges[&(Some(12), 20)][0];
    assert_eq!(a.local, b.local);
    assert_eq!(s.values[&a.local].storage.space, STACK);
    assert_eq!(s.values[&a.local].storage.size, 4);
    assert_eq!(s.values[&a.value].kind, Constant(42));
    assert_eq!(s.values[&b.value].kind, Constant(7));
    let text = render(&s);
    assert_eq!(text.matches("STORE(").count(), 2);
    assert!(text.contains("LOAD:4("));
    assert!(text.contains(&format!("return v{}", a.local)));
}

#[test]
fn loop_at_entry_swaps_two_locals_with_one_scratch() {
    // Exchange RDI and RSI through RAX. Decrement EDX and repeat.
    let s = raw(&[
        0x48, 0x89, 0xf8, 0x48, 0x89, 0xf7, 0x48, 0x89, 0xc6, 0xff, 0xca, 0x75, 0xf3, 0x48, 0x89,
        0xf8, 0xc3,
    ]);
    let initial = &s.edges[&(None, 0)];
    assert_eq!(initial.len(), 3);
    let back = &s.edges[&(Some(0), 0)];
    assert_eq!(back.len(), 4);
    assert!(s.edges[&(Some(0), 13)].is_empty());
    let mut state = std::collections::BTreeMap::new();
    for a in initial {
        let Parameter(index) = s.values[&a.value].kind else {
            panic!()
        };
        state.insert(a.local, index);
    }
    let before = state.clone();
    for a in back {
        assert_eq!(
            s.values[&a.local].storage.size,
            s.values[&a.value].storage.size
        );
        match s.values[&a.value].kind {
            Local => {
                state.insert(a.local, state[&a.value]);
            }
            Op(IntSub) => assert_eq!(state[&a.local], 2),
            _ => panic!(),
        }
    }
    for (id, index) in before {
        if index < 2 {
            assert_eq!(state[&id], 1 - index);
        }
    }
    assert_eq!(
        s.locals
            .values()
            .filter(|&&k| k == LocalKind::Scratch)
            .count(),
        1
    );
}

#[test]
fn shared_arithmetic_is_assigned_once_at_its_definition() {
    // mov rax,rdi / add rax,rsi / mov [rdx],rax / ret
    let s = raw(&[0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0x48, 0x89, 0x02, 0xc3]);
    let block = &s.blocks[&0];
    let StatementKind::Assign(a) = block[0].kind else {
        panic!()
    };
    assert_eq!(block[0].pc, 3);
    assert_eq!(s.locals[&a.local], LocalKind::Temporary);
    assert_eq!(s.values[&a.value].kind, Op(IntAdd));
    let StatementKind::Effect(store) = &block[1].kind else {
        panic!()
    };
    assert_eq!(store.opcode, Store);
    assert_eq!(store.inputs[2], a.local);
    assert!(render(&s).contains(&format!("return v{}", a.local)));
    assert_eq!(render(&s).matches("INT_ADD").count(), 1);
}

#[test]
fn load_result_stays_before_a_store_and_void_return_has_no_value() {
    // mov rax,[rdi] / mov [rdi],rsi / add rax,rax / ret
    let s = raw(&[0x48, 0x8b, 0x07, 0x48, 0x89, 0x37, 0x48, 0x01, 0xc0, 0xc3]);
    let block = &s.blocks[&0];
    let StatementKind::Effect(load) = &block[0].kind else {
        panic!()
    };
    assert_eq!(load.opcode, Load);
    let id = load.result.unwrap();
    assert_eq!(s.locals[&id], LocalKind::Result);
    assert!(matches!(&block[1].kind, StatementKind::Effect(e) if e.opcode == Store));
    assert!(render(&s).contains(&format!("return INT_ADD:8(v{id}, v{id})")));
    let s = raw(&[0xc3]);
    assert!(matches!(
        s.blocks[&0].last().unwrap().kind,
        StatementKind::Return { value: None, .. }
    ));
    assert!(render(&s).ends_with("return\n"));
}

#[test]
fn observe_call_results_and_keep_alternative_inputs_as_evidence() {
    // Both branches set EDI before calling the same target.
    let s = raw(&[
        0x74, 7, 0xbf, 1, 0, 0, 0, 0xeb, 5, 0xbf, 2, 0, 0, 0, 0xe8, 0x20, 0, 0, 0, 0xc3,
    ]);
    let StatementKind::Call { effect, results } = &s.blocks[&14][1].kind else {
        panic!()
    };
    assert_eq!(effect.opcode, Call);
    assert_eq!(effect.inputs.len(), 1);
    assert_eq!(effect.possible_inputs.len(), 2);
    assert_eq!(results.len(), 1);
    let id = results[0];
    assert_eq!(s.locals[&id], LocalKind::CallResult);
    assert_eq!(s.values[&id].storage.size, 8);
    assert!(render(&s).ends_with(&format!("return v{id}\n")));

    // An indirect call through RDI followed by a read of caller-saved RSI.
    let s = raw(&[0xff, 0xd7, 0x48, 0x89, 0xf0, 0xc3]);
    assert!(
        s.blocks[&0].iter().any(|stmt| matches!(&stmt.kind,
        StatementKind::Call { effect, results } if effect.opcode == Callind && results.is_empty()))
    );
    assert!(render(&s).contains("return unknown@0x0."));
}

#[test]
fn switch_keeps_distinct_edges_and_all_returns() {
    let f = fixture(include_bytes!("parity/fixtures/relative.elf"));
    let s = f.statements();
    for (&start, block) in &f.blocks {
        for next in block.successors() {
            assert!(s.edges.contains_key(&(Some(start), next)));
        }
    }
    let text = render(&s);
    assert_eq!(text.matches("return ").count(), 4);
    assert_eq!(text.matches("BRANCHIND(").count(), 1);
}

#[test]
fn cli_matches_api_and_recovery_does_not_mutate_ssa() {
    let f = fixture(include_bytes!("parity/fixtures/loop.elf"));
    let mut before = vec![];
    f.ssa.write(&mut before).unwrap();
    let text = render(&f.statements());
    let mut after = vec![];
    f.ssa.write(&mut after).unwrap();
    assert_eq!(before, after);
    assert!(!text.contains("phi"));
    assert!(text.contains("INT_SUB:4("));
    assert!(text.contains("return 0x2a:8"));
    let cli = Command::new(env!("CARGO_BIN_EXE_ferrodora"))
        .args([
            "analyze",
            "--statements",
            "tests/parity/fixtures/loop.elf",
            "0x401000",
        ])
        .output()
        .unwrap();
    assert!(cli.status.success());
    assert_eq!(cli.stdout, text.as_bytes());
}

#[test]
fn repeated_conditional_writes_do_not_duplicate_unknown_sources() {
    // Self-cmov folds completely without emitting CBRANCH or unknown@.
    let mut same = vec![0x48, 0x89, 0xf8];
    for _ in 0..16 {
        same.extend([0x48, 0x0f, 0x44, 0xc0]);
    }
    same.push(0xc3);
    let text = render(&raw(&same));
    assert_eq!(text.matches("unknown@").count(), 0);
    assert_eq!(text.matches("CBRANCH(").count(), 0);
    assert!(text.contains("return arg0:8"), "{text}");

    // Repeated distinct cmovz rax, rsi lowers linearly to select ops.
    let mut distinct = vec![0x48, 0x89, 0xf8];
    for _ in 0..16 {
        distinct.extend([0x48, 0x0f, 0x44, 0xc6]);
    }
    distinct.push(0xc3);
    let text = render(&raw(&distinct));
    assert_eq!(text.matches("unknown@").count(), 0);
    assert_eq!(text.matches("CBRANCH(").count(), 0);
    assert_eq!(text.matches("select:8(").count(), 16, "{text}");

    // Repeated partial-register updates still name each clobber once.
    let mut partial = vec![0x48, 0x89, 0xf8];
    for _ in 0..16 {
        partial.extend([0x88, 0xf0]); // mov al, dh
    }
    partial.push(0xc3);
    let text = render(&raw(&partial));
    assert_eq!(text.matches("unknown@").count(), 1, "{text}");
}

#[test]
fn deep_inline_expression_on_a_loop_edge_is_iterative() {
    // Store the old RDI, update RDI for the back edge only, count down ESI.
    let mut code = vec![0x48, 0x89, 0x3a];
    for _ in 0..2_000 {
        code.extend([0x48, 0x83, 0xc7, 1]);
    }
    code.extend([0xff, 0xce, 0x0f, 0x85]);
    code.extend((-(code.len() as i32 + 4)).to_le_bytes());
    code.push(0xc3);
    let s = raw(&code);
    let back = &s.edges[&(Some(0), 0)];
    assert_eq!(back.len(), 2);
    assert!(back.iter().any(|a| s.values[&a.value].kind == Op(IntAdd)));
    assert_eq!(render(&s).matches("INT_ADD:8").count(), 2_000);
}

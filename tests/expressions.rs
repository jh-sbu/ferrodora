use ferrodora::analysis::{ExpressionKind::*, Expressions, Function, analyze};
use ferrodora::pcode::Opcode::*;
use ferrodora::program::Program;
use std::process::Command;

fn raw(code: &[u8]) -> Expressions {
    analyze(&Program::from_raw(code, 0).unwrap(), 0)
        .unwrap()
        .expressions()
}

fn fixture(image: &[u8]) -> Function {
    analyze(&Program::from_bytes(image).unwrap(), 0x401000).unwrap()
}

fn render(expr: &Expressions) -> String {
    let mut bytes = vec![];
    expr.write(&mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn remove_copies_and_dead_flags_but_keep_arithmetic_widths() {
    // mov eax,edi / add eax,esi / add eax,0 / ret narrows the bare ZEXT return to 32 bits.
    let e = raw(&[0x89, 0xf8, 0x01, 0xf0, 0x83, 0xc0, 0, 0xc3]);
    assert!(e.temporaries.is_empty());
    let sum = &e.values[&e.returns[&7]];
    assert_eq!(sum.kind, Op(IntAdd));
    assert_eq!(sum.storage.size, 4);
    assert_eq!(e.values[&sum.inputs[0]].kind, Parameter(0));
    assert_eq!(e.values[&sum.inputs[1]].kind, Parameter(1));
    assert!(
        e.values
            .values()
            .all(|v| !matches!(v.kind, Op(Copy | Popcount | IntCarry)))
    );
    assert!(render(&e).contains("result = INT_ADD:4(arg0:4, arg1:4)"));
    // Adding into 64-bit RAX keeps the 32-to-64 zero extension observable.
    let wide = raw(&[0x89, 0xf8, 0x01, 0xf0, 0x48, 0x01, 0xd0, 0xc3]);
    assert!(render(&wide).contains("INT_ZEXT:8(INT_ADD:4(arg0:4, arg1:4))"));
    let e = raw(&[0x48, 0x63, 0xc7, 0xc3]); // movsxd rax,edi
    assert_eq!(e.values[&e.returns[&3]].kind, Op(IntSext));
    assert!(raw(&[0xc3]).returns.is_empty());
}

#[test]
fn name_shared_computation_once_across_effect_and_result() {
    // mov rax,rdi / add rax,rsi / mov [rdx],rax / ret
    let e = raw(&[0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0x48, 0x89, 0x02, 0xc3]);
    let result = e.returns[&9];
    assert_eq!(e.temporaries.iter().copied().collect::<Vec<_>>(), [result]);
    let store = e.effects.values().find(|v| v.opcode == Store).unwrap();
    assert_eq!(store.inputs[2], result);
    assert_eq!(render(&e).matches("INT_ADD").count(), 1);
}

#[test]
fn load_stays_before_intervening_store_even_with_repeated_uses() {
    // mov rax,[rdi] / mov [rdi],rsi / add rax,rax / ret
    let e = raw(&[0x48, 0x8b, 0x07, 0x48, 0x89, 0x37, 0x48, 0x01, 0xc0, 0xc3]);
    let mut effects = e.effects.iter();
    let (&site, load) = effects.next().unwrap();
    assert_eq!(load.opcode, Load);
    let id = load.result.unwrap();
    assert_eq!(
        e.values[&id].kind,
        Result {
            pc: site.0,
            index: site.1
        }
    );
    assert_eq!(effects.next().unwrap().1.opcode, Store);
    assert_eq!(e.values[&e.returns[&9]].inputs, [id, id]);
    assert_eq!(render(&e).matches(&format!("%{id} = LOAD")).count(), 1);
}

#[test]
fn direct_ram_effects_keep_the_address_after_forwarding() {
    // mov [rip+0x1000],edi / mov eax,[rip+0xffa] / ret
    let e = raw(&[0x89, 5, 0, 0x10, 0, 0, 0x8b, 5, 0xfa, 0xf, 0, 0, 0xc3]);
    let text = render(&e);
    assert!(text.contains("-> ram[0x1006]"), "{text}");
    assert!(text.contains("read[0]=ram[0x1006]:4"), "{text}");
}

#[test]
fn stack_forwarding_keeps_subregister_extract_and_memory_operations() {
    // mov [rsp-8],rdi / mov eax,[rsp-4] / ret
    let e = raw(&[0x48, 0x89, 0x7c, 0x24, 0xf8, 0x8b, 0x44, 0x24, 0xfc, 0xc3]);
    let text = render(&e);
    assert!(text.contains("STORE(0x0:4, sp-0x8:8, arg0:8)"), "{text}");
    assert!(text.contains("LOAD:4(0x0:4, sp-0x4:8)"));
    assert!(text.contains("result = extract[32]:4(arg0:8)"));

    // A wider load after a partial store has no exact reaching definition.
    let e = raw(&[0x89, 0x7c, 0x24, 0xf8, 0x48, 0x8b, 0x44, 0x24, 0xf8, 0xc3]);
    assert!(matches!(
        e.values[&e.returns[&9]].kind,
        Result { pc: 4, .. }
    ));
}

#[test]
fn possible_call_inputs_keep_alternatives_and_are_scoped_to_each_call() {
    // Both branches set EDI before the first call. The second sets it anew.
    let e = raw(&[
        0x74, 7, 0xbf, 1, 0, 0, 0, 0xeb, 5, 0xbf, 2, 0, 0, 0, 0xe8, 0x20, 0, 0, 0, 0xbf, 3, 0, 0,
        0, 0xe8, 0x20, 0, 0, 0, 0xc3,
    ]);
    let args: Vec<Vec<_>> = e
        .effects
        .values()
        .filter(|v| v.opcode == Call)
        .map(|call| {
            call.possible_inputs
                .iter()
                .map(|&(reg, id)| {
                    assert_eq!(reg.offset, 0x38);
                    let Constant(n) = e.values[&id].kind else {
                        panic!()
                    };
                    n
                })
                .collect()
        })
        .collect();
    assert_eq!(args.len(), 2);
    assert!(args[0].contains(&1) && args[0].contains(&2));
    assert_eq!(args[1], [3]);
    assert_eq!(e.values[&e.returns[&29]].kind, Clobber { pc: 24 });
}

#[test]
fn nested_invariant_joins_disappear_even_when_the_outer_phi_is_built_first() {
    // Two joins at offsets 6 and 8. Every path passes the same RDI through.
    let e = raw(&[0x74, 6, 0x74, 2, 0xeb, 0, 0xeb, 0, 0x48, 0x89, 0xf8, 0xc3]);
    assert_eq!(e.values[&e.returns[&11]].kind, Parameter(0));
    assert!(e.temporaries.is_empty());
}

#[test]
fn loop_carried_phi_keeps_its_back_edge_and_folds_the_zero_flag() {
    let f = fixture(include_bytes!("parity/fixtures/loop.elf"));
    let e = f.expressions();
    assert_eq!(e.temporaries.len(), 1);
    let phi = *e.temporaries.first().unwrap();
    assert_eq!(
        e.values[&phi].kind,
        Phi {
            block: 0x401005,
            predecessors: vec![Some(0x401000), Some(0x401005)]
        }
    );
    let update = &e.values[&e.values[&phi].inputs[1]];
    assert_eq!(update.kind, Op(IntSub));
    assert_eq!(update.inputs[0], phi);
    let branch = e.effects.values().find(|v| v.opcode == Cbranch).unwrap();
    let cond = &e.values[&branch.inputs[1]];
    assert_eq!(cond.kind, Op(IntNotequal));
    assert_eq!(cond.inputs[0], phi);
    assert_eq!(e.values[&cond.inputs[1]].kind, Constant(1));
    assert_eq!(e.values[&e.returns[&0x401009]].kind, Constant(42));
    assert_eq!(render(&e), render(&f.expressions()));
}

#[test]
fn switch_expression_keeps_signed_load_and_unsigned_range_guard() {
    let e = fixture(include_bytes!("parity/fixtures/relative.elf")).expressions();
    let text = render(&e);
    assert!(text.contains("INT_LESSEQUAL:1(0x4:4, arg0:4)"));
    assert!(text.contains("INT_MULT:8(INT_ZEXT:8(arg0:4), 0x4:8)"));
    assert!(text.contains("BRANCHIND(INT_ADD:8(INT_SEXT:8(%"));
    assert_eq!(e.returns.len(), 4);
}

#[test]
fn cli_matches_api_and_preserves_original_ssa() {
    let f = fixture(include_bytes!("parity/fixtures/diamond.elf"));
    let mut before = vec![];
    f.ssa.write(&mut before).unwrap();
    let text = render(&f.expressions());
    let mut after = vec![];
    f.ssa.write(&mut after).unwrap();
    assert_eq!(before, after);
    assert!(text.contains("CBRANCH(0x40100c:8, INT_EQUAL:1(arg0:4, 0x0:4))"));
    assert!(text.contains("result = 0x2a:8"));
    assert!(!text.contains("phi"));
    let cli = Command::new(env!("CARGO_BIN_EXE_ferrodora"))
        .args([
            "analyze",
            "--expressions",
            "tests/parity/fixtures/diamond.elf",
            "0x401000",
        ])
        .output()
        .unwrap();
    assert!(cli.status.success());
    assert_eq!(cli.stdout, text.as_bytes());
}

#[test]
fn deep_single_use_chain_does_not_recurse_or_retain_flag_temporaries() {
    let mut code = vec![0x48, 0x89, 0xf8]; // mov rax,rdi
    for _ in 0..2_000 {
        code.extend([0x48, 0x83, 0xc0, 1]); // add rax,1
    }
    code.push(0xc3);
    let e = raw(&code);
    assert!(e.temporaries.is_empty());
    assert_eq!(render(&e).matches("INT_ADD:8").count(), 2_000);
}

use ferrodora::analysis::{Function, LocalKind, RAM, RecoveredType, STACK, TypeKind::*, analyze};
use ferrodora::program::Program;
use std::process::Command;

fn raw(code: &[u8]) -> Function {
    analyze(&Program::from_raw(code, 0).unwrap(), 0).unwrap()
}

fn ptr(size: u32, access: Option<u32>) -> RecoveredType {
    RecoveredType {
        size,
        kind: Pointer {
            space: RAM,
            pointee_size: access,
        },
    }
}

#[test]
fn signedness_uses_live_flags_only_and_preserves_predicate_widths() {
    // cmp edi,esi / setl or setb al / movzx eax,al / ret
    for (set, kind) in [(0x9c, Signed), (0x92, Unsigned)] {
        let f = raw(&[0x39, 0xf7, 0x0f, set, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]);
        let t = f.types();
        assert_eq!(t.parameters, [RecoveredType { size: 4, kind }; 2]);
        assert_eq!(
            t.return_type,
            Some(RecoveredType {
                size: 1,
                kind: Bool
            })
        );
        assert!(f.decompile().starts_with("_Bool sub_0("));
    }
    // test edi,edi / sets al / movzx eax,al / ret
    let f = raw(&[0x85, 0xff, 0x0f, 0x98, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]);
    assert_eq!(f.types().parameters[0].kind, Signed);
    assert!(f.decompile().starts_with("_Bool sub_0(int32_t arg0)"));
}

#[test]
fn extensions_and_arithmetic_keep_widths_and_fall_back_on_conflict() {
    // Sign-extend two 32-bit arguments before adding them.
    let f = raw(&[0x48, 0x63, 0xc7, 0x48, 0x63, 0xce, 0x48, 1, 0xc8, 0xc3]);
    assert_eq!(
        f.types().return_type,
        Some(RecoveredType {
            size: 8,
            kind: Signed
        })
    );
    let c = f.decompile();
    assert!(
        c.starts_with("int64_t sub_0(int32_t arg0, int32_t arg1)"),
        "{c}"
    );
    assert!(c.contains("((uint64_t)(int32_t)arg1)"));
    // Sign- and zero-extend the same input. Both conversions must survive.
    let f = raw(&[0x48, 0x63, 0xc7, 0x89, 0xfa, 0x48, 1, 0xd0, 0xc3]);
    assert_eq!(f.types().parameters[0].kind, Unknown);
    assert_eq!(f.types().return_type.unwrap().kind, Unknown);
    let c = f.decompile();
    assert!(
        c.contains("((uint64_t)(int32_t)arg0)") && c.contains("((uint64_t)arg0)"),
        "{c}"
    );
}

#[test]
fn rereading_a_subregister_does_not_use_the_implicit_extension() {
    // mov eax,edi / movsxd rax,eax / ret
    let f = raw(&[0x89, 0xf8, 0x48, 0x63, 0xc0, 0xc3]);
    assert_eq!(f.types().parameters[0].kind, Signed);
    assert!(f.decompile().starts_with("int64_t sub_0(int32_t arg0)"));
    // Bare mov eax,edi; ret narrows to 32-bit EAX; adding into 64-bit RAX makes
    // the 32-to-64 zero extension observable.
    assert_eq!(
        raw(&[0x89, 0xf8, 0xc3]).types().parameters[0],
        RecoveredType {
            size: 4,
            kind: Unknown
        }
    );
    assert_eq!(
        raw(&[0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3])
            .types()
            .parameters[0]
            .kind,
        Unsigned
    );
}

#[test]
fn stack_addresses_have_independent_access_widths() {
    // lea rax,[rsp-8] / ret. The return address load uses a different slot.
    let f = raw(&[0x48, 0x8d, 0x44, 0x24, 0xf8, 0xc3]);
    assert_eq!(f.types().return_type, Some(ptr(8, None)));
    assert!(f.decompile().starts_with("void *sub_0(void)"));
}

#[test]
fn a_predicate_phi_never_narrows_an_arbitrary_byte_or_integer() {
    // Return a widened equality test on one arm and a literal on the other.
    for n in [0, 1, 2, 255] {
        let f = raw(&[
            0x85, 0xd2, 0x74, 10, 0x85, 0xff, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xeb, 5, 0xb8, n,
            0, 0, 0, 0xc3,
        ]);
        let id = f.ssa.returns[&19];
        let t = f.types();
        assert_eq!(t.values[id].unwrap().kind == Bool, n <= 1);
        assert_eq!(t.return_type, t.values[id]);
        assert_eq!(f.decompile().contains("_Bool v"), n <= 1);
    }
    // A zero test does not imply that its operand is boolean.
    let f = raw(&[0x85, 0xff, 0x74, 1, 0xc3, 0xc3]);
    assert_eq!(f.types().parameters[0].kind, Unknown);
    assert_eq!(f.types().return_type, None);
}

#[test]
fn incompatible_return_sites_do_not_depend_on_visit_order() {
    // One branch returns a sign extension, the other a zero extension.
    let f = raw(&[
        0x85, 0xd2, 0x74, 4, 0x48, 0x63, 0xc7, 0xc3, 0x89, 0xf0, 0xc3,
    ]);
    let t = f.types();
    assert_eq!(t.values[f.ssa.returns[&7]].unwrap().kind, Signed);
    assert_eq!(t.values[f.ssa.returns[&10]].unwrap().kind, Unsigned);
    assert_eq!(t.return_type.unwrap().kind, Unknown);
    assert!(
        f.decompile()
            .starts_with("uint64_t sub_0(int32_t arg0, uint32_t arg1,")
    );
}

#[test]
fn addresses_propagate_through_offsets_but_not_into_indexes_or_values() {
    // mov rax,[rdi+rsi*8] / ret
    let f = raw(&[0x48, 0x8b, 4, 0xf7, 0xc3]);
    let t = f.types();
    assert_eq!(t.parameters[0], ptr(8, Some(8)));
    assert_eq!(t.parameters[1].kind, Unknown);
    assert_eq!(t.return_type.unwrap().kind, Unknown);
    // Load, then return the base plus a byte displacement.
    let f = raw(&[0x48, 0x8b, 7, 0x48, 0x89, 0xf8, 0x48, 0x83, 0xc0, 8, 0xc3]);
    let c = f.decompile();
    assert!(c.starts_with("uint64_t *sub_0(uint64_t *arg0)"), "{c}");
    assert!(c.contains("(uintptr_t)arg0 + 0x8"), "{c}");
    // Two access sizes still prove an address, with no unique pointee width.
    let f = raw(&[0x48, 0x8b, 7, 0x0f, 0xb6, 0x47, 4, 0xc3]);
    assert_eq!(f.types().parameters[0], ptr(8, None));
    assert!(f.decompile().contains("void *arg0"));
}

#[test]
fn memory_phi_reaches_both_stored_inputs_and_the_load_is_signed() {
    // Save either pointer at sp-8, reload it, then MOVSXD RAX,[RAX].
    let f = raw(&[
        0x85, 0xd2, 0x74, 7, 0x48, 0x89, 0x7c, 0x24, 0xf8, 0xeb, 5, 0x48, 0x89, 0x74, 0x24, 0xf8,
        0x48, 0x8b, 0x44, 0x24, 0xf8, 0x48, 0x63, 0, 0xc3,
    ]);
    let t = f.types();
    assert_eq!(t.parameters[..2], [ptr(8, Some(4)); 2]);
    let s = f.statements();
    let (&id, _) = s
        .locals
        .iter()
        .find(|&(&id, kind)| *kind == LocalKind::Merge && s.values[&id].storage.space == STACK)
        .unwrap();
    assert_eq!(t.values[id], Some(ptr(8, Some(4))));
    let c = f.decompile();
    assert!(c.contains(&format!("uint32_t *v{id};")), "{c}");
    assert!(
        c.contains("int32_t v") && c.contains("store64((sp - 0x8), (uintptr_t)arg1)"),
        "{c}"
    );
}

#[test]
fn pointer_cycles_type_the_entry_and_scratch_locals() {
    // Swap two pointers while counting down, then load through one of them.
    let f = raw(&[
        0x48, 0x89, 0xf8, 0x48, 0x89, 0xf7, 0x48, 0x89, 0xc6, 0xff, 0xca, 0x75, 0xf3, 0x48, 0x8b,
        7, 0xc3,
    ]);
    assert_eq!(f.types().parameters[..2], [ptr(8, Some(8)); 2]);
    let s = f.statements();
    let scratch = s
        .locals
        .iter()
        .find(|&(_, k)| *k == LocalKind::Scratch)
        .unwrap()
        .0;
    let c = f.decompile();
    assert!(c.contains(&format!("uint64_t *v{scratch};")), "{c}");
    assert!(c.contains(&format!("v{scratch} = v")));
}

#[test]
fn stack_parameters_use_target_width_and_keep_abi_gaps() {
    // SysV AMD64 seventh argument, then x86 cdecl first argument.
    let f = raw(&[0x48, 0x8b, 0x44, 0x24, 8, 0x8b, 0, 0xc3]);
    let t = f.types();
    assert_eq!(t.parameters[6], ptr(8, Some(4)));
    assert!(t.parameters[..6].iter().all(|p| p.kind == Unknown));
    let mut pe = include_bytes!("parity/fixtures/config32.pe").to_vec();
    pe[0x200..0x207].copy_from_slice(&[0x8b, 0x44, 0x24, 4, 0x8b, 0, 0xc3]);
    let f = analyze(&Program::from_bytes(&pe).unwrap(), 0x401000).unwrap();
    assert_eq!(f.types().parameters, [ptr(4, Some(4))]);
    assert!(
        f.decompile()
            .starts_with("uint32_t sub_401000(uint32_t *arg0)")
    );
}

#[test]
fn pointer_results_of_calls_and_loads_keep_their_effects() {
    // call / mov rax,[rax] / mov rax,[rax] / ret
    let f = raw(&[0xe8, 8, 0, 0, 0, 0x48, 0x8b, 0, 0x48, 0x8b, 0, 0xc3]);
    let c = f.decompile();
    assert_eq!(c.matches("uint64_t *v").count(), 2, "{c}");
    assert_eq!(
        c.matches("(uint64_t *)(uintptr_t)sub_d()").count(),
        1,
        "{c}"
    );
    assert_eq!(c.matches("load64(").count(), 2);
    assert!(c.contains("(uint64_t *)(uintptr_t)load64("));
}

#[test]
fn types_cli_matches_ssa_ids_and_leaves_analysis_unchanged() {
    let path = "tests/parity/fixtures/relative.elf";
    let f = analyze(
        &Program::from_bytes(include_bytes!("parity/fixtures/relative.elf")).unwrap(),
        0x401000,
    )
    .unwrap();
    let before = f.statements();
    let t = f.types();
    assert_eq!(t, f.types());
    assert_eq!(f.statements(), before);
    assert_eq!(t.values.len(), f.ssa.values.len());
    for (v, ty) in f.ssa.values.iter().zip(&t.values) {
        assert_eq!(v.storage.map(|s| s.size), ty.map(|t| t.size));
    }
    let mut output = vec![];
    t.write(&mut output).unwrap();
    assert!(output.starts_with(b"arg0 unsigned:4\n"));
    assert!(String::from_utf8_lossy(&output).contains("pointer(space=0,access="));
    let cli = Command::new(env!("CARGO_BIN_EXE_ferrodora"))
        .args(["analyze", "--types", path, "0x401000"])
        .output()
        .unwrap();
    assert!(cli.status.success() && cli.stderr.is_empty());
    assert_eq!(cli.stdout, output);
}

#[test]
fn sysv_byte_results_require_a_proven_predicate_at_every_exit() {
    // cmp edi,esi / setb al / optional and al,1 / ret
    for tail in [vec![0xc3], vec![0x24, 1, 0xc3]] {
        let mut code = vec![0x39, 0xf7, 0x0f, 0x92, 0xc0];
        code.extend(tail);
        let f = raw(&code);
        assert_eq!(
            f.types().return_type,
            Some(RecoveredType {
                size: 1,
                kind: Bool
            })
        );
        assert_eq!(
            f.signature.as_ref().unwrap().return_register.unwrap().name,
            "AL"
        );
        assert!(f.decompile().contains("return (arg0 < arg1);"));
    }
    // mov al,dil, setb ah, a non-identity mask, an independent high
    // byte in EAX and a second full-width exit.
    for code in [
        vec![0x40, 0x88, 0xf8, 0xc3],
        vec![0x39, 0xf7, 0x0f, 0x92, 0xc4, 0xc3],
        vec![0x39, 0xf7, 0x0f, 0x92, 0xc0, 0x24, 2, 0xc3],
        vec![0xb8, 0, 1, 0, 0, 0x39, 0xf7, 0x0f, 0x92, 0xc0, 0xc3],
        vec![
            0x39, 0xf7, 0x74, 4, 0x0f, 0x92, 0xc0, 0xc3, 0x48, 0x89, 0xf8, 0xc3,
        ],
    ] {
        let f = raw(&code);
        assert_eq!(
            f.signature.as_ref().unwrap().return_register.unwrap().name,
            "RAX"
        );
        assert_ne!(f.types().return_type.unwrap().kind, Bool);
    }
}

#[test]
fn integer_add_and_subtract_default_to_signed_but_keep_explicit_evidence() {
    // mov rax,rdi / add or sub rax,rsi / ret
    for op in [0x01, 0x29] {
        let f = raw(&[0x48, 0x89, 0xf8, 0x48, op, 0xf0, 0xc3]);
        assert_eq!(
            f.types().parameters,
            [RecoveredType {
                size: 8,
                kind: Signed
            }; 2]
        );
        assert_eq!(f.types().return_type.unwrap().kind, Signed);
    }
    // Zero-extend both arguments before adding.
    let f = raw(&[0x89, 0xf8, 0x89, 0xf1, 0x48, 1, 0xc8, 0xc3]);
    assert_eq!(f.types().return_type.unwrap().kind, Unsigned);
}

#[test]
fn double_width_division_shifts_and_signed_comparisons_recover_types_and_widths() {
    // mov rax,rdi / cqo / idiv rsi / ret
    let f = raw(&[0x48, 0x89, 0xf8, 0x48, 0x99, 0x48, 0xf7, 0xfe, 0xc3]);
    let t = f.types();
    assert_eq!(
        t.parameters,
        [RecoveredType {
            size: 8,
            kind: Signed
        }; 2]
    );
    assert_eq!(
        t.return_type,
        Some(RecoveredType {
            size: 8,
            kind: Signed
        })
    );
    let c = f.decompile();
    assert!(
        c.contains("((uint64_t)((int64_t)arg0 / (int64_t)arg1))"),
        "{c}"
    );

    // mov rax,rdi / xor edx,edx / div rsi / mov rax,rdx / ret
    let f = raw(&[
        0x48, 0x89, 0xf8, 0x31, 0xd2, 0x48, 0xf7, 0xf6, 0x48, 0x89, 0xd0, 0xc3,
    ]);
    let t = f.types();
    assert_eq!(
        t.parameters,
        [RecoveredType {
            size: 8,
            kind: Unsigned
        }; 2]
    );
    assert_eq!(
        t.return_type,
        Some(RecoveredType {
            size: 8,
            kind: Unsigned
        })
    );
    assert!(f.decompile().contains("arg0 % arg1"));

    // mov rax,rdi / mov ecx,esi / sar rax,cl / ret
    let f = raw(&[0x48, 0x89, 0xf8, 0x89, 0xf1, 0x48, 0xd3, 0xf8, 0xc3]);
    let t = f.types();
    assert_eq!(
        t.parameters,
        [
            RecoveredType {
                size: 8,
                kind: Signed
            },
            RecoveredType {
                size: 1,
                kind: Unsigned
            },
        ]
    );
    assert_eq!(
        t.return_type,
        Some(RecoveredType {
            size: 8,
            kind: Signed
        })
    );

    // cmp edi,esi / setle al / movzx eax,al / ret
    let f = raw(&[0x39, 0xf7, 0x0f, 0x9e, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]);
    assert_eq!(
        f.types().parameters,
        [RecoveredType {
            size: 4,
            kind: Signed
        }; 2]
    );
    let c = f.decompile();
    assert!(
        c.starts_with("_Bool sub_0(int32_t arg0, int32_t arg1)")
            && c.contains("((int32_t)arg0 <= (int32_t)arg1)"),
        "{c}"
    );
}

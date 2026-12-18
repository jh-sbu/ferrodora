use ferrodora::analysis::{Function, StackSlotKind, analyze};
use ferrodora::program::Program;

fn raw(bytes: &[u8]) -> Function {
    analyze(&Program::from_raw(bytes, 0).unwrap(), 0).unwrap()
}

fn assert_bidirectional(f: &Function) {
    let values = &f.ssa.values;
    for (id, v) in values.iter().enumerate() {
        for &input in &v.inputs {
            assert!(
                values[input].users.contains(&id),
                "missing user {id} on input {input}"
            );
        }
        for &user in &v.users {
            assert!(
                values[user].inputs.contains(&id),
                "missing input {id} on user {user}"
            );
        }
    }
}

#[test]
fn stack_frame_forwards_locals_through_frame_pointer() {
    // push rbp
    // mov rbp, rsp
    // sub rsp, 0x10
    // mov dword ptr [rbp - 4], 42
    // mov eax, dword ptr [rbp - 4]
    // add rsp, 0x10
    // pop rbp
    // ret
    let code = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
        0xc7, 0x45, 0xfc, 42, 0, 0, 0, // mov dword [rbp-4], 42
        0x8b, 0x45, 0xfc, // mov eax, [rbp-4]
        0x48, 0x83, 0xc4, 0x10, // add rsp, 0x10
        0x5d, // pop rbp
        0xc3, // ret
    ];
    let f = raw(&code);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(42));
    assert!(f.frame.balanced());
    assert!(!f.frame.escaped);
    assert_eq!(f.frame.min_offset, -0x18);
    assert_eq!(f.frame.max_offset, 0);
    assert!(f.frame.slots.iter().any(|s| {
        s.offset == -0x0c
            && s.size == 4
            && s.kind == StackSlotKind::Local
            && s.writes == [8]
            && s.reads == [15]
    }));
    assert!(
        f.frame
            .slots
            .iter()
            .any(|s| { s.offset == 0 && s.size == 8 && s.kind == StackSlotKind::ReturnAddress })
    );
}

#[test]
fn stack_slot_phis_merge_across_branches_and_loops() {
    // Diamond: both arms write 42 to [rsp - 8], join reads [rsp - 8].
    // 0:  74 0a                    jz +10 (12)
    // 2:  c7 44 24 f8 2a 00 00 00  mov dword [rsp-8], 42
    // 10: eb 08                    jmp +8 (20)
    // 12: c7 44 24 f8 2a 00 00 00  mov dword [rsp-8], 42
    // 20: 8b 44 24 f8              mov eax, [rsp-8]
    // 24: c3                       ret
    let mut diamond = [
        0x74, 0x0a, 0xc7, 0x44, 0x24, 0xf8, 42, 0, 0, 0, 0xeb, 0x08, 0xc7, 0x44, 0x24, 0xf8, 42, 0,
        0, 0, 0x8b, 0x44, 0x24, 0xf8, 0xc3,
    ];
    let f = raw(&diamond);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(42));

    // Disagreeing arms make the merged stack slot unknown.
    diamond[16] = 7;
    let f = raw(&diamond);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, None);

    // Loop: [rsp - 8] = 42 before loop, untouched in loop, loaded after loop.
    // 0:  c7 44 24 f8 2a 00 00 00  mov dword [rsp-8], 42
    // 8:  ff cf                    dec edi
    // 10: 75 fc                    jnz -4 (8)
    // 12: 8b 44 24 f8              mov eax, [rsp-8]
    // 16: c3                       ret
    let loop_code = [
        0xc7, 0x44, 0x24, 0xf8, 42, 0, 0, 0, 0xff, 0xcf, 0x75, 0xfc, 0x8b, 0x44, 0x24, 0xf8, 0xc3,
    ];
    let f = raw(&loop_code);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(42));
}

#[test]
fn sub_width_stack_loads_extract_and_wider_loads_clobber() {
    // mov rax, 0x0000002a_00000007
    // mov [rsp - 8], rax
    // mov eax, [rsp - 4]   -> high 32 bits = 0x2a
    // ret
    let high_half = [
        0x48, 0xb8, 7, 0, 0, 0, 42, 0, 0, 0, // mov rax, 0x2a00000007
        0x48, 0x89, 0x44, 0x24, 0xf8, // mov [rsp-8], rax
        0x8b, 0x44, 0x24, 0xfc, // mov eax, [rsp-4]
        0xc3,
    ];
    let f = raw(&high_half);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(42));

    // mov dword [rsp - 8], 42
    // mov rax, [rsp - 8]   -> wider than 4-byte write, so unknown
    // ret
    let wider = [
        0xc7, 0x44, 0x24, 0xf8, 42, 0, 0, 0, // mov dword [rsp-8], 42
        0x48, 0x8b, 0x44, 0x24, 0xf8, // mov rax, [rsp-8]
        0xc3,
    ];
    let f = raw(&wider);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, None);
}

#[test]
fn calls_preserve_unescaped_caller_frame_and_clobber_escaped_or_below_sp() {
    // sub rsp, 0x18
    // mov dword [rsp + 8], 42
    // call +0x20
    // mov eax, [rsp + 8]
    // add rsp, 0x18
    // ret
    let preserved = [
        0x48, 0x83, 0xec, 0x18, // sub rsp, 0x18
        0xc7, 0x44, 0x24, 0x08, 42, 0, 0, 0, // mov dword [rsp+8], 42
        0xe8, 0x20, 0, 0, 0, // call +0x20
        0x8b, 0x44, 0x24, 0x08, // mov eax, [rsp+8]
        0x48, 0x83, 0xc4, 0x18, // add rsp, 0x18
        0xc3,
    ];
    let f = raw(&preserved);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(42));
    assert!(f.frame.balanced());
    assert!(!f.frame.escaped);

    // Passing &local in RDI escapes the stack frame, so the call clobbers it.
    let escaped = [
        0x48, 0x83, 0xec, 0x18, // sub rsp, 0x18
        0xc7, 0x44, 0x24, 0x08, 42, 0, 0, 0, // mov dword [rsp+8], 42
        0x48, 0x8d, 0x7c, 0x24, 0x08, // lea rdi, [rsp+8]
        0xe8, 0x20, 0, 0, 0, // call +0x20
        0x8b, 0x44, 0x24, 0x08, // mov eax, [rsp+8]
        0x48, 0x83, 0xc4, 0x18, // add rsp, 0x18
        0xc3,
    ];
    let f = raw(&escaped);
    assert_bidirectional(&f);
    assert!(f.frame.escaped);
    assert_eq!(f.return_value, None);

    // Red-zone slot below SP is clobbered by CALL even when stack does not escape.
    let below_sp = [
        0xc7, 0x44, 0x24, 0xf8, 42, 0, 0, 0, // mov dword [rsp-8], 42
        0xe8, 0x20, 0, 0, 0, // call +0x20
        0x8b, 0x44, 0x24, 0xf8, // mov eax, [rsp-8]
        0xc3,
    ];
    let f = raw(&below_sp);
    assert_bidirectional(&f);
    assert!(!f.frame.escaped);
    assert_eq!(f.return_value, None);
}

#[test]
fn mutable_globals_forward_and_clobber_on_unknown_store() {
    // mov rax, 0x5000
    // mov dword [rax], 42
    // mov eax, [rax]
    // ret
    let forward = [
        0x48, 0xc7, 0xc0, 0x00, 0x50, 0, 0, // mov rax, 0x5000
        0xc7, 0x00, 42, 0, 0, 0, // mov dword [rax], 42
        0x8b, 0x00, // mov eax, [rax]
        0xc3,
    ];
    let f = raw(&forward);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(42));

    // Unknown store [rdi] clobbers mutable global [0x5000].
    let clobbered = [
        0x48, 0xc7, 0xc0, 0x00, 0x50, 0, 0, // mov rax, 0x5000
        0xc7, 0x00, 42, 0, 0, 0, // mov dword [rax], 42
        0xc7, 0x07, 1, 0, 0, 0, // mov dword [rdi], 1
        0x8b, 0x00, // mov eax, [rax]
        0xc3,
    ];
    let f = raw(&clobbered);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, None);

    // Unknown store [rdi] does NOT clobber an unescaped stack local.
    let stack_safe = [
        0xc7, 0x44, 0x24, 0xf8, 42, 0, 0, 0, // mov dword [rsp-8], 42
        0xc7, 0x07, 1, 0, 0, 0, // mov dword [rdi], 1
        0x8b, 0x44, 0x24, 0xf8, // mov eax, [rsp-8]
        0xc3,
    ];
    let f = raw(&stack_safe);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(42));
}

#[test]
fn classifies_stack_parameters_and_reloaded_stack_pointers() {
    // mov eax, [rsp + 8]; ret
    let param = [0x8b, 0x44, 0x24, 0x08, 0xc3];
    let f = raw(&param);
    assert_bidirectional(&f);
    assert!(
        f.frame
            .slots
            .iter()
            .any(|s| { s.offset == 8 && s.size == 4 && s.kind == StackSlotKind::Parameter })
    );

    // Spill RSP to [rsp + 8], reload into RAX, write 42 through RAX, read [rsp].
    let spilled = [
        0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
        0x48, 0x89, 0x64, 0x24, 0x08, // mov [rsp+8], rsp
        0x48, 0x8b, 0x44, 0x24, 0x08, // mov rax, [rsp+8]
        0xc7, 0x00, 42, 0, 0, 0, // mov dword [rax], 42
        0x8b, 0x04, 0x24, // mov eax, [rsp]
        0x48, 0x83, 0xc4, 0x10, // add rsp, 0x10
        0xc3,
    ];
    let f = raw(&spilled);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(42));
    assert!(f.frame.balanced());

    let mut out = Vec::new();
    f.frame.write(&mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("min_offset=-0x10\n"));
    assert!(text.contains("balanced=true\n"));
    assert!(text.contains("slot:-0x10:4=local"));
}

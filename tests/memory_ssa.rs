use ferrodora::analysis::{Function, Indirect, StackSlotKind, analyze, ssa::Definition};
use ferrodora::pcode::Opcode;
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

#[test]
fn direct_ram_writes_and_reads_participate_in_memory_ssa() {
    // 0:  lea rcx, [rip + 0x1000]        -> rcx = 0x1007
    // 7:  mov dword ptr [rcx], 42
    // 13: mov dword ptr [rip + 0x0ff0], 1 -> writes 0x1007 directly (COPY to RAM)
    // 23: mov eax, [rcx]
    // 25: ret
    let write_direct = [
        0x48, 0x8d, 0x0d, 0x00, 0x10, 0x00, 0x00, // lea rcx, [rip+0x1000]
        0xc7, 0x01, 42, 0, 0, 0, // mov dword [rcx], 42
        0xc7, 0x05, 0xf0, 0x0f, 0x00, 0x00, 1, 0, 0, 0, // mov dword [rip+0xff0], 1
        0x8b, 0x01, // mov eax, [rcx]
        0xc3,
    ];
    let f = raw(&write_direct);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(1));

    // Direct RIP-relative read sees earlier indirect store.
    // 0:  lea rcx, [rip + 0x1000]        -> rcx = 0x1007
    // 7:  mov dword ptr [rcx], 42
    // 13: mov eax, [rip + 0x0ff4]        -> reads 0x1007 directly (next rip = 19 = 0x13)
    // 19: ret
    let read_direct = [
        0x48, 0x8d, 0x0d, 0x00, 0x10, 0x00, 0x00, // lea rcx, [rip+0x1000]
        0xc7, 0x01, 42, 0, 0, 0, // mov dword [rcx], 42
        0x8b, 0x05, 0xf4, 0x0f, 0x00, 0x00, // mov eax, [rip+0xff4]
        0xc3,
    ];
    let f = raw(&read_direct);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(42));
}

#[test]
fn oversized_and_indexed_stack_stores_invalidate_overlapping_locals() {
    // mov dword [rsp - 16], 42
    // movdqu [rsp - 16], xmm0  (16-byte store)
    // mov eax, [rsp - 16]
    // ret
    let oversized = [
        0xc7, 0x44, 0x24, 0xf0, 42, 0, 0, 0, // mov dword [rsp-16], 42
        0xf3, 0x0f, 0x7f, 0x44, 0x24, 0xf0, // movdqu [rsp-16], xmm0
        0x8b, 0x44, 0x24, 0xf0, // mov eax, [rsp-16]
        0xc3,
    ];
    let f = raw(&oversized);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, None);

    // mov dword [rsp - 16], 42
    // mov [rsp + rdi*4 - 16], ecx  (dynamically indexed stack store)
    // mov eax, [rsp - 16]
    // ret
    let indexed = [
        0xc7, 0x44, 0x24, 0xf0, 42, 0, 0, 0, // mov dword [rsp-16], 42
        0x89, 0x4c, 0xbc, 0xf0, // mov [rsp + rdi*4 - 16], ecx
        0x8b, 0x44, 0x24, 0xf0, // mov eax, [rsp-16]
        0xc3,
    ];
    let f = raw(&indexed);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, None);
}

#[test]
fn stack_escape_detects_joins_reloaded_pointers_and_stack_arguments() {
    // 1. &local crosses a CFG join into RDI before CALL.
    // 0:  sub rsp, 0x18            (4)
    // 4:  mov dword [rsp+8], 42    (8)
    // 12: jz +7 -> 21              (2)
    // 14: lea rdi, [rsp+8]         (5)
    // 19: jmp +7 -> 28             (2)
    // 21: mov rdi, 0               (7)
    // 28: call +0x20               (5)
    // 33: mov eax, [rsp+8]         (4)
    // 37: add rsp, 0x18            (4)
    // 41: ret                      (1)
    let join_escape = [
        0x48, 0x83, 0xec, 0x18, // sub rsp, 0x18
        0xc7, 0x44, 0x24, 0x08, 42, 0, 0, 0, // mov dword [rsp+8], 42
        0x74, 0x07, // jz +7
        0x48, 0x8d, 0x7c, 0x24, 0x08, // lea rdi, [rsp+8]
        0xeb, 0x07, // jmp +7
        0x48, 0xc7, 0xc7, 0, 0, 0, 0, // mov rdi, 0
        0xe8, 0x20, 0, 0, 0, // call +0x20
        0x8b, 0x44, 0x24, 0x08, // mov eax, [rsp+8]
        0x48, 0x83, 0xc4, 0x18, // add rsp, 0x18
        0xc3,
    ];
    let f = raw(&join_escape);
    assert_bidirectional(&f);
    assert!(f.frame.escaped);
    assert_eq!(f.return_value, None);

    // 2. &local spilled to stack and reloaded into RDI before CALL.
    let reloaded_escape = [
        0x48, 0x83, 0xec, 0x18, // sub rsp, 0x18
        0xc7, 0x44, 0x24, 0x08, 42, 0, 0, 0, // mov dword [rsp+8], 42
        0x48, 0x8d, 0x44, 0x24, 0x08, // lea rax, [rsp+8]
        0x48, 0x89, 0x04, 0x24, // mov [rsp], rax
        0x48, 0x8b, 0x3c, 0x24, // mov rdi, [rsp]
        0xe8, 0x20, 0, 0, 0, // call +0x20
        0x8b, 0x44, 0x24, 0x08, // mov eax, [rsp+8]
        0x48, 0x83, 0xc4, 0x18, // add rsp, 0x18
        0xc3,
    ];
    let f = raw(&reloaded_escape);
    assert_bidirectional(&f);
    assert!(f.frame.escaped);
    assert_eq!(f.return_value, None);

    // 3. x86 cdecl caller pushes &local as a stack argument.
    let mut pe32 = include_bytes!("parity/fixtures/config32.pe").to_vec();
    let cdecl_escape = [
        0x83, 0xec, 0x08, // sub esp, 8
        0xc7, 0x44, 0x24, 0x04, 42, 0, 0, 0, // mov dword [esp+4], 42
        0x8d, 0x44, 0x24, 0x04, // lea eax, [esp+4]
        0x50, // push eax
        0xe8, 0x20, 0, 0, 0, // call +0x20
        0x83, 0xc4, 0x04, // add esp, 4
        0x8b, 0x44, 0x24, 0x04, // mov eax, [esp+4]
        0x83, 0xc4, 0x08, // add esp, 8
        0xc3,
    ];
    pe32[0x200..0x200 + cdecl_escape.len()].copy_from_slice(&cdecl_escape);
    let f = analyze(&Program::from_bytes(&pe32).unwrap(), 0x401000).unwrap();
    assert_bidirectional(&f);
    assert!(f.frame.escaped);
    assert_eq!(f.return_value, None);
}

#[test]
fn memory_ssa_converges_when_pointer_value_changes_between_passes() {
    // Store 42 at global 0x5000 and 7 at global 0x5008.
    let init = [
        0x48, 0xc7, 0xc0, 0x00, 0x50, 0, 0, // mov rax, 0x5000
        0xc7, 0x00, 42, 0, 0, 0, // mov dword [rax], 42
        0x48, 0xc7, 0xc1, 0x08, 0x50, 0, 0, // mov rcx, 0x5008
        0xc7, 0x01, 7, 0, 0, 0, // mov dword [rcx], 7
    ];
    // An initially unknown store clobbers globals. Once rdx resolves,
    // the load from 0x6000 must forward the replacement pointer.
    let global = [
        0x48, 0xc7, 0xc6, 0x00, 0x60, 0, 0, // mov rsi, 0x6000
        0x48, 0x89, 0x06, // mov [rsi], rax (0x5000)
        0x48, 0x89, 0x74, 0x24, 0xf8, // mov [rsp-8], rsi (0x6000)
        0x48, 0x8b, 0x54, 0x24, 0xf8, // mov rdx, [rsp-8]
        0x48, 0x89, 0x0a, // mov [rdx], rcx (0x5008)
        0x48, 0x8b, 0x0e, // mov rcx, [rsi]
    ];
    // Pass 1 sees [rsp-8] == 0x5000. Pass 2 resolves the store through
    // rdx, changing rcx to 0x5008 without changing the number of known
    // addresses. Pass 3 must re-resolve [rcx] to 7.
    let stack = [
        0x48, 0x89, 0x44, 0x24, 0xf8, // mov [rsp-8], rax (0x5000)
        0x48, 0x8d, 0x54, 0x24, 0xf8, // lea rdx, [rsp-8]
        0x48, 0x89, 0x54, 0x24, 0xf0, // mov [rsp-16], rdx
        0x48, 0x8b, 0x54, 0x24, 0xf0, // mov rdx, [rsp-16]
        0x48, 0x89, 0x0a, // mov [rdx], rcx (0x5008)
        0x48, 0x8b, 0x4c, 0x24, 0xf8, // mov rcx, [rsp-8]
    ];
    for update in [&global[..], &stack[..]] {
        let code = [&init, update, &[0x8b, 0x01, 0xc3]].concat(); // mov eax, [rcx] then ret
        let f = raw(&code);
        assert_bidirectional(&f);
        assert_eq!(f.return_value, Some(7));
    }
}

#[test]
fn win64_shadow_space_is_clobbered_by_calls_while_caller_locals_survive() {
    let mut pe64 = include_bytes!("parity/fixtures/config64.pe").to_vec();
    // Slot [rsp] is inside Win64's 32-byte shadow space -> clobbered by call.
    let shadow = [
        0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
        0xc7, 0x04, 0x24, 42, 0, 0, 0, // mov dword [rsp], 42
        0xe8, 0x20, 0, 0, 0, // call +0x20
        0x8b, 0x04, 0x24, // mov eax, [rsp]
        0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
        0xc3,
    ];
    pe64[0x200..0x200 + shadow.len()].copy_from_slice(&shadow);
    let f = analyze(&Program::from_bytes(&pe64).unwrap(), 0x140001000).unwrap();
    assert_bidirectional(&f);
    assert_eq!(f.return_value, None);

    // Slot [rsp + 0x20] is above Win64's 32-byte shadow space -> preserved.
    let above_shadow = [
        0x48, 0x83, 0xec, 0x38, // sub rsp, 0x38
        0xc7, 0x44, 0x24, 0x20, 42, 0, 0, 0, // mov dword [rsp+0x20], 42
        0xe8, 0x20, 0, 0, 0, // call +0x20
        0x8b, 0x44, 0x24, 0x20, // mov eax, [rsp+0x20]
        0x48, 0x83, 0xc4, 0x38, // add rsp, 0x38
        0xc3,
    ];
    pe64[0x200..0x200 + above_shadow.len()].copy_from_slice(&above_shadow);
    let f = analyze(&Program::from_bytes(&pe64).unwrap(), 0x140001000).unwrap();
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(42));
}

fn x86_32(code: &[u8]) -> Function {
    let mut pe = include_bytes!("parity/fixtures/config32.pe").to_vec();
    pe[0x200..0x200 + code.len()].copy_from_slice(code);
    analyze(&Program::from_bytes(&pe).unwrap(), 0x401000).unwrap()
}

#[test]
fn indexed_store_through_reloaded_sp() {
    let f = raw(&[
        0xc7, 0x44, 0x24, 0xf0, 42, 0, 0, 0, // mov dword [rsp-16], 42
        0x48, 0x89, 0x64, 0x24, 0xf8, // mov [rsp-8], rsp
        0x48, 0x8b, 0x44, 0x24, 0xf8, // mov rax, [rsp-8]
        0xc7, 0x44, 0x38, 0xf0, 7, 0, 0, 0, // mov dword [rax+rdi-16], 7
        0x8b, 0x44, 0x24, 0xf0, 0xc3, // mov eax, [rsp-16] then ret
    ]);
    // RDI = 0 gives 7 and RDI = -4 gives 42.
    assert_eq!(f.return_value, None);
}

// Each load through the self-referential slot needs one more memory pass.
fn pointer_chain(depth: usize) -> Vec<u8> {
    let mut code = vec![
        0x48, 0x8d, 0x44, 0x24, 0xf8, // lea rax, [rsp-8]
        0x48, 0x89, 0, // mov [rax], rax
        0xc7, 0x44, 0x24, 0xf0, 42, 0, 0, 0, // mov dword [rsp-16], 42
    ];
    for _ in 0..depth {
        code.extend_from_slice(&[0x48, 0x8b, 0]); // mov rax, [rax]
    }
    code.extend_from_slice(&[
        0xc7, 0x40, 0xf8, 7, 0, 0, 0, // mov dword [rax-8], 7
        0x8b, 0x44, 0x24, 0xf0, // mov eax, [rsp-16]
    ]);
    code
}

#[test]
fn pointer_chain_converges_before_publishing_a_value() {
    let mut code = pointer_chain(8);
    code.push(0xc3);
    let f = raw(&code);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, Some(7));
}

#[test]
fn exhausted_pass_budget_discards_speculative_edges() {
    let mut code = pointer_chain(32);
    code.extend_from_slice(&[
        0x89, 0x05, 0, 0x10, 0, 0, // mov [rip+4096], eax
        0x8b, 0x05, 0xfa, 0x0f, 0, 0, // mov eax, [rip+4090]
        0xc3,
    ]);
    let f = raw(&code);
    assert_bidirectional(&f);
    assert_eq!(f.return_value, None);
    assert!(f.frame.escaped);
    assert!(f.ssa.values.iter().all(|v| !matches!(
        v.definition,
        Definition::Op {
            opcode: Opcode::Load,
            ..
        }
    ) || v.inputs.len() == 2));

    // The same speculative value must not resolve an indirect jump.
    code.pop();
    let jump = code.len() as u64;
    code.extend_from_slice(&[0xff, 0xe0]); // jmp rax
    assert_eq!(raw(&code).indirect[&jump], Indirect::Unknown);
}

#[test]
fn publishing_local_via_direct_ram_escapes() {
    let f = raw(&[
        0x48, 0x83, 0xec, 0x18, // sub rsp, 24
        0xc7, 0x44, 0x24, 8, 42, 0, 0, 0, // mov dword [rsp+8], 42
        0x48, 0x8d, 0x44, 0x24, 8, // lea rax, [rsp+8]
        0x48, 0x89, 5, 0, 0x10, 0, 0, // mov [rip+4096], rax
        0xe8, 0x20, 0, 0, 0, // call
        0x8b, 0x44, 0x24, 8, // mov eax, [rsp+8]
        0x48, 0x83, 0xc4, 0x18, 0xc3, // add rsp, 24 then ret
    ]);
    assert_eq!((f.frame.escaped, f.return_value), (true, None));
}

#[test]
fn conditional_move_can_keep_the_local_address() {
    let f = raw(&[
        0xc7, 0x44, 0x24, 0xf0, 42, 0, 0, 0, // mov dword [rsp-16], 42
        0x48, 0x8d, 0x44, 0x24, 0xf0, // lea rax, [rsp-16]
        0x85, 0xf6, // test esi, esi
        0x48, 0x0f, 0x44, 0xc7, // cmovz rax, rdi
        0xc7, 0, 7, 0, 0, 0, // mov dword [rax], 7
        0x8b, 0x44, 0x24, 0xf0, 0xc3, // mov eax, [rsp-16] then ret
    ]);
    assert_eq!(f.return_value, None);
}

#[test]
fn call_boundary_cannot_resurrect_older_store() {
    let mut code = [
        0x48, 0x83, 0xec, 0x18, // sub rsp, 24
        0xc7, 4, 0x24, 42, 0, 0, 0, // mov dword [rsp], 42
        0x48, 0xc7, 0x44, 0x24, 0xfc, 0, 0, 0, 0, // mov qword [rsp-4], 0
        0xe8, 0x20, 0, 0, 0, // call
        0x8b, 0x44, 0x24, 0, // mov eax, [rsp]
        0x48, 0x83, 0xc4, 0x18, 0xc3, // add rsp, 24 then ret
    ];
    assert_eq!(raw(&code).return_value, Some(0));
    code[28] = 0xfc; // mov eax, [rsp-4] reads the clobbered half
    assert_eq!(raw(&code).return_value, None);
}

#[test]
fn stack_arithmetic_wraps_at_32_bits() {
    let f = x86_32(&[
        0xc7, 0x44, 0x24, 0xfc, 42, 0, 0, 0, // mov dword [esp-4], 42
        0x89, 0xe0, // mov eax, esp
        5, 0, 0, 0, 0x80, // add eax, 0x80000000
        5, 0, 0, 0, 0x80, // add eax, 0x80000000
        0xc7, 0x40, 0xfc, 7, 0, 0, 0, // mov dword [eax-4], 7
        0x8b, 0x44, 0x24, 0xfc, 0xc3, // mov eax, [esp-4] then ret
    ]);
    assert_eq!(f.return_value, Some(7));
}

#[test]
fn aapcs64_result_buffer_escapes_via_x8() {
    use ferrodora::analysis::{CallingConvention, analyze_with_convention};
    let mut elf = include_bytes!("parity/fixtures/relative.elf").to_vec();
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    let words: [u32; 9] = [
        0xa9bd7bfd, // stp x29, x30, [sp, #-48]!
        0x910003fd, // mov x29, sp
        0x52800540, // mov w0, #42
        0xb90013e0, // str w0, [sp, #16]
        0x910043e8, // add x8, sp, #16
        0x94000010, // bl .+64
        0xb94013e0, // ldr w0, [sp, #16]
        0xa8c37bfd, // ldp x29, x30, [sp], #48
        0xd65f03c0, // ret
    ];
    let code = words.map(u32::to_le_bytes);
    elf[0x1000..0x1000 + code.as_flattened().len()].copy_from_slice(code.as_flattened());
    let program = Program::from_bytes(&elf).unwrap();
    for f in [
        analyze(&program, 0x401000).unwrap(),
        analyze_with_convention(&program, 0x401000, CallingConvention::Thiscall).unwrap(),
    ] {
        assert_eq!((f.frame.escaped, f.return_value), (true, None));
    }
}

use ferrodora::analysis::{CallingConvention, Function, ParameterLocation, StackSlotKind, analyze};
use ferrodora::program::Program;
use std::process::Command;

fn raw(bytes: &[u8]) -> Function {
    analyze(&Program::from_raw(bytes, 0).unwrap(), 0).unwrap()
}

#[test]
fn callee_saved_registers_survive_calls_and_report_saved_slots() {
    // push rbp
    // mov rbp, rsp
    // push rbx
    // mov ebx, 42
    // call +0x20
    // mov eax, ebx
    // pop rbx
    // pop rbp
    // ret
    let code = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x53, // push rbx
        0xbb, 42, 0, 0, 0, // mov ebx, 42
        0xe8, 0x20, 0, 0, 0, // call +0x20
        0x89, 0xd8, // mov eax, ebx
        0x5b, // pop rbx
        0x5d, // pop rbp
        0xc3, // ret
    ];
    let f = raw(&code);
    assert_eq!(f.return_value, Some(42));
    assert!(f.frame.balanced());

    let sig = f.signature.as_ref().unwrap();
    assert_eq!(sig.convention, CallingConvention::SysVAmd64);
    assert!(sig.has_return_value);
    assert!(sig.preserved.iter().any(|r| r.name == "RBX"));
    assert!(sig.preserved.iter().any(|r| r.name == "RBP"));
    assert!(
        sig.saved_registers
            .iter()
            .any(|s| s.name == "RBP" && s.stack_offset == -8)
    );
    assert!(
        sig.saved_registers
            .iter()
            .any(|s| s.name == "RBX" && s.stack_offset == -16)
    );
    assert!(
        f.frame
            .slots
            .iter()
            .any(|s| { s.offset == -8 && s.size == 8 && s.kind == StackSlotKind::SavedRegister })
    );
    assert!(
        f.frame
            .slots
            .iter()
            .any(|s| { s.offset == -16 && s.size == 8 && s.kind == StackSlotKind::SavedRegister })
    );

    // Callee-saved RBX also survives a conditional call on one branch.
    // mov ebx, 42; jz +5; call +0x20; mov eax, ebx; ret
    let branch_call = [
        0xbb, 42, 0, 0, 0, 0x74, 5, 0xe8, 0x20, 0, 0, 0, 0x89, 0xd8, 0xc3,
    ];
    let f = raw(&branch_call);
    assert_eq!(f.return_value, Some(42));
    // RBX was modified and NOT restored, so it must not be marked preserved.
    let sig = f.signature.as_ref().unwrap();
    assert!(!sig.preserved.iter().any(|r| r.name == "RBX"));
}

#[test]
fn win64_and_sysv_differ_on_rdi_preservation_and_parameter_registers() {
    // mov edi, 42; call +0x20; mov eax, edi; ret
    let rdi_across_call = [0xbf, 42, 0, 0, 0, 0xe8, 0x20, 0, 0, 0, 0x89, 0xf8, 0xc3];

    // Under SysV AMD64 (raw), RDI is volatile (param 0), so CALL clobbers it.
    let sysv = raw(&rdi_across_call);
    assert_eq!(sysv.return_value, None);
    assert_eq!(
        sysv.signature.as_ref().unwrap().convention,
        CallingConvention::SysVAmd64
    );

    // Under Win64 (PE32+), RDI is callee-saved, so it survives CALL.
    let mut pe64 = include_bytes!("parity/fixtures/config64.pe").to_vec();
    pe64[0x200..0x200 + rdi_across_call.len()].copy_from_slice(&rdi_across_call);
    let win = analyze(&Program::from_bytes(&pe64).unwrap(), 0x140001000).unwrap();
    assert_eq!(win.return_value, Some(42));
    assert_eq!(
        win.signature.as_ref().unwrap().convention,
        CallingConvention::Win64
    );

    // Parameter order: mov eax, edx; ret -> Win64 has [RCX, RDX], SysV has [RDI, RSI, RDX].
    let use_edx = [0x89, 0xd0, 0xc3];
    pe64[0x200..0x200 + use_edx.len()].copy_from_slice(&use_edx);
    let win_sig = analyze(&Program::from_bytes(&pe64).unwrap(), 0x140001000)
        .unwrap()
        .signature
        .unwrap();
    let win_names: Vec<_> = win_sig
        .parameters
        .iter()
        .map(|p| match &p.location {
            ParameterLocation::Register { name, .. } => name.as_str(),
            _ => "stack",
        })
        .collect();
    assert_eq!(win_names, ["RCX", "RDX"]);
    assert_eq!(win_sig.parameters[1].size, 4);

    let sysv_sig = raw(&use_edx).signature.unwrap();
    let sysv_names: Vec<_> = sysv_sig
        .parameters
        .iter()
        .map(|p| match &p.location {
            ParameterLocation::Register { name, .. } => name.as_str(),
            _ => "stack",
        })
        .collect();
    assert_eq!(sysv_names, ["RDI", "RSI", "RDX"]);
}

#[test]
fn recovers_stack_parameters_void_returns_and_x86_cdecl() {
    // Void leaf function: push rbp; mov rbp, rsp; pop rbp; ret
    let void_fn = raw(&[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3]);
    let sig = void_fn.signature.as_ref().unwrap();
    assert!(!sig.has_return_value);
    assert!(sig.return_register.is_none());
    assert!(sig.parameters.is_empty());
    assert!(sig.preserved.iter().any(|r| r.name == "RBP"));
    assert!(
        sig.saved_registers
            .iter()
            .any(|s| s.name == "RBP" && s.stack_offset == -8)
    );

    // SysV stack parameter: mov eax, [rsp + 8]; ret
    let stack_param = raw(&[0x8b, 0x44, 0x24, 0x08, 0xc3]);
    let sig = stack_param.signature.as_ref().unwrap();
    assert!(sig.has_return_value);
    assert_eq!(sig.parameters.len(), 7);
    assert_eq!(
        sig.parameters[6].location,
        ParameterLocation::Stack { offset: 8, size: 4 }
    );

    // x86-32 cdecl (PE32): mov eax, [esp + 4]; ret
    let mut pe32 = include_bytes!("parity/fixtures/config32.pe").to_vec();
    let cdecl_code = [0x8b, 0x44, 0x24, 0x04, 0xc3];
    pe32[0x200..0x200 + cdecl_code.len()].copy_from_slice(&cdecl_code);
    let cdecl = ferrodora::analysis::analyze_with_convention(
        &Program::from_bytes(&pe32).unwrap(),
        0x401000,
        CallingConvention::X86Cdecl,
    )
    .unwrap();
    let sig = cdecl.signature.as_ref().unwrap();
    assert_eq!(sig.convention, CallingConvention::X86Cdecl);
    assert!(sig.has_return_value);
    assert_eq!(sig.parameters.len(), 1);
    assert_eq!(
        sig.parameters[0].location,
        ParameterLocation::Stack { offset: 4, size: 4 }
    );
}

#[test]
fn arm_thumb_aapcs_preserves_r4_and_recovers_register_parameters() {
    let mut image = include_bytes!("parity/fixtures/config32.pe").to_vec();
    image[0x84..0x86].copy_from_slice(&0x1c4u16.to_le_bytes());
    // adds r0, r0, r1 (0x1840); bx lr (0x4770)
    image[0x200..0x204].copy_from_slice(&[0x40, 0x18, 0x70, 0x47]);
    let f = analyze(&Program::from_bytes(&image).unwrap(), 0x401000).unwrap();
    let sig = f.signature.as_ref().unwrap();
    assert_eq!(sig.convention, CallingConvention::Aapcs);
    assert!(sig.has_return_value);
    assert_eq!(sig.parameters.len(), 2);
    assert!(matches!(
        &sig.parameters[0].location,
        ParameterLocation::Register { name, .. } if name == "r0"
    ));
    assert!(matches!(
        &sig.parameters[1].location,
        ParameterLocation::Register { name, .. } if name == "r1"
    ));

    // movs r4, #42 (0x242a); bl +0x10 (0xf000 0xf808); movs r0, r4 (0x0020); bx lr (0x4770)
    image[0x200..0x20a]
        .copy_from_slice(&[0x2a, 0x24, 0x00, 0xf0, 0x08, 0xf8, 0x20, 0x00, 0x70, 0x47]);
    let f = analyze(&Program::from_bytes(&image).unwrap(), 0x401000).unwrap();
    assert_eq!(f.return_value, Some(42));
}

#[test]
fn cli_analyze_frame_and_signature_are_repeatable() {
    let bin = env!("CARGO_BIN_EXE_ferrodora");
    let fixture = "tests/parity/fixtures/loop.elf";
    for (flag, expected) in [
        ("--frame", &["min_offset=0x0\n", "balanced=true\n"][..]),
        (
            "--signature",
            &[
                "convention=sysv-amd64\n",
                "return=RAX:8\n",
                "param:0=RDI:4\n",
            ][..],
        ),
    ] {
        let out1 = Command::new(bin)
            .args(["analyze", flag, fixture, "0x401000"])
            .output()
            .unwrap();
        assert!(
            out1.status.success(),
            "{flag}: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        let out2 = Command::new(bin)
            .args(["analyze", flag, fixture, "0x401000"])
            .output()
            .unwrap();
        assert_eq!(out1.stdout, out2.stdout);
        let text = String::from_utf8(out1.stdout).unwrap();
        for needle in expected {
            assert!(
                text.contains(needle),
                "{flag} missing {needle:?} in:\n{text}"
            );
        }
    }
}

#[test]
fn zeroing_idioms_do_not_create_fictitious_parameters() {
    // xor r9d, r9d; mov eax, 7; ret
    let xor_r9d = [0x45, 0x31, 0xc9, 0xb8, 7, 0, 0, 0, 0xc3];
    let f = raw(&xor_r9d);
    let sig = f.signature.as_ref().unwrap();
    assert!(sig.parameters.is_empty(), "{:?}", sig.parameters);
    assert_eq!(f.return_value, Some(7));

    // sub esi, esi; mov eax, 7; ret
    let sub_esi = [0x29, 0xf6, 0xb8, 7, 0, 0, 0, 0xc3];
    let f = raw(&sub_esi);
    let sig = f.signature.as_ref().unwrap();
    assert!(sig.parameters.is_empty(), "{:?}", sig.parameters);
    assert_eq!(f.return_value, Some(7));
}

#[test]
fn ssa_output_is_deterministic_when_multiple_callee_saved_regs_change() {
    // Conditionally modify RBX, RBP, and R12 so each needs a phi at return.
    // jz +15; mov ebx, 1; mov ebp, 2; mov r12d, 3; ret
    let code = [
        0x74, 16, // jz +16 -> ret
        0xbb, 1, 0, 0, 0, // mov ebx, 1
        0xbd, 2, 0, 0, 0, // mov ebp, 2
        0x41, 0xbc, 3, 0, 0, 0, // mov r12d, 3
        0xc3,
    ];
    let mut first = Vec::new();
    raw(&code).ssa.write(&mut first).unwrap();
    for _ in 0..10 {
        let mut next = Vec::new();
        raw(&code).ssa.write(&mut next).unwrap();
        assert_eq!(first, next);
    }
}

#[test]
fn long_copy_chain_does_not_overflow_stack_in_signature_recovery() {
    // 60,000 consecutive `mov rax, rax` followed by `ret` (within 65,536 budget).
    let mut code = Vec::with_capacity(60_000 * 3 + 1);
    for _ in 0..60_000 {
        code.extend_from_slice(&[0x48, 0x89, 0xc0]);
    }
    code.push(0xc3);
    let f = raw(&code);
    let sig = f.signature.as_ref().unwrap();
    assert!(!sig.has_return_value);
}

#[test]
fn copy_to_return_register_consumes_parameter() {
    let sig = raw(&[0x48, 0x89, 0xf8, 0xc3]).signature.unwrap(); // mov rax, rdi then ret
    assert_eq!(sig.parameters.len(), 1);
    assert!(
        matches!(&sig.parameters[0].location, ParameterLocation::Register { name, .. } if name == "RDI")
    );
}

#[test]
fn zeroing_after_join_does_not_consume_parameter() {
    let sig = raw(&[
        0x74, 1, 0x90, // jz past nop
        0x45, 0x31, 0xc9, // xor r9d, r9d
        0xb8, 7, 0, 0, 0, 0xc3, // mov eax, 7 then ret
    ])
    .signature
    .unwrap();
    assert!(sig.parameters.is_empty());
}

#[test]
fn explicit_sysv_applies_before_ssa_and_rejects_other_architectures() {
    use ferrodora::analysis::analyze_with_convention;
    // Win64 preserves RDI across this call, System V clobbers it.
    let code = [0xbf, 42, 0, 0, 0, 0xe8, 0x20, 0, 0, 0, 0x89, 0xf8, 0xc3];
    let mut pe = include_bytes!("parity/fixtures/config64.pe").to_vec();
    pe[0x200..0x200 + code.len()].copy_from_slice(&code);
    let program = Program::from_bytes(&pe).unwrap();
    let entry = 0x140001000;
    assert_eq!(analyze(&program, entry).unwrap().return_value, Some(42));
    let f = analyze_with_convention(&program, entry, CallingConvention::SysVAmd64).unwrap();
    assert_eq!(f.return_value, None);
    assert_eq!(
        f.signature.unwrap().convention,
        CallingConvention::SysVAmd64
    );

    let x86 = Program::from_bytes(include_bytes!("parity/fixtures/config32.pe")).unwrap();
    let err = analyze_with_convention(&x86, 0x401000, CallingConvention::SysVAmd64).unwrap_err();
    assert!(err.to_string().contains("incompatible"), "{err}");
}

#[test]
fn sysv_storage_matches_c_arguments_and_predicate_widths() {
    let program = Program::from_bytes(include_bytes!("parity/fixtures/sysv.elf")).unwrap();
    let f = analyze(&program, 0x401000).unwrap();
    let mut bytes = Vec::new();
    f.write_storage(&mut bytes).unwrap();
    let facts = String::from_utf8(bytes).unwrap();
    assert!(facts.contains("sp=register:20:8\nreturn_address=stack:0:8\n"));
    assert!(
        facts.ends_with(concat!(
            "param:0=register:38:8\nparam:1=register:30:8\n",
            "param:2=register:10:8\nparam:3=register:8:8\n",
            "param:4=register:80:8\nparam:5=register:88:8\n",
            "param:6=stack:8:8\nparam:7=stack:10:8\nreturn=register:0:8\n",
        )),
        "{facts}"
    );
    let code = f.decompile();
    assert!(!code.contains("load64"), "{code}");
    assert!(code.contains("^ arg6)) ^ arg7"), "{code}");

    let typed = Program::from_bytes(include_bytes!("parity/fixtures/typed.elf")).unwrap();
    for (entry, expected) in [
        (0x401004, "register:0:1"),
        (0x40101a, "void"),
        (0x40101d, "register:0:8"),
    ] {
        let f = analyze(&typed, entry).unwrap();
        let mut bytes = Vec::new();
        f.write_storage(&mut bytes).unwrap();
        let facts = String::from_utf8(bytes).unwrap();
        assert!(facts.ends_with(&format!("return={expected}\n")), "{facts}");
    }
}

#[test]
fn win64_storage_covers_registers_stack_and_typed_returns() {
    let program = Program::from_bytes(include_bytes!("parity/fixtures/win64.pe")).unwrap();
    let storage = |entry| {
        let f = analyze(&program, entry).unwrap();
        let mut bytes = Vec::new();
        f.write_storage(&mut bytes).unwrap();
        String::from_utf8(bytes).unwrap()
    };
    let facts = storage(0x401000);
    assert!(
        facts.starts_with(
            "convention=win64\nextrapop=8\nsp=register:20:8\nreturn_address=stack:0:8\n"
        )
    );
    assert!(
        facts.ends_with(concat!(
            "param:0=register:8:8\nparam:1=register:10:8\n",
            "param:2=register:80:8\nparam:3=register:88:8\n",
            "param:4=stack:28:8\nparam:5=stack:30:8\nreturn=register:0:8\n",
        )),
        "{facts}"
    );
    for (entry, expected) in [
        (0x401017, "register:0:8"),
        (0x40101b, "register:0:1"),
        (0x401024, "register:0:1"),
        (0x40102d, "register:0:8"),
        (0x401031, "void"),
        (0x401034, "register:0:8"),
    ] {
        let facts = storage(entry);
        assert!(
            facts.ends_with(&format!("return={expected}\n")),
            "{entry:#x}: {facts}"
        );
    }
}

#[test]
fn explicit_win64_keeps_home_slots_out_of_parameters() {
    use ferrodora::analysis::analyze_with_convention;
    for offset in [8, 16, 24, 32, 40] {
        // mov rax, [rsp + offset] then ret. Raw x86-64 defaults to System V.
        let code = [0x48, 0x8b, 0x44, 0x24, offset, 0xc3];
        let program = Program::from_raw(&code, 0).unwrap();
        let f = analyze_with_convention(&program, 0, CallingConvention::Win64).unwrap();
        let sig = f.signature.unwrap();
        assert_eq!(sig.convention, CallingConvention::Win64);
        let slot = f
            .frame
            .slots
            .iter()
            .find(|s| s.offset == i64::from(offset))
            .unwrap();
        if offset < 40 {
            assert_eq!(slot.kind, StackSlotKind::Local);
            assert!(sig.parameters.is_empty());
        } else {
            assert_eq!(slot.kind, StackSlotKind::Parameter);
            assert_eq!(sig.parameters.len(), 5);
            assert_eq!(
                sig.parameters[4].location,
                ParameterLocation::Stack {
                    offset: 40,
                    size: 8
                }
            );
        }
    }
}

#[test]
fn win64_preservation_checks_register_writes_and_vector_widths() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_convention};
    use ferrodora::pcode::Varnode;
    let abi = Abi::for_convention(Architecture::X86_64, CallingConvention::Win64).unwrap();
    let xmm6 = abi
        .callee_saved
        .iter()
        .find(|reg| reg.name == "XMM6")
        .unwrap()
        .varnode;
    assert_eq!(xmm6.size, 16);
    assert!(abi.is_callee_saved(xmm6));
    assert!(!abi.is_callee_saved(Varnode { size: 32, ..xmm6 }));
    assert!(!abi.is_callee_saved(Varnode {
        offset: xmm6.offset - 64,
        ..xmm6
    })); // XMM5

    let code = [
        0x66, 0x0f, 0xef, 0xf6, // pxor xmm6, xmm6
        0xfd, // std
        0xc3, // ret
    ];
    let program = Program::from_raw(&code, 0).unwrap();
    let f = analyze_with_convention(&program, 0, CallingConvention::Win64).unwrap();
    let sig = f.signature.unwrap();
    let preserved = |name| sig.preserved.iter().any(|reg| reg.name == name);
    assert!(!preserved("XMM6"));
    assert!(!preserved("DF"));
    assert!(preserved("XMM7"));
    assert!(preserved("XMM15"));
    assert!(preserved("GS_OFFSET"));
}

#[test]
fn x86_cdecl_storage_covers_stack_parameters_preservation_and_typed_returns() {
    use ferrodora::analysis::analyze_with_convention;
    let program = Program::from_bytes(include_bytes!("parity/fixtures/cdecl.elf")).unwrap();
    let storage = |entry| {
        let auto = analyze(&program, entry).unwrap();
        let explicit =
            analyze_with_convention(&program, entry, CallingConvention::X86Cdecl).unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        auto.write_storage(&mut a).unwrap();
        explicit.write_storage(&mut b).unwrap();
        assert_eq!(a, b);
        String::from_utf8(a).unwrap()
    };
    let facts = storage(0x401000);
    assert!(
        facts.starts_with(
            "convention=x86-cdecl\nextrapop=4\nsp=register:10:4\nreturn_address=stack:0:4\n"
        ),
        "{facts}"
    );
    assert!(
        facts.ends_with(concat!(
            "preserved:c=register:c:4\npreserved:14=register:14:4\n",
            "preserved:18=register:18:4\npreserved:1c=register:1c:4\n",
            "param:0=stack:4:4\nparam:1=stack:8:4\n",
            "param:2=stack:c:4\nparam:3=stack:10:4\nreturn=register:0:4\n",
        )),
        "{facts}"
    );
    for (entry, expected) in [
        (0x401011, "param:0=stack:4:2\nreturn=register:0:4\n"),
        (
            0x401017,
            "param:0=stack:4:4\nparam:1=stack:8:4\nreturn=register:0:1\n",
        ),
        (0x401026, "param:0=stack:4:4\nreturn=register:0:1\n"),
        (0x401033, "param:0=stack:4:4\nreturn=register:0:4\n"),
        (
            0x40103a,
            "param:0=stack:4:4\nparam:1=stack:8:4\nreturn=void\n",
        ),
        (
            0x401045,
            "param:0=stack:4:4\nparam:1=stack:8:4\nreturn=register:0:4\n",
        ),
    ] {
        let facts = storage(entry);
        assert!(facts.ends_with(expected), "{entry:#x}: {facts}");
    }

    // x86-cdecl is rejected on x86-64.
    let x64 = Program::from_bytes(include_bytes!("parity/fixtures/sysv.elf")).unwrap();
    let err = analyze_with_convention(&x64, 0x401000, CallingConvention::X86Cdecl).unwrap_err();
    assert!(err.to_string().contains("incompatible"), "{err}");

    // EBX survives calls under Windows cdecl. Changing EBX and DF without
    // restoring them removes both from the recovered preservation set.
    let mut pe32 = include_bytes!("parity/fixtures/config32.pe").to_vec();
    // mov ebx, 42; call +0x20; mov eax, ebx; std; ret
    let preserve_ebx = [
        0xbb, 42, 0, 0, 0, 0xe8, 0x20, 0, 0, 0, 0x89, 0xd8, 0xfd, 0xc3,
    ];
    pe32[0x200..0x200 + preserve_ebx.len()].copy_from_slice(&preserve_ebx);
    let program = Program::from_bytes(&pe32).unwrap();
    let f = analyze_with_convention(&program, 0x401000, CallingConvention::X86Cdecl).unwrap();
    assert_eq!(f.return_value, Some(42));
    let sig = f.signature.unwrap();
    assert!(!sig.preserved.iter().any(|r| r.name == "EBX"));
    assert!(!sig.preserved.iter().any(|r| r.name == "DF"));
    assert!(sig.preserved.iter().any(|r| r.name == "FS_OFFSET"));
    assert!(sig.preserved.iter().any(|r| r.name == "ESI"));
    assert!(sig.preserved.iter().any(|r| r.name == "EDI"));
    assert!(sig.preserved.iter().any(|r| r.name == "EBP"));
}

#[test]
fn aapcs64_storage_covers_registers_stack_preservation_and_typed_returns() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_convention};
    use ferrodora::pcode::Varnode;
    let program = Program::from_bytes(include_bytes!("parity/fixtures/aapcs64.elf")).unwrap();
    let storage = |entry| {
        let auto = analyze(&program, entry).unwrap();
        let explicit =
            analyze_with_convention(&program, entry, CallingConvention::Aapcs64).unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        auto.write_storage(&mut a).unwrap();
        explicit.write_storage(&mut b).unwrap();
        assert_eq!(a, b);
        String::from_utf8(a).unwrap()
    };
    let facts = storage(0x401000);
    assert!(
        facts.starts_with("convention=aapcs64\nextrapop=0\nsp=register:8:8\n"),
        "{facts}"
    );
    assert!(!facts.contains("return_address="), "{facts}");
    assert!(
        facts.contains("preserved:40f0=register:40f0:8\n"),
        "{facts}"
    );
    assert!(
        facts.contains("preserved:5100=register:5100:8\n"),
        "{facts}"
    );
    assert!(
        facts.contains("preserved:51e0=register:51e0:8\n"),
        "{facts}"
    );
    assert!(
        facts.ends_with(concat!(
            "param:0=register:4000:8\nparam:1=register:4008:8\n",
            "param:2=register:4010:8\nparam:3=register:4018:8\n",
            "param:4=register:4020:8\nparam:5=register:4028:8\n",
            "param:6=register:4030:8\nparam:7=register:4038:8\n",
            "param:8=stack:0:8\nparam:9=stack:8:8\nreturn=register:4000:8\n",
        )),
        "{facts}"
    );
    for (entry, expected) in [
        (
            0x401030,
            "param:0=register:4000:4\nreturn=register:4000:8\n",
        ),
        (
            0x401038,
            "param:0=register:4000:4\nparam:1=register:4008:4\nreturn=register:4000:1\n",
        ),
        (
            0x401044,
            "param:0=register:4000:4\nreturn=register:4000:1\n",
        ),
        (
            0x401050,
            "param:0=register:4000:8\nreturn=register:4000:8\n",
        ),
        (
            0x401058,
            "param:0=register:4000:8\nparam:1=register:4008:4\nreturn=void\n",
        ),
        (
            0x401060,
            "param:0=register:4000:4\nparam:1=register:4008:8\nreturn=register:4000:8\n",
        ),
    ] {
        let facts = storage(entry);
        assert!(facts.ends_with(expected), "{entry:#x}: {facts}");
    }

    // AAPCS64 preserves only the low 64 bits of v8-v15 (d8-d15), not full 128-bit q8.
    let le = Abi::for_convention(Architecture::AArch64, CallingConvention::Aapcs64).unwrap();
    let d8 = le
        .callee_saved
        .iter()
        .find(|r| r.name == "d8")
        .unwrap()
        .varnode;
    assert_eq!(d8.offset, 0x5100);
    assert_eq!(d8.size, 8);
    assert!(le.is_callee_saved(d8));
    assert!(!le.is_callee_saved(Varnode { size: 16, ..d8 }));
    assert!(!le.is_callee_saved(Varnode {
        offset: d8.offset - 0x20,
        ..d8
    })); // d7

    let be = Abi::for_convention(Architecture::AArch64Be, CallingConvention::Aapcs64).unwrap();
    let d8_be = be
        .callee_saved
        .iter()
        .find(|r| r.name == "d8")
        .unwrap()
        .varnode;
    assert_eq!(d8_be.offset, 0x5118);

    // aapcs64 is rejected on x86-64.
    let x64 = Program::from_bytes(include_bytes!("parity/fixtures/sysv.elf")).unwrap();
    let err = analyze_with_convention(&x64, 0x401000, CallingConvention::Aapcs64).unwrap_err();
    assert!(err.to_string().contains("incompatible"), "{err}");
}

#[test]
fn aapcs_storage_covers_registers_stack_preservation_and_typed_returns() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_convention};
    use ferrodora::pcode::Varnode;
    let program = Program::from_bytes(include_bytes!("parity/fixtures/aapcs.elf")).unwrap();
    let storage = |entry| {
        let auto = analyze(&program, entry).unwrap();
        let explicit = analyze_with_convention(&program, entry, CallingConvention::Aapcs).unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        auto.write_storage(&mut a).unwrap();
        explicit.write_storage(&mut b).unwrap();
        assert_eq!(a, b);
        String::from_utf8(a).unwrap()
    };
    let facts = storage(0x401000);
    assert!(
        facts.starts_with("convention=aapcs\nextrapop=0\nsp=register:54:4\n"),
        "{facts}"
    );
    assert!(!facts.contains("return_address="), "{facts}");
    assert!(facts.contains("preserved:58=register:58:4\n"), "{facts}");
    assert!(facts.contains("preserved:5c=register:5c:4\n"), "{facts}");
    assert!(facts.contains("preserved:340=register:340:8\n"), "{facts}");
    assert!(facts.contains("preserved:378=register:378:8\n"), "{facts}");
    assert!(
        facts.ends_with(concat!(
            "param:0=register:20:4\nparam:1=register:24:4\n",
            "param:2=register:28:4\nparam:3=register:2c:4\n",
            "param:4=stack:0:4\nparam:5=stack:4:4\nreturn=register:20:4\n",
        )),
        "{facts}"
    );
    for (entry, expected) in [
        (0x401020, "param:0=register:20:2\nreturn=register:20:4\n"),
        (
            0x401028,
            "param:0=register:20:4\nparam:1=register:24:4\nreturn=register:20:1\n",
        ),
        (0x401038, "param:0=register:20:4\nreturn=register:20:1\n"),
        (0x401048, "param:0=register:20:4\nreturn=register:20:4\n"),
        (
            0x401050,
            "param:0=register:20:4\nparam:1=register:24:4\nreturn=void\n",
        ),
        (
            0x401058,
            "param:0=register:20:4\nparam:1=register:24:4\nreturn=register:20:4\n",
        ),
    ] {
        let facts = storage(entry);
        assert!(facts.ends_with(expected), "{entry:#x}: {facts}");
    }

    // ARM.cspec (v7/v8/Cortex/v8-m) preserves d8-d15, lr and pc; BE reverses d0-d31 offsets.
    let le = Abi::for_convention(Architecture::Arm32, CallingConvention::Aapcs).unwrap();
    let d8 = le
        .callee_saved
        .iter()
        .find(|r| r.name == "d8")
        .unwrap()
        .varnode;
    assert_eq!(d8.offset, 0x340);
    assert_eq!(d8.size, 8);
    assert!(le.is_callee_saved(d8));
    assert!(!le.is_callee_saved(Varnode {
        offset: d8.offset - 8,
        ..d8
    })); // d7

    let be = Abi::for_convention(Architecture::ArmV8Be, CallingConvention::Aapcs).unwrap();
    let d8_be = be
        .callee_saved
        .iter()
        .find(|r| r.name == "d8")
        .unwrap()
        .varnode;
    assert_eq!(d8_be.offset, 0x3b8);

    // ARM_v45.cspec (v4-v6) preserves r4-r11 and sp without d8-d15, lr or pc.
    let v5 = Abi::for_convention(Architecture::ArmV5tLe, CallingConvention::Aapcs).unwrap();
    assert!(!v5.callee_saved.iter().any(|r| r.name == "d8"));
    assert!(!v5.callee_saved.iter().any(|r| r.name == "lr"));

    // aapcs is rejected on x86-64.
    let x64 = Program::from_bytes(include_bytes!("parity/fixtures/sysv.elf")).unwrap();
    let err = analyze_with_convention(&x64, 0x401000, CallingConvention::Aapcs).unwrap_err();
    assert!(err.to_string().contains("incompatible"), "{err}");
}

#[test]
fn riscv_storage_covers_rv32_rv64_registers_stack_preservation_and_typed_returns() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_convention};
    use ferrodora::pcode::Varnode;

    let rv32 = Program::from_bytes(include_bytes!("parity/fixtures/rv32.elf")).unwrap();
    let storage32 = |entry| {
        let auto = analyze(&rv32, entry).unwrap();
        let explicit = analyze_with_convention(&rv32, entry, CallingConvention::Riscv).unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        auto.write_storage(&mut a).unwrap();
        explicit.write_storage(&mut b).unwrap();
        assert_eq!(a, b);
        String::from_utf8(a).unwrap()
    };
    let facts32 = storage32(0x401000);
    assert!(
        facts32.starts_with(
            "convention=riscv\nextrapop=0\nsp=register:2008:4\nreturn_address=register:2004:4\n"
        ),
        "{facts32}"
    );
    assert!(
        facts32.contains("preserved:3040=register:3040:8\n"),
        "{facts32}"
    );
    assert!(
        facts32.contains("preserved:30d8=register:30d8:8\n"),
        "{facts32}"
    );
    assert!(
        facts32.ends_with(concat!(
            "param:0=register:2028:4\nparam:1=register:202c:4\n",
            "param:2=register:2030:4\nparam:3=register:2034:4\n",
            "param:4=register:2038:4\nparam:5=register:203c:4\n",
            "param:6=register:2040:4\nparam:7=register:2044:4\n",
            "param:8=stack:0:4\nparam:9=stack:4:4\nreturn=register:2028:4\n",
        )),
        "{facts32}"
    );
    for (entry, expected) in [
        (
            0x401030,
            "param:0=register:2028:2\nreturn=register:2028:4\n",
        ),
        (
            0x40103c,
            "param:0=register:2028:4\nparam:1=register:202c:4\nreturn=register:2028:1\n",
        ),
        (
            0x401044,
            "param:0=register:2028:4\nreturn=register:2028:1\n",
        ),
        (
            0x40104c,
            "param:0=register:2028:4\nreturn=register:2028:4\n",
        ),
        (
            0x401054,
            "param:0=register:2028:4\nparam:1=register:202c:4\nreturn=void\n",
        ),
        (
            0x40105c,
            "param:0=register:2028:4\nparam:1=register:202c:4\nreturn=register:2028:4\n",
        ),
    ] {
        let facts = storage32(entry);
        assert!(facts.ends_with(expected), "rv32 {entry:#x}: {facts}");
    }

    let rv64 = Program::from_bytes(include_bytes!("parity/fixtures/rv64.elf")).unwrap();
    let storage64 = |entry| {
        let auto = analyze(&rv64, entry).unwrap();
        let explicit = analyze_with_convention(&rv64, entry, CallingConvention::Riscv).unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        auto.write_storage(&mut a).unwrap();
        explicit.write_storage(&mut b).unwrap();
        assert_eq!(a, b);
        String::from_utf8(a).unwrap()
    };
    let facts64 = storage64(0x401000);
    assert!(
        facts64.starts_with(
            "convention=riscv\nextrapop=0\nsp=register:2010:8\nreturn_address=register:2008:8\n"
        ),
        "{facts64}"
    );
    assert!(
        facts64.contains("preserved:3040=register:3040:8\n"),
        "{facts64}"
    );
    assert!(
        facts64.contains("preserved:30d8=register:30d8:8\n"),
        "{facts64}"
    );
    assert!(
        facts64.ends_with(concat!(
            "param:0=register:2050:8\nparam:1=register:2058:8\n",
            "param:2=register:2060:8\nparam:3=register:2068:8\n",
            "param:4=register:2070:8\nparam:5=register:2078:8\n",
            "param:6=register:2080:8\nparam:7=register:2088:8\n",
            "param:8=stack:0:8\nparam:9=stack:8:8\nreturn=register:2050:8\n",
        )),
        "{facts64}"
    );
    for (entry, expected) in [
        (
            0x401030,
            "param:0=register:2050:4\nreturn=register:2050:8\n",
        ),
        (
            0x401038,
            "param:0=register:2050:8\nparam:1=register:2058:8\nreturn=register:2050:1\n",
        ),
        (
            0x401040,
            "param:0=register:2050:8\nreturn=register:2050:1\n",
        ),
        (
            0x401048,
            "param:0=register:2050:8\nreturn=register:2050:8\n",
        ),
        (
            0x401050,
            "param:0=register:2050:8\nparam:1=register:2058:4\nreturn=void\n",
        ),
        (
            0x401058,
            "param:0=register:2050:4\nparam:1=register:2058:8\nreturn=register:2050:8\n",
        ),
    ] {
        let facts = storage64(entry);
        assert!(facts.ends_with(expected), "rv64 {entry:#x}: {facts}");
    }

    // Hard-float variants preserve fs0-fs11; deprecated soft-float variants omit them.
    let fp32 = Abi::for_convention(Architecture::RiscV32, CallingConvention::Riscv).unwrap();
    let fs0 = fp32
        .callee_saved
        .iter()
        .find(|r| r.name == "fs0")
        .unwrap()
        .varnode;
    assert_eq!(fs0.offset, 0x3040);
    assert_eq!(fs0.size, 8);
    assert!(fp32.is_callee_saved(fs0));
    assert!(!fp32.is_callee_saved(Varnode {
        offset: 0x3050,
        ..fs0
    })); // fa0
    let soft32 = Abi::for_convention(Architecture::RiscV32I, CallingConvention::Riscv).unwrap();
    assert!(!soft32.callee_saved.iter().any(|r| r.name == "fs0"));
    let soft64 = Abi::for_convention(Architecture::RiscV64I, CallingConvention::Riscv).unwrap();
    assert!(!soft64.callee_saved.iter().any(|r| r.name == "fs0"));

    // riscv is rejected on x86-64.
    let x64 = Program::from_bytes(include_bytes!("parity/fixtures/sysv.elf")).unwrap();
    let err = analyze_with_convention(&x64, 0x401000, CallingConvention::Riscv).unwrap_err();
    assert!(err.to_string().contains("incompatible"), "{err}");
}

#[test]
fn mips_storage_covers_o32_and_mips64_registers_stack_preservation_and_typed_returns() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_convention};
    use ferrodora::pcode::Varnode;

    let o32 = Program::from_bytes(include_bytes!("parity/fixtures/o32.elf")).unwrap();
    let storage32 = |entry| {
        let auto = analyze(&o32, entry).unwrap();
        let explicit = analyze_with_convention(&o32, entry, CallingConvention::MipsO32).unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        auto.write_storage(&mut a).unwrap();
        explicit.write_storage(&mut b).unwrap();
        assert_eq!(a, b);
        String::from_utf8(a).unwrap()
    };
    let facts32 = storage32(0x401000);
    assert!(
        facts32.starts_with(
            "convention=mips-o32\nextrapop=0\nsp=register:74:4\nreturn_address=register:7c:4\n"
        ),
        "{facts32}"
    );
    assert!(
        facts32.contains("preserved:1050=register:1050:4\n"),
        "{facts32}"
    );
    assert!(
        facts32.contains("preserved:1078=register:1078:4\n"),
        "{facts32}"
    );
    assert!(
        facts32.ends_with(concat!(
            "param:0=register:10:4\nparam:1=register:14:4\n",
            "param:2=register:18:4\nparam:3=register:1c:4\n",
            "param:4=stack:10:4\nparam:5=stack:14:4\nreturn=register:8:4\n",
        )),
        "{facts32}"
    );
    for (entry, expected) in [
        (0x401024, "param:0=register:10:2\nreturn=register:8:4\n"),
        (
            0x401034,
            "param:0=register:10:4\nparam:1=register:14:4\nreturn=register:8:1\n",
        ),
        (0x401040, "param:0=register:10:4\nreturn=register:8:1\n"),
        (0x40104c, "param:0=register:10:4\nreturn=register:8:4\n"),
        (
            0x401058,
            "param:0=register:10:4\nparam:1=register:14:4\nreturn=void\n",
        ),
        (
            0x401064,
            "param:0=register:10:4\nparam:1=register:14:4\nreturn=register:8:4\n",
        ),
    ] {
        let facts = storage32(entry);
        assert!(facts.ends_with(expected), "o32 {entry:#x}: {facts}");
    }

    let n64 = Program::from_bytes(include_bytes!("parity/fixtures/mips64.elf")).unwrap();
    let storage64 = |entry| {
        let auto = analyze(&n64, entry).unwrap();
        let explicit = analyze_with_convention(&n64, entry, CallingConvention::Mips64).unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        auto.write_storage(&mut a).unwrap();
        explicit.write_storage(&mut b).unwrap();
        assert_eq!(a, b);
        String::from_utf8(a).unwrap()
    };
    let facts64 = storage64(0x401000);
    assert!(
        facts64.starts_with("convention=mips64\nextrapop=0\nsp=register:e8:8\n"),
        "{facts64}"
    );
    assert!(!facts64.contains("return_address="), "{facts64}");
    assert!(
        facts64.contains("preserved:10c0=register:10c0:8\n"),
        "{facts64}"
    );
    assert!(
        facts64.contains("preserved:10f8=register:10f8:8\n"),
        "{facts64}"
    );
    assert!(
        facts64.ends_with(concat!(
            "param:0=register:20:8\nparam:1=register:28:8\n",
            "param:2=register:30:8\nparam:3=register:38:8\n",
            "param:4=register:40:8\nparam:5=register:48:8\n",
            "param:6=register:50:8\nparam:7=register:58:8\n",
            "param:8=stack:0:8\nparam:9=stack:8:8\nreturn=register:10:8\n",
        )),
        "{facts64}"
    );
    for (entry, expected) in [
        (0x401034, "param:0=register:20:4\nreturn=register:10:8\n"),
        (
            0x401044,
            "param:0=register:20:8\nparam:1=register:28:8\nreturn=register:10:1\n",
        ),
        (0x401050, "param:0=register:20:8\nreturn=register:10:1\n"),
        (0x40105c, "param:0=register:20:8\nreturn=register:10:8\n"),
        (
            0x401068,
            "param:0=register:20:8\nparam:1=register:28:4\nreturn=void\n",
        ),
        (
            0x401074,
            "param:0=register:20:4\nparam:1=register:28:8\nreturn=register:10:8\n",
        ),
    ] {
        let facts = storage64(entry);
        assert!(facts.ends_with(expected), "mips64 {entry:#x}: {facts}");
    }

    // MIPS32 BE swaps 32-bit FPR pair offsets; R6 uses 64-bit even FPRs f20..f30.
    let be32 = Abi::for_convention(Architecture::Mips32Be, CallingConvention::MipsO32).unwrap();
    let f20_be = be32
        .callee_saved
        .iter()
        .find(|r| r.name == "f20")
        .unwrap()
        .varnode;
    assert_eq!(f20_be.offset, 0x1054);
    assert_eq!(f20_be.size, 4);
    let r6 = Abi::for_convention(Architecture::Mips32LeR6, CallingConvention::MipsO32).unwrap();
    let f20_r6 = r6
        .callee_saved
        .iter()
        .find(|r| r.name == "f20")
        .unwrap()
        .varnode;
    assert_eq!(f20_r6.offset, 0x10a0);
    assert_eq!(f20_r6.size, 8);
    assert!(!r6.is_callee_saved(Varnode {
        offset: 0x10a8,
        ..f20_r6
    })); // f21

    // mips-o32 and mips64 are rejected on x86-64.
    let x64 = Program::from_bytes(include_bytes!("parity/fixtures/sysv.elf")).unwrap();
    for conv in [CallingConvention::MipsO32, CallingConvention::Mips64] {
        let err = analyze_with_convention(&x64, 0x401000, conv).unwrap_err();
        assert!(err.to_string().contains("incompatible"), "{err}");
    }
}

#[test]
fn ppc_storage_covers_ppc32_and_ppc64_registers_stack_preservation_and_typed_returns() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_convention};
    use ferrodora::pcode::Varnode;

    let p32 = Program::from_bytes(include_bytes!("parity/fixtures/ppc32.elf")).unwrap();
    let storage32 = |entry| {
        let auto = analyze(&p32, entry).unwrap();
        let explicit = analyze_with_convention(&p32, entry, CallingConvention::PowerPc32).unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        auto.write_storage(&mut a).unwrap();
        explicit.write_storage(&mut b).unwrap();
        assert_eq!(a, b);
        String::from_utf8(a).unwrap()
    };
    let facts32 = storage32(0x401000);
    assert!(
        facts32.starts_with("convention=ppc32\nextrapop=0\nsp=register:4:4\n"),
        "{facts32}"
    );
    assert!(!facts32.contains("return_address="), "{facts32}");
    assert!(
        facts32.contains("preserved:902=register:902:1\n"),
        "{facts32}"
    );
    assert!(
        facts32.contains("preserved:40e8=register:40e8:8\n"),
        "{facts32}"
    );
    assert!(
        facts32.contains("preserved:41f8=register:41f8:8\n"),
        "{facts32}"
    );
    assert!(
        facts32.ends_with(concat!(
            "param:0=register:c:4\nparam:1=register:10:4\n",
            "param:2=register:14:4\nparam:3=register:18:4\n",
            "param:4=register:1c:4\nparam:5=register:20:4\n",
            "param:6=register:24:4\nparam:7=register:28:4\n",
            "param:8=stack:8:4\nparam:9=stack:c:4\nreturn=register:c:4\n",
        )),
        "{facts32}"
    );
    for (entry, expected) in [
        (0x401030, "param:0=register:c:2\nreturn=register:c:4\n"),
        (
            0x401038,
            "param:0=register:c:4\nparam:1=register:10:4\nreturn=register:c:1\n",
        ),
        (0x40104c, "param:0=register:c:4\nreturn=register:c:1\n"),
        (0x401060, "param:0=register:c:4\nreturn=register:c:4\n"),
        (
            0x401068,
            "param:0=register:c:4\nparam:1=register:10:4\nreturn=void\n",
        ),
        (
            0x401070,
            "param:0=register:c:4\nparam:1=register:10:4\nreturn=register:c:4\n",
        ),
    ] {
        let facts = storage32(entry);
        assert!(facts.ends_with(expected), "ppc32 {entry:#x}: {facts}");
    }

    let p64 = Program::from_bytes(include_bytes!("parity/fixtures/ppc64.elf")).unwrap();
    let storage64 = |entry| {
        let auto = analyze(&p64, entry).unwrap();
        let explicit = analyze_with_convention(&p64, entry, CallingConvention::PowerPc64).unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        auto.write_storage(&mut a).unwrap();
        explicit.write_storage(&mut b).unwrap();
        assert_eq!(a, b);
        String::from_utf8(a).unwrap()
    };
    let facts64 = storage64(0x401000);
    assert!(
        facts64.starts_with("convention=ppc64\nextrapop=0\nsp=register:8:8\n"),
        "{facts64}"
    );
    assert!(
        facts64.contains("preserved:988=register:988:8\n"),
        "{facts64}"
    );
    assert!(
        facts64.contains("preserved:40e8=register:40e8:8\n"),
        "{facts64}"
    );
    assert!(
        facts64.contains("preserved:41f8=register:41f8:8\n"),
        "{facts64}"
    );
    assert!(
        facts64.ends_with(concat!(
            "param:0=register:18:8\nparam:1=register:20:8\n",
            "param:2=register:28:8\nparam:3=register:30:8\n",
            "param:4=register:38:8\nparam:5=register:40:8\n",
            "param:6=register:48:8\nparam:7=register:50:8\n",
            "param:8=stack:70:8\nparam:9=stack:78:8\nreturn=register:18:8\n",
        )),
        "{facts64}"
    );
    for (entry, expected) in [
        (0x401030, "param:0=register:18:4\nreturn=register:18:8\n"),
        (
            0x401038,
            "param:0=register:18:8\nparam:1=register:20:8\nreturn=register:18:1\n",
        ),
        (0x40104c, "param:0=register:18:8\nreturn=register:18:1\n"),
        (0x401060, "param:0=register:18:8\nreturn=register:18:8\n"),
        (
            0x401068,
            "param:0=register:18:8\nparam:1=register:20:4\nreturn=void\n",
        ),
        (
            0x401070,
            "param:0=register:18:4\nparam:1=register:20:8\nreturn=register:18:8\n",
        ),
    ] {
        let facts = storage64(entry);
        assert!(facts.ends_with(expected), "ppc64 {entry:#x}: {facts}");
    }

    // PowerPC BE places f14 at 0x40e0 vs LE 0x40e8.
    let be32 = Abi::for_convention(Architecture::PowerPC32, CallingConvention::PowerPc32).unwrap();
    let f14_be = be32
        .callee_saved
        .iter()
        .find(|r| r.name == "f14")
        .unwrap()
        .varnode;
    assert_eq!(f14_be.offset, 0x40e0);
    assert_eq!(f14_be.size, 8);
    assert!(!be32.is_callee_saved(Varnode {
        offset: 0x40d0,
        ..f14_be
    })); // f13

    // ppc32 and ppc64 are rejected on x86-64.
    let x64 = Program::from_bytes(include_bytes!("parity/fixtures/sysv.elf")).unwrap();
    for conv in [CallingConvention::PowerPc32, CallingConvention::PowerPc64] {
        let err = analyze_with_convention(&x64, 0x401000, conv).unwrap_err();
        assert!(err.to_string().contains("incompatible"), "{err}");
    }
}

#[test]
fn windows_x86_storage_and_cleanup() {
    use CallingConvention::*;
    use ferrodora::analysis::{TypeKind, analyze_with_convention};
    for (cc, bytes, pop, locations) in [
        (
            X86Cdecl,
            include_bytes!("parity/fixtures/cdecl.pe"),
            4,
            &["stack:4", "stack:8", "stack:c", "stack:10"][..],
        ),
        (
            X86Stdcall,
            include_bytes!("parity/fixtures/stdcall.pe"),
            20,
            &["stack:4", "stack:8", "stack:c", "stack:10"][..],
        ),
        (
            X86Fastcall,
            include_bytes!("parity/fixtures/fastcall.pe"),
            12,
            &["register:4", "register:8", "stack:4", "stack:8"][..],
        ),
        (
            X86Thiscall,
            include_bytes!("parity/fixtures/thiscall.pe"),
            8,
            &["register:4", "stack:4"][..],
        ),
    ] {
        let program = Program::from_bytes(bytes).unwrap();
        // The Windows merged model does not contain cdecl.
        let expected = if cc == X86Cdecl { X86Stdcall } else { cc };
        for entry in [0x401000, 0x401020, 0x401030, 0x401040] {
            let auto = analyze(&program, entry).unwrap();
            let explicit = analyze_with_convention(&program, entry, expected).unwrap();
            assert_eq!(auto.signature, explicit.signature);
            assert_eq!(auto.decompile(), explicit.decompile());
        }
        let function = analyze_with_convention(&program, 0x401000, cc).unwrap();
        assert!(function.frame.balanced());
        let mut buf = vec![];
        function.write_storage(&mut buf).unwrap();
        let storage = String::from_utf8(buf).unwrap();
        assert!(storage.starts_with(&format!(
            "convention={cc}\nextrapop={pop}\nsp=register:10:4\nreturn_address=stack:0:4\n"
        )));
        assert!(storage.contains("preserved:110=register:110:4\n"));
        assert!(storage.contains("preserved:20a=register:20a:1\n"));
        for (i, location) in locations.iter().enumerate() {
            assert!(storage.contains(&format!("param:{i}={location}:4\n")));
        }
        if cc == X86Thiscall {
            assert!(matches!(
                function.types().parameters[0].kind,
                TypeKind::Pointer {
                    pointee_size: Some(4),
                    ..
                }
            ));
        }
        let x64 = Program::from_bytes(include_bytes!("parity/fixtures/sysv.elf")).unwrap();
        assert!(analyze_with_convention(&x64, 0x401000, cc).is_err());
    }
}

#[test]
fn win32_resolver_scores_live_inputs_and_honors_overrides() {
    use CallingConvention::*;
    use ferrodora::analysis::analyze_with_convention;
    for (code, expected) in [
        // ECX alone ties with thiscall. Fastcall comes first.
        (&[0x89, 0xc8, 0xc3][..], X86Fastcall),
        // Only EDX is live. One missing input costs less than a mismatch.
        (&[0x89, 0xd0, 0xc3], X86Fastcall),
        // ECX and the first stack slot leave a hole in fastcall.
        (&[0x89, 0xc8, 0x33, 0x44, 0x24, 4, 0xc2, 4, 0], X86Thiscall),
        // A dead increment, a zeroing idiom and a replacement of ECX.
        (
            &[0x41, 0x31, 0xd2, 0xb9, 1, 0, 0, 0, 0x89, 0xc8, 0xc3],
            X86Stdcall,
        ),
    ] {
        let mut bytes = include_bytes!("parity/fixtures/stdcall.pe").to_vec();
        bytes[0x400..0x400 + code.len()].copy_from_slice(code);
        let program = Program::from_bytes(&bytes).unwrap();
        let signature = analyze(&program, 0x401000).unwrap().signature.unwrap();
        assert_eq!(signature.convention, expected);
        for cc in [X86Stdcall, X86Cdecl, X86Fastcall, X86Thiscall] {
            let f = analyze_with_convention(&program, 0x401000, cc).unwrap();
            assert_eq!(f.signature.unwrap().convention, cc);
        }
    }
}

#[test]
fn thiscall_alias_preserves_native_slots_and_receiver_width() {
    use ferrodora::analysis::{TypeKind, analyze_with_convention};
    for (bytes, entry, name, width) in [
        (
            include_bytes!("parity/fixtures/msp-abi.elf").as_slice(),
            0x4018,
            "R12",
            2,
        ),
        (
            include_bytes!("parity/fixtures/msp430x.elf"),
            0x4000,
            "R12",
            4,
        ),
        (
            include_bytes!("parity/fixtures/rv32.elf"),
            0x401054,
            "a0",
            4,
        ),
        (
            include_bytes!("parity/fixtures/rv64.elf"),
            0x401050,
            "a0",
            8,
        ),
        (
            include_bytes!("parity/fixtures/la32f.elf"),
            0x401050,
            "a0",
            4,
        ),
        (
            include_bytes!("parity/fixtures/la64d.elf"),
            0x401050,
            "a0",
            8,
        ),
        (
            include_bytes!("parity/fixtures/typed.elf"),
            0x40101a,
            "RDI",
            8,
        ),
        (
            include_bytes!("parity/fixtures/aapcs.elf"),
            0x401050,
            "r0",
            4,
        ),
        (
            include_bytes!("parity/fixtures/aapcs64-be.elf"),
            0x401058,
            "x0",
            8,
        ),
        (
            include_bytes!("parity/fixtures/o32-be.elf"),
            0x401058,
            "a0",
            4,
        ),
        (
            include_bytes!("parity/fixtures/mips64.elf"),
            0x401068,
            "a0",
            8,
        ),
        (
            include_bytes!("parity/fixtures/ppc32.elf"),
            0x401068,
            "r3",
            4,
        ),
        (
            include_bytes!("parity/fixtures/ppc64-be.elf"),
            0x401068,
            "r3",
            8,
        ),
        (
            include_bytes!("parity/fixtures/sparc32.elf"),
            0x401030,
            "o0",
            4,
        ),
        (
            include_bytes!("parity/fixtures/sparc64.elf"),
            0x401030,
            "o0",
            8,
        ),
    ] {
        let program = Program::from_bytes(bytes).unwrap();
        let mut parent = analyze(&program, entry).unwrap().signature.unwrap();
        let f = analyze_with_convention(&program, entry, CallingConvention::Thiscall).unwrap();
        parent.convention = CallingConvention::Thiscall;
        assert_eq!(f.signature.as_ref(), Some(&parent));
        assert!(matches!(&parent.parameters[0].location,
            ParameterLocation::Register {name: reg, ..} if reg == name));
        let receiver = f.types().parameters[0];
        assert_eq!(receiver.size, width);
        assert!(matches!(receiver.kind, TypeKind::Pointer { .. }));
        assert!(!f.decompile().contains("in_reg_"));
    }
    let program = Program::from_bytes(include_bytes!("parity/fixtures/rv64.elf")).unwrap();
    // An unused receiver still occupies a0 at a bare return.
    let ret = analyze_with_convention(&program, 0x40104c, CallingConvention::Thiscall).unwrap();
    assert!(ret.decompile().contains("(void *arg0)"));
    // Ghidra retains the signed 32-bit input to sext.w under __thiscall.
    let narrow = analyze_with_convention(&program, 0x401030, CallingConvention::Thiscall).unwrap();
    assert_eq!(narrow.types().parameters[0].kind, TypeKind::Signed);
    assert_eq!(narrow.types().parameters[0].size, 4);
    assert!(!narrow.decompile().contains("in_reg_"));
}

#[test]
fn shared_thiscall_requires_an_eligible_parent_and_native_pointer_slot() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_convention};
    for bytes in [
        include_bytes!("parity/fixtures/stdcall.pe").as_slice(),
        include_bytes!("parity/fixtures/win64.pe"),
    ] {
        let program = Program::from_bytes(bytes).unwrap();
        assert!(analyze_with_convention(&program, 0x401000, CallingConvention::Thiscall).is_err());
    }
    for arch in [Architecture::X86_64Compat32, Architecture::X86_32] {
        assert!(Abi::for_convention(arch, CallingConvention::Thiscall).is_none());
    }
    let alias = Abi::for_convention(Architecture::X86_64, CallingConvention::Thiscall).unwrap();
    assert_eq!(alias.convention, CallingConvention::Thiscall);
    assert_eq!(alias.alias_of, Some(CallingConvention::SysVAmd64));
}

#[test]
fn riscv_profile_controls_lifting_and_saved_registers() {
    use ferrodora::analysis::{Architecture, analyze_with_language};
    let rv32 = Program::from_bytes(include_bytes!("parity/fixtures/rv32.elf")).unwrap();
    for (profile, arch, saved) in [
        ("RV32I", Architecture::RiscV32I, 14),
        ("RV32GC", Architecture::RiscV32GC, 26),
        ("AndeStar_v5", Architecture::RiscV32AndeStarV5, 26),
    ] {
        let id = format!("RISCV:LE:32:{profile}");
        for cc in [None, Some(CallingConvention::Thiscall)] {
            let f = analyze_with_language(&rv32, 0x40104c, &id, cc).unwrap();
            assert_eq!(f.instructions[&f.entry].context.architecture(), arch);
            assert_eq!(f.signature.unwrap().preserved.len(), saved);
        }
    }
    for invalid in ["RISCV:LE:64:RV64G", "RISCV:LE:32:unknown"] {
        assert!(analyze_with_language(&rv32, 0x401000, invalid, None).is_err());
    }
    assert!(
        analyze_with_language(
            &rv32,
            0x401000,
            "RISCV:LE:32:RV32I",
            Some(CallingConvention::Win64)
        )
        .is_err()
    );
}

#[test]
fn win32_cdecl_caller_reclaims_arguments_after_indirect_call() {
    use ferrodora::analysis::analyze_with_convention;
    let mut image = include_bytes!("parity/fixtures/cdecl.pe").to_vec();
    // push 7; call eax; add esp, 4; mov eax, [esp+4]; ret
    let code = [
        0x6a, 7, 0xff, 0xd0, 0x83, 0xc4, 4, 0x8b, 0x44, 0x24, 4, 0xc3,
    ];
    image[0x400..0x400 + code.len()].copy_from_slice(&code);
    let program = Program::from_bytes(&image).unwrap();
    let function =
        analyze_with_convention(&program, 0x401000, CallingConvention::X86Cdecl).unwrap();
    assert!(function.frame.balanced());
    assert_eq!(
        function.signature.unwrap().parameters[0].location,
        ParameterLocation::Stack { offset: 4, size: 4 }
    );
}

#[test]
fn win32_calls_track_only_known_stack_cleanup() {
    let run = |code: &[u8]| {
        let mut image = include_bytes!("parity/fixtures/config32.pe").to_vec();
        image[0x200..0x200 + code.len()].copy_from_slice(code);
        analyze(&Program::from_bytes(&image).unwrap(), 0x401000).unwrap()
    };
    // push 7; call helper; mov eax,[esp+4]; ret 4; helper: ret 4
    let f = run(&[
        0x6a, 7, 0xe8, 7, 0, 0, 0, 0x8b, 0x44, 0x24, 4, 0xc2, 4, 0, 0xc2, 4, 0,
    ]);
    assert!(f.frame.balanced());
    assert_eq!(
        f.signature.unwrap().parameters[0].location,
        ParameterLocation::Stack { offset: 4, size: 4 }
    );
    // call eax; ret
    assert_eq!(
        run(&[0xff, 0xd0, 0xc3]).frame.return_offsets[&0x401002],
        None
    );
    // call helper; ret; helper: jz first; ret 4; first: ret 8
    assert_eq!(
        run(&[0xe8, 1, 0, 0, 0, 0xc3, 0x74, 3, 0xc2, 4, 0, 0xc2, 8, 0])
            .frame
            .return_offsets[&0x401005],
        None
    );
    assert!(!run(&[0x50, 0xc2, 4, 0]).frame.balanced());
}

#[test]
fn big_endian_subregisters_match_the_low_bytes_used_by_the_lifter() {
    for (bytes, extend, narrow, predicate, low_byte) in [
        (
            include_bytes!("parity/fixtures/aapcs-be.elf").as_slice(),
            0x20,
            "22:2",
            0x28,
            "23",
        ),
        (
            include_bytes!("parity/fixtures/aapcs64-be.elf"),
            0x30,
            "4004:4",
            0x38,
            "4007",
        ),
        (
            include_bytes!("parity/fixtures/o32-be.elf"),
            0x24,
            "12:2",
            0x34,
            "b",
        ),
        (
            include_bytes!("parity/fixtures/mips64-be.elf"),
            0x34,
            "24:4",
            0x44,
            "17",
        ),
        (
            include_bytes!("parity/fixtures/ppc32-be.elf"),
            0x30,
            "e:2",
            0x38,
            "f",
        ),
        (
            include_bytes!("parity/fixtures/ppc64-be.elf"),
            0x30,
            "1c:4",
            0x38,
            "1f",
        ),
    ] {
        let program = Program::from_bytes(bytes).unwrap();
        for (offset, expected) in [
            (extend, format!("param:0=register:{narrow}\n")),
            (predicate, format!("return=register:{low_byte}:1\n")),
        ] {
            let function = analyze(&program, 0x401000 + offset).unwrap();
            let mut buf = Vec::new();
            function.write_storage(&mut buf).unwrap();
            let storage = String::from_utf8(buf).unwrap();
            assert!(storage.contains(&expected), "{storage}");
            let c = function.decompile();
            assert!(!c.contains("in_reg_"), "{c}");
            assert!(c.contains("arg0"), "{c}");
        }
    }
}

fn checked_storage(bytes: &[u8], entry: u64, cc: CallingConvention) -> (Function, String) {
    use ferrodora::analysis::analyze_with_convention;
    let program = Program::from_bytes(bytes).unwrap();
    let function = analyze(&program, entry).unwrap();
    let explicit = analyze_with_convention(&program, entry, cc).unwrap();
    assert_eq!(function.signature, explicit.signature);
    assert_eq!(function.decompile(), explicit.decompile());
    assert!(function.frame.balanced(), "{:?}", function.frame);
    assert!(analyze_with_convention(&program, entry, CallingConvention::Win64).is_err());
    let mut buf = vec![];
    function.write_storage(&mut buf).unwrap();
    (function, String::from_utf8(buf).unwrap())
}

#[test]
fn msp430_stack_masks_and_large_model_return_addresses() {
    let (f, facts) = checked_storage(
        include_bytes!("parity/fixtures/msp-abi.elf"),
        0x4000,
        CallingConvention::Msp430,
    );
    assert!(facts.contains("extrapop=2\nsp=register:2:2\nreturn_address=stack:0:2\n"));
    assert!(facts.contains("preserved:4=register:4:2\n"));
    assert!(facts.ends_with("param:4=stack:2:2\nparam:5=stack:4:2\nreturn=register:18:2\n"));
    assert!(f.decompile().contains(" ^ arg5"));
    assert!(!f.decompile().contains("load16"));
    let bytes = include_bytes!("parity/fixtures/msp430x.elf");
    let (f, facts) = checked_storage(bytes, 0x400e, CallingConvention::Msp430);
    assert!(facts.contains("extrapop=4\nsp=register:4:4\nreturn_address=stack:0:4\n"));
    assert!(facts.ends_with("param:2=register:38:4\nparam:3=register:3c:2\nreturn=void\n"));
    let c = f.decompile();
    assert_eq!(c.matches("store16(").count(), 2);
    assert_eq!(c.matches("& 0xffff").count(), 2);
    assert!(!c.contains("load32"));
}

#[test]
fn sparc_biased_stack_and_window_restore_in_delay_slot() {
    use ferrodora::analysis::{Abi, REGISTER, analyze_with_convention};
    use ferrodora::pcode::Varnode;
    let bytes32 = include_bytes!("parity/fixtures/sparc32.elf");
    let bytes64 = include_bytes!("parity/fixtures/sparc64.elf");
    for (bytes, slots) in [
        (
            bytes32.as_slice(),
            "param:6=stack:5c:4\nparam:7=stack:60:4\n",
        ),
        (
            bytes64.as_slice(),
            "param:6=stack:8af:8\nparam:7=stack:8b7:8\n",
        ),
    ] {
        let (f, facts) = checked_storage(bytes, 0x401000, CallingConvention::Sparc);
        assert_eq!(f.instructions[&0x401020].delay_slot_bytes, 4);
        assert!(facts.contains(slots));
        assert!(f.decompile().contains(" ^ arg7"));
    }
    // The same SAVE / XOR / RET / RESTORE sequence with a 96-byte
    // SPARC32 frame. Check window rotation independently of joined returns.
    let mut window32 = bytes32.to_vec();
    window32[0x1000..0x1010].copy_from_slice(&[
        0x9d, 0xe3, 0xbf, 0xa0, 0xb0, 0x1e, 0x00, 0x19, 0x81, 0xc7, 0xe0, 0x08, 0x81, 0xe8, 0x00,
        0x00,
    ]);
    for (bytes, entry, min) in [
        (window32.as_slice(), 0x401000, -96),
        (bytes64.as_slice(), 0x401044, -176),
    ] {
        let (f, facts) = checked_storage(bytes, entry, CallingConvention::Sparc);
        assert_eq!(f.frame.min_offset, min);
        assert_eq!(facts.matches("preserved:").count(), 25);
        let arch = f.instructions[&entry].context.architecture();
        let alias = Abi::for_convention(arch, CallingConvention::Thiscall).unwrap();
        let width = alias.stack_pointer.varnode.size;
        let slot = |index: u64| Varnode {
            space: REGISTER,
            offset: 0x500 + index * u64::from(width),
            size: width,
        };
        assert!(alias.is_callee_saved(slot(0)));
        assert!(alias.is_callee_saved(slot(15)));
        assert!(!alias.is_callee_saved(slot(16)));
        let program = Program::from_bytes(bytes).unwrap();
        let method = analyze_with_convention(&program, entry, CallingConvention::Thiscall).unwrap();
        let mut expected = f.signature.clone().unwrap();
        expected.convention = CallingConvention::Thiscall;
        assert_eq!(method.signature, Some(expected));
        assert!(method.frame.balanced());
        let c = f.decompile();
        assert!(c.contains("arg0 ^ arg1"), "{c}");
        assert!(!c.contains("pcode_"));
        assert!(!c.contains("arg2"));
    }
}

#[test]
fn loongarch_flags_select_saved_fp_width_independently_of_word_width() {
    use ferrodora::analysis::Architecture::*;
    for (bytes, arch, word, fp) in [
        (
            include_bytes!("parity/fixtures/la32d.elf").as_slice(),
            LoongArch32Ilp32d,
            4,
            8,
        ),
        (
            include_bytes!("parity/fixtures/la32f.elf"),
            LoongArch32Ilp32f,
            4,
            4,
        ),
        (
            include_bytes!("parity/fixtures/la64d.elf"),
            LoongArch64Lp64d,
            8,
            8,
        ),
        (
            include_bytes!("parity/fixtures/la64f.elf"),
            LoongArch64Lp64f,
            8,
            4,
        ),
    ] {
        let (f, facts) = checked_storage(bytes, 0x401000, CallingConvention::LoongArch);
        assert_eq!(f.instructions[&0x401000].context.architecture(), arch);
        assert!(facts.contains(&format!(
            "return_address=register:{:x}:{word}\n",
            0x100 + word
        )));
        assert!(facts.contains(&format!("preserved:1300=register:1300:{fp}\n")));
        assert!(facts.contains(&format!(
            "param:8=stack:0:{word}\nparam:9=stack:{word}:{word}\n"
        )));
        let (_, pred) = checked_storage(bytes, 0x401038, CallingConvention::LoongArch);
        assert!(pred.ends_with(&format!("return=register:{:x}:1\n", 0x100 + 4 * word)));
    }
}

#[test]
fn sparc64_nonwindowcall_uses_global_inputs_and_void_return() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_convention};
    let bytes = include_bytes!("parity/fixtures/sparc64-nonwindow.elf");
    let program = Program::from_bytes(bytes).unwrap();
    let f = analyze_with_convention(&program, 0x401000, CallingConvention::SparcNonWindow).unwrap();
    let mut facts = Vec::new();
    f.write_storage(&mut facts).unwrap();
    let facts = String::from_utf8(facts).unwrap();
    assert!(facts.starts_with("convention=sparc-nonwindow\nextrapop=0\nsp=register:70:8\n"));
    assert!(facts.contains("param:0=register:8:8\nparam:1=register:10:8\n"));
    assert!(facts.contains("param:5=register:30:8\nparam:6=stack:8af:8\nparam:7=stack:8b7:8\n"));
    assert!(facts.ends_with("return=void\n"));
    assert!(
        Abi::for_convention(Architecture::Sparc32, CallingConvention::SparcNonWindow).is_none()
    );
}

#[test]
fn aarch64_ilp32_windows_apple_and_go_conventions() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_convention, analyze_with_language};
    let ilp32 = Program::from_bytes(include_bytes!("parity/fixtures/aapcs64-ilp32.elf")).unwrap();
    let f = analyze(&ilp32, 0x401000).unwrap();
    let mut facts = Vec::new();
    f.write_storage(&mut facts).unwrap();
    let facts = String::from_utf8(facts).unwrap();
    assert!(facts.contains("param:8=stack:0:4\nparam:9=stack:4:4\n"));
    let rd = analyze_with_convention(&ilp32, 0x401030, CallingConvention::Thiscall).unwrap();
    let mut rd_facts = Vec::new();
    rd.write_storage(&mut rd_facts).unwrap();
    let rd_facts = String::from_utf8(rd_facts).unwrap();
    assert!(rd_facts.contains("param:0=register:4000:4\nreturn=register:4000:8\n"));

    let v8 = Program::from_bytes(include_bytes!("parity/fixtures/aapcs64.elf")).unwrap();
    let apple = analyze_with_language(&v8, 0x401000, "AARCH64:LE:64:AppleSilicon", None).unwrap();
    assert_eq!(
        apple.instructions[&0x401000].context.architecture(),
        Architecture::AArch64Apple
    );
    let win_std = Abi::for_convention(Architecture::AArch64, CallingConvention::Stdcall).unwrap();
    assert_eq!(win_std.alias_of, Some(CallingConvention::Aapcs64));

    let go = Program::from_bytes(include_bytes!("parity/fixtures/aapcs64-go.elf")).unwrap();
    let abi0 = analyze_with_convention(&go, 0x401048, CallingConvention::GoAbi0).unwrap();
    let mut go_facts = Vec::new();
    abi0.write_storage(&mut go_facts).unwrap();
    let go_facts = String::from_utf8(go_facts).unwrap();
    assert!(go_facts.contains("convention=go-abi0\nextrapop=8\n"));
    assert!(go_facts.contains("param:0=stack:8:8\nparam:1=stack:10:8\nreturn=void\n"));
}

#[test]
fn powerpc_mac_e500_e500mc_and_64_32addr_conventions() {
    use ferrodora::analysis::{analyze_with_convention, analyze_with_language};
    let mac32 = Program::from_bytes(include_bytes!("parity/fixtures/ppc32-mac.elf")).unwrap();
    let f = analyze_with_convention(&mac32, 0x401000, CallingConvention::PowerPc32Mac).unwrap();
    let mut facts = Vec::new();
    f.write_storage(&mut facts).unwrap();
    let facts = String::from_utf8(facts).unwrap();
    assert!(facts.contains("convention=ppc32-mac\nextrapop=0\nsp=register:4:4\n"));
    assert!(facts.contains("param:8=stack:38:4\nparam:9=stack:3c:4\n"));
    assert!(!facts.contains("preserved:904="));

    let mac64 = Program::from_bytes(include_bytes!("parity/fixtures/ppc64-mac.elf")).unwrap();
    let f64 = analyze_with_convention(&mac64, 0x401000, CallingConvention::PowerPc64Mac).unwrap();
    let mut facts64 = Vec::new();
    f64.write_storage(&mut facts64).unwrap();
    let facts64 = String::from_utf8(facts64).unwrap();
    assert!(facts64.contains("convention=ppc64-mac\nextrapop=0\nsp=register:8:8\n"));
    assert!(facts64.contains("param:8=stack:c0:8\nparam:9=stack:c8:8\n"));

    let ppc32 = Program::from_bytes(include_bytes!("parity/fixtures/ppc32.elf")).unwrap();
    let e500 = analyze_with_language(&ppc32, 0x401000, "PowerPC:LE:32:e500", None).unwrap();
    let mut e500_facts = Vec::new();
    e500.write_storage(&mut e500_facts).unwrap();
    let e500_facts = String::from_utf8(e500_facts).unwrap();
    assert!(e500_facts.contains("param:0=register:18:4\n"));
    assert!(!e500_facts.contains("preserved:904="));

    let p32_64 = analyze_with_language(&ppc32, 0x401068, "PowerPC:LE:64:64-32addr", None).unwrap();
    let mut p32_64_facts = Vec::new();
    p32_64.write_storage(&mut p32_64_facts).unwrap();
    let p32_64_facts = String::from_utf8(p32_64_facts).unwrap();
    assert!(p32_64_facts.contains("param:0=register:18:4\nparam:1=register:20:4\n"));
    assert!(p32_64_facts.contains("preserved:904=register:904:1\n"));
}

#[test]
fn arm_softfp_windows_apcs_process_entry_and_v45_conventions() {
    use ferrodora::analysis::{analyze_with_convention, analyze_with_language};
    let arm = Program::from_bytes(include_bytes!("parity/fixtures/aapcs.elf")).unwrap();

    let softfp = analyze_with_convention(&arm, 0x401000, CallingConvention::AapcsSoftfp).unwrap();
    let mut facts = Vec::new();
    softfp.write_storage(&mut facts).unwrap();
    let facts = String::from_utf8(facts).unwrap();
    assert!(facts.contains("convention=aapcs-softfp\n"));
    assert!(!facts.contains("preserved:340="));

    let win = analyze_with_convention(&arm, 0x401000, CallingConvention::AapcsWin).unwrap();
    let mut win_facts = Vec::new();
    win.write_storage(&mut win_facts).unwrap();
    let win_facts = String::from_utf8(win_facts).unwrap();
    assert!(win_facts.contains("preserved:340=register:340:16\n"));
    assert!(win_facts.contains("preserved:370=register:370:16\n"));

    let entry = analyze_with_convention(&arm, 0x401048, CallingConvention::ProcessEntry).unwrap();
    let mut entry_facts = Vec::new();
    entry.write_storage(&mut entry_facts).unwrap();
    let entry_facts = String::from_utf8(entry_facts).unwrap();
    assert!(entry_facts.contains("convention=process-entry\n"));
    assert!(!entry_facts.contains("preserved:"));

    let v6 = analyze_with_language(&arm, 0x401000, "ARM:LE:32:v6", None).unwrap();
    assert_eq!(v6.signature.unwrap().preserved.len(), 8);
}

#[test]
fn mips_eabi_process_entry_r6_and_64_32addr_conventions() {
    use ferrodora::analysis::{analyze_with_convention, analyze_with_language};
    let eabi = Program::from_bytes(include_bytes!("parity/fixtures/mips32-eabi.elf")).unwrap();
    let f = analyze_with_convention(&eabi, 0x401000, CallingConvention::MipsEabi).unwrap();
    let mut facts = Vec::new();
    f.write_storage(&mut facts).unwrap();
    let facts = String::from_utf8(facts).unwrap();
    assert!(facts.contains("convention=mips-eabi\nextrapop=0\n"));
    assert!(facts.contains("param:7=register:2c:4\nparam:8=stack:0:4\nparam:9=stack:4:4\n"));
    assert!(!facts.contains("preserved:1054="));

    let entry = analyze_with_convention(&eabi, 0x401030, CallingConvention::ProcessEntry).unwrap();
    let mut entry_facts = Vec::new();
    entry.write_storage(&mut entry_facts).unwrap();
    let entry_facts = String::from_utf8(entry_facts).unwrap();
    assert!(entry_facts.contains("param:0=register:8:4\nreturn=register:8:4\n"));

    let m64_32 = Program::from_bytes(include_bytes!("parity/fixtures/mips64-32addr.elf")).unwrap();
    let o64 = analyze_with_language(&m64_32, 0x401000, "MIPS:LE:64:64-32addr", None).unwrap();
    let mut o64_facts = Vec::new();
    o64.write_storage(&mut o64_facts).unwrap();
    let o64_facts = String::from_utf8(o64_facts).unwrap();
    assert!(o64_facts.contains("convention=mips-o64\n"));
    assert!(o64_facts.contains("param:4=stack:20:8\nparam:5=stack:28:8\n"));

    let n32 = analyze_with_language(
        &m64_32,
        0x401020,
        "MIPS:LE:64:64-32addr",
        Some(CallingConvention::MipsN32),
    )
    .unwrap();
    let mut n32_facts = Vec::new();
    n32.write_storage(&mut n32_facts).unwrap();
    let n32_facts = String::from_utf8(n32_facts).unwrap();
    assert!(n32_facts.contains("param:8=stack:0:8\nparam:9=stack:8:8\n"));
    assert!(!n32_facts.contains("return_address="));
}

#[test]
fn x86_win64_sysv_borland_compat32_and_16bit_conventions() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_convention, analyze_with_language};
    let x64 = Program::from_bytes(include_bytes!("parity/fixtures/x86-64-extra.elf")).unwrap();
    let w64_this =
        analyze_with_convention(&x64, 0x401043, CallingConvention::Win64Thiscall).unwrap();
    let mut facts = Vec::new();
    w64_this.write_storage(&mut facts).unwrap();
    let facts = String::from_utf8(facts).unwrap();
    assert!(facts.contains("convention=win64-thiscall\nextrapop=8\n"));
    assert!(facts.contains("param:0=register:8:8\nreturn=register:0:8\n"));

    let win64_cdecl = Abi::for_convention(Architecture::X86_64, CallingConvention::Cdecl).unwrap();
    assert_eq!(win64_cdecl.alias_of, Some(CallingConvention::Win64));
    let win64_std = Abi::for_convention(Architecture::X86_64, CallingConvention::Stdcall).unwrap();
    assert_eq!(win64_std.alias_of, Some(CallingConvention::Win64));

    let x32 = Program::from_bytes(include_bytes!("parity/fixtures/x86-32-extra.elf")).unwrap();
    let borland =
        analyze_with_convention(&x32, 0x401009, CallingConvention::X86BorlandFastcall).unwrap();
    let mut b_facts = Vec::new();
    borland.write_storage(&mut b_facts).unwrap();
    let b_facts = String::from_utf8(b_facts).unwrap();
    assert!(b_facts.contains("convention=x86-borland-fastcall\nextrapop=8\n"));
    assert!(!b_facts.contains("return_address="));

    let compat_win = analyze_with_language(
        &x32,
        0x401014,
        "x86:LE:64:compat32",
        Some(CallingConvention::X86Fastcall),
    )
    .unwrap();
    let mut cw_facts = Vec::new();
    compat_win.write_storage(&mut cw_facts).unwrap();
    let cw_facts = String::from_utf8(cw_facts).unwrap();
    assert!(cw_facts.contains("preserved:110=register:110:8\n"));
    assert!(cw_facts.contains("preserved:20a=register:20a:1\n"));

    // Verify 16-bit x86 real/protected/SMM models.
    for arch in [
        Architecture::X86_16Real,
        Architecture::X86_16Protected,
        Architecture::X86_32Smm,
    ] {
        let near = Abi::for_convention(arch, CallingConvention::X86_16StdcallNear).unwrap();
        assert_eq!((near.extrapop, near.stack_param_offset), (2, 2));
        let far = Abi::for_convention(arch, CallingConvention::X86_16CdeclFar).unwrap();
        assert_eq!((far.extrapop, far.stack_param_offset), (4, 4));
        let regcall = Abi::for_convention(arch, CallingConvention::X86_16Regcall).unwrap();
        assert_eq!(regcall.param_registers.len(), 4);
    }
}

#[test]
fn ebpf_superh_v850_m68k_and_tricore_conventions() {
    use ferrodora::analysis::analyze_with_language;

    let storage = |bytes: &[u8], lang: &str, cc: Option<CallingConvention>, entry: u64| {
        let prog = Program::from_raw(bytes, 0x1000).unwrap();
        let func = analyze_with_language(&prog, entry, lang, cc).unwrap();
        let mut out = Vec::new();
        func.write_storage(&mut out).unwrap();
        (String::from_utf8(out).unwrap(), func.decompile())
    };

    // eBPF LE/BE: R1..R5 inputs, R0 return, R6..R9 preserved (R10 is SP), no stack params.
    let (ebpf, _) = storage(
        include_bytes!("parity/fixtures/ebpf-le.raw"),
        "eBPF:LE:64:default",
        None,
        0x1000,
    );
    assert!(ebpf.starts_with("convention=ebpf\nextrapop=0\nsp=register:50:8\n"));
    assert!(ebpf.contains("param:4=register:28:8\nreturn=register:0:8\n"));
    assert!(!ebpf.contains("return_address="));

    // SuperH vs SuperH4: SuperH preserves gbr (0x104); SuperH4 does not.
    let (sh, _) = storage(
        include_bytes!("parity/fixtures/superh.raw"),
        "SuperH:BE:32:SH-2A",
        None,
        0x1000,
    );
    assert!(sh.contains("preserved:104=register:104:4\n"));
    assert!(sh.contains("param:4=stack:0:4\nparam:5=stack:4:4\nreturn=register:0:4\n"));
    let (sh4, _) = storage(
        include_bytes!("parity/fixtures/superh4-le.raw"),
        "SuperH4:LE:32:default",
        None,
        0x1000,
    );
    assert!(!sh4.contains("preserved:104="));
    assert!(sh4.contains("param:4=stack:0:4\nparam:5=stack:4:4\nreturn=register:0:4\n"));

    // V850: r6..r9 + stack:0, r10 return.
    let (v850, _) = storage(
        include_bytes!("parity/fixtures/v850.raw"),
        "V850:LE:32:v850e3v5",
        None,
        0x1000,
    );
    assert!(v850.starts_with("convention=v850\nextrapop=0\nsp=register:c:4\n"));
    assert!(v850.contains("param:0=register:18:4\n"));
    assert!(v850.contains("param:5=stack:4:4\nreturn=register:28:4\n"));

    // 68000 default (stack-only + FP2..FP7) vs ColdFire register (split A0/D0 + A0 ptr return).
    let (m68k, _) = storage(
        include_bytes!("parity/fixtures/m68k.raw"),
        "68000:BE:32:default",
        None,
        0x1000,
    );
    assert!(m68k.contains("preserved:714=register:714:10\n"));
    assert!(m68k.contains("param:0=stack:4:4\nparam:1=stack:8:4\nreturn=register:0:4\n"));
    let (cf_ptr, _) = storage(
        include_bytes!("parity/fixtures/m68k.raw"),
        "68000:BE:32:Coldfire",
        Some(CallingConvention::M68kRegister),
        0x102a,
    );
    assert!(!cf_ptr.contains("preserved:714="));
    assert!(cf_ptr.contains("param:0=register:20:4\nreturn=register:20:4\n"));

    // TriCore: split a4..a7 / d4..d7, a2 ptr return, a11 return address, no-op restoreCallerState.
    let (tc_ptr, tc_c) = storage(
        include_bytes!("parity/fixtures/tricore.raw"),
        "tricore:LE:32:tc29x",
        None,
        0x1020,
    );
    assert!(tc_ptr.contains("return_address=register:ffac:4\n"));
    assert!(tc_ptr.contains("param:0=register:ff90:4\nreturn=register:ff88:4\n"));
    assert!(!tc_c.contains("callother"), "{tc_c}");
}

#[test]
fn xtensa_nds32_parisc_hexagon_bpf_and_cr16_conventions() {
    use ferrodora::analysis::analyze_with_language;

    let storage = |bytes: &[u8], lang: &str, cc: Option<CallingConvention>, entry: u64| {
        let prog = Program::from_raw(bytes, 0x1000).unwrap();
        let func = analyze_with_language(&prog, entry, lang, cc).unwrap();
        let mut out = Vec::new();
        func.write_storage(&mut out).unwrap();
        (String::from_utf8(out).unwrap(), func.decompile())
    };

    // Xtensa LE/BE: __stdcall preserves a8..a11 + t2..t7; __call0 preserves a12..a15.
    let (xt, _) = storage(
        include_bytes!("parity/fixtures/xtensa-le.raw"),
        "Xtensa:LE:32:default",
        None,
        0x1000,
    );
    assert!(xt.starts_with("convention=xtensa\nextrapop=0\nsp=register:4:4\n"));
    assert!(xt.contains("return_address=register:0:4\n"));
    assert!(xt.contains("preserved:20=register:20:4\n"));
    assert!(xt.contains("param:6=stack:0:4\nreturn=register:8:4\n"));
    let (xt0, _) = storage(
        include_bytes!("parity/fixtures/xtensa-be.raw"),
        "Xtensa:BE:32:default",
        Some(CallingConvention::XtensaCall0),
        0x1017,
    );
    assert!(xt0.contains("preserved:30=register:30:4\n"));
    assert!(!xt0.contains("preserved:20="));

    // NDS32 BE/LE: a0..a5 + stack:0, a0 return, lp return address.
    let (nds, _) = storage(
        include_bytes!("parity/fixtures/nds32.raw"),
        "NDS32:LE:32:default",
        None,
        0x1000,
    );
    assert!(nds.starts_with("convention=nds32\nextrapop=0\nsp=register:7c:4\n"));
    assert!(nds.contains("return_address=register:78:4\n"));
    assert!(nds.contains("param:6=stack:0:4\nreturn=register:0:4\n"));

    // PA-RISC: descending r26..r23 + positive-growth negative stack offset, r28 return.
    let (pa, _) = storage(
        include_bytes!("parity/fixtures/pa-risc.raw"),
        "pa-risc:BE:32:default",
        None,
        0x1000,
    );
    assert!(pa.starts_with("convention=pa-risc\nextrapop=0\nsp=register:78:4\n"));
    assert!(pa.contains("param:0=register:68:4\n"));
    assert!(pa.contains("param:3=register:5c:4\n"));
    assert!(pa.contains("param:4=stack:ffffffffffffffcc:4\nreturn=register:70:4\n"));

    // Hexagon: R0..R5 + stack:0, R0 return, SP=R29.
    let (hex, _) = storage(
        include_bytes!("parity/fixtures/hexagon.raw"),
        "Hexagon:LE:32:default",
        None,
        0x1000,
    );
    assert!(hex.starts_with("convention=hexagon\nextrapop=0\nsp=register:74:4\n"));
    assert!(hex.contains("param:6=stack:0:4\nreturn=register:0:4\n"));

    // BPF: RS stack, R return, no preserved registers, unused __thiscall receiver absent.
    let (bpf, bpf_c) = storage(
        include_bytes!("parity/fixtures/bpf.raw"),
        "BPF:LE:32:default",
        Some(CallingConvention::Thiscall),
        0x1000,
    );
    assert!(bpf.starts_with("convention=thiscall\nextrapop=0\nsp=register:8:4\n"));
    assert!(bpf.ends_with("return=register:c:4\n"));
    assert!(!bpf.contains("param:"));
    assert!(!bpf_c.contains("load64"), "{bpf_c}");

    // CR16C: resolver distinguishes __stdcall, __ptrcall, and __ptrcall2, plus 16/32-bit returns.
    let cr16 = include_bytes!("parity/fixtures/cr16c.raw");
    let (s, _) = storage(cr16, "CR16C:LE:16:default", None, 0x1000);
    assert!(s.starts_with("convention=cr16-stdcall\n"));
    assert!(s.contains("param:4=stack:0:2\nreturn=register:0:2\n"));
    let (p1, _) = storage(cr16, "CR16C:LE:16:default", None, 0x100e);
    assert!(p1.starts_with("convention=cr16-ptrcall\n"));
    assert!(p1.contains(
        "param:0=register:4:4\nparam:1=register:8:2\nparam:2=register:a:2\nreturn=register:0:2\n"
    ));
    let (p2, _) = storage(cr16, "CR16C:LE:16:default", None, 0x1016);
    assert!(p2.starts_with("convention=cr16-ptrcall2\n"));
    assert!(p2.contains("param:0=register:4:4\nparam:1=register:8:4\nreturn=register:0:4\n"));
}

#[test]
fn remaining_17_processor_module_conventions() {
    use ferrodora::analysis::{Abi, Architecture, analyze_with_language};

    let storage = |bytes: &[u8], lang: &str, cc: Option<CallingConvention>, entry: u64| {
        let prog = Program::from_raw(bytes, 0x1000).unwrap();
        let func = analyze_with_language(&prog, entry, lang, cc).unwrap();
        let mut out = Vec::new();
        func.write_storage(&mut out).unwrap();
        (String::from_utf8(out).unwrap(), func.decompile())
    };

    // Batch 1: Z80, 6502, 8085, MC6800, HCS08, HCS12.
    let (z80, _) = storage(
        include_bytes!("parity/fixtures/z80.raw"),
        "z80:LE:16:default",
        None,
        0x1000,
    );
    assert!(z80.starts_with("convention=z80-asma\nextrapop=2\nsp=register:44:2\n"));
    assert!(z80.contains("param:0=register:2:1\nreturn=register:1:1\n"));

    let (m6502, _) = storage(
        include_bytes!("parity/fixtures/6502.raw"),
        "6502:LE:16:default",
        None,
        0x1003,
    );
    assert!(
        m6502.contains("return_address=stack:1:2\nparam:0=register:1:1\nreturn=register:0:1\n")
    );
    assert!(Abi::for_convention(Architecture::M6502, CallingConvention::Thiscall).is_none());

    let (i8085, _) = storage(
        include_bytes!("parity/fixtures/8085.raw"),
        "8085:LE:16:default",
        None,
        0x1000,
    );
    assert!(i8085.contains("param:0=register:1:1\nparam:1=register:3:1\nreturn=register:1:1\n"));
    assert!(Abi::for_convention(Architecture::I8085, CallingConvention::Thiscall).is_none());

    let (m6809, _) = storage(
        include_bytes!("parity/fixtures/6809.raw"),
        "6809:BE:16:default",
        None,
        0x1000,
    );
    assert!(m6809.contains("sp=register:18:2\nparam:0=register:0:1\nparam:1=register:1:1\n"));
    assert!(Abi::for_convention(Architecture::M6805, CallingConvention::Thiscall).is_none());

    let (hcs08, _) = storage(
        include_bytes!("parity/fixtures/hcs08.raw"),
        "HCS08:BE:16:default",
        None,
        0x1000,
    );
    assert!(hcs08.contains("return_address=stack:1:2\nreturn=void\n"));

    let (hcs12, _) = storage(
        include_bytes!("parity/fixtures/hcs12.raw"),
        "HCS-12X:BE:24:default",
        None,
        0x1001,
    );
    assert!(hcs12.starts_with("convention=hcs12-longcall\nextrapop=3\nsp=register:2a:2\n"));

    // Batch 2: M16C, MCS96, M8C, CP1600, Atmel.
    let (m16c60, _) = storage(
        include_bytes!("parity/fixtures/m16c60.raw"),
        "M16C/60:LE:16:default",
        None,
        0x1000,
    );
    assert!(m16c60.starts_with("convention=m16c60\nextrapop=unknown\nsp=register:3000:2\n"));

    let (mcs96, _) = storage(
        include_bytes!("parity/fixtures/mcs96.raw"),
        "MCS96:LE:16:default",
        None,
        0x1000,
    );
    assert!(mcs96.contains("return_address=stack:0:2\nreturn=void\n"));

    let (m8c, _) = storage(
        include_bytes!("parity/fixtures/m8c.raw"),
        "M8C:BE:16:default",
        None,
        0x1000,
    );
    assert!(
        m8c.contains("extrapop=-2\nsp=register:2:1\nreturn_address=stack:fffffffffffffffe:2\n")
    );
    assert!(Abi::for_convention(Architecture::M8C, CallingConvention::Thiscall).is_none());

    let (cp1600, _) = storage(
        include_bytes!("parity/fixtures/cp1600.raw"),
        "CP1600:BE:16:default",
        None,
        0x1000,
    );
    assert!(cp1600.starts_with("convention=cp1600\nextrapop=0\nsp=register:c:2\n"));

    let (avr32, _) = storage(
        include_bytes!("parity/fixtures/avr32.raw"),
        "avr32:BE:32:default",
        Some(CallingConvention::Thiscall),
        0x1004,
    );
    assert!(avr32.contains("param:0=register:1030:4\nreturn=register:1030:4\n"));

    let (avr8, _) = storage(
        include_bytes!("parity/fixtures/avr8.raw"),
        "avr8:LE:24:xmega",
        None,
        0x1000,
    );
    assert!(avr8.contains("extrapop=3\nsp=register:3d:2\npreserved:1=register:1:1\n"));

    // Batch 3: 8048, 8051, PIC.
    let (i8048, _) = storage(
        include_bytes!("parity/fixtures/i8048.raw"),
        "8048:LE:16:default",
        None,
        0x1000,
    );
    assert!(
        i8048.contains("extrapop=-2\nsp=register:1:1\nreturn_address=stack:fffffffffffffffe:2\n")
    );
    assert!(Abi::for_convention(Architecture::I8048, CallingConvention::Thiscall).is_none());

    let (i8051, _) = storage(
        include_bytes!("parity/fixtures/i8051.raw"),
        "8051:BE:16:default",
        None,
        0x1000,
    );
    assert!(i8051.starts_with("convention=i8051\nextrapop=-2\nsp=register:40:1\n"));

    let (pic24, _) = storage(
        include_bytes!("parity/fixtures/pic24.raw"),
        "PIC-24F:LE:24:default",
        None,
        0x1000,
    );
    assert!(pic24.starts_with("convention=pic24-fastcall\nextrapop=-4\nsp=ram:1e:2\n"));

    // Batch 4: Toy, Dalvik, JVM.
    let (toy, _) = storage(
        include_bytes!("parity/fixtures/toy-be.raw"),
        "Toy:BE:64:default",
        None,
        0x1000,
    );
    assert!(toy.starts_with("convention=toy\nextrapop=unknown\nsp=register:1068:8\n"));

    let (dalvik, _) = storage(
        include_bytes!("parity/fixtures/dalvik.raw"),
        "Dalvik:LE:32:default",
        None,
        0x1000,
    );
    assert!(dalvik.starts_with("convention=dalvik\nextrapop=0\nsp=register:0:4\n"));

    let (jvm, _) = storage(
        include_bytes!("parity/fixtures/jvm.raw"),
        "JVM:BE:32:default",
        None,
        0x1000,
    );
    assert!(jvm.starts_with("convention=jvm\nextrapop=0\nsp=register:8:4\n"));
}

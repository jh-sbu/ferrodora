use ferrodora::analysis::{Function, LocalKind, analyze};
use ferrodora::program::Program;
use std::process::Command;

fn render(f: &Function) -> String {
    let mut bytes = vec![];
    f.write_c(&mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}

fn raw(code: &[u8]) -> Function {
    analyze(&Program::from_raw(code, 0).unwrap(), 0).unwrap()
}

fn fixture(bytes: &[u8]) -> Function {
    analyze(&Program::from_bytes(bytes).unwrap(), 0x401000).unwrap()
}

#[test]
fn collapsed_diamond_omits_empty_arms_and_machine_return() {
    let f = fixture(include_bytes!("parity/fixtures/diamond.elf"));
    assert_eq!(
        render(&f),
        "uint64_t sub_401000(uint32_t arg0) {\n    return 0x2a;\n}\n"
    );
    assert_eq!(
        render(&raw(&[0xc3])),
        "void sub_0(void) {\n    return;\n}\n"
    );
}

#[test]
fn distinct_returns_assign_both_edges_before_the_shared_return() {
    // test edi,edi / jz second / mov eax,1 / jmp join / second: mov eax,2 / join: ret
    let f = raw(&[
        0x85, 0xff, 0x74, 7, 0xb8, 1, 0, 0, 0, 0xeb, 5, 0xb8, 2, 0, 0, 0, 0xc3,
    ]);
    let s = f.statements();
    let id = s.edges[&(Some(4), 16)][0].local;
    let c = render(&f);
    assert!(c.contains(&format!("if (arg0 == 0x0) {{\n        v{id} = 0x2;\n    }} else {{\n        v{id} = 0x1;\n    }}\n    return v{id};")), "{c}");
    assert_eq!(c.matches("return ").count(), 1);
    assert!(!c.contains("goto"));
}

#[test]
fn critical_edge_has_its_own_assignments() {
    // mov rax,rdi / test edx,edx / jz join / mov rax,rsi / join: ret
    let f = raw(&[
        0x48, 0x89, 0xf8, 0x85, 0xd2, 0x74, 3, 0x48, 0x89, 0xf0, 0xc3,
    ]);
    let c = render(&f);
    let (taken, other) = c.split_once("} else {").unwrap();
    assert!(taken.contains("= arg0;"));
    assert!(other.contains("= arg1;"));
}

#[test]
fn pretest_loop_skips_body_on_exit_and_repeats_header_effects() {
    // test edi,edi / jz exit / dec edi / jmp test / exit: mov eax,42 / ret
    let c = render(&raw(&[
        0x85, 0xff, 0x74, 4, 0xff, 0xcf, 0xeb, 0xf8, 0xb8, 42, 0, 0, 0, 0xc3,
    ]));
    assert!(c.contains("while (") && !c.contains("goto"), "{c}");
    assert!(c.find("while (").unwrap() < c.find(" - 0x1").unwrap());
    assert!(c.contains("    }\n    return 0x2a;"));
    // Load and test the pointed-to value on every iteration.
    let c = render(&raw(&[
        0x8b, 7, 0x85, 0xc0, 0x74, 3, 0x90, 0xeb, 0xf7, 0xc3,
    ]));
    assert!(c.contains("while (1) {\n        v"), "{c}");
    assert!(c.find("load32(").unwrap() < c.find("break;").unwrap());
    assert_eq!(c.matches("load32(").count(), 1);
    assert!(render(&raw(&[0xeb, 0xfe])).contains("while (1) {"));
}

#[test]
fn posttest_loop_checks_old_values_and_only_swaps_on_the_back_edge() {
    // Exchange RDI and RSI through RAX, decrement EDX and repeat.
    let f = raw(&[
        0x48, 0x89, 0xf8, 0x48, 0x89, 0xf7, 0x48, 0x89, 0xc6, 0xff, 0xca, 0x75, 0xf3, 0x48, 0x89,
        0xf8, 0xc3,
    ]);
    let s = f.statements();
    let c = render(&f);
    let (_, tail) = c.split_once("do {").unwrap();
    let (test, body) = tail.split_once("if (repeat_0) {").unwrap();
    assert!(test.contains("!= 0x1"));
    let (mut updates, exit) = body.split_once("} while (repeat_0);").unwrap();
    for a in &s.edges[&(Some(0), 0)] {
        if s.locals.contains_key(&a.value) {
            let line = format!("v{} = v{};", a.local, a.value);
            updates = updates.split_once(&line).unwrap().1;
        }
    }
    assert!(s.locals.values().any(|&k| k == LocalKind::Scratch));
    assert!(exit.contains("return v"));
    assert!(!c.contains("goto"));
}

#[test]
fn absolute_and_relative_tables_emit_matching_cases_and_default() {
    let a = render(&fixture(include_bytes!("parity/fixtures/switch.elf")));
    let b = render(&fixture(include_bytes!("parity/fixtures/relative.elf")));
    assert_eq!(a, b);
    assert!(a.contains("switch (arg0) {"));
    assert!(a.contains("case 0:\n        case 2:\n            return 0xa;"));
    assert!(a.contains("case 1:\n            return 0x14;"));
    assert!(a.contains("case 3:\n            return 0x1e;"));
    assert!(a.contains("default:\n            return 0x28;"));
    assert_eq!(a.matches("return ").count(), 4);
    assert!(!a.contains("load") && !a.contains("goto"));
}

#[test]
fn masked_switch_cases_break_after_join_assignments() {
    // AND EAX,1 / JMP [RAX*8+24] / two different results / shared RET.
    let mut code = vec![
        0x83, 0xe0, 1, 0xff, 0x24, 0xc5, 24, 0, 0, 0, 0xb8, 42, 0, 0, 0, 0xeb, 5, 0xb8, 7, 0, 0, 0,
        0xc3, 0x90,
    ];
    code.extend(10u64.to_le_bytes());
    code.extend(17u64.to_le_bytes());
    let c = render(&raw(&code));
    assert!(c.contains("switch (") && c.contains(" & 0x1"), "{c}");
    assert!(c.contains("= 0x2a;\n            break;"), "{c}");
    assert!(c.contains("= 0x7;\n            break;"));
    assert_eq!(c.matches("return ").count(), 1);
    assert!(!c.contains("default:"));
}

#[test]
fn irreducible_cycle_keeps_labels_and_unknown_jump_stays_explicit() {
    // Both nodes of the cycle can be entered directly from the branch.
    let c = render(&raw(&[
        0x85, 0xff, 0x74, 2, 0xeb, 2, 0xeb, 0xfc, 0x75, 0xfc, 0xc3,
    ]));
    assert!(c.contains("goto L_"), "{c}");
    for line in c.lines().filter_map(|l| l.trim().strip_prefix("goto ")) {
        let label = line.trim_end_matches(';');
        assert_eq!(c.matches(&format!("{label}:")).count(), 1);
    }
    assert_eq!(c.matches("return;").count(), 1);
    let c = render(&raw(&[0xff, 0xe0]));
    assert!(c.contains("jump_indirect(in_reg_0_8);"));
    assert!(!c.contains("return"));
}

#[test]
fn calls_and_memory_operations_stay_in_program_order() {
    let c = render(&fixture(include_bytes!("parity/fixtures/calls.elf")));
    assert_eq!(c.matches("sub_401014()").count(), 2);
    let (first, second) = c.split_once("if (").unwrap();
    assert!(first.contains("= sub_401014();"));
    assert!(second.contains("sub_401014();\n    }\n    return 0x2a;"));
    assert!(!c.contains("store64"));
    let c = render(&raw(&[0xff, 0xd7, 0xc3]));
    assert_eq!(c.matches("call_indirect(").count(), 1);
    let c = render(&raw(&[
        0x48, 0x8b, 7, 0x48, 0x89, 0x37, 0x48, 1, 0xc0, 0xc3,
    ]));
    let (read, write) = c.split_once("store64(arg0, arg1);").unwrap();
    assert_eq!(read.matches("load64(arg0)").count(), 1);
    assert!(write.contains("return "));
    assert!(!write.contains("load64"));
}

#[test]
fn signed_extension_and_truncation_preserve_intermediate_widths() {
    let c = render(&raw(&[0x48, 0x63, 0xc7, 0xc3]));
    assert!(c.contains("((uint64_t)(int32_t)arg0)"), "{c}");
    // Bare 32-bit return narrows RAX to 32-bit EAX, matching Ghidra's RuleSubvarZext.
    let c = render(&raw(&[0x89, 0xf8, 0x01, 0xf0, 0xc3]));
    assert!(
        c.starts_with("int32_t sub_0(int32_t arg0, int32_t arg1)"),
        "{c}"
    );
    assert!(
        c.contains("((uint32_t)((uint64_t)(uint32_t)arg0 + (uint32_t)arg1))"),
        "{c}"
    );
    // Using the zero-extended 32-bit sum inside 64-bit arithmetic preserves both widths.
    let c = render(&raw(&[0x89, 0xf8, 0x01, 0xf0, 0x48, 0x01, 0xd0, 0xc3]));
    assert!(c.contains("((uint64_t)((uint32_t)"), "{c}");
}

#[test]
fn cli_matches_api_and_does_not_modify_analysis() {
    let f = fixture(include_bytes!("parity/fixtures/loop.elf"));
    let before = f.statements();
    let c = f.decompile();
    assert_eq!(c, render(&f));
    assert_eq!(before, f.statements());
    let path = "tests/parity/fixtures/loop.elf";
    for args in [
        &["analyze", "--c", path, "0x401000"][..],
        &["decompile", path],
        &["decompile", path, "0x401000"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_ferrodora"))
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "{args:?}");
        assert!(result.stderr.is_empty());
        assert_eq!(result.stdout, c.as_bytes());
    }
}

#[test]
fn long_expressions_render_iteratively() {
    let mut code = vec![0x48, 0x89, 0xf8];
    for _ in 0..2_000 {
        code.extend([0x48, 0x83, 0xc0, 1]);
    }
    code.push(0xc3);
    assert_eq!(render(&raw(&code)).matches(" + 0x1").count(), 2_000);
}

#[test]
fn nested_loops_route_the_inner_exit_to_the_outer_update() {
    // for (; edi; --edi) for (ecx=esi; ecx; --ecx) {}
    let c = render(&raw(&[
        0x85, 0xff, 0x74, 14, 0x89, 0xf1, 0x85, 0xc9, 0x74, 4, 0xff, 0xc9, 0xeb, 0xf8, 0xff, 0xcf,
        0xeb, 0xee, 0xb8, 42, 0, 0, 0, 0xc3,
    ]));
    assert_eq!(c.matches("while (").count(), 2, "{c}");
    assert!(
        c.contains("\n        while (") && !c.contains("goto"),
        "{c}"
    );
    assert_eq!(c.matches(" - 0x1").count(), 2);
    assert!(c.ends_with("    }\n    return 0x2a;\n}\n"));
}

#[test]
fn mips_branch_likely_keeps_delay_slot_store_on_taken_edge() {
    let mut image = include_bytes!("parity/fixtures/mips-delay.o").to_vec();
    // BEQL a0,a1,join / SW a2,0(a0) / NOP / join: JR ra / NOP
    let words = [0x50850002u32, 0xac860000, 0, 0x03e00008, 0];
    image[0x40..0x54].copy_from_slice(&words.map(u32::to_be_bytes).concat());
    let f = analyze(&Program::from_bytes(&image).unwrap(), 0x10000).unwrap();
    let c = render(&f);
    assert!(
        c.contains("if (!(arg0 != arg1)) {\n        store32("),
        "{c}"
    );
    assert_eq!(c.matches("store32(").count(), 1);
}

#[test]
fn deep_conditionals_fall_back_to_referenced_labels() {
    let mut code = vec![];
    for _ in 0..100 {
        // TEST EDI,EDI / JNZ next / RET
        code.extend([0x85, 0xff, 0x75, 1, 0xc3]);
    }
    code.push(0xc3);
    let c = render(&raw(&code));
    assert_eq!(c.matches("return;").count(), 101);
    assert!(c.contains("goto L_"));
    for label in c.lines().filter_map(|l| l.trim().strip_prefix("goto ")) {
        assert!(c.contains(&format!("{}:", label.trim_end_matches(';'))));
    }
}

#[test]
fn sysv_leaf_spills_are_implicit_only_for_private_forwarded_slots() {
    // mov [rsp-8],rdi / mov rax,[rsp-8] / ret
    let spill = [0x48, 0x89, 0x7c, 0x24, 0xf8];
    let reload = [0x48, 0x8b, 0x44, 0x24, 0xf8];
    let leaf = raw(&[&spill[..], &reload, &[0xc3]].concat());
    assert_eq!(
        render(&leaf),
        "uint64_t sub_0(uint64_t arg0) {\n    return arg0;\n}\n"
    );
    assert!(leaf.frame.slots.iter().any(|slot| slot.offset == -8));
    // Returning the slot address exposes its contents to the caller.
    let escaped = raw(&[&spill[..], &reload, &[0x48, 0x8d, 0x44, 0x24, 0xf8, 0xc3]].concat());
    assert!(escaped.frame.escaped);
    assert!(render(&escaped).contains("store64((sp - 0x8), arg0);"));
    // A read before the spill, a narrower overlapping read and a store
    // outside the red zone.
    for code in [
        [&reload[..], &spill, &[0xc3]].concat(),
        [&spill[..], &[0x8b, 0x44, 0x24, 0xfc, 0xc3]].concat(),
        vec![
            0x48, 0x89, 0xbc, 0x24, 0x78, 0xff, 0xff, 0xff, 0x48, 0x8b, 0x84, 0x24, 0x78, 0xff,
            0xff, 0xff, 0xc3,
        ],
    ] {
        let c = render(&raw(&code));
        assert!(c.contains("store64(") && c.contains("load"), "{c}");
    }
}

#[test]
fn sysv_spilled_store_address_and_pointer_result_are_distinct() {
    // Spill rdi, reload into rax, then mov [rax],esi.
    let mut code = vec![
        0x48, 0x89, 0x7c, 0x24, 0xf8, 0x48, 0x8b, 0x44, 0x24, 0xf8, 0x89, 0x30,
    ];
    code.push(0xc3);
    let setter = raw(&code);
    assert!(setter.signature.as_ref().unwrap().return_register.is_none());
    assert_eq!(
        render(&setter),
        "void sub_0(uint32_t *arg0, uint32_t arg1) {\n    store32(arg0, arg1);\n    return;\n}\n"
    );
    code.pop();
    code.extend([0x48, 0x8b, 0x44, 0x24, 0xf8, 0xc3]);
    let pointer = raw(&code);
    assert_eq!(
        render(&pointer),
        "uint32_t *sub_0(uint32_t *arg0, uint32_t arg1) {\n    store32(arg0, arg1);\n    return arg0;\n}\n"
    );
}

fn cdecl(code: &[u8]) -> Function {
    let program = Program::from_raw(code, 0).unwrap();
    ferrodora::analysis::analyze_with_language(&program, 0, "x86:LE:32:default", None).unwrap()
}

#[test]
fn cdecl_predicate_uses_al_only_when_upper_bytes_are_scratch() {
    // Two loads into EAX, cmp eax,[esp+8], setb al, and al,1.
    let f = cdecl(&[
        0x8b, 0x44, 0x24, 8, 0x8b, 0x44, 0x24, 4, 0x3b, 0x44, 0x24, 8, 0x0f, 0x92, 0xc0, 0x24, 1,
        0xc3,
    ]);
    assert_eq!(
        f.signature.as_ref().unwrap().return_register.unwrap().name,
        "AL"
    );
    assert_eq!(
        render(&f),
        "_Bool sub_0(uint32_t arg0, uint32_t arg1) {\n    return (arg0 < arg1);\n}\n"
    );
    // mov ah,1 after the comparison contributes to a wider result.
    let wide = cdecl(&[
        0x8b, 0x44, 0x24, 4, 0x3b, 0x44, 0x24, 8, 0xb4, 1, 0x0f, 0x92, 0xc0, 0xc3,
    ]);
    assert_eq!(wide.signature.unwrap().return_register.unwrap().name, "EAX");
}

#[test]
fn cdecl_frame_save_is_implicit_but_memory_below_esp_is_visible() {
    // push ebp / mov ebp,esp / mov eax,[ebp+8] / pop ebp / ret
    let f = cdecl(&[0x55, 0x89, 0xe5, 0x8b, 0x45, 8, 0x5d, 0xc3]);
    assert_eq!(
        render(&f),
        "uint32_t sub_0(uint32_t arg0) {\n    return arg0;\n}\n"
    );
    assert_eq!(f.signature.unwrap().saved_registers[0].name, "EBP");
    // mov [esp-4],ebp / mov ebp,[esp-4] / ret. i386 has no red zone.
    let unallocated = cdecl(&[0x89, 0x6c, 0x24, 0xfc, 0x8b, 0x6c, 0x24, 0xfc, 0xc3]);
    let c = render(&unallocated);
    assert!(c.contains("store32(") && c.contains("load32("), "{c}");
}

#[test]
fn cdecl_store_operands_are_temporaries_until_reloaded() {
    // EAX holds the address for GCC or the stored value for Clang.
    for code in [
        [0x8b, 0x44, 0x24, 4, 0x8b, 0x54, 0x24, 8, 0x89, 0x10],
        [0x8b, 0x44, 0x24, 8, 0x8b, 0x4c, 0x24, 4, 0x89, 0x01],
    ] {
        let setter = cdecl(&[&code[..], &[0xc3]].concat());
        assert_eq!(
            render(&setter),
            "void sub_0(uint32_t *arg0, uint32_t arg1) {\n    store32(arg0, arg1);\n    return;\n}\n"
        );
        let reloaded = cdecl(&[&code[..], &[0x8b, 0x44, 0x24, 4, 0xc3]].concat());
        assert_eq!(
            render(&reloaded),
            "uint32_t *sub_0(uint32_t *arg0, uint32_t arg1) {\n    store32(arg0, arg1);\n    return arg0;\n}\n"
        );
    }
    // A spill into a local slot leaves the return candidate intact.
    let spill = cdecl(&[0x8b, 0x44, 0x24, 4, 0x50, 0x59, 0xc3]);
    assert!(spill.signature.unwrap().has_return_value);
}

fn matrix_function(image: &[u8], entry: u64) -> String {
    render(&analyze(&Program::from_bytes(image).unwrap(), entry).unwrap())
}

#[test]
fn aapcs64_masked_predicate_and_spilled_store_operands() {
    let image = include_bytes!("parity/fixtures/matrix-aapcs64-gcc-O0.elf");
    let predicate = matrix_function(image, 0x40108c);
    assert!(predicate.starts_with("_Bool ") && predicate.contains("(arg0 < arg1)"));
    assert!(!predicate.contains("sp"));
    let setter = matrix_function(image, 0x4010cc);
    assert!(setter.starts_with("void ") && setter.contains("store32(arg0, arg1);"));
    assert!(matrix_function(image, 0x4010f0).contains("return arg0;"));
}

#[test]
fn aapcs_predicated_moves_and_link_restores() {
    let arm = include_bytes!("parity/fixtures/matrix-arm-gcc-O1.elf");
    let thumb = include_bytes!("parity/fixtures/matrix-thumb-gcc-O1-stripped.elf");
    for (image, entry) in [(&arm[..], 0x401048), (&thumb[..], 0x401038)] {
        let code = matrix_function(image, entry);
        assert!(
            code.starts_with("_Bool ") && code.contains("(arg0 < arg1)"),
            "{code}"
        );
        assert!(!code.contains("pcode_"));
    }
    // LDR pc,[sp],#4 consumes the link saved by STR lr,[sp,#-4]!
    let code = matrix_function(arm, 0x401000);
    assert!(code.contains("return ") && code.contains("arg9") && !code.contains("jump_indirect"));
    let mut changed = arm.to_vec();
    let save = changed
        .windows(4)
        .position(|b| b == [4, 0xe0, 0x2d, 0xe5])
        .unwrap();
    changed[save + 1] = 0xc0; // Save r12 instead of LR.
    assert!(matrix_function(&changed, 0x401000).contains("jump_indirect"));
}

#[test]
fn riscv_subword_spills_and_store_scratch_register() {
    let rv32 = include_bytes!("parity/fixtures/matrix-rv32-gcc-O0.elf");
    let rv64 = include_bytes!("parity/fixtures/matrix-rv64-gcc-O0.elf");
    assert!(matrix_function(rv32, 0x401088).contains("(int16_t arg0)"));
    assert!(matrix_function(rv64, 0x401088).contains("(int32_t arg0)"));
    let clang = include_bytes!("parity/fixtures/matrix-rv64-clang-O0.elf");
    let setter = matrix_function(clang, 0x40111c);
    assert!(
        setter.starts_with("void ") && setter.contains("store32(arg0, arg1);"),
        "{setter}"
    );
    assert!(matrix_function(clang, 0x401150).contains("return arg0;"));
}

#[test]
fn windows_compiler_leaves_recover_homes_and_narrow_stack_inputs() {
    let x86 = include_bytes!("parity/fixtures/matrix-win32-gcc-O0.pe");
    let program = Program::from_bytes(x86).unwrap();
    let f = ferrodora::analysis::analyze_with_convention(
        &program,
        0x401023,
        ferrodora::analysis::CallingConvention::X86Cdecl,
    )
    .unwrap();
    assert!(render(&f).contains("(int16_t arg0)"));
    let gcc = include_bytes!("parity/fixtures/matrix-win64-gcc-O0.pe");
    let setter = matrix_function(gcc, 0x401076);
    assert!(
        setter.starts_with("void ") && !setter.contains("sp"),
        "{setter}"
    );
    assert!(matrix_function(gcc, 0x40104c).starts_with("_Bool "));
    let clang = include_bytes!("parity/fixtures/matrix-win64-clang-O0.pe");
    assert!(!matrix_function(clang, 0x401070).contains("sp"));
}

#[test]
fn mips_home_slots_and_n64_word_reload() {
    let o32 = include_bytes!("parity/fixtures/matrix-o32-gcc-O0.elf");
    let setter = matrix_function(o32, 0x4010ac);
    assert!(setter.starts_with("void ") && setter.contains("store32(arg0, arg1);"));
    assert!(!setter.contains("sp"));
    let n64 = include_bytes!("parity/fixtures/matrix-mips64-gcc-O0.elf");
    let word = matrix_function(n64, 0x40107c);
    assert!(word.starts_with("uint32_t ") && word.contains("(uint32_t arg0)"));
    assert!(word.contains("return arg0;"));
}

#[test]
fn powerpc_compiler_predicates_preserve_unsigned_comparisons() {
    let gcc32 = include_bytes!("parity/fixtures/matrix-ppc32-gcc-O0.elf");
    let gcc64 = include_bytes!("parity/fixtures/matrix-ppc64-gcc-O0.elf");
    let clang = include_bytes!("parity/fixtures/matrix-ppc64-clang-O1.elf");
    for (image, entry) in [
        (&gcc32[..], 0x40109c),
        (&gcc64[..], 0x4010a0),
        (&clang[..], 0x401050),
    ] {
        let code = matrix_function(image, entry);
        assert!(
            code.starts_with("_Bool ") && code.contains("(arg0 < arg1)"),
            "{code}"
        );
        assert!(!code.contains("sp"));
    }
}

#[test]
fn powerpc64_narrow_spill_distinguishes_setter_and_pointer_result() {
    let image = include_bytes!("parity/fixtures/matrix-ppc64-clang-O0.elf");
    let setter = matrix_function(image, 0x401110);
    assert!(setter.starts_with("void ") && setter.contains("uint32_t arg1)"));
    assert!(setter.contains("store32(arg0, arg1);") && !setter.contains("sp"));
    assert!(matrix_function(image, 0x401140).contains("return arg0;"));
}

#[test]
fn arith_matrix_recovers_division_shifts_widen_and_signed_comparisons() {
    let gcc_o2 = include_bytes!("parity/fixtures/matrix-arith-gcc-O2.elf");
    let sdiv = matrix_function(gcc_o2, 0x401000);
    assert!(
        sdiv.starts_with("int64_t sub_401000(int64_t arg0, int64_t arg1)")
            && sdiv.contains("(int64_t)arg0 / (int64_t)arg1")
            && !sdiv.contains('%')
            && !sdiv.contains("bits128_t"),
        "{sdiv}"
    );
    let urem = matrix_function(gcc_o2, 0x401030);
    assert!(
        urem.starts_with("uint64_t sub_401030(uint64_t arg0, uint64_t arg1)")
            && urem.contains("arg0 % arg1")
            && !urem.contains('/'),
        "{urem}"
    );
    let sar = matrix_function(gcc_o2, 0x401080);
    assert!(
        sar.starts_with("int64_t sub_401080(int64_t arg0, uint8_t arg1)")
            && sar.contains("(int64_t)arg0 >> "),
        "{sar}"
    );
    let scmp_le = matrix_function(gcc_o2, 0x401110);
    assert!(
        scmp_le.starts_with("_Bool sub_401110(int32_t arg0, int32_t arg1)")
            && scmp_le.contains("(int32_t)arg0 <= (int32_t)arg1"),
        "{scmp_le}"
    );

    let gcc_o0 = include_bytes!("parity/fixtures/matrix-arith-gcc-O0.elf");
    let widen_i8 = matrix_function(gcc_o0, 0x401176);
    assert!(
        widen_i8.starts_with("int64_t sub_401176(int8_t arg0)")
            && widen_i8.contains("return ((uint64_t)(int8_t)arg0);"),
        "{widen_i8}"
    );

    // Clang -O2 splits 64-bit sdiv into a 32-bit fast path using EDI/ESI and
    // a 64-bit slow path using RDI/RSI; subregister input unification must keep
    // exactly two 64-bit parameters.
    let clang_o2 = include_bytes!("parity/fixtures/matrix-arith-clang-O2.elf");
    let fast_div = matrix_function(clang_o2, 0x401000);
    assert!(
        fast_div.starts_with("uint64_t sub_401000(int64_t arg0, int64_t arg1)"),
        "{fast_div}"
    );
    assert!(
        !fast_div.contains("arg2") && fast_div.contains(" / "),
        "{fast_div}"
    );
}

#[test]
fn control_matrix_recovers_cmov_offset_switches_spills_and_irreducible_flow() {
    let gcc_o2 = include_bytes!("parity/fixtures/matrix-control-gcc-O2.elf");
    let clamp = matrix_function(gcc_o2, 0x401060);
    assert!(
        clamp.starts_with("int32_t sub_401060(int32_t arg0, int32_t arg1, int32_t arg2)")
            && clamp.contains(" ? ")
            && !clamp.contains("pcode_cbranch")
            && !clamp.contains("unknown_"),
        "{clamp}"
    );
    let offset_sw = matrix_function(gcc_o2, 0x401250);
    assert!(
        offset_sw.contains("switch (")
            && offset_sw.contains("default:")
            && !offset_sw.contains("jump_indirect"),
        "{offset_sw}"
    );
    let nested = matrix_function(gcc_o2, 0x401160);
    assert!(
        nested.starts_with("uint32_t sub_401160(uint32_t arg0, uint32_t arg1, int32_t arg2)")
            && !nested.contains("in_stack_"),
        "{nested}"
    );

    let clang_o0 = include_bytes!("parity/fixtures/matrix-control-clang-O0.elf");
    let spilled_sw = matrix_function(clang_o0, 0x4013d0);
    assert!(
        spilled_sw.contains("switch (")
            && !spilled_sw.contains("jump_indirect")
            && !spilled_sw.contains("sp"),
        "{spilled_sw}"
    );
    let irred = matrix_function(clang_o0, 0x4014b0);
    assert!(
        irred.contains("goto L_") && !irred.contains("sp") && !irred.contains("in_stack_"),
        "{irred}"
    );

    // Mutated by-value cdecl stack parameter at -O0 hides private stack traffic.
    let gcc32_o0 = include_bytes!("parity/fixtures/matrix-control32-gcc-O0.elf");
    let do_while = matrix_function(gcc32_o0, 0x4011bb);
    assert!(
        do_while.starts_with("uint32_t sub_4011bb(uint32_t arg0)")
            && do_while.contains("do {")
            && !do_while.contains("sp"),
        "{do_while}"
    );
}

#[test]
fn memory_matrix_recovers_pointers_aliasing_bitfields_and_stack_arrays() {
    let gcc_o2 = include_bytes!("parity/fixtures/matrix-memory-gcc-O2.elf");
    let bf_upd = matrix_function(gcc_o2, 0x4011a0);
    assert!(
        bf_upd.starts_with("uint32_t sub_4011a0(void *arg0, uint32_t arg1, uint16_t arg2)")
            && !bf_upd.contains("unknown_")
            && !bf_upd.contains("in_reg_"),
        "{bf_upd}"
    );
    let union_ov = matrix_function(gcc_o2, 0x401140);
    assert!(
        union_ov.starts_with("uint32_t sub_401140(void *arg0, uint8_t arg1, int16_t arg2)")
            && !union_ov.contains("load16(v2);\n    load16(v2);")
            && !union_ov.contains("unknown_"),
        "{union_ov}"
    );

    // Local stack array declares a contiguous _stack/sp backing buffer while
    // preserving callee-saved registers and avoiding clobber forwarding.
    let gcc_o0 = include_bytes!("parity/fixtures/matrix-memory-gcc-O0.elf");
    let stack_arr = matrix_function(gcc_o0, 0x401562);
    assert!(
        stack_arr.starts_with("uint32_t sub_401562(uint32_t arg0, uint32_t arg1, uint32_t arg2)")
            && stack_arr.contains("uint8_t _stack[")
            && stack_arr.contains("uintptr_t sp = (uintptr_t)(_stack + ")
            && !stack_arr.contains("in_reg_")
            && !stack_arr.contains("unknown_"),
        "{stack_arr}"
    );

    // 32-bit Clang -O2: 64-bit carry lowers without pcode_int_carry_1 or
    // unknown_ partial-register clobbers, and 32-bit stack array keeps all 3 args.
    let clang32_o2 = include_bytes!("parity/fixtures/matrix-memory32-clang-O2.elf");
    let nested32 = matrix_function(clang32_o2, 0x4010e0);
    assert!(
        nested32.starts_with("uint32_t sub_4010e0(void *arg0, uint32_t arg1)")
            && !nested32.contains("pcode_int_carry")
            && !nested32.contains("unknown_")
            && !nested32.contains("in_stack_"),
        "{nested32}"
    );
    let gcc32_o2 = include_bytes!("parity/fixtures/matrix-memory32-gcc-O2.elf");
    let stack_arr32 = matrix_function(gcc32_o2, 0x4012d0);
    assert!(
        stack_arr32.starts_with("uint32_t sub_4012d0(uint32_t arg0, uint32_t arg1, int32_t arg2)")
            && stack_arr32.contains("uint8_t _stack[")
            && !stack_arr32.contains("in_reg_")
            && !stack_arr32.contains("in_stack_"),
        "{stack_arr32}"
    );
}

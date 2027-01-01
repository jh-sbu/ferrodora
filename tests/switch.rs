use ferrodora::analysis::{Function, Indirect, analyze, discover};
use ferrodora::program::Program;
use ferrodora::project::Project;

const SWITCH: &[u8] = include_bytes!("parity/fixtures/switch.elf");
const RELATIVE: &[u8] = include_bytes!("parity/fixtures/relative.elf");
const ENTRY: u64 = 0x401000;

#[test]
fn absolute_and_signed_relative_tables_keep_duplicate_slots() {
    for (image, site, width, relative) in [
        (SWITCH, ENTRY + 7, 8, None),
        (RELATIVE, ENTRY + 21, 4, Some(0x402000)),
    ] {
        let program = Program::from_bytes(image).unwrap();
        let graph = discover(&program, ENTRY).unwrap();
        assert_eq!(graph.functions.len(), 1);
        let f = &graph.functions[&ENTRY];
        let Indirect::Table(table) = &f.indirect[&site] else {
            panic!("missing table")
        };
        let first = f.blocks[&site].end + 1;
        assert_eq!(table.address, 0x402000);
        assert_eq!(table.entry_size, width);
        assert_eq!(table.relative_base, relative);
        assert_eq!(table.targets, [first, first + 6, first, first + 12]);
        assert_eq!(
            f.blocks[&site].successors().collect::<Vec<_>>(),
            [first, first + 6, first + 12]
        );
        assert_eq!(f.ssa.predecessors[&first], [site]);
        assert_eq!(f.ssa.returns.len(), 4);
        assert_eq!(f.return_value, None);
        assert!(!f.body.contains(table.address));
        let mut dot = vec![];
        f.write_dot(&mut dot).unwrap();
        let dot = String::from_utf8(dot).unwrap();
        assert_eq!(dot.matches("label=\"case ").count(), 4);
        assert!(!dot.contains("unknown jump"));
    }
}

#[test]
fn switch_navigation_selects_slot_not_distinct_target() {
    let mut project = Project::new(SWITCH.to_vec(), ENTRY).unwrap();
    let mut out = vec![];
    project
        .navigate(
            &b"next\nnext\nnext\nshow\ncase 2\n"[..],
            &mut out,
            false,
            |_, _, _| unreachable!(),
        )
        .unwrap();
    assert_eq!(project.current().range.start(), ENTRY + 14);
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("case:401007:2=40100e")
    );
    project.go(ENTRY + 7).unwrap();
    assert!(
        project
            .navigate(
                &b"case 4\n"[..],
                &mut vec![],
                false,
                |_, _, _| unreachable!()
            )
            .is_err()
    );
}

fn raw(code: &[u8]) -> Function {
    analyze(&Program::from_raw(code, 0).unwrap(), 0).unwrap()
}

fn masked() -> Vec<u8> {
    // AND EAX,1 / JMP [RAX*8+24]. Both arms compute the same result at a join.
    let mut bytes = vec![
        0x83, 0xe0, 1, 0xff, 0x24, 0xc5, 24, 0, 0, 0, 0xb8, 42, 0, 0, 0, 0xeb, 5, 0xb8, 42, 0, 0,
        0, 0xc3, 0x90,
    ];
    bytes.extend(10u64.to_le_bytes());
    bytes.extend(17u64.to_le_bytes());
    bytes
}

#[test]
fn switch_successors_feed_ssa_and_constant_returns() {
    let mut code = masked();
    let f = raw(&code);
    assert_eq!(f.blocks[&3].switch, [10, 17]);
    assert_eq!(f.ssa.predecessors[&22], [10, 17]);
    assert_eq!(f.return_value, Some(42));
    code[18] = 7;
    assert_eq!(raw(&code).return_value, None);
}

#[test]
fn no_partial_tables_for_truncation_overlap_or_invalid_destinations() {
    for bad in [18u64, 24, 32, 40, u64::MAX] {
        let mut code = masked();
        code[24..32].copy_from_slice(&bad.to_le_bytes());
        let f = raw(&code);
        assert_eq!(f.indirect[&3], Indirect::Unknown);
        assert_eq!(f.instructions.len(), 2);
        assert!(!f.body.contains(17));
    }
    let code = masked();
    for end in 24..40 {
        assert_eq!(raw(&code[..end]).indirect[&3], Indirect::Unknown);
    }
    let mut oversized = masked();
    oversized.splice(0..3, [0x25, 0xff, 0x1f, 0, 0]); // AND EAX,8191
    assert_eq!(raw(&oversized).indirect[&5], Indirect::Unknown);
}

#[test]
fn require_a_bound_on_the_actual_ssa_index_and_read_only_storage() {
    // Guard on EDI cannot bound ESI. Flipping JA to JBE also leaves
    // the dispatch on the unbounded edge. Signed JG permits negatives.
    for (offset, byte) in [(6, 0xf0), (3, 0x76), (3, 0x7f)] {
        let mut image = SWITCH.to_vec();
        image[0x1000 + offset] = byte;
        let f = analyze(&Program::from_bytes(&image).unwrap(), ENTRY).unwrap();
        assert_eq!(f.indirect[&(ENTRY + 7)], Indirect::Unknown);
        assert_eq!(f.return_value, None);
    }
    let mut image = SWITCH.to_vec();
    // Add PF_W to the third ELF load segment containing the pointer array.
    image[64 + 2 * 56 + 4] |= 2;
    let program = Program::from_bytes(&image).unwrap();
    assert!(
        program
            .memory
            .blocks()
            .iter()
            .any(|b| b.range.contains(0x402000) && b.permissions.write)
    );
    assert_eq!(
        analyze(&program, ENTRY).unwrap().indirect[&(ENTRY + 7)],
        Indirect::Unknown
    );
}

#[test]
fn zero_extended_index_before_guard_and_taken_dispatch_edge() {
    let mut image = SWITCH.to_vec();
    // MOV EAX,EDI / CMP EAX,3 / JA default. Reading the low half at
    // the guard preserves the full value of this zero-extended register.
    image[0x1000..0x1007].copy_from_slice(&[0x89, 0xf8, 0x83, 0xf8, 3, 0x77, 0x19]);
    let f = analyze(&Program::from_bytes(&image).unwrap(), ENTRY).unwrap();
    assert_eq!(f.blocks[&(ENTRY + 7)].switch.len(), 3);

    let mut image = include_bytes!("parity/fixtures/config32.pe").to_vec();
    // PE32 CMP EDI,1 / JBE dispatch / RET / JMP [EDI*4+0x401020].
    image[0x200..0x20f].copy_from_slice(&[
        0x83, 0xff, 1, 0x76, 1, 0xc3, 0xff, 0x24, 0xbd, 0x20, 0x10, 0x40, 0, 0xc3, 0xc3,
    ]);
    image[0x220..0x228].copy_from_slice(&[0x40100du32, 0x40100e].map(u32::to_le_bytes).concat());
    let f = analyze(&Program::from_bytes(&image).unwrap(), ENTRY).unwrap();
    assert_eq!(f.blocks[&(ENTRY + 6)].switch, [ENTRY + 13, ENTRY + 14]);
}

#[test]
fn use_the_tightest_bound_across_masks_and_guards() {
    for (mask, limit, count) in [(7, 3, 4), (1, 3, 2)] {
        let mut code = vec![
            0x83, 0xe0, mask, // AND EAX,mask
            0x83, 0xf8, limit, // CMP EAX,limit
            0x77, 11, // JA default
            0xff, 0x24, 0xc5, 24, 0, 0, 0, // JMP [RAX*8+24]
        ];
        code.resize(24, 0xc3);
        for target in 15u64..19 {
            code.extend(target.to_le_bytes());
        }
        assert_eq!(raw(&code).blocks[&8].switch.len(), count);
    }
}

#[test]
fn earlier_guard_survives_unrelated_or_looser_condition() {
    for compare in [0xf9, 0xf8] {
        // CMP ECX,7 or CMP EAX,7
        let mut code = vec![
            0x89, 0xf8, // MOV EAX,EDI
            0x83, 0xf8, 3, 0x77, 12, // CMP EAX,3 / JA default
            0x83, compare, 7, 0x77, 7, // CMP / JA default
            0xff, 0x24, 0xc5, 24, 0, 0, 0,
        ];
        code.resize(24, 0xc3);
        for target in 20u64..24 {
            code.extend(target.to_le_bytes());
        }
        assert_eq!(raw(&code).blocks[&12].switch, [20, 21, 22, 23]);
    }
}

#[test]
fn relative_offsets_wrap_at_the_width_of_the_addition() {
    for base in [0x401020u32, 0xfffffff0] {
        let mut image = include_bytes!("parity/fixtures/config32.pe").to_vec();
        image[0x200..0x211].copy_from_slice(&[
            0x83, 0xe0, 1, // AND EAX,1
            0x8b, 0x04, 0x85, 0x20, 0x10, 0x40, 0, // MOV EAX,[EAX*4+0x401020]
            0x05, 0, 0, 0, 0, // ADD EAX,base
            0xff, 0xe0, // JMP EAX
        ]);
        image[0x20b..0x20f].copy_from_slice(&base.to_le_bytes());
        image[0x218..0x21a].fill(0xc3);
        let entries = [0x401018u32, 0x401019].map(|target| target.wrapping_sub(base).to_le_bytes());
        image[0x220..0x228].copy_from_slice(&entries.concat());
        let f = analyze(&Program::from_bytes(&image).unwrap(), ENTRY).unwrap();
        let Indirect::Table(table) = &f.indirect[&(ENTRY + 15)] else {
            panic!("missing relative table")
        };
        assert_eq!(table.relative_base, Some(u64::from(base)));
        assert_eq!(table.targets, [ENTRY + 24, ENTRY + 25]);
    }
}

#[test]
fn copied_relative_target_after_a_zero_extended_shift() {
    let mut code = vec![
        0x83, 0xe0, 1, // AND EAX,1
        0xc1, 0xe0, 2, // SHL EAX,2
        0xba, 32, 0, 0, 0, // MOV EDX,32
        0x48, 0x89, 0xc1, // MOV RCX,RAX
        0x48, 0x63, 0x04, 0x0a, // MOVSXD RAX,[RDX+RCX]
        0x48, 0x01, 0xd0, // ADD RAX,RDX
        0x48, 0x89, 0xc1, // MOV RCX,RAX
        0xff, 0xe1, // JMP RCX
    ];
    code.resize(32, 0xc3);
    code.extend((-6i32).to_le_bytes());
    code.extend((-5i32).to_le_bytes());
    assert_eq!(raw(&code).blocks[&24].switch, [26, 27]);
}

#[test]
fn dot_uses_the_dispatch_instruction_even_in_a_longer_block() {
    let mut f = raw(&masked());
    let dispatch = f.blocks.remove(&3).unwrap();
    f.blocks.insert(0, dispatch);
    let mut dot = vec![];
    f.write_dot(&mut dot).unwrap();
    let dot = String::from_utf8(dot).unwrap();
    assert!(dot.contains("b0 -> ba [label=\"case 0\"]"));
    assert!(!dot.contains("unknown jump"));
}

#[test]
fn offset_base_and_spilled_index_switches_recover_case_labels() {
    let gcc_o2 =
        Program::from_bytes(include_bytes!("parity/fixtures/matrix-control-gcc-O2.elf")).unwrap();
    let f = analyze(&gcc_o2, 0x401250).unwrap();
    let Indirect::Table(table) = &f.indirect[&0x40125c] else {
        panic!("expected recovered jump table");
    };
    assert_eq!(table.case_base, 10);
    assert_eq!(table.targets.len(), 8);

    let clang_o0 = Program::from_bytes(include_bytes!(
        "parity/fixtures/matrix-control-clang-O0.elf"
    ))
    .unwrap();
    let f = analyze(&clang_o0, 0x4013d0).unwrap();
    let Indirect::Table(table) = &f.indirect[&0x4013fe] else {
        panic!("expected recovered spilled-index jump table");
    };
    assert_eq!(table.case_base, 10);
    assert_eq!(table.targets.len(), 8);
}

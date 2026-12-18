use ferrodora::analysis::{Function, analyze, ssa::Definition};
use ferrodora::program::Program;

fn raw(bytes: &[u8]) -> Function {
    analyze(&Program::from_raw(bytes, 0).unwrap(), 0).unwrap()
}

#[test]
fn operands_and_users_are_bidirectional_across_register_views() {
    let program = Program::from_bytes(include_bytes!("parity/fixtures/arithmetic.elf")).unwrap();
    let f = analyze(&program, 0x401000).unwrap();
    assert_eq!(f.return_value, Some(42));
    let values = &f.ssa.values;
    let product = f.ssa.operations[&(0x401005, 2)];
    assert_eq!(values[product].constant, Some(42));
    assert_eq!(values[product].users.len(), 3); // low half, high half and overflow
    for (id, v) in values.iter().enumerate() {
        for &input in &v.inputs {
            assert!(values[input].users.contains(&id));
        }
        for &user in &v.users {
            assert!(values[user].inputs.contains(&id));
        }
    }
}

#[test]
fn phi_inputs_include_back_edges_and_external_entry() {
    let f = raw(&[0xb8, 42, 0, 0, 0, 0xff, 0xcf, 0x75, 0xfc, 0xc3]);
    let id = f.ssa.returns[&9];
    let phi = &f.ssa.values[id];
    assert_eq!(
        phi.definition,
        Definition::Phi {
            block: 5,
            predecessors: vec![Some(0), Some(5)]
        }
    );
    assert_eq!(phi.inputs[1], id);
    assert_eq!(phi.constant, Some(42));
    // A later iteration cannot supply a missing initial value.
    let f = raw(&[0x74, 5, 0xb8, 42, 0, 0, 0, 0x75, 0xf7, 0xc3]);
    assert!(f.ssa.values.iter().any(|v|matches!(&v.definition,Definition::Phi{block:0,predecessors} if predecessors==&[None,Some(7)])));
    assert_eq!(f.return_value, None);
    // The first iteration's constant becomes unknown after an increment.
    assert_eq!(
        raw(&[0xb8, 1, 0, 0, 0, 0xff, 0xc0, 0x75, 0xfc, 0xc3]).return_value,
        None
    );
}

#[test]
fn integer_widths_redefinitions_and_clobbers() {
    for (bytes, expected) in [
        (&[0x31, 0xc0, 0xc3][..], Some(0)), // XOR EAX,EAX
        (&[0xb8, 255, 255, 255, 255, 0x83, 0xc0, 2, 0xc3], Some(1)),
        (
            &[0xb8, 0, 0, 0, 128, 0x48, 0x98, 0xc3],
            Some(0xffffffff80000000),
        ), // CDQE
        (&[0xb8, 42, 0, 0, 0, 0x48, 0x0f, 0x44, 0xc1, 0xc3], None), // CMOV
        (
            &[0xb9, 42, 0, 0, 0, 0xe8, 1, 0, 0, 0, 0x89, 0xc8, 0xc3],
            None,
        ), // clobbered ECX
        (
            &[0xb9, 42, 0, 0, 0, 0x89, 0xc8, 0xb9, 9, 0, 0, 0, 0xc3],
            Some(42),
        ),
    ] {
        assert_eq!(raw(bytes).return_value, expected, "{bytes:x?}");
    }
}

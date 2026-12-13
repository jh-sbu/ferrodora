use ferrodora::program::Program;

const SMALL: &[u8] = include_bytes!("parity/fixtures/metadata.pe");
const WIDE: &[u8] = include_bytes!("parity/fixtures/rebase64.pe");

#[test]
fn relocated_reads_preserve_file_bytes_and_default_import() {
    for (bytes, base, preferred, width) in [
        (SMALL, 0x500000u64, 0x400000u64, 4),
        (WIDE, 0x130000000, 0x140000000, 8),
    ] {
        let program = Program::from_pe_at(bytes, base).unwrap();
        let original = Program::from_pe(bytes).unwrap();
        for i in 0..2 {
            let offset = 0x1010 + i * width;
            assert_eq!(
                program.memory.read(base + offset as u64, width).unwrap(),
                (base + 0x1000 + i as u64).to_le_bytes()[..width]
            );
            assert_eq!(
                original
                    .memory
                    .read(preferred + offset as u64, width)
                    .unwrap(),
                bytes[offset - 0xe00..offset - 0xe00 + width]
            );
        }
        assert_eq!(
            program.memory.read(base + 0x10f, 10).unwrap(),
            bytes[0x10f..0x119]
        );
    }
}

fn entries(first: u16, second: u16) -> Vec<u8> {
    let mut b = SMALL.to_vec();
    b[0x248..0x24a].copy_from_slice(&first.to_le_bytes());
    b[0x24a..0x24c].copy_from_slice(&second.to_le_bytes());
    b
}

#[test]
fn split_fields_signed_adjustments_and_duplicate_targets() {
    let check = |b: &[u8], base| {
        Program::from_pe_at(b, base)
            .unwrap()
            .memory
            .read(base + 0x1010, 4)
            .unwrap()
    };
    assert_eq!(
        check(&entries(0x1012, 0x2010), 0x411234),
        [0x34, 0x22, 0x41, 0]
    );
    assert_eq!(
        check(&entries(0x4012, 0xffff), 0x408000),
        [0, 0x10, 0x40, 0]
    );
    assert_eq!(
        check(&entries(0x4012, 0x0000), 0x408000),
        [0, 0x10, 0x41, 0]
    );
    assert_eq!(
        check(&entries(0x3010, 0x3010), 0x300000),
        [0, 0x10, 0x20, 0]
    );
}

#[test]
fn sparse_fixup_in_zero_fill_keeps_file_extent() {
    let b = entries(0x3ffc, 0);
    let program = Program::from_pe_at(&b, 0x500000).unwrap();
    assert_eq!(
        program.memory.read(0x501ffb, 5).unwrap(),
        [0, 0, 0, 0x10, 0]
    );
    assert_eq!(program.memory.blocks()[1].file_size(), 0x200);
}

#[test]
fn invalid_fixups_only_prevent_nonpreferred_loads() {
    let mut stripped = SMALL.to_vec();
    stripped[0x96] |= 1;
    for b in [
        entries(0x3fff, 0),
        entries(0xf010, 0),
        entries(0, 0x4010),
        stripped,
        include_bytes!("parity/fixtures/sample.pe").to_vec(),
    ] {
        assert!(Program::from_pe_at(&b, 0x500000).is_err());
        assert!(Program::from_pe_at(&b, 0x400000).is_ok());
    }
    assert!(Program::from_pe_at(SMALL, 0xfffff000).is_err());
    assert!(Program::from_pe_at(WIDE, u64::MAX).is_err());
}

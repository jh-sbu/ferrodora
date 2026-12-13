use ferrodora::{
    pe::{DirectoryError, Pe},
    program::Program,
};

const SHORT: &[u8] = include_bytes!("parity/fixtures/short.pe");
const OVERSIZED: &[u8] = include_bytes!("parity/fixtures/oversized.pe");

#[test]
fn retained_prefix_does_not_extend_file_backing() {
    assert!(Pe::parse(SHORT).is_err());
    let mut pe = Pe::parse_recovering(SHORT).unwrap();
    assert_eq!(pe.directories.len(), 16);
    assert_eq!(pe.warnings.len(), 3);
    assert_eq!(pe.effective_header_size(), SHORT.len() as u64);
    assert_eq!(pe.rva_to_file_offset(0x203, 2), None);
    assert_eq!(pe.rva_to_file_offset(0x1000, 4), Some(0x200));
    pe.directories[1].address = 0x1000;
    pe.directories[1].size = 5;
    assert_eq!(pe.directory_bytes(SHORT, 1), Err(DirectoryError::Unbacked));
    let program = Program::from_pe(SHORT).unwrap();
    assert_eq!(
        program.memory.read(0x401002, 4).unwrap(),
        [0xde, 0xad, 0, 0]
    );
}

#[test]
fn negative_raw_size_uses_original_virtual_size() {
    assert!(Pe::parse(OVERSIZED).is_err());
    let mut b = OVERSIZED.to_vec();
    b[0x208] = 42;
    let program = Program::from_pe(&b).unwrap();
    assert_eq!(program.memory.read(0x401004, 5).unwrap(), b"tail\0");
}

#[test]
fn absent_raw_pointer_never_aliases_headers() {
    let mut b = SHORT.to_vec();
    b[0x18c..0x190].fill(0);
    let pe = Pe::parse_recovering(&b).unwrap();
    assert_eq!(pe.rva_to_file_offset(0x1000, 1), None);
    assert_eq!(
        Program::from_pe(&b)
            .unwrap()
            .memory
            .read(0x401000, 2)
            .unwrap(),
        [0, 0]
    );
    b[0x18c..0x190].fill(0xff);
    assert!(Program::from_pe(&b).is_err());
    for end in [0x3f, 0x95, 0x177, 0x19f] {
        assert!(Pe::parse_recovering(&SHORT[..end]).is_err());
    }
}

#[test]
fn only_complete_headers_before_eof_or_payload_survive() {
    let mut b = SHORT.to_vec();
    b[0x86..0x88].copy_from_slice(&5u16.to_le_bytes());
    b[0x188..0x190].fill(0);
    for end in [0x1a0, 0x1c7] {
        let bytes = &b[..end];
        assert!(Pe::parse(bytes).is_err());
        let pe = Pe::parse_recovering(bytes).unwrap();
        assert_eq!(pe.sections.len(), 1);
        assert!(pe.warnings.iter().any(|w| w.contains("1 of 5")));
        assert_eq!(
            Program::from_pe(bytes)
                .unwrap()
                .memory
                .read(0x401000, 4)
                .unwrap(),
            [0; 4]
        );
    }
    let mut b = include_bytes!("parity/fixtures/sample.pe").to_vec();
    b[0x86..0x88].copy_from_slice(&5u16.to_le_bytes());
    let pe = Pe::parse_recovering(&b).unwrap();
    assert_eq!(pe.sections.len(), 3);
    assert_eq!(pe.effective_header_size(), 0x200);
    assert_eq!(pe.rva_to_file_offset(0x1000, 4), Some(0x200));
}

#[test]
fn eof_inside_table_keeps_layout_without_claiming_raw_bytes() {
    let mut b = include_bytes!("parity/fixtures/sample.pe")[..0x1af].to_vec();
    b[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    assert!(Pe::parse(&b).is_err());
    let pe = Pe::parse_recovering(&b).unwrap();
    assert_eq!(pe.sections.len(), 1);
    assert_eq!(pe.sections[0].raw_offset, 0x200);
    assert_eq!(pe.rva_to_file_offset(0x1000, 1), None);
    let program = Program::from_pe(&b).unwrap();
    assert_eq!(program.memory.blocks()[1].file_size(), 0);
    assert_eq!(program.memory.read(0x401000, 4).unwrap(), [0; 4]);
    b.resize(0x1c8, 0);
    assert!(Pe::parse_recovering(&b).is_err());
}

use ferrodora::pe::{DirectoryError, Pe};

const IMAGE: &[u8; 1024] = include_bytes!("parity/fixtures/metadata.pe");

#[test]
fn debug_records_preserve_order_and_file_offsets() {
    let entries = Pe::parse(IMAGE)
        .unwrap()
        .debug_entries(IMAGE)
        .unwrap()
        .unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].debug_type, 2);
    assert_eq!(entries[0].timestamp, 0x12345678);
    assert_eq!(entries[0].rva, 0x10a0);
    assert_eq!(&entries[0].payload(IMAGE).unwrap()[24..], b"fixture.pdb\0");
    assert_eq!(entries[1].debug_type, 11);
    assert_eq!(
        entries[1].payload(&IMAGE[..0x2df]),
        Err(DirectoryError::Unbacked)
    );
}

#[test]
fn distinguishes_missing_partial_and_unbacked_tables() {
    let mut b = *IMAGE;
    let parse = |b: &[u8]| Pe::parse(b).unwrap().debug_entries(b);
    b[0x12c] = 55;
    assert!(matches!(parse(&b), Err(DirectoryError::Malformed(_))));
    b[0x12c] = 56;
    b[0x128..0x12c].copy_from_slice(&0x11ffu32.to_le_bytes());
    assert_eq!(parse(&b), Err(DirectoryError::Unbacked));
    b[0x128..0x130].fill(0);
    assert_eq!(parse(&b), Ok(None));
}

#[test]
fn pe32_plus_accepts_unmapped_debug_payload_in_overlay() {
    let mut b = IMAGE.to_vec();
    b.copy_within(0xf4..0x1a0, 0x104);
    b[0xf4..0x104].fill(0);
    b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    b[0x94] = 0xf0;
    b[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    b[0xb0..0xb8].copy_from_slice(&0x140000000u64.to_le_bytes());
    b[0x274..0x278].fill(0);
    b[0x278..0x27c].copy_from_slice(&0x400u32.to_le_bytes());
    b.extend_from_slice(&[42; 36]);
    let entries = Pe::parse(&b).unwrap().debug_entries(&b).unwrap().unwrap();
    assert_eq!(entries[0].payload(&b).unwrap(), &[42; 36]);
}

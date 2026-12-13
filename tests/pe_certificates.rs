use ferrodora::pe::{DirectoryError, Pe};

const FILE: &[u8] = include_bytes!("parity/fixtures/certificates.pe");

#[test]
fn file_offsets_and_padded_records() {
    let pe = Pe::parse(FILE).unwrap();
    let records = pe.certificates(FILE).unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].file_offset, 0x400);
    assert_eq!(records[0].payload, b"abc");
    assert_eq!(records[1].file_offset, 0x410);
    assert_eq!(records[1].payload, b"abcdefgh");
    assert_eq!(
        pe.certificates(&FILE[..0x41f]),
        Err(DirectoryError::Unbacked)
    );
    let absent = include_bytes!("parity/fixtures/tables.pe");
    assert!(
        Pe::parse(absent)
            .unwrap()
            .certificates(absent)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn bounded_lengths_and_optional_final_padding() {
    let mut pe = Pe::parse(FILE).unwrap();
    for size in [1, 7, 10, 17, 31] {
        pe.directories[4].size = size;
        assert!(pe.certificates(FILE).is_err());
    }
    pe.directories[4].size = 11;
    assert_eq!(pe.certificates(FILE).unwrap().len(), 1);
    let mut b = FILE.to_vec();
    for length in [0u32, 7, 12, u32::MAX] {
        b[0x400..0x404].copy_from_slice(&length.to_le_bytes());
        assert!(pe.certificates(&b).is_err());
    }
    b[0x400..0x404].copy_from_slice(&8u32.to_le_bytes());
    b[0x406..0x408].fill(0xff);
    pe.directories[4].size = 8;
    assert_eq!(pe.certificates(&b).unwrap()[0].certificate_type, 0xffff);
}

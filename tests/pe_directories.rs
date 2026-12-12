use ferrodora::pe::{DirectoryError, Pe};

fn put16(b: &mut [u8], p: usize, v: u16) {
    b[p..p + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 4].copy_from_slice(&v.to_le_bytes());
}
fn fixture() -> Vec<u8> {
    let mut b = vec![0; 0x280];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x86, 1);
    put16(&mut b, 0x94, 0x90);
    put16(&mut b, 0x98, 0x10b);
    put32(&mut b, 0xd4, 0x200);
    put32(&mut b, 0xf4, 6);
    put32(&mut b, 0x130, 0x80);
    put32(&mut b, 0x134, 0x1000);
    put32(&mut b, 0x138, 0x80);
    put32(&mut b, 0x13c, 0x200);
    b
}
fn dir(b: &mut [u8], index: usize, address: u32, size: u32) {
    put32(b, 0xf8 + index * 8, address);
    put32(b, 0xfc + index * 8, size);
}
#[test]
fn resolves_rvas_and_certificate_file_offsets_lazily() {
    let mut b = fixture();
    dir(&mut b, 1, 0x1004, 4);
    dir(&mut b, 4, 0x220, 4);
    b[0x204..0x208].copy_from_slice(b"test");
    b[0x220..0x224].copy_from_slice(b"cert");
    let pe = Pe::parse(&b).unwrap();
    assert_eq!(pe.directory_bytes(&b, 1).unwrap(), Some(&b"test"[..]));
    assert_eq!(pe.directory_bytes(&b, 4).unwrap(), Some(&b"cert"[..]));
    assert_eq!(pe.directory_bytes(&b, 0).unwrap(), None);
    assert_eq!(pe.directory_bytes(&b, 20).unwrap(), None);
    dir(&mut b, 1, 0x107f, 2);
    dir(&mut b, 4, 0xfffffff0, 0x40);
    let pe = Pe::parse(&b).unwrap();
    assert_eq!(pe.directory_bytes(&b, 1), Err(DirectoryError::Unbacked));
    assert_eq!(pe.directory_bytes(&b, 4), Err(DirectoryError::Unbacked));
    dir(&mut b, 1, 0, 4);
    let pe = Pe::parse(&b).unwrap();
    assert!(matches!(
        pe.directory_bytes(&b, 1),
        Err(DirectoryError::Malformed(_))
    ));
}
#[test]
fn decodes_relocations_including_highadj_and_unknown_types() {
    let mut b = fixture();
    dir(&mut b, 5, 0x1000, 16);
    put32(&mut b, 0x200, 0x3000);
    put32(&mut b, 0x204, 16);
    put16(&mut b, 0x208, 0x3012);
    put16(&mut b, 0x20a, 0x4020);
    put16(&mut b, 0x20c, 0xfffe);
    put16(&mut b, 0x20e, 0xf030);
    let pe = Pe::parse(&b).unwrap();
    let blocks = pe.base_relocations(&b).unwrap().unwrap();
    assert_eq!(blocks[0].page_rva, 0x3000);
    let entries = &blocks[0].entries;
    assert_eq!(entries.len(), 3);
    assert_eq!((entries[0].type_nibble, entries[0].target_rva), (3, 0x3012));
    assert_eq!(
        (
            entries[1].type_nibble,
            entries[1].target_rva,
            entries[1].highadj_adjustment
        ),
        (4, 0x3020, Some(-2))
    );
    assert_eq!(
        (entries[2].type_nibble, entries[2].target_rva),
        (15, 0x3030)
    );
}
#[test]
fn rejects_malformed_relocation_blocks_without_rejecting_headers() {
    for (size, block_size, page, entry) in [
        (7, 8, 0, 0),
        (8, 7, 0, 0),
        (10, 12, 0, 0),
        (10, 10, 0, 0x4000),
        (10, 10, u32::MAX, 1),
        (9, 9, 0, 0),
    ] {
        let mut b = fixture();
        dir(&mut b, 5, 0x1000, size);
        put32(&mut b, 0x200, page);
        put32(&mut b, 0x204, block_size);
        put16(&mut b, 0x208, entry);
        let pe = Pe::parse(&b).unwrap();
        assert!(matches!(
            pe.base_relocations(&b),
            Err(DirectoryError::Malformed(_))
        ));
    }
}

use ferrodora::pe::{DirectoryError, Pe, PeImportTarget};

fn put16(b: &mut [u8], p: usize, v: u16) {
    b[p..p + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], p: usize, v: u64) {
    b[p..p + 8].copy_from_slice(&v.to_le_bytes());
}
fn fixture(plus: bool) -> Vec<u8> {
    let mut b = vec![0; 0x400];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x86, 1);
    put16(&mut b, 0x94, 0x80);
    put16(&mut b, 0x98, if plus { 0x20b } else { 0x10b });
    put32(&mut b, 0xd4, 0x200);
    let count = if plus { 0x104 } else { 0xf4 };
    put32(&mut b, count, 2);
    put32(&mut b, count + 12, 0x1000);
    put32(&mut b, count + 16, 40);
    put32(&mut b, 0x120, 0x200);
    put32(&mut b, 0x124, 0x1000);
    put32(&mut b, 0x128, 0x200);
    put32(&mut b, 0x12c, 0x200);
    put32(&mut b, 0x200, 0x1040);
    put32(&mut b, 0x20c, 0x1080);
    put32(&mut b, 0x210, 0x10c0);
    if plus {
        put64(&mut b, 0x240, 0x1090);
        put64(&mut b, 0x248, 0x8000000000000007);
    } else {
        put32(&mut b, 0x240, 0x1090);
        put32(&mut b, 0x244, 0x80000007);
    }
    b[0x280..0x288].copy_from_slice(b"foo.dll\0");
    put16(&mut b, 0x290, 42);
    b[0x292..0x297].copy_from_slice(b"func\0");
    b
}
#[test]
fn decodes_both_widths_and_fallback() {
    for plus in [false, true] {
        for fallback in [false, true] {
            let mut b = fixture(plus);
            if fallback {
                put32(&mut b, 0x200, 0);
                put32(&mut b, 0x210, 0x1040);
            }
            let pe = Pe::parse(&b).unwrap();
            let libs = pe.imports(&b).unwrap().unwrap();
            assert_eq!(libs.len(), 1);
            assert_eq!(libs[0].name, b"foo.dll");
            assert_eq!(libs[0].entries.len(), 2);
            assert_eq!(
                libs[0].entries[0].target,
                PeImportTarget::Name {
                    hint: 42,
                    name: b"func"
                }
            );
            assert_eq!(libs[0].entries[1].target, PeImportTarget::Ordinal(7));
            assert_eq!(
                libs[0].entries[0].iat_rva,
                if fallback { 0x1040 } else { 0x10c0 }
            );
            assert_eq!(
                libs[0].entries[1].iat_rva,
                if fallback { 0x1040 } else { 0x10c0 } + if plus { 8 } else { 4 }
            );
        }
    }
}
#[test]
fn rejects_malformed_and_unbacked_imports_without_affecting_headers() {
    for (offset, value) in [
        (0x20c, 0),
        (0x210, 0),
        (0x200, 0xfffffff8),
        (0x210, 0xfffffffe),
        (0x240, 0x80010007),
    ] {
        let mut b = fixture(false);
        put32(&mut b, offset, value);
        let pe = Pe::parse(&b).unwrap();
        assert!(pe.imports(&b).is_err());
    }
    let mut b = fixture(false);
    put32(&mut b, 0x104, 20);
    assert!(matches!(
        Pe::parse(&b).unwrap().imports(&b),
        Err(DirectoryError::Malformed(_))
    ));
    let mut b = fixture(false);
    put32(&mut b, 0x200, 0x11fc);
    put32(&mut b, 0x3fc, 0x80000001);
    assert_eq!(
        Pe::parse(&b).unwrap().imports(&b),
        Err(DirectoryError::Unbacked)
    );
    let mut b = fixture(false);
    put32(&mut b, 0x100, 0);
    put32(&mut b, 0x104, 0);
    assert_eq!(Pe::parse(&b).unwrap().imports(&b).unwrap(), None);
}

#[test]
fn rejects_reserved_pe32_plus_name_bit() {
    let mut b = fixture(true);
    put64(&mut b, 0x240, 0x8000_0000);
    assert!(matches!(
        Pe::parse(&b).unwrap().imports(&b),
        Err(DirectoryError::Malformed("import name RVA overflow"))
    ));
}

#[test]
fn rejects_import_records_spanning_adjoining_sections() {
    for split_name in [false, true] {
        let mut b = fixture(false);
        if split_name {
            put32(&mut b, 0x240, 0x10fe);
            put16(&mut b, 0x2fe, 12);
            b[0x300..0x302].copy_from_slice(b"x\0");
        } else {
            put32(&mut b, 0x200, 0x10fc);
            put32(&mut b, 0x2fc, 0x8000_0001);
        }
        let mut pe = Pe::parse(&b).unwrap();
        pe.sections[0].raw_size = 0x100;
        pe.sections[0].virtual_size = 0x100;
        pe.sections.push(ferrodora::pe::PeSection {
            name: [0; 8],
            virtual_address: 0x1100,
            virtual_size: 0x100,
            raw_offset: 0x300,
            raw_size: 0x100,
            characteristics: 0,
        });
        assert_eq!(pe.imports(&b), Err(DirectoryError::Unbacked));
    }
}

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
fn delay_fixture(plus: bool, va: bool) -> (Vec<u8>, Pe) {
    let mut b = vec![0; 0x400];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x86, 1);
    let optional_size = if plus { 0xf0 } else { 0xe0 };
    put16(&mut b, 0x94, optional_size);
    put16(&mut b, 0x98, if plus { 0x20b } else { 0x10b });
    put32(&mut b, 0xd4, 0x200);
    let count = if plus { 0x104 } else { 0xf4 };
    put32(&mut b, count, 16);
    put32(&mut b, count + 4 + 13 * 8, 0x1000);
    put32(&mut b, count + 8 + 13 * 8, 64);
    let section = 0x98 + usize::from(optional_size);
    put32(&mut b, section + 8, 0x200);
    put32(&mut b, section + 12, 0x1000);
    put32(&mut b, section + 16, 0x200);
    put32(&mut b, section + 20, 0x200);
    let base = 0x400000u32;
    if plus {
        put64(&mut b, 0xb0, u64::from(base));
    } else {
        put32(&mut b, 0xb4, base);
    }
    let ptr = |rva: u32| if va { base + rva } else { rva };
    put32(&mut b, 0x200, if va { 0 } else { 1 });
    put32(&mut b, 0x204, ptr(0x1080));
    put32(&mut b, 0x208, ptr(0x10e0));
    put32(&mut b, 0x20c, ptr(0x10c0));
    put32(&mut b, 0x210, ptr(0x1040));
    put32(&mut b, 0x21c, 123);
    if plus {
        put64(&mut b, 0x240, u64::from(ptr(0x1090)));
        put64(&mut b, 0x248, 0x8000000000000007);
    } else {
        put32(&mut b, 0x240, ptr(0x1090));
        put32(&mut b, 0x244, 0x80000007);
    }
    b[0x280..0x288].copy_from_slice(b"foo.dll\0");
    put16(&mut b, 0x290, 42);
    b[0x292..0x297].copy_from_slice(b"func\0");
    put32(&mut b, 0x2c0, 0xdeadbeef);
    let pe = Pe::parse(&b).unwrap();
    (b, pe)
}

#[test]
fn decodes_delay_imports_in_both_address_modes_and_widths() {
    for plus in [false, true] {
        for va in [false, true] {
            let (b, pe) = delay_fixture(plus, va);
            let libs = pe.delay_imports(&b).unwrap().unwrap();
            assert_eq!(libs.len(), 1);
            let lib = &libs[0];
            assert_eq!(lib.name, b"foo.dll");
            assert_eq!(lib.timestamp, 123);
            assert_eq!(lib.module_handle_rva, Some(0x10e0));
            assert_eq!(
                lib.entries[0].target,
                PeImportTarget::Name {
                    hint: 42,
                    name: b"func"
                }
            );
            assert_eq!(lib.entries[1].target, PeImportTarget::Ordinal(7));
            assert_eq!(lib.entries[1].iat_rva, 0x10c0 + if plus { 8 } else { 4 });
        }
    }
}

#[test]
fn rejects_missing_or_truncated_delay_data() {
    let (mut b, _) = delay_fixture(false, false);
    put32(&mut b, 0xf4 + 4 + 13 * 8, 0);
    put32(&mut b, 0xf4 + 8 + 13 * 8, 0);
    let pe = Pe::parse(&b).unwrap();
    assert_eq!(pe.delay_imports(&b).unwrap(), None);
    for offset in [0x204, 0x20c, 0x210] {
        let (mut b, pe) = delay_fixture(false, false);
        put32(&mut b, offset, 0);
        assert!(matches!(
            pe.delay_imports(&b),
            Err(DirectoryError::Malformed(_))
        ));
    }
    let (mut b, _) = delay_fixture(false, false);
    put32(&mut b, 0xf4 + 8 + 13 * 8, 32);
    let pe = Pe::parse(&b).unwrap();
    assert!(matches!(
        pe.delay_imports(&b),
        Err(DirectoryError::Malformed(_))
    ));
    let (mut b, pe) = delay_fixture(false, true);
    put32(&mut b, 0x240, 0x1000);
    assert!(matches!(
        pe.delay_imports(&b),
        Err(DirectoryError::Malformed(_))
    ));
    let (mut b, pe) = delay_fixture(false, false);
    put32(&mut b, 0x210, 0x11fc);
    put32(&mut b, 0x3fc, 0x80000001);
    assert_eq!(pe.delay_imports(&b), Err(DirectoryError::Unbacked));
}

#[test]
fn rejects_va_name_equal_to_image_base() {
    let (mut b, pe) = delay_fixture(false, true);
    put32(&mut b, 0x240, 0x400000);
    assert!(matches!(
        pe.delay_imports(&b),
        Err(DirectoryError::Malformed(_))
    ));
}

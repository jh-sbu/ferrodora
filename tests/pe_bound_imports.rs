use ferrodora::pe::{DirectoryError, Pe};

fn put16(b: &mut [u8], p: usize, v: u16) {
    b[p..p + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 4].copy_from_slice(&v.to_le_bytes());
}
fn fixture() -> Vec<u8> {
    let mut b = vec![0; 0x400];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x86, 1);
    put16(&mut b, 0x94, 0xe0);
    put16(&mut b, 0x98, 0x10b);
    put32(&mut b, 0xd4, 0x200);
    put32(&mut b, 0xf4, 12);
    put32(&mut b, 0x180, 0x200);
    put32(&mut b, 0x184, 0x1000);
    put32(&mut b, 0x188, 0x200);
    put32(&mut b, 0x18c, 0x200);
    b
}
fn directory(b: &mut [u8], address: u32, size: u32) {
    put32(b, 0x150, address);
    put32(b, 0x154, size);
}
#[test]
fn absent_and_empty_directory() {
    let mut b = fixture();
    assert_eq!(Pe::parse(&b).unwrap().bound_imports(&b).unwrap(), None);
    directory(&mut b, 0x1000, 8);
    assert_eq!(
        Pe::parse(&b).unwrap().bound_imports(&b).unwrap(),
        Some(vec![])
    );
}
#[test]
fn decodes_descriptors_and_forwarders() {
    let mut b = fixture();
    directory(&mut b, 0x1000, 48);
    put32(&mut b, 0x200, 0); // zero timestamps do not terminate a nonzero descriptor
    put16(&mut b, 0x204, 32);
    put16(&mut b, 0x206, 1);
    put32(&mut b, 0x208, 42);
    put16(&mut b, 0x20c, 38);
    put16(&mut b, 0x20e, 0xffff); // reserved data is ignored
    put32(&mut b, 0x210, 17);
    put16(&mut b, 0x214, 32);
    b[0x220..0x226].copy_from_slice(b"a.dll\0");
    b[0x226..0x22c].copy_from_slice(b"\xff.dll\0");
    let imports = Pe::parse(&b).unwrap().bound_imports(&b).unwrap().unwrap();
    assert_eq!(imports.len(), 2);
    assert_eq!((imports[0].name, imports[0].timestamp), (&b"a.dll"[..], 0));
    assert_eq!(
        (
            imports[0].forwarders[0].name,
            imports[0].forwarders[0].timestamp
        ),
        (&b"\xff.dll"[..], 42)
    );
    assert_eq!((imports[1].name, imports[1].timestamp), (&b"a.dll"[..], 17));
}
#[test]
fn rejects_truncation_and_out_of_bounds_names() {
    for case in 0..5 {
        let mut b = fixture();
        directory(
            &mut b,
            0x1000,
            match case {
                0 => 7,
                1 => 15,
                2 => 16,
                3 => 24,
                _ => 25,
            },
        );
        put32(&mut b, 0x200, 1);
        put16(&mut b, 0x204, if case == 3 { 24 } else { 16 });
        if case == 1 {
            put16(&mut b, 0x206, 1);
        }
        if case == 4 {
            b[0x210..0x219].fill(b'x');
        }
        assert!(
            matches!(
                Pe::parse(&b).unwrap().bound_imports(&b),
                Err(DirectoryError::Malformed(_))
            ),
            "case {case}"
        );
    }
    let mut b = fixture();
    directory(&mut b, 0x11ff, 2);
    assert_eq!(
        Pe::parse(&b).unwrap().bound_imports(&b),
        Err(DirectoryError::Unbacked)
    );
}

#[test]
fn decodes_header_backed_directory() {
    let mut b = fixture();
    directory(&mut b, 0x1c0, 24);
    put32(&mut b, 0x1c0, 7);
    put16(&mut b, 0x1c4, 16);
    b[0x1d0..0x1d6].copy_from_slice(b"h.dll\0");
    let imports = Pe::parse(&b).unwrap().bound_imports(&b).unwrap().unwrap();
    assert_eq!(imports[0].name, b"h.dll");
}

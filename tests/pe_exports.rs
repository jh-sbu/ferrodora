use ferrodora::pe::{DirectoryError, Pe};
use std::process::Command;

fn put16(b: &mut [u8], p: usize, v: u16) {
    b[p..p + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 4].copy_from_slice(&v.to_le_bytes());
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
    put32(&mut b, count, 1);
    put32(&mut b, count + 4, 0x1000);
    put32(&mut b, count + 8, 0x100);
    put32(&mut b, 0x120, 0x200);
    put32(&mut b, 0x124, 0x1000);
    put32(&mut b, 0x128, 0x200);
    put32(&mut b, 0x12c, 0x200);
    put32(&mut b, 0x20c, 0x1080);
    put32(&mut b, 0x210, 7);
    put32(&mut b, 0x214, 4);
    put32(&mut b, 0x218, 2);
    put32(&mut b, 0x21c, 0x1030);
    put32(&mut b, 0x220, 0x1040);
    put32(&mut b, 0x224, 0x1048);
    put32(&mut b, 0x230, 0x2000);
    put32(&mut b, 0x238, 0x1090);
    put32(&mut b, 0x23c, 0x10a0);
    put32(&mut b, 0x240, 0x10b0);
    put32(&mut b, 0x244, 0x10b6);
    put16(&mut b, 0x248, 0);
    put16(&mut b, 0x24a, 0);
    b[0x280..0x288].copy_from_slice(b"foo.dll\0");
    b[0x290..0x29b].copy_from_slice(b"other.func\0");
    b[0x2a0..0x2a9].copy_from_slice(b"other.#9\0");
    b[0x2b0..0x2b6].copy_from_slice(b"first\0");
    b[0x2b6..0x2bc].copy_from_slice(b"alias\0");
    b
}
#[test]
fn decodes_exports_for_both_widths() {
    for plus in [false, true] {
        let b = fixture(plus);
        let pe = Pe::parse(&b).unwrap();
        let exports = pe.exports(&b).unwrap().unwrap();
        assert_eq!(exports.dll_name, b"foo.dll");
        assert_eq!(exports.ordinal_base, 7);
        assert_eq!(exports.entries.len(), 4);
        assert_eq!(exports.entries[0].names, vec![&b"first"[..], &b"alias"[..]]);
        assert_eq!(exports.entries[1].rva, 0);
        assert_eq!(exports.entries[2].forwarder, Some(&b"other.func"[..]));
        assert_eq!(exports.entries[3].forwarder, Some(&b"other.#9"[..]));
        assert_eq!(exports.entries[3].ordinal, 10);
    }
}
#[test]
fn rejects_bad_tables_and_strings() {
    for (offset, value) in [
        (0x214, u32::MAX),
        (0x21c, 0xfffffff0),
        (0x240, 0x11ff),
        (0x210, u32::MAX),
    ] {
        let mut b = fixture(false);
        put32(&mut b, offset, value);
        b[0x3ff] = b'x';
        assert!(Pe::parse(&b).unwrap().exports(&b).is_err());
    }
    let mut b = fixture(false);
    put16(&mut b, 0x248, 4);
    assert!(matches!(
        Pe::parse(&b).unwrap().exports(&b),
        Err(DirectoryError::Malformed(_))
    ));
    let mut b = fixture(false);
    put32(&mut b, 0x238, 0x10ff);
    b[0x2ff] = b'x';
    assert!(matches!(
        Pe::parse(&b).unwrap().exports(&b),
        Err(DirectoryError::Malformed(_))
    ));
    let mut b = fixture(false);
    put32(&mut b, 0xf8, 0);
    put32(&mut b, 0xfc, 0);
    assert_eq!(Pe::parse(&b).unwrap().exports(&b).unwrap(), None);
}

#[test]
fn rejects_missing_required_rvas_and_shorter_input() {
    for offset in [0x20c, 0x21c, 0x220, 0x224, 0x240] {
        let mut b = fixture(false);
        put32(&mut b, offset, 0);
        assert!(matches!(
            Pe::parse(&b).unwrap().exports(&b),
            Err(DirectoryError::Malformed(_))
        ));
    }
    let mut b = fixture(false);
    put32(&mut b, 0x240, 0x11ff);
    let pe = Pe::parse(&b).unwrap();
    assert_eq!(pe.exports(&b[..0x3ff]), Err(DirectoryError::Unbacked));
}
#[test]
fn cli_prints_pe_exports() {
    let path = std::env::temp_dir().join(format!("ferrodora-pe-exports-{}", std::process::id()));
    std::fs::write(&path, fixture(false)).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_ferrodora"))
        .arg("symbols")
        .arg(&path)
        .output()
        .unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(result.status.success());
    let out = String::from_utf8(result.stdout).unwrap();
    assert!(out.contains("ordinal=7 first"));
    assert!(out.contains("ordinal=7 alias"));
    assert!(out.contains("ordinal=9 forwarder=other.func"));
    assert!(out.contains("ordinal=10 forwarder=other.#9"));
    assert!(!out.contains("ordinal=8"));
}

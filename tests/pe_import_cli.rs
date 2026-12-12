use std::process::Command;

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
    put16(&mut b, 0x94, 0x80);
    put16(&mut b, 0x98, 0x10b);
    put32(&mut b, 0xd4, 0x200);
    put32(&mut b, 0xf4, 2);
    put32(&mut b, 0x100, 0x1000);
    put32(&mut b, 0x104, 40);
    put32(&mut b, 0x120, 0x200);
    put32(&mut b, 0x124, 0x1000);
    put32(&mut b, 0x128, 0x200);
    put32(&mut b, 0x12c, 0x200);
    put32(&mut b, 0x200, 0x1040);
    put32(&mut b, 0x20c, 0x1080);
    put32(&mut b, 0x210, 0x1060);
    put32(&mut b, 0x240, 0x1090);
    put32(&mut b, 0x244, 0x80000009);
    b[0x280..0x288].copy_from_slice(b"foo.dll\0");
    put16(&mut b, 0x290, 7);
    b[0x292..0x298].copy_from_slice(b"f\x80unc\0");
    b
}

#[test]
fn prints_imports_and_handles_missing_directory_and_other_formats() {
    let path = std::env::temp_dir().join(format!("ferrodora-pe-imports-{}", std::process::id()));
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_ferrodora"))
            .arg("imports")
            .arg(&path)
            .output()
            .unwrap()
    };
    let mut bytes = fixture();
    std::fs::write(&path, &bytes).unwrap();
    let result = run();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        String::from_utf8(result.stdout).unwrap(),
        "dll=foo.dll iat_rva=0x1060 hint=7 f\\x80unc\ndll=foo.dll iat_rva=0x1064 ordinal=9\n"
    );
    put32(&mut bytes, 0x100, 0);
    put32(&mut bytes, 0x104, 0);
    std::fs::write(&path, bytes).unwrap();
    let result = run();
    assert!(result.status.success());
    assert!(result.stdout.is_empty());
    std::fs::write(&path, b"not a PE").unwrap();
    let result = run();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("imports requires a PE file"));
    std::fs::remove_file(path).unwrap();
}

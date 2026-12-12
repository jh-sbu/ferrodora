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

fn extended_fixture() -> Vec<u8> {
    let mut b = vec![0; 0x400];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x86, 1);
    put16(&mut b, 0x94, 0xe0);
    put16(&mut b, 0x98, 0x10b);
    put32(&mut b, 0xd4, 0x200);
    put32(&mut b, 0xf4, 16);
    put32(&mut b, 0x180, 0x200);
    put32(&mut b, 0x184, 0x1000);
    put32(&mut b, 0x188, 0x200);
    put32(&mut b, 0x18c, 0x200);
    b
}

#[test]
fn delay_and_bound_import_cli() {
    let path =
        std::env::temp_dir().join(format!("ferrodora-pe-extra-imports-{}", std::process::id()));
    let run = |mode: &str| {
        Command::new(env!("CARGO_BIN_EXE_ferrodora"))
            .args(["imports", mode])
            .arg(&path)
            .output()
            .unwrap()
    };
    for mode in ["--delay", "--bound"] {
        let mut bytes = extended_fixture();
        std::fs::write(&path, &bytes).unwrap();
        let output = run(mode);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());

        let directory = if mode == "--delay" { 0x160 } else { 0x150 };
        put32(&mut bytes, directory, 0x1000);
        if mode == "--delay" {
            put32(&mut bytes, directory + 4, 64);
            put32(&mut bytes, 0x200, 1);
            put32(&mut bytes, 0x204, 0x1080);
            put32(&mut bytes, 0x20c, 0x1060);
            put32(&mut bytes, 0x210, 0x1040);
            put32(&mut bytes, 0x21c, 0x1234);
            put32(&mut bytes, 0x240, 0x1090);
            put32(&mut bytes, 0x244, 0x80000009);
            bytes[0x280..0x288].copy_from_slice(b"fo\x80.dll\0");
            put16(&mut bytes, 0x290, 7);
            bytes[0x292..0x298].copy_from_slice(b"f\x80unc\0");
        } else {
            put32(&mut bytes, directory + 4, 0x60);
            put32(&mut bytes, 0x200, 0x1234);
            put16(&mut bytes, 0x204, 0x30);
            put16(&mut bytes, 0x206, 1);
            put32(&mut bytes, 0x208, 0x5678);
            put16(&mut bytes, 0x20c, 0x40);
            bytes[0x230..0x238].copy_from_slice(b"fo\x80.dll\0");
            bytes[0x240..0x248].copy_from_slice(b"fw\x80.dll\0");
        }
        std::fs::write(&path, &bytes).unwrap();
        let output = run(mode);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let expected = if mode == "--delay" {
            "dll=fo\\x80.dll timestamp=0x1234 iat_rva=0x1060 hint=7 f\\x80unc\ndll=fo\\x80.dll timestamp=0x1234 iat_rva=0x1064 ordinal=9\n"
        } else {
            "dll=fo\\x80.dll timestamp=0x1234 forwarder=fw\\x80.dll forwarder_timestamp=0x5678\n"
        };
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);

        if mode == "--delay" {
            put32(&mut bytes, 0x240, 0);
        } else {
            put16(&mut bytes, 0x206, 0);
            bytes[0x208..0x210].fill(0);
        }
        std::fs::write(&path, &bytes).unwrap();
        let output = run(mode);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "dll=fo\\x80.dll timestamp=0x1234\n"
        );

        put32(&mut bytes, directory + 4, 1);
        std::fs::write(&path, &bytes).unwrap();
        assert!(!run(mode).status.success());
        std::fs::write(&path, b"not a PE").unwrap();
        assert!(String::from_utf8_lossy(&run(mode).stderr).contains("imports requires a PE file"));
    }
    std::fs::remove_file(path).unwrap();
}

use ferrodora::program::{ImportError, Program};

fn put16(b: &mut [u8], p: usize, v: u16) {
    b[p..p + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 4].copy_from_slice(&v.to_le_bytes());
}
fn object(flags: u32) -> Vec<u8> {
    let mut b = vec![0; 0x204];
    b[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    put16(&mut b, 16, 1);
    put16(&mut b, 18, 83);
    put32(&mut b, 20, 1);
    put32(&mut b, 32, 52);
    put32(&mut b, 36, flags);
    put16(&mut b, 40, 52);
    put16(&mut b, 46, 40);
    put16(&mut b, 48, 4);
    let a = 92;
    put32(&mut b, a + 4, 1);
    put32(&mut b, a + 8, 6);
    put32(&mut b, a + 16, 0x200);
    put32(&mut b, a + 20, 3);
    put32(&mut b, a + 32, 1);
    let a = 132;
    put32(&mut b, a + 4, 1);
    put32(&mut b, a + 8, 3);
    put32(&mut b, a + 16, 0x203);
    put32(&mut b, a + 20, 1);
    put32(&mut b, a + 32, 1);
    let a = 172;
    put32(&mut b, a + 4, 8);
    put32(&mut b, a + 8, 3);
    put32(&mut b, a + 20, 3);
    put32(&mut b, a + 32, 1);
    b[0x200..].copy_from_slice(&[1, 2, 3, 4]);
    b
}

#[test]
fn avr_places_code_and_data_in_independent_spaces() {
    for (flags, bits) in [(31, 16), (51, 16), (6, 24), (107, 24), (0, 16)] {
        let bytes = object(flags);
        let program = Program::from_bytes(&bytes).unwrap();
        assert_eq!(program.memory.space(0).unwrap().offset_bits(), bits);
        assert_eq!(program.memory.read(0x10000, 3).unwrap(), [1, 2, 3]);
        assert_eq!(
            program.memory.read_in_space(1, 0x100, 4).unwrap(),
            [4, 0, 0, 0]
        );
        assert_eq!(
            program
                .memory
                .read_address(program.memory.space(0).unwrap().address(0x8000).unwrap(), 3)
                .unwrap(),
            [1, 2, 3]
        );
    }
    let mut bytes = object(31);
    put32(&mut bytes, 92 + 12, 1);
    assert!(matches!(
        Program::from_bytes(&bytes),
        Err(ImportError::ElfLayout(_))
    ));
}

#[test]
fn cli_reads_and_displays_data_space() {
    let path = std::env::temp_dir().join(format!("ferrodora-avr-{}", std::process::id()));
    std::fs::write(&path, object(31)).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ferrodora"))
        .arg("read")
        .arg(&path)
        .args(["1:0x100", "4"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "1:0x0000000000000100 04 00 00 00\n"
    );
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ferrodora"))
        .arg("info")
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("1:0x100–0x100")
    );
    std::fs::remove_file(path).unwrap();
}

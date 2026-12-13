use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new(bytes: &[u8]) -> Self {
        let path = std::env::temp_dir().join(format!(
            "ferrodora-loader-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, bytes).unwrap();
        Self(path)
    }
    fn run(&self, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ferrodora"));
        for arg in args {
            if *arg == "{file}" {
                command.arg(&self.0);
            } else {
                command.arg(arg);
            }
        }
        command.output().unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
fn out(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}
fn ok(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn p16(b: &mut [u8], p: usize, n: u16) {
    b[p..p + 2].copy_from_slice(&n.to_le_bytes());
}
fn p32(b: &mut [u8], p: usize, n: u32) {
    b[p..p + 4].copy_from_slice(&n.to_le_bytes());
}
fn p64(b: &mut [u8], p: usize, n: u64) {
    b[p..p + 8].copy_from_slice(&n.to_le_bytes());
}
fn be32(b: &mut [u8], p: usize, n: u32) {
    b[p..p + 4].copy_from_slice(&n.to_be_bytes());
}

fn thin(cpu: u32, data: [u8; 4]) -> Vec<u8> {
    let mut b = vec![0; 0x104];
    b[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    p32(&mut b, 4, cpu);
    p32(&mut b, 8, 3);
    p32(&mut b, 12, 2);
    p32(&mut b, 16, 1);
    p32(&mut b, 20, 72);
    p32(&mut b, 32, 0x19);
    p32(&mut b, 36, 72);
    b[40..46].copy_from_slice(b"__TEXT");
    p64(&mut b, 56, 0x2000);
    p64(&mut b, 64, 4);
    p64(&mut b, 72, 0x100);
    p64(&mut b, 80, 4);
    p32(&mut b, 92, 5);
    b[0x100..].copy_from_slice(&data);
    b
}
fn fat() -> Vec<u8> {
    let mut b = vec![0; 0x504];
    b[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    be32(&mut b, 4, 2);
    for (p, cpu, offset) in [(8, 0x01000007, 0x100), (28, 0x0100000c, 0x400)] {
        be32(&mut b, p, cpu);
        be32(&mut b, p + 4, 3);
        be32(&mut b, p + 8, offset);
        be32(&mut b, p + 12, 0x104);
        be32(&mut b, p + 16, 8);
    }
    b[0x100..0x204].copy_from_slice(&thin(0x01000007, [0xaa, 0xbb, 0xcc, 0xdd]));
    b[0x400..0x504].copy_from_slice(&thin(0x0100000c, [0x11, 0x22, 0x33, 0x44]));
    b
}
#[test]
fn universal_index_and_selected_slice() {
    let f = Fixture::new(&fat());
    let info = f.run(&["info", "{file}"]);
    ok(&info);
    assert!(out(&info).contains("Universal Mach-O"));
    assert!(out(&info).contains("[0] cpu=0x1000007"));
    assert!(out(&info).contains("[1] cpu=0x100000c"));
    for (index, expected) in [("0", "aa bb cc dd"), ("1", "11 22 33 44")] {
        let info = f.run(&["info", "--slice", index, "{file}"]);
        ok(&info);
        assert!(out(&info).contains("slice-relative"));
        let read = f.run(&["read", "--slice", index, "{file}", "0x2000", "4"]);
        ok(&read);
        assert_eq!(out(&read), format!("0x0000000000002000 {expected}\n"));
    }
    for args in [
        vec!["read", "{file}", "0x2000", "4"],
        vec!["read", "--slice", "2", "{file}", "0x2000", "4"],
        vec!["info", "--slice", "2", "{file}"],
    ] {
        let result = f.run(&args);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}

fn object() -> Vec<u8> {
    // ELF64, null section followed by PROGBITS and NOBITS sections.
    let mut b = vec![0; 0x204];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    p16(&mut b, 16, 1);
    p16(&mut b, 18, 62);
    p32(&mut b, 20, 1);
    p64(&mut b, 40, 64);
    p16(&mut b, 52, 64);
    p16(&mut b, 58, 64);
    p16(&mut b, 60, 3);
    let a = 128;
    p32(&mut b, a + 4, 1);
    p64(&mut b, a + 8, 6);
    p64(&mut b, a + 24, 0x200);
    p64(&mut b, a + 32, 4);
    p64(&mut b, a + 48, 16);
    let a = 192;
    p32(&mut b, a + 4, 8);
    p64(&mut b, a + 8, 3);
    p64(&mut b, a + 32, 8);
    p64(&mut b, a + 48, 32);
    b[0x200..].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    b
}
#[test]
fn relocatable_sections_use_aligned_synthetic_addresses() {
    let f = Fixture::new(&object());
    for (option, text, bss) in [
        (vec![], "0x10000", "0x10020"),
        (vec!["--reloc-base", "0x12345"], "0x12350", "0x12360"),
    ] {
        let mut args = vec!["info"];
        args.extend_from_slice(&option);
        args.push("{file}");
        let info = f.run(&args);
        ok(&info);
        assert!(out(&info).contains(text.trim_start_matches("0x")));
        assert!(out(&info).contains(bss.trim_start_matches("0x")));
        let mut args = vec!["read"];
        args.extend_from_slice(&option);
        args.extend_from_slice(&["{file}", text, "4"]);
        let read = f.run(&args);
        ok(&read);
        assert!(out(&read).ends_with("de ad be ef\n"));
        let mut args = vec!["read"];
        args.extend_from_slice(&option);
        args.extend_from_slice(&["{file}", bss, "8"]);
        let read = f.run(&args);
        ok(&read);
        assert!(out(&read).ends_with("00 00 00 00 00 00 00 00\n"));
    }
    let mut executable = object();
    p16(&mut executable, 16, 2);
    let f = Fixture::new(&executable);
    assert!(
        !f.run(&["info", "--reloc-base", "0x10000", "{file}"])
            .status
            .success()
    );
}

#[test]
fn pinned_fat64_uses_reversed_architecture_order() {
    let fixture = Fixture::new(include_bytes!("parity/fixtures/sample.fat64"));
    for (slice, address, bytes) in [
        ("0", "0x3000", "c0 03 5f d6"),
        ("1", "0x2000", "90 c3 de ad"),
    ] {
        let output = fixture.run(&["read", "--slice", slice, "{file}", address, "4"]);
        ok(&output);
        assert!(out(&output).trim_end().ends_with(bytes));
    }
}

#[test]
fn pinned_powerpc_object_preserves_big_endian_data() {
    let program =
        ferrodora::program::Program::from_elf(include_bytes!("parity/fixtures/ppc.o")).unwrap();
    assert_eq!(
        program.memory.read(0x10010, 6).unwrap(),
        [0x55, 0x66, 0x77, 0x88, 0xab, 0xcd]
    );
    assert_eq!(program.memory.read(0x10018, 5).unwrap(), [0; 5]);
    assert!(program.memory.read(0x10004, 1).is_err());
}

#[test]
fn raw_mips_flags_select_byte_order_and_register_width() {
    let li = 0x2402002au32;
    for (flag, bytes, register) in [
        ("--raw-mips32-be", li.to_be_bytes(), "register:8:4"),
        ("--raw-mips32-le", li.to_le_bytes(), "register:8:4"),
        ("--raw-mips64-be", li.to_be_bytes(), "register:10:8"),
        ("--raw-mips64-le", li.to_le_bytes(), "register:10:8"),
    ] {
        let fixture = Fixture::new(&bytes);
        let output = fixture.run(&["lift", flag, "0x401000", "{file}", "0x401000"]);
        ok(&output);
        assert!(out(&output).contains("ins:401000=li v0,0x2a"));
        assert!(out(&output).contains(register));
    }
}

#[test]
fn raw_riscv_flags_select_the_register_width() {
    let fixture = Fixture::new(&[0x05, 0x05]);
    for (flag, register) in [
        ("--raw-riscv32", "register:2028:4"),
        ("--raw-riscv64", "register:2050:8"),
    ] {
        let output = fixture.run(&["lift", flag, "0x401000", "{file}", "0x401000"]);
        ok(&output);
        assert!(out(&output).contains("len:401000=2\nins:401000=c.addi a0,0x1"));
        assert!(out(&output).contains(register));
    }
}

#[test]
fn raw_powerpc_lift_flags_select_32_and_64_bit_be_languages() {
    let fixture = Fixture::new(&[0x38, 0x60, 0x00, 0x2a]);
    for (flag, register) in [
        ("--raw-powerpc32", "register:c:4"),
        ("--raw-powerpc64", "register:18:8"),
    ] {
        let output = fixture.run(&["lift", flag, "0x401000", "{file}", "0x401000"]);
        ok(&output);
        assert!(out(&output).contains("len:401000=4"));
        assert!(out(&output).contains("ins:401000=li r3,0x2a"));
        assert!(out(&output).contains(register));
    }
}

#[test]
fn pe_metadata_commands_distinguish_absent_and_malformed_directories() {
    let absent = Fixture::new(include_bytes!("parity/fixtures/sample.pe"));
    for command in ["load-config", "certificates"] {
        let result = absent.run(&[command, "{file}"]);
        ok(&result);
        assert!(result.stdout.is_empty());
    }

    let config = Fixture::new(include_bytes!("parity/fixtures/config64.pe"));
    let fields = config.run(&["load-config", "{file}"]);
    ok(&fields);
    assert!(out(&fields).contains("security_cookie=0x140001100\n"));

    let mut bytes = *include_bytes!("parity/fixtures/certificates.pe");
    let certs = Fixture::new(&bytes).run(&["certificates", "{file}"]);
    ok(&certs);
    assert_eq!(
        out(&certs),
        concat!(
            "offset=0x400 length=11 revision=0x100 type=0x1\n",
            "offset=0x410 length=16 revision=0x200 type=0x2\n"
        )
    );
    bytes[0x410..0x414].fill(0);
    let malformed = Fixture::new(&bytes).run(&["certificates", "{file}"]);
    assert!(!malformed.status.success());
    assert!(malformed.stdout.is_empty());

    let mut bytes = *include_bytes!("parity/fixtures/config32.pe");
    bytes[0x240..0x244].fill(0xff);
    let malformed = Fixture::new(&bytes).run(&["load-config", "{file}"]);
    assert!(!malformed.status.success());
    assert!(malformed.stdout.is_empty());
}

#[test]
fn recovered_sections_report_clipping_and_keep_the_prefix_readable() {
    let short = Fixture::new(include_bytes!("parity/fixtures/short.pe"));
    let info = short.run(&["info", "{file}"]);
    ok(&info);
    assert!(out(&info).contains("warning: clipped section 0 at end of file"));
    let read = short.run(&["read", "{file}", "0x401000", "8"]);
    ok(&read);
    assert!(out(&read).ends_with("90 c3 de ad 00 00 00 00\n"));
}

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new(bytes: &[u8]) -> Self {
        let path = std::env::temp_dir().join(format!(
            "ferrodora-inspection-{}-{}",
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
fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}
fn put16(b: &mut [u8], p: usize, v: u16) {
    b[p..p + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], p: usize, v: u64) {
    b[p..p + 8].copy_from_slice(&v.to_le_bytes());
}
fn elf() -> Vec<u8> {
    let mut b = vec![0; 0x104];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut b, 16, 2);
    put16(&mut b, 18, 62);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, 0x4000);
    put64(&mut b, 32, 64);
    put16(&mut b, 52, 64);
    put16(&mut b, 54, 56);
    put16(&mut b, 56, 1);
    put32(&mut b, 64, 1);
    put32(&mut b, 68, 5);
    put64(&mut b, 72, 0x100);
    put64(&mut b, 80, 0x4000);
    put64(&mut b, 96, 4);
    put64(&mut b, 104, 8);
    put64(&mut b, 112, 1);
    b[0x100..].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    b
}

#[test]
fn analysis_commands_reject_universal_macho() {
    let fixture = Fixture::new(include_bytes!("parity/fixtures/sample.fat"));
    for command in ["analyze", "callgraph"] {
        for args in [
            &[command, "{file}", "0x2000"][..],
            &[command, "--dot", "{file}", "0x2000"],
        ] {
            let out = fixture.run(args);
            assert!(!out.status.success());
            assert!(out.stdout.is_empty());
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(
                error.contains(&format!("{command} requires a thin Mach-O image")),
                "{error}"
            );
        }
    }
}

#[test]
fn decompile_selects_one_function_by_entry_or_address() {
    let fixture = Fixture::new(include_bytes!("parity/fixtures/calls.elf"));
    let caller = fixture.run(&["decompile", "{file}"]);
    assert!(caller.status.success());
    assert!(stdout(&caller).starts_with("uint64_t sub_401000(void) {"));
    assert!(stdout(&caller).ends_with("    return 0x2a;\n}\n"));
    for address in ["0x401014", "4198420"] {
        let helper = fixture.run(&["decompile", "{file}", address]);
        assert!(helper.status.success());
        assert_eq!(
            stdout(&helper),
            "uint64_t sub_401014(void) {\n    return 0x7;\n}\n"
        );
    }
}

#[test]
fn decompile_reports_invalid_inputs_without_writing_c() {
    let fixture = Fixture::new(include_bytes!("parity/fixtures/calls.elf"));
    for (args, expected) in [
        (
            &["decompile"][..],
            "decompile [--language ID] [--abi NAME] FILE [ADDRESS]",
        ),
        (
            &["decompile", "{file}", "0", "1"],
            "decompile [--language ID] [--abi NAME] FILE [ADDRESS]",
        ),
        (
            &["decompile", "--abi", "unknown", "{file}"],
            "expected --abi sysv-amd64, --abi win64, --abi x86-cdecl, --abi x86-stdcall, --abi x86-fastcall, --abi x86-thiscall, --abi thiscall, --abi aapcs64, --abi aapcs, --abi riscv, --abi mips-o32, --abi mips64, --abi ppc32, --abi ppc64, --abi msp430, --abi sparc or --abi loongarch",
        ),
        (&["decompile", "{file}", "0xZZ"], "invalid number"),
        (
            &["decompile", "{file}", "0x400000"],
            "outside executable block",
        ),
    ] {
        let result = fixture.run(args);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains(expected));
    }
    let fat = Fixture::new(include_bytes!("parity/fixtures/sample.fat"));
    let result = fat.run(&["decompile", "{file}"]);
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("decompile requires a thin Mach-O image")
    );
}

#[test]
fn decompile_needs_an_address_without_an_image_entry() {
    let fixture = Fixture::new(include_bytes!("parity/fixtures/sample.macho"));
    let missing = fixture.run(&["decompile", "{file}"]);
    assert!(!missing.status.success());
    assert!(missing.stdout.is_empty());
    let error = String::from_utf8_lossy(&missing.stderr);
    assert!(error.contains("no default entry") && error.contains("decompile"));
    let explicit = fixture.run(&["decompile", "{file}", "0x2000"]);
    assert!(explicit.status.success());
    assert_eq!(stdout(&explicit), "void sub_2000(void) {\n    return;\n}\n");
}

#[test]
fn callgraph_uses_the_image_entry_or_an_explicit_root() {
    let fixture = Fixture::new(include_bytes!("parity/fixtures/calls.elf"));
    let out = fixture.run(&["callgraph", "{file}"]);
    assert!(out.status.success());
    assert_eq!(
        stdout(&out),
        concat!(
            "root=401000\n",
            "function:401000=401000-401013\n",
            "function:401014=401014-401019\n",
            "call:401000:401000=401014\n",
            "call:401000:401009=401014\n",
        )
    );
    let helper = fixture.run(&["callgraph", "{file}", "0x401014"]);
    assert!(helper.status.success());
    assert_eq!(
        stdout(&helper),
        "root=401014\nfunction:401014=401014-401019\n"
    );

    let fixture = Fixture::new(include_bytes!("parity/fixtures/flow.elf"));
    let out = fixture.run(&["callgraph", "{file}"]);
    assert!(out.status.success());
    assert_eq!(
        stdout(&out),
        "root=401000\nfunction:401000=401000-401006,401008-401008\n"
    );
}

#[test]
fn callgraph_and_decompile_use_the_physical_address_of_a_thumb_entry() {
    let mut pe = include_bytes!("parity/fixtures/config32.pe").to_vec();
    // The physical address is halfword-aligned but invalid for A32.
    pe[0x202..0x204].copy_from_slice(&[0x70, 0x47]); // Thumb BX lr
    for (machine, rva) in [(0x1c0, 0x1003), (0x1c2, 0x1002), (0x1c4, 0x1003)] {
        put16(&mut pe, 0x84, machine);
        put32(&mut pe, 0xa8, rva);
        let fixture = Fixture::new(&pe);
        let out = fixture.run(&["callgraph", "{file}"]);
        assert!(
            out.status.success(),
            "{machine:#x}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(stdout(&out), "root=401002\nfunction:401002=401002-401003\n");
        let c = fixture.run(&["decompile", "{file}"]);
        assert!(
            c.status.success(),
            "{machine:#x}: {}",
            String::from_utf8_lossy(&c.stderr)
        );
        assert!(stdout(&c).starts_with("void sub_401002(void) {"));
    }
}

#[test]
fn callgraph_requires_an_explicit_root_for_thin_macho() {
    let fixture = Fixture::new(include_bytes!("parity/fixtures/sample.macho"));
    let out = fixture.run(&["callgraph", "{file}"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no default entry"));
    let out = fixture.run(&["callgraph", "{file}", "0x2000"]);
    assert!(out.status.success());
    assert_eq!(stdout(&out), "root=2000\nfunction:2000=2000-2001\n");
}

#[test]
fn callgraph_dot_labels_parallel_edges_by_site() {
    let fixture = Fixture::new(include_bytes!("parity/fixtures/calls.elf"));
    let out = fixture.run(&["callgraph", "--dot", "{file}", "0x401000"]);
    assert!(out.status.success());
    let graph = stdout(&out);
    assert!(graph.starts_with("digraph callgraph_401000 {"));
    assert!(graph.ends_with("}\n"));
    assert!(graph.contains("f401000 [penwidth=2, label=\"0x401000\"]"));
    assert!(graph.contains("f401014 [label=\"0x401014\"]"));
    assert_eq!(graph.matches(" -> ").count(), 2);
    assert!(graph.contains("f401000 -> f401014 [label=\"0x401000\"]"));
    assert!(graph.contains("f401000 -> f401014 [label=\"0x401009\"]"));
}

#[test]
fn analyze_dot_shows_loop_edges_and_block_instructions() {
    let fixture = Fixture::new(include_bytes!("parity/fixtures/loop.elf"));
    let out = fixture.run(&["analyze", "--dot", "{file}", "0x401000"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let graph = stdout(&out);
    assert!(graph.starts_with("digraph function_401000 {"));
    assert!(graph.ends_with("}\n"));
    assert!(graph.contains("0x401005  DEC EDI"));
    assert!(graph.contains("0x401007  JNZ 0x00401005"));
    assert_eq!(graph.matches(" -> ").count(), 3);
    assert!(graph.contains("b401005 -> b401005 [label=\"taken\"]"));
    assert!(graph.contains("b401005 -> b401009 [label=\"fallthrough\"]"));
}

#[test]
fn raw_info_and_reads_at_boundaries() {
    let f = Fixture::new(&[0, 1, 0xfe, 0xff]);
    let out = f.run(&["info", "--raw", "0x1000", "{file}"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout(&out).contains("Raw binary"));
    assert!(stdout(&out).contains("0x0000000000001000"));
    let out = f.run(&["read", "--raw", "0x1000", "{file}", "0x1000", "4"]);
    assert!(out.status.success());
    assert_eq!(stdout(&out), "0x0000000000001000 00 01 fe ff\n");
    let out = f.run(&["read", "--raw", "0x1000", "{file}", "0x1003", "1"]);
    assert!(out.status.success());
    assert_eq!(stdout(&out), "0x0000000000001003 ff\n");
    for (address, len) in [("0xfff", "1"), ("0x1003", "2"), ("0x1004", "1")] {
        let out = f.run(&["read", "--raw", "0x1000", "{file}", address, len]);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
}
#[test]
fn elf_load_and_zero_filled_tail() {
    let f = Fixture::new(&elf());
    let out = f.run(&["info", "{file}"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout(&out).contains("ELF"));
    assert!(stdout(&out).contains("0x0000000000004000"));
    let out = f.run(&["read", "{file}", "0x4000", "8"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout(&out), "0x0000000000004000 de ad be ef 00 00 00 00\n");
    let out = f.run(&["read", "{file}", "0x4007", "2"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}
#[test]
fn invalid_input_fails() {
    let f = Fixture::new(b"not an elf");
    let out = f.run(&["info", "{file}"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
    let out = f.run(&["read", "--raw", "oops", "{file}", "0", "1"]);
    assert!(!out.status.success());
}

fn pe() -> Vec<u8> {
    let mut b = vec![0; 0x204];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x84, 0x14c);
    put16(&mut b, 0x86, 1);
    put16(&mut b, 0x94, 0xe0);
    put16(&mut b, 0x98, 0x10b);
    put32(&mut b, 0xb4, 0x400000);
    put32(&mut b, 0xb8, 0x1000);
    put32(&mut b, 0xbc, 0x200);
    put32(&mut b, 0xd4, 0x200);
    put32(&mut b, 0xf4, 5);
    put32(&mut b, 0x100, 0x1000);
    put32(&mut b, 0x104, 4);
    put32(&mut b, 0x118, 0x200);
    put32(&mut b, 0x11c, 4);
    let section = 0x178;
    b[section..section + 8].copy_from_slice(b".text\0\0\0");
    put32(&mut b, section + 8, 4);
    put32(&mut b, section + 12, 0x1000);
    put32(&mut b, section + 16, 4);
    put32(&mut b, section + 20, 0x200);
    put32(&mut b, section + 36, 0x60000020);
    b[0x200..].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    b
}

fn macho() -> Vec<u8> {
    let mut b = vec![0; 0x104];
    b[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    put32(&mut b, 4, 0x01000007);
    put32(&mut b, 12, 2);
    put32(&mut b, 16, 1);
    put32(&mut b, 20, 72);
    put32(&mut b, 32, 0x19);
    put32(&mut b, 36, 72);
    b[40..46].copy_from_slice(b"__TEXT");
    put64(&mut b, 56, 0x2000);
    put64(&mut b, 64, 4);
    put64(&mut b, 72, 0x100);
    put64(&mut b, 80, 4);
    put32(&mut b, 92, 5);
    b[0x100..].copy_from_slice(&[0xab, 0xcd, 0xef, 0x01]);
    b
}

#[test]
fn pe_and_macho_autodetection_and_reads() {
    let pe_file = Fixture::new(&pe());
    let headers = pe_file.run(&["read", "{file}", "0x400000", "2"]);
    assert!(headers.status.success());
    assert_eq!(stdout(&headers), "0x0000000000400000 4d 5a\n");
    let info = pe_file.run(&["info", "{file}"]);
    assert!(info.status.success());
    assert!(stdout(&info).contains("section_alignment=0x1000 file_alignment=0x200"));
    assert!(stdout(&info).contains("[1] rva=0x1000 size=0x4 offset=0x200"));
    assert!(stdout(&info).contains("[4] offset=0x200 size=0x4"));
    for (bytes, format, address, expected) in [
        (pe(), "PE ", "0x401000", "0x0000000000401000 12 34 56 78\n"),
        (
            macho(),
            "Mach-O ",
            "0x2000",
            "0x0000000000002000 ab cd ef 01\n",
        ),
    ] {
        let f = Fixture::new(&bytes);
        let out = f.run(&["info", "{file}"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout(&out).contains(format));
        let out = f.run(&["read", "{file}", address, "4"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(stdout(&out), expected);
    }
}

#[test]
fn analyze_ssa_prints_repeatable_phi_operands_def_use_and_results() {
    let fixture = Fixture::new(include_bytes!("parity/fixtures/loop.elf"));
    let args = ["analyze", "--ssa", "{file}", "0x401000"];
    let out = fixture.run(&args);
    assert!(out.status.success());
    assert_eq!(out.stdout, fixture.run(&args).stdout);
    let text = stdout(&out);
    assert!(text.contains("0x401005 PHI [0x401000: %"));
    assert!(text.contains(" = 0x2a users %"));
    assert!(text.contains("0x401009 return %"));
}

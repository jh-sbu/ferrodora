use ferrodora::pe::{
    DirectoryError::{Malformed, Unbacked},
    Pe, PeExceptionEntry, PeResource, PeResourceDirectory, PeResourceName,
};

const IMAGE: &[u8; 1024] = include_bytes!("parity/fixtures/tables.pe");
const PE32: &[u8; 1024] = include_bytes!("parity/fixtures/sample.pe");

fn put(b: &mut [u8], at: usize, value: u32) {
    b[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn child(dir: &PeResourceDirectory) -> &PeResourceDirectory {
    let PeResource::Directory(sub) = &dir.entries[0].1 else {
        panic!("expected directory")
    };
    sub
}

#[test]
fn resource_paths_and_separately_mapped_payloads() {
    let pe = Pe::parse(IMAGE).unwrap();
    let root = pe.resources(IMAGE).unwrap().unwrap();
    assert_eq!(root.entries[0].0, PeResourceName::Id(10));
    let names = child(&root);
    assert_eq!(names.entries[0].0, PeResourceName::Name("demo".into()));
    let languages = child(names);
    assert_eq!(languages.entries.len(), 2);
    assert_eq!(languages.entries[0].0, PeResourceName::Id(1033));
    assert_eq!(languages.entries[1].0, PeResourceName::Id(1041));
    let PeResource::Data(data) = &languages.entries[0].1 else {
        panic!()
    };
    assert_eq!(
        (data.rva, data.size, data.code_page, data.reserved),
        (0x1100, 3, 1252, 0)
    );
    assert_eq!(data.payload(&pe, IMAGE).unwrap(), b"abc");
    assert_eq!(data.payload(&pe, &IMAGE[..0x302]), Err(Unbacked));
    let mut empty = data.clone();
    empty.size = 0;
    assert!(empty.payload(&pe, &[]).unwrap().is_empty());
}

#[test]
fn pe32_resource_header_and_counted_utf16_name() {
    let mut b = *PE32;
    put(&mut b, 0x180, 0x200);
    b[0x108..0x110].copy_from_slice(&IMAGE[0x118..0x120]);
    b[0x280..].copy_from_slice(&IMAGE[0x280..]);
    put(&mut b, 0x284, 42);
    put(&mut b, 0x288, 0x20001);
    b[0x2f2..0x2fa].copy_from_slice(&[0x3d, 0xd8, 0x00, 0xde, 0, 0, 65, 0]);
    let root = Pe::parse(&b).unwrap().resources(&b).unwrap().unwrap();
    assert_eq!(
        (root.timestamp, root.major_version, root.minor_version),
        (42, 1, 2)
    );
    assert_eq!(
        child(&root).entries[0].0,
        PeResourceName::Name("😀\0A".into())
    );
}

#[test]
fn rejects_invalid_resource_links_counts_and_strings() {
    for (at, value) in [
        (0x294, 0x80000000), // cycle
        (0x294, u32::MAX),   // subdirectory outside the table
        (0x290, 0x80000070), // named key in ID partition
        (0x28c, 0xffff0000), // oversized entry array
        (0x2c4, 0x78),       // data record runs into payload bytes
        (0x2a8, 0xffffffff), // name outside the table
        (0x2f0, 0xffff),     // truncated UTF-16
        (0x2f0, 0xd8000001), // unpaired surrogate
    ] {
        let mut b = *IMAGE;
        put(&mut b, at, value);
        assert!(
            matches!(Pe::parse(&b).unwrap().resources(&b), Err(Malformed(_))),
            "at {at:#x}"
        );
    }
}

#[test]
fn absent_and_unbacked_directories_are_distinct() {
    let pe = Pe::parse(PE32).unwrap();
    assert_eq!(pe.resources(PE32), Ok(None));
    assert_eq!(pe.exception_entries(PE32), Ok(None));
    let mut b = *IMAGE;
    put(&mut b, 0x118, 0x11ff);
    put(&mut b, 0x120, 0x11ff);
    let pe = Pe::parse(&b).unwrap();
    assert_eq!(pe.resources(&b), Err(Unbacked));
    assert_eq!(pe.exception_entries(&b), Err(Unbacked));
}

#[test]
fn x64_runtime_functions_and_partial_records() {
    let mut b = *IMAGE;
    let entries = Pe::parse(&b)
        .unwrap()
        .exception_entries(&b)
        .unwrap()
        .unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries[1],
        PeExceptionEntry::X64 {
            begin_rva: 0x1002,
            end_rva: 0x1004,
            unwind_rva: 0x1064
        }
    );
    b[0x124] = 23;
    assert!(matches!(
        Pe::parse(&b).unwrap().exception_entries(&b),
        Err(Malformed(_))
    ));
}

#[test]
fn architecture_selects_the_runtime_function_layout() {
    for (mut b, machine, directory) in [(*PE32, 0x1c4u16, 0x110), (*IMAGE, 0xaa64, 0x120)] {
        b[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        put(&mut b, directory, 0x1000);
        put(&mut b, directory + 4, 8);
        put(&mut b, 0x180 + directory - 0x110, 0x200);
        put(&mut b, 0x200, 0x1001);
        put(&mut b, 0x204, 0x80000005);
        assert_eq!(
            Pe::parse(&b)
                .unwrap()
                .exception_entries(&b)
                .unwrap()
                .unwrap(),
            [PeExceptionEntry::Arm {
                begin_rva: 0x1001,
                unwind_data: 0x80000005
            }]
        );
        b[0x84..0x86].fill(0);
        assert!(matches!(
            Pe::parse(&b).unwrap().exception_entries(&b),
            Err(Malformed(_))
        ));
    }
}

#[test]
fn cli_only_prints_directory_records() {
    for (command, prefix) in [("resources", "path="), ("exceptions", "begin_rva=")] {
        for (fixture, count) in [("tables.pe", 2), ("sample.pe", 0)] {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_ferrodora"))
                .arg(command)
                .arg(format!("tests/parity/fixtures/{fixture}"))
                .output()
                .unwrap();
            assert!(output.status.success());
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert_eq!(stdout.lines().count(), count);
            assert!(stdout.lines().all(|line| line.starts_with(prefix)));
        }
    }
}

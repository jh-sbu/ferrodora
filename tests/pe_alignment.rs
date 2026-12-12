use ferrodora::{
    pe::{DirectoryError, Pe},
    program::Program,
};
use std::{fs, process::Command};
fn put16(b: &mut [u8], p: usize, v: u16) {
    b[p..p + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], p: usize, v: u32) {
    b[p..p + 4].copy_from_slice(&v.to_le_bytes());
}
fn fixture() -> Vec<u8> {
    let mut b = vec![0; 0x300];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x86, 1);
    put16(&mut b, 0x94, 0x90);
    put16(&mut b, 0x98, 0x10b);
    put32(&mut b, 0xb4, 0x400000);
    put32(&mut b, 0xb8, 0x1000);
    put32(&mut b, 0xbc, 0x200);
    put32(&mut b, 0xd4, 0x100);
    put32(&mut b, 0xf4, 6);
    put32(&mut b, 0x130, 0x20);
    put32(&mut b, 0x134, 0x1001);
    put32(&mut b, 0x138, 0x10);
    put32(&mut b, 0x13c, 0x210);
    b[0x210..0x220].fill(0x42);
    b
}
#[test]
fn aligned_layout_is_shared_with_mapping_and_directories() {
    let mut b = fixture();
    put32(&mut b, 0x100, 0x2000);
    put32(&mut b, 0x104, 0x10);
    let pe = Pe::parse(&b).unwrap();
    assert_eq!(pe.effective_header_size(), 0x200);
    let layout = pe.effective_section_layout(&pe.sections[0]).unwrap();
    assert_eq!(
        (
            layout.virtual_address,
            layout.virtual_size,
            layout.raw_offset,
            layout.raw_size
        ),
        (0x2000, 0x1000, 0x210, 0xf0)
    );
    assert_eq!(pe.directory_bytes(&b, 1).unwrap(), Some(&b[0x210..0x220]));
    assert_eq!(pe.rva_to_file_offset(0x2010, 1), None);
    let program = Program::from_pe(&b).unwrap();
    assert_eq!(program.memory.read(0x402000, 1).unwrap(), [0x42]);
    assert_eq!(program.memory.read(0x4020f0, 1).unwrap(), [0]);
    assert_eq!(program.memory.blocks()[1].file_size(), 0xf0);
    put32(&mut b, 0x100, 0x200f);
    put32(&mut b, 0x104, 2);
    let pe = Pe::parse(&b).unwrap();
    assert_eq!(pe.directory_bytes(&b, 1), Err(DirectoryError::Unbacked));
}
#[test]
fn zero_alignment_zero_virtual_size_and_overflow() {
    let mut b = fixture();
    put32(&mut b, 0xb8, 0);
    put32(&mut b, 0xbc, 0);
    put32(&mut b, 0x130, 0);
    let pe = Pe::parse(&b).unwrap();
    let layout = pe.effective_section_layout(&pe.sections[0]).unwrap();
    assert_eq!(
        (layout.virtual_address, layout.virtual_size, layout.raw_size),
        (0x1001, 0x10, 0x10)
    );
    put32(&mut b, 0xb8, 0x1000);
    put32(&mut b, 0x134, u32::MAX);
    let pe = Pe::parse(&b).unwrap();
    assert!(pe.effective_section_layout(&pe.sections[0]).is_none());
    assert!(Program::from_pe(&b).is_err());

    put32(&mut b, 0xb8, 0);
    put32(&mut b, 0x134, u32::MAX);
    let pe = Pe::parse(&b).unwrap();
    assert!(pe.effective_section_layout(&pe.sections[0]).is_none());
}

#[test]
fn overlapping_effective_regions_and_missing_raw_pointer_are_unbacked() {
    let b = fixture();
    let mut pe = Pe::parse(&b).unwrap();
    let duplicate = ferrodora::pe::PeSection {
        name: [0; 8],
        virtual_address: 0x1fff,
        virtual_size: 0x10,
        raw_offset: 0x210,
        raw_size: 0x10,
        characteristics: 0,
    };
    pe.sections.push(duplicate);
    assert_eq!(pe.rva_to_file_offset(0x2000, 0x10), None);
    pe.sections.pop();
    pe.sections[0].raw_offset = 0;
    assert_eq!(pe.rva_to_file_offset(0x2000, 1), None);
}
#[test]
fn cli_displays_pe_relocations() {
    let mut b = fixture();
    put32(&mut b, 0x120, 0x2000);
    put32(&mut b, 0x124, 12);
    put32(&mut b, 0x210, 0x3000);
    put32(&mut b, 0x214, 12);
    put16(&mut b, 0x218, 0x4001);
    put16(&mut b, 0x21a, 0xfffe);
    let path = std::env::temp_dir().join(format!("ferrodora-pe-reloc-{}", std::process::id()));
    fs::write(&path, b).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ferrodora"))
        .arg("relocations")
        .arg(&path)
        .output()
        .unwrap();
    fs::remove_file(path).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "0x00003001 type=0x4 highadj=-2\n"
    );
}

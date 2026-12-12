use ferrodora::program::Program;

fn put16(b: &mut [u8], at: usize, value: u16) {
    b[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, value: u32) {
    b[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn object(flags: u32) -> Vec<u8> {
    let mut b = vec![0; 52 + 3 * 40 + 3];
    b[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    put16(&mut b, 16, 1);
    put16(&mut b, 18, 105);
    put32(&mut b, 20, 1);
    put32(&mut b, 32, 52);
    put32(&mut b, 36, flags);
    put16(&mut b, 40, 52);
    put16(&mut b, 46, 40);
    put16(&mut b, 48, 3);
    let section = 92;
    put32(&mut b, section + 4, 1);
    put32(&mut b, section + 8, 6);
    put32(&mut b, section + 16, 172);
    put32(&mut b, section + 20, 3);
    put32(&mut b, section + 32, 4);
    let section = 132;
    put32(&mut b, section + 4, 8);
    put32(&mut b, section + 8, 3);
    put32(&mut b, section + 20, 5);
    put32(&mut b, section + 32, 8);
    b[172..].copy_from_slice(&[1, 2, 3]);
    b
}

#[test]
fn defaults_and_language_width() {
    for (flags, bits) in [(0, 16), (45, 32), (0x12342d, 16), (0x12d00, 16)] {
        let bytes = object(flags);
        let program = Program::from_elf(&bytes).unwrap();
        let space = program.memory.space(0).unwrap();
        assert_eq!((space.offset_bits(), space.unit_bytes()), (bits, 1));
        assert_eq!(program.memory.blocks()[0].range.start(), 0x1000);
        assert_eq!(program.memory.blocks()[1].range.start(), 0x1008);
        assert_eq!(program.memory.read(0x1000, 3).unwrap(), [1, 2, 3]);
        assert_eq!(program.memory.read(0x1008, 5).unwrap(), [0; 5]);
    }
}

#[test]
fn explicit_base_and_space_bounds() {
    let bytes = object(0);
    let program = Program::from_elf_at(&bytes, 0x1235).unwrap();
    assert_eq!(program.memory.blocks()[0].range.start(), 0x1238);
    assert!(Program::from_elf_at(&bytes, 0xfff8).is_err());
    assert!(Program::from_elf_at(&bytes, 0x10000).is_err());
    let bytes = object(45);
    assert!(Program::from_elf_at(&bytes, 0x10000).is_ok());
    assert!(Program::from_elf_at(&bytes, 0xffff_fff8).is_err());
    assert!(Program::from_elf_at(&bytes, 0x1_0000_0000).is_err());
}

#[test]
fn other_machines_keep_generic_placement() {
    let mut bytes = object(0);
    put16(&mut bytes, 18, 3);
    let program = Program::from_elf(&bytes).unwrap();
    assert_eq!(program.memory.blocks()[0].range.start(), 0x10000);
    assert_eq!(program.memory.space(0).unwrap().offset_bits(), 64);
}

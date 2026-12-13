use ferrodora::{elf::Elf, program::Program};
const OBJECT: &[u8] = include_bytes!("parity/fixtures/fixups.o");

#[test]
fn apply_only_when_requested_and_resolve_placed_symbols() {
    for base in [0x10000u64, 0x30000] {
        let mapped = Program::from_elf_at(OBJECT, base).unwrap();
        assert_eq!(mapped.memory.read(base, 16).unwrap(), [0; 16]);
        let relocated = Program::from_elf_relocated(OBJECT, base).unwrap();
        let data = relocated.memory.read(base, 16).unwrap();
        assert_eq!(data[..8], (base + 18).to_le_bytes());
        assert_eq!(data[8..12], 8u32.to_le_bytes());
        assert_eq!(data[12..], (base as u32 + 16).to_le_bytes());
    }
    assert!(Program::from_elf_relocated(OBJECT, 1u64 << 32).is_err());
}

#[test]
fn reject_unsupported_types_unresolved_symbols_and_spanning_writes() {
    let elf = Elf::parse(OBJECT).unwrap();
    let table = elf.sections.iter().find(|s| s.section_type == 4).unwrap();
    let first = table.offset as usize;
    let sym = elf.sections[table.link as usize].offset as usize + 24;
    for (pos, value) in [(first, 10), (first + 8, 255), (sym + 6, 0)] {
        let mut b = OBJECT.to_vec();
        b[pos] = value;
        assert!(Program::from_elf_relocated(&b, 0x10000).is_err());
        assert!(Program::from_elf_at(&b, 0x10000).is_ok());
    }
}

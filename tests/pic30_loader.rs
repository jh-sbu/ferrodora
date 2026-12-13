use ferrodora::program::{ImportError, Program};

const OBJECT: &[u8] = include_bytes!("parity/fixtures/pic30.o");

#[test]
fn rom_words_and_filtered_ram_use_independent_cursors() {
    let program = Program::from_elf(OBJECT).unwrap();
    let memory = &program.memory;
    let rom = memory.space(0).unwrap();
    assert_eq!((rom.offset_bits(), rom.unit_bytes()), (24, 2));
    let ram = memory.space(1).unwrap();
    assert_eq!((ram.offset_bits(), ram.unit_bytes()), (16, 1));
    assert_eq!(
        memory
            .read_address(rom.address(0x8000).unwrap(), 4)
            .unwrap(),
        [0x11, 0x22, 0x33, 0]
    );
    assert_eq!(memory.read(0x10008, 4).unwrap(), [0x44, 0x55, 0x66, 0]);
    assert_eq!(
        memory.read_in_space(1, 0x1000, 3).unwrap(),
        [0x77, 0x88, 0x99]
    );
    assert!(memory.read_in_space(1, 0x1003, 1).is_err());
    assert_eq!(memory.read_in_space(1, 0x1004, 3).unwrap(), [0; 3]);
    let moved = Program::from_elf_at(OBJECT, 0x2001).unwrap();
    assert_eq!(moved.memory.blocks()[0].range.start(), 0x2004);
    assert_eq!(
        moved.memory.read_in_space(1, 0x1001, 2).unwrap(),
        [0x88, 0x99]
    );
}

#[test]
fn validates_storage_and_space_limits() {
    for (start, value) in [
        (0x80 + 40 + 20, 3u32),        // incomplete code word
        (0x80 + 3 * 40 + 20, 5),       // incomplete padded byte
        (0x80 + 4 * 40 + 20, 0x20000), // RAM overflow
        (0x80 + 3 * 40 + 12, 1),       // fixed address
    ] {
        let mut b = OBJECT.to_vec();
        b[start..start + 4].copy_from_slice(&value.to_le_bytes());
        assert!(matches!(
            Program::from_elf(&b),
            Err(ImportError::ElfLayout(_))
        ));
    }
    let mut b = OBJECT.to_vec();
    b[0x3d] = 1;
    assert!(matches!(
        Program::from_elf(&b),
        Err(ImportError::ElfLayout(_))
    ));
    assert!(Program::from_elf_at(OBJECT, 0x1fffffc).is_err());
}

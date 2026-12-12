use ferrodora::address_space::AddressSpace;
use ferrodora::program::{Memory, MemoryError, Permissions};

const R: Permissions = Permissions {
    read: true,
    write: false,
    execute: false,
};

#[test]
fn spaces_are_independent_and_blocks_are_sorted() {
    let mut memory = Memory::default();
    let default = memory.space(0).unwrap();
    let words = AddressSpace::new(7, 8, 2).unwrap();
    let other = AddressSpace::new(8, 8, 2).unwrap();
    memory.register_space(words).unwrap();
    memory.register_space(other).unwrap();
    assert!(matches!(
        memory.register_space(words),
        Err(MemoryError::DuplicateSpace(7))
    ));
    assert!(matches!(
        memory.read_address(AddressSpace::new(9, 8, 1).unwrap().address(0).unwrap(), 1),
        Err(MemoryError::UnknownSpace(9))
    ));
    memory
        .map(default.address(4).unwrap(), 2, &[8, 9], "flat", R, 0)
        .unwrap();
    memory
        .map(words.address(3).unwrap(), 1, &[3], "later", R, 0)
        .unwrap();
    memory
        .map(words.address(2).unwrap(), 2, &[1], "earlier", R, 0)
        .unwrap();
    memory
        .map(other.address(2).unwrap(), 2, &[4, 5], "other", R, 0)
        .unwrap();
    assert_eq!(memory.read(4, 2).unwrap(), [8, 9]);
    assert_eq!(
        memory.read_address(default.address(4).unwrap(), 2).unwrap(),
        [8, 9]
    );
    assert_eq!(
        memory.read_address(words.address(2).unwrap(), 3).unwrap(),
        [1, 0, 3]
    );
    assert_eq!(
        memory.read_address(other.address(2).unwrap(), 2).unwrap(),
        [4, 5]
    );
    assert_eq!(
        memory
            .typed_blocks()
            .iter()
            .map(|b| b.name.as_str())
            .collect::<Vec<_>>(),
        ["earlier", "later", "other"]
    );
}

#[test]
fn boundaries_gaps_and_overlaps() {
    let mut memory = Memory::default();
    let space = AddressSpace::new(3, 64, 2).unwrap();
    memory.register_space(space).unwrap();
    let last = space.address(u64::MAX).unwrap();
    memory.map(last, 2, &[6], "last", R, 0).unwrap();
    assert_eq!(memory.read_address(last, 2).unwrap(), [6, 0]);
    assert!(matches!(
        memory.read_address(last, 3),
        Err(MemoryError::AddressOverflow)
    ));
    assert!(matches!(
        memory.map(last, 3, &[], "overflow", R, 0),
        Err(MemoryError::AddressOverflow)
    ));
    let zero = space.address(0).unwrap();
    assert!(matches!(
        memory.map(zero, 0, &[], "empty", R, 0),
        Err(MemoryError::EmptyMapping)
    ));
    assert!(matches!(
        memory.map(zero, 1, &[1, 2], "large", R, 0),
        Err(MemoryError::DataExceedsMapping)
    ));
    memory.map(zero, 3, &[1, 2, 3], "one", R, 0).unwrap();
    assert!(matches!(
        memory.read_address(zero, 4),
        Err(MemoryError::UnmappedByte(3, 3))
    ));
    memory
        .map(space.address(1).unwrap(), 2, &[4], "overlap", R, 0)
        .unwrap();
    assert!(matches!(
        memory.read_address(zero, 4),
        Err(MemoryError::OverlapByte(3, 2))
    ));
    let flat = memory.space(0).unwrap().address(u64::MAX).unwrap();
    memory.map(flat, 1, &[7], "end", R, 0).unwrap();
    assert_eq!(memory.read_address(flat, 1).unwrap(), [7]);
    assert!(matches!(
        memory.read_address(flat, 2),
        Err(MemoryError::AddressOverflow)
    ));
}

#[test]
fn custom_default_space_preserves_flat_byte_reads() {
    let space = AddressSpace::new(0, 16, 2).unwrap();
    let mut memory = Memory::with_default_space(space).unwrap();
    memory
        .map(space.address(3).unwrap(), 3, &[1, 2], "code", R, 0)
        .unwrap();
    assert_eq!(memory.blocks()[0].range.start(), 6);
    assert_eq!(memory.read(6, 3).unwrap(), [1, 2, 0]);
    assert_eq!(
        memory.read_address(space.address(3).unwrap(), 3).unwrap(),
        [1, 2, 0]
    );
    assert!(matches!(
        memory.read_address(space.address(65535).unwrap(), 3),
        Err(MemoryError::AddressOverflow)
    ));
    assert!(matches!(
        Memory::with_default_space(AddressSpace::new(1, 16, 2).unwrap()),
        Err(MemoryError::InvalidDefaultSpace)
    ));
}

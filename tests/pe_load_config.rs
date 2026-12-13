use ferrodora::pe::Pe;

const SMALL: &[u8] = include_bytes!("parity/fixtures/config32.pe");
const LARGE: &[u8] = include_bytes!("parity/fixtures/config64.pe");

#[test]
fn widths_and_field_order() {
    for (bytes, mask, cookie) in [(SMALL, 1, 0x401100), (LARGE, 0x100000001, 0x140001100)] {
        let config = Pe::parse(bytes)
            .unwrap()
            .load_config(bytes)
            .unwrap()
            .unwrap();
        let fields: std::collections::HashMap<_, _> = config.fields.into_iter().collect();
        assert_eq!(fields["process_affinity_mask"], mask);
        assert_eq!(fields["process_heap_flags"], 2);
        assert_eq!(fields["security_cookie"], cookie);
        assert_eq!(fields["guard_flags"], 0x100);
        assert!(!fields.contains_key("code_integrity_flags"));
    }
}

#[test]
fn sizes_bound_versioned_fields() {
    let mut b = SMALL.to_vec();
    let pe = Pe::parse(&b).unwrap();
    for size in [0u32, 59, 61, 93, u32::MAX] {
        b[0x240..0x244].copy_from_slice(&size.to_le_bytes());
        assert!(pe.load_config(&b).is_err());
    }
    b[0x240..0x244].copy_from_slice(&60u32.to_le_bytes());
    assert_eq!(
        pe.load_config(&b).unwrap().unwrap().fields.last(),
        Some(&("edit_list", 0))
    );
    for (bytes, directory, size) in [(SMALL, 0x14c, 196u32), (LARGE, 0x15c, 328)] {
        let mut b = bytes.to_vec();
        for start in [directory, 0x240] {
            b[start..start + 4].copy_from_slice(&(size + 1).to_le_bytes());
        }
        b[0x240 + size as usize] = 42;
        let config = Pe::parse(&b).unwrap().load_config(&b).unwrap().unwrap();
        assert_eq!(config.fields.last(), Some(&("uma_function_pointers", 0)));
        assert_eq!(config.extension, [42]);
    }
    let absent = include_bytes!("parity/fixtures/sample.pe");
    assert!(
        Pe::parse(absent)
            .unwrap()
            .load_config(absent)
            .unwrap()
            .is_none()
    );
}

const NESTED: &[u8] = include_bytes!("parity/fixtures/nested.pe");

#[test]
fn resolve_counted_tables_and_preserve_guard_flags() {
    let tables = Pe::parse(NESTED)
        .unwrap()
        .load_config_tables(NESTED)
        .unwrap()
        .unwrap();
    assert_eq!(tables.tables.len(), 5);
    assert_eq!(tables.lock_prefixes, [0x401003]);
    assert_eq!(
        tables.tables[1].entries().collect::<Vec<_>>(),
        [(0x1000, &[1][..]), (0x1002, &[2][..])]
    );
    let mut wide = LARGE.to_vec();
    wide[0x320..0x324].copy_from_slice(&0x1234u32.to_le_bytes());
    let pe = Pe::parse(&wide).unwrap();
    let tables = pe.load_config_tables(&wide).unwrap().unwrap();
    assert_eq!(tables.tables[0].entries().next().unwrap().0, 0x1234);
    wide[0x2a8..0x2b0].fill(0xff);
    assert!(pe.load_config_tables(&wide).is_err());
    assert!(pe.load_config(&wide).is_ok());
}

#[test]
fn tables_require_backing_and_lock_terminator() {
    for (pos, value) in [
        (0x260, 0x4011fc_u32),
        (0x290, 0),
        (0x290, 0x3fffff),
        (0x290, 0x4011f7),
        (0x294, u32::MAX),
    ] {
        let mut b = NESTED.to_vec();
        b[0x3fc..].fill(1);
        b[pos..pos + 4].copy_from_slice(&value.to_le_bytes());
        assert!(Pe::parse(&b).unwrap().load_config_tables(&b).is_err());
    }
}

#[test]
fn dynamic_fixups_by_va_and_section_offset() {
    let mut b = NESTED.to_vec();
    let pe = Pe::parse(&b).unwrap();
    b[0x2b8..0x2bc].copy_from_slice(&0x401160u32.to_le_bytes());
    for (slot, value) in b[0x360..]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([1u32, 12, 7, 4, 42])
    {
        slot.copy_from_slice(&value.to_le_bytes());
    }
    let tables = pe.load_config_tables(&b).unwrap().unwrap();
    assert_eq!(tables.dynamic_relocations[0].symbol, 7);
    assert_eq!(tables.dynamic_relocations[0].fixups, 42u32.to_le_bytes());
    b[0x2b8..0x2bc].fill(0);
    b[0x2c8..0x2cc].copy_from_slice(&0x160u32.to_le_bytes());
    b[0x2cc] = 1;
    for (slot, value) in b[0x360..]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([2u32, 24, 20, 4, 8, 1, 2, 43])
    {
        slot.copy_from_slice(&value.to_le_bytes());
    }
    let tables = pe.load_config_tables(&b).unwrap().unwrap();
    assert_eq!(tables.dynamic_relocations[0].symbol, 8);
    assert_eq!(tables.dynamic_relocations[0].fixups, 43u32.to_le_bytes());
    b[0x368] = 0;
    assert!(pe.load_config_tables(&b).is_err());
}

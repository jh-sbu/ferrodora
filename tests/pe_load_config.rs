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

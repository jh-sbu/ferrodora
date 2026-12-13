use ferrodora::pe::{ClrStream, Pe};

const CLR: &[u8] = include_bytes!("parity/fixtures/clr.pe");

#[test]
fn metadata_offsets_are_root_relative_for_both_widths() {
    let mut wide = include_bytes!("parity/fixtures/config64.pe").to_vec();
    wide[0x178..0x180].copy_from_slice(&CLR[0x168..0x170]);
    wide[0x240..].copy_from_slice(&CLR[0x240..]);
    for bytes in [CLR, &wide] {
        let clr = Pe::parse(bytes).unwrap().clr(bytes).unwrap().unwrap();
        assert_eq!(clr.runtime, (2, 5));
        assert_eq!(clr.metadata_version, (1, 1));
        assert_eq!(clr.version, b"v4.0.30319");
        assert_eq!(clr.streams[0].row_counts().unwrap(), Some(vec![]));
        assert_eq!(clr.streams[1].data, b"\0Hello!\0");
        assert_eq!(clr.streams[1].row_counts().unwrap(), None);
    }
    let sample = include_bytes!("parity/fixtures/sample.pe");
    assert!(Pe::parse(sample).unwrap().clr(sample).unwrap().is_none());
}

#[test]
fn truncated_and_invalid_ranges_stay_inside_metadata() {
    for (offset, value) in [
        (0x240, 71u32),
        (0x248, 0xfffffff0),
        (0x24c, 95),
        (0x300, 0),
        (0x30c, u32::MAX),
        (0x320, 1),
        (0x330, u32::MAX),
    ] {
        let mut b = CLR.to_vec();
        b[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert!(Pe::parse(&b).unwrap().clr(&b).is_err());
    }
    let mut b = CLR.to_vec();
    b[0x328..0x348].fill(65);
    assert!(Pe::parse(&b).unwrap().clr(&b).is_err());
}

#[test]
fn sparse_table_mask_requires_one_count_per_set_bit() {
    let mut b = [0u8; 32];
    b[8] = 2;
    b[15] = 128;
    b[24] = 42;
    b[28] = 7;
    let mut s = ClrStream {
        name: b"#-",
        offset: 0,
        data: &b,
    };
    assert_eq!(s.row_counts().unwrap(), Some(vec![(1, 42), (63, 7)]));
    s.data = &b[..31];
    assert!(s.row_counts().is_err());
}

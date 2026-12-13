use ferrodora::pe::{DirectoryError, Pe, PeTls};
use std::process::Command;

const TLS: &[u8; 1024] = include_bytes!("parity/fixtures/tls.pe");

fn tls(bytes: &[u8]) -> Result<Option<PeTls>, DirectoryError> {
    Pe::parse(bytes).unwrap().tls(bytes)
}

#[test]
fn pe32_preserves_virtual_addresses_and_callback_order() {
    assert_eq!(
        tls(TLS).unwrap(),
        Some(PeTls {
            raw_start_va: 0x401080,
            raw_end_va: 0x401084,
            index_va: 0x401088,
            callbacks_va: 0x401090,
            zero_fill_size: 12,
            characteristics: 0x300000,
            callbacks: vec![0x401000, 0x401001],
        })
    );
}

#[test]
fn pe32_plus_uses_wide_pointers_and_dword_sizes() {
    let mut b = *TLS;
    // Move the directories and section header past the wider optional header.
    b.copy_within(0xf4..0x1a0, 0x104);
    b[0xf4..0x104].fill(0);
    b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    b[0x94] = 0xf0;
    b[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    b[0x154] = 40;
    let base = 0x140000000u64;
    b[0xb0..0xb8].copy_from_slice(&base.to_le_bytes());
    for (offset, rva) in [
        (0x240, 0x1080),
        (0x248, 0x1084),
        (0x250, 0x1088),
        (0x258, 0x1090),
        (0x290, 0x1000),
    ] {
        b[offset..offset + 8].copy_from_slice(&(base + rva).to_le_bytes());
    }
    b[0x260..0x264].copy_from_slice(&0x80000001u32.to_le_bytes());
    b[0x264..0x268].copy_from_slice(&0x400000u32.to_le_bytes());
    let result = tls(&b).unwrap().unwrap();
    assert_eq!(result.raw_start_va, base + 0x1080);
    assert_eq!(result.zero_fill_size, 0x80000001);
    assert_eq!(result.characteristics, 0x400000);
    assert_eq!(result.callbacks, [base + 0x1000]);

    b[0x258..0x260].copy_from_slice(&(base + 0x1_0000_1090).to_le_bytes());
    assert!(matches!(tls(&b), Err(DirectoryError::Malformed(_))));
}

#[test]
fn absent_directory_and_empty_table_are_distinct() {
    assert_eq!(
        tls(include_bytes!("parity/fixtures/sample.pe")).unwrap(),
        None
    );
    let mut b = *TLS;
    b[0x290..0x294].fill(0);
    assert!(tls(&b).unwrap().unwrap().callbacks.is_empty());
    b[0x24c..0x250].fill(0);
    assert!(tls(&b).unwrap().unwrap().callbacks.is_empty());
}

#[test]
fn bounds_directory_and_callback_slots() {
    let mut b = *TLS;
    b[0x144] = 23;
    assert!(matches!(tls(&b), Err(DirectoryError::Malformed(_))));
    b[0x144] = 24;
    b[0x24c..0x250].copy_from_slice(&0x3fffffu32.to_le_bytes());
    assert!(matches!(tls(&b), Err(DirectoryError::Malformed(_))));
    b[0x24c..0x250].copy_from_slice(&0x4011fcu32.to_le_bytes());
    b[0x3fc..].copy_from_slice(&0x401000u32.to_le_bytes());
    // A terminator in the overlay cannot extend the section's raw range.
    let mut bytes = b.to_vec();
    bytes.extend([0; 4]);
    assert_eq!(tls(&bytes), Err(DirectoryError::Unbacked));
}

#[test]
fn cli_reports_tls_only_for_pe_files_with_a_directory() {
    let run = |name: &str| {
        Command::new(env!("CARGO_BIN_EXE_ferrodora"))
            .args(["tls", &format!("tests/parity/fixtures/{name}")])
            .output()
            .unwrap()
    };
    let output = run("tls.pe");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "raw_start_va=0x401080 raw_end_va=0x401084 index_va=0x401088 callbacks_va=0x401090 zero_fill=12 characteristics=0x300000\ncallback_va=0x401000\ncallback_va=0x401001\n"
    );
    let absent = run("sample.pe");
    assert!(absent.status.success() && absent.stdout.is_empty());
    assert!(!run("sample.elf").status.success());
}

//! Read-only metadata for thin Mach-O files. Fat binaries, sections and other
//! load-command payloads are outside this parser's scope; unknown well-formed
//! commands are skipped. Layouts follow Ghidra's `MachHeader` and
//! `commands/SegmentCommand` in `Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/macho/`.

use crate::binary::{Endian, ReadError, Reader};
use std::{error::Error, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MachClass {
    Mach32,
    Mach64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Segment {
    pub name: [u8; 16],
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub init_protection: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachO {
    pub class: MachClass,
    pub endian: Endian,
    pub cpu_type: u32,
    pub file_type: u32,
    pub segments: Vec<Segment>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MachError {
    Read(ReadError),
    Invalid(&'static str),
}
impl From<ReadError> for MachError {
    fn from(value: ReadError) -> Self {
        Self::Read(value)
    }
}
impl fmt::Display for MachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(e) => e.fmt(f),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}
impl Error for MachError {}

impl MachO {
    pub fn parse(bytes: &[u8]) -> Result<Self, MachError> {
        let magic = bytes
            .get(..4)
            .ok_or(MachError::Invalid("truncated Mach-O magic"))?;
        let (class, endian, header_size) = match magic {
            [0xce, 0xfa, 0xed, 0xfe] => (MachClass::Mach32, Endian::Little, 28u64),
            [0xfe, 0xed, 0xfa, 0xce] => (MachClass::Mach32, Endian::Big, 28),
            [0xcf, 0xfa, 0xed, 0xfe] => (MachClass::Mach64, Endian::Little, 32),
            [0xfe, 0xed, 0xfa, 0xcf] => (MachClass::Mach64, Endian::Big, 32),
            _ => return Err(MachError::Invalid("unsupported Mach-O magic")),
        };
        let reader = Reader::new(bytes, endian);
        reader.bytes(0, header_size)?;
        let cpu_type = reader.u32(4)?;
        let file_type = reader.u32(12)?;
        let count = reader.u32(16)?;
        let command_bytes = u64::from(reader.u32(20)?);
        reader.bytes(header_size, command_bytes)?;
        let end = header_size + command_bytes;
        if u64::from(count) > command_bytes / 8 {
            return Err(MachError::Invalid(
                "load command count exceeds command area",
            ));
        }
        let mut offset = header_size;
        let mut segments = Vec::new();
        for _ in 0..count {
            if end - offset < 8 {
                return Err(MachError::Invalid("truncated load command"));
            }
            let kind = reader.u32(offset)?;
            let size = u64::from(reader.u32(offset + 4)?);
            if size < 8 || size > end - offset || size % 4 != 0 {
                return Err(MachError::Invalid("invalid load command size"));
            }
            if kind == 1 || kind == 0x19 {
                let is64 = kind == 0x19;
                if is64 != (class == MachClass::Mach64) {
                    return Err(MachError::Invalid(
                        "segment command does not match Mach-O class",
                    ));
                }
                let fixed = if is64 { 72 } else { 56 };
                if size < fixed {
                    return Err(MachError::Invalid("truncated segment command"));
                }
                let mut name = [0; 16];
                name.copy_from_slice(reader.bytes(offset + 8, 16)?);
                let (
                    virtual_address,
                    virtual_size,
                    file_offset,
                    file_size,
                    init_protection,
                    sections,
                ) = if is64 {
                    (
                        reader.u64(offset + 24)?,
                        reader.u64(offset + 32)?,
                        reader.u64(offset + 40)?,
                        reader.u64(offset + 48)?,
                        reader.u32(offset + 60)?,
                        reader.u32(offset + 64)?,
                    )
                } else {
                    (
                        reader.u32(offset + 24)? as u64,
                        reader.u32(offset + 28)? as u64,
                        reader.u32(offset + 32)? as u64,
                        reader.u32(offset + 36)? as u64,
                        reader.u32(offset + 44)?,
                        reader.u32(offset + 48)?,
                    )
                };
                let section_size = if is64 { 80 } else { 68 };
                if u64::from(sections) * section_size > size - fixed {
                    return Err(MachError::Invalid("sections exceed segment command"));
                }
                if virtual_size > 0 && virtual_address.checked_add(virtual_size - 1).is_none() {
                    return Err(MachError::Invalid("virtual segment range wraps"));
                }
                reader.bytes(file_offset, file_size)?;
                segments.push(Segment {
                    name,
                    virtual_address,
                    virtual_size,
                    file_offset,
                    file_size,
                    init_protection,
                });
            }
            offset += size;
        }
        if offset != end {
            return Err(MachError::Invalid("load command sizes do not match header"));
        }
        Ok(Self {
            class,
            endian,
            cpu_type,
            file_type,
            segments,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(data: &mut [u8], at: usize, value: u32, endian: Endian) {
        data[at..at + 4].copy_from_slice(&match endian {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        });
    }
    fn image(class: MachClass, endian: Endian) -> Vec<u8> {
        let (head, cmd, magic) = match (class, endian) {
            (MachClass::Mach32, Endian::Little) => (28, 56, [0xce, 0xfa, 0xed, 0xfe]),
            (MachClass::Mach32, Endian::Big) => (28, 56, [0xfe, 0xed, 0xfa, 0xce]),
            (MachClass::Mach64, Endian::Little) => (32, 72, [0xcf, 0xfa, 0xed, 0xfe]),
            (MachClass::Mach64, Endian::Big) => (32, 72, [0xfe, 0xed, 0xfa, 0xcf]),
        };
        let mut data = vec![0; head + cmd];
        data[..4].copy_from_slice(&magic);
        put(&mut data, 4, 7, endian);
        put(&mut data, 12, 2, endian);
        put(&mut data, 16, 1, endian);
        put(&mut data, 20, cmd as u32, endian);
        put(
            &mut data,
            head,
            if class == MachClass::Mach64 { 0x19 } else { 1 },
            endian,
        );
        put(&mut data, head + 4, cmd as u32, endian);
        data[head + 8..head + 12].copy_from_slice(b"TEXT");
        if class == MachClass::Mach32 {
            put(&mut data, head + 24, 0x1000, endian);
            put(&mut data, head + 28, 0x200, endian);
            put(&mut data, head + 36, 4, endian);
            put(&mut data, head + 44, 5, endian);
        } else {
            let write64 = |data: &mut [u8], at, value: u64| {
                data[at..at + 8].copy_from_slice(&match endian {
                    Endian::Little => value.to_le_bytes(),
                    Endian::Big => value.to_be_bytes(),
                })
            };
            write64(&mut data, head + 24, 0x1000);
            write64(&mut data, head + 32, 0x200);
            write64(&mut data, head + 48, 4);
            put(&mut data, head + 60, 5, endian);
        }
        data
    }
    #[test]
    fn parses_all_classes_and_byte_orders() {
        for class in [MachClass::Mach32, MachClass::Mach64] {
            for endian in [Endian::Little, Endian::Big] {
                let parsed = MachO::parse(&image(class, endian)).unwrap();
                assert_eq!(
                    (
                        parsed.class,
                        parsed.endian,
                        parsed.cpu_type,
                        parsed.file_type
                    ),
                    (class, endian, 7, 2)
                );
                let s = &parsed.segments[0];
                assert_eq!(
                    (
                        &s.name[..4],
                        s.virtual_address,
                        s.virtual_size,
                        s.file_size,
                        s.init_protection
                    ),
                    (&b"TEXT"[..], 0x1000, 0x200, 4, 5)
                );
            }
        }
    }
    #[test]
    fn rejects_truncation_and_bad_bounds() {
        let data = image(MachClass::Mach64, Endian::Little);
        for n in 0..data.len() {
            assert!(MachO::parse(&data[..n]).is_err());
        }
        let mut bad = data.clone();
        put(&mut bad, 36, 7, Endian::Little);
        assert!(MachO::parse(&bad).is_err());
        let mut bad = data.clone();
        put(&mut bad, 32 + 64, 1, Endian::Little);
        assert!(MachO::parse(&bad).is_err());
        let mut bad = data.clone();
        bad[32 + 40..32 + 48].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(MachO::parse(&bad).is_err());
        let mut bad = data;
        bad[32 + 24..32 + 32].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(MachO::parse(&bad).is_err());
    }
    #[test]
    fn skips_unknown_command() {
        let mut data = image(MachClass::Mach32, Endian::Big);
        put(&mut data, 28, 42, Endian::Big);
        assert!(MachO::parse(&data).unwrap().segments.is_empty());
    }
}

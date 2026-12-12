//! PE header and section metadata, guided by the mirrored Ghidra PE parser in
//! `ref/ghidra/Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/pe/`.

use crate::binary::{Endian, ReadError, Reader};
use std::{error::Error, fmt};

/// Optional-header address width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeWidth {
    Pe32,
    Pe32Plus,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Pe {
    pub machine: u16,
    pub width: PeWidth,
    pub image_base: u64,
    pub entry_rva: u32,
    pub header_size: u32,
    pub sections: Vec<PeSection>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct PeSection {
    pub name: [u8; 8],
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Debug)]
pub enum PeError {
    Read(ReadError),
    Invalid(&'static str),
}
impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(e) => write!(f, "invalid PE: {e}"),
            Self::Invalid(s) => write!(f, "invalid PE: {s}"),
        }
    }
}
impl Error for PeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(e) => Some(e),
            Self::Invalid(_) => None,
        }
    }
}
impl From<ReadError> for PeError {
    fn from(value: ReadError) -> Self {
        Self::Read(value)
    }
}

impl Pe {
    pub fn parse(bytes: &[u8]) -> Result<Self, PeError> {
        let r = Reader::new(bytes, Endian::Little);
        if r.bytes(0, 2)? != b"MZ" {
            return Err(PeError::Invalid("missing DOS signature"));
        }
        let nt = u64::from(r.u32(0x3c)?);
        if r.bytes(nt, 4)? != b"PE\0\0" {
            return Err(PeError::Invalid("missing PE signature"));
        }
        let coff = nt + 4;
        r.bytes(coff, 20)?;
        let machine = r.u16(coff)?;
        let count = u64::from(r.u16(coff + 2)?);
        let optional_size = u64::from(r.u16(coff + 16)?);
        let optional = coff + 20;
        let optional_bytes = r.bytes(optional, optional_size)?;
        let opt = Reader::new(optional_bytes, Endian::Little);
        let width = match opt.u16(0)? {
            0x10b => PeWidth::Pe32,
            0x20b => PeWidth::Pe32Plus,
            _ => return Err(PeError::Invalid("unsupported optional header magic")),
        };
        let entry_rva = opt.u32(16)?;
        let image_base = match width {
            PeWidth::Pe32 => u64::from(opt.u32(28)?),
            PeWidth::Pe32Plus => opt.u64(24)?,
        };
        let header_size = opt.u32(60)?;
        r.bytes(0, u64::from(header_size))?;
        let section_table = optional + optional_size;
        r.bytes(section_table, count * 40)?;
        let mut sections = Vec::with_capacity(count as usize);
        for i in 0..count {
            let pos = section_table + i * 40;
            let mut name = [0; 8];
            name.copy_from_slice(r.bytes(pos, 8)?);
            let section = PeSection {
                name,
                virtual_size: r.u32(pos + 8)?,
                virtual_address: r.u32(pos + 12)?,
                raw_size: r.u32(pos + 16)?,
                raw_offset: r.u32(pos + 20)?,
                characteristics: r.u32(pos + 36)?,
            };
            if section.raw_size != 0 {
                if section.raw_offset == 0 {
                    return Err(PeError::Invalid("nonempty section has no raw data offset"));
                }
                r.bytes(u64::from(section.raw_offset), u64::from(section.raw_size))?;
            }
            sections.push(section);
        }
        Ok(Self {
            machine,
            width,
            image_base,
            entry_rva,
            header_size,
            sections,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put16(b: &mut [u8], p: usize, v: u16) {
        b[p..p + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], p: usize, v: u32) {
        b[p..p + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn fixture(plus: bool) -> Vec<u8> {
        let mut b = vec![0; 0x220];
        b[..2].copy_from_slice(b"MZ");
        put32(&mut b, 0x3c, 0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut b, 0x84, 0x8664);
        put16(&mut b, 0x86, 1);
        put16(&mut b, 0x94, 0x70);
        put16(&mut b, 0x98, if plus { 0x20b } else { 0x10b });
        put32(&mut b, 0xa8, 0x1234);
        if plus {
            b[0xb0..0xb8].copy_from_slice(&0x140000000u64.to_le_bytes());
        } else {
            put32(&mut b, 0xb4, 0x400000);
        }
        b[0x108..0x110].copy_from_slice(b".text\0\0\0");
        put32(&mut b, 0x110, 0x11);
        put32(&mut b, 0x114, 0x1000);
        put32(&mut b, 0x118, 0x20);
        put32(&mut b, 0x11c, 0x200);
        put32(&mut b, 0x12c, 0x60000020);
        b
    }
    #[test]
    fn parses_both_widths() {
        for (plus, width, base) in [
            (false, PeWidth::Pe32, 0x400000),
            (true, PeWidth::Pe32Plus, 0x140000000),
        ] {
            let pe = Pe::parse(&fixture(plus)).unwrap();
            assert_eq!(
                (pe.width, pe.image_base, pe.entry_rva),
                (width, base, 0x1234)
            );
            assert_eq!(
                pe.sections[0],
                PeSection {
                    name: *b".text\0\0\0",
                    virtual_size: 0x11,
                    virtual_address: 0x1000,
                    raw_size: 0x20,
                    raw_offset: 0x200,
                    characteristics: 0x60000020
                }
            );
        }
    }
    #[test]
    fn rejects_malformed_ranges() {
        let b = fixture(false);
        for n in [0, 0x3f, 0x83, 0x97, 0xa0, 0x12f, 0x21f] {
            assert!(Pe::parse(&b[..n]).is_err());
        }
        let mut b = b;
        put32(&mut b, 0x3c, u32::MAX);
        assert!(Pe::parse(&b).is_err());
        let mut b = fixture(false);
        put16(&mut b, 0x94, 2);
        assert!(Pe::parse(&b).is_err());
        let mut b = fixture(false);
        put32(&mut b, 0x11c, u32::MAX);
        assert!(Pe::parse(&b).is_err());
        let mut b = fixture(false);
        put16(&mut b, 0x98, 0);
        assert!(Pe::parse(&b).is_err());
    }
}

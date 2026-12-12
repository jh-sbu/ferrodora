//! Read-only ELF metadata, following Ghidra’s `ElfHeader`, `ElfProgramHeader`,
//! and `ElfSectionHeader` in
//! `ref/ghidra/Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/elf/`.
use crate::binary::{Endian, Reader};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Elf32,
    Elf64,
}

#[derive(Debug)]
pub struct ElfHeader {
    pub class: Class,
    pub endian: Endian,
    pub file_type: u16,
    pub machine: u16,
    pub entry: u64,
    pub flags: u32,
}
#[derive(Debug)]
pub struct ProgramHeader {
    pub segment_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub virtual_address: u64,
    pub file_size: u64,
    pub memory_size: u64,
}
#[derive(Debug)]
pub struct SectionHeader {
    pub section_type: u32,
    pub flags: u64,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub name_offset: u32,
    pub link: u32,
    pub info: u32,
    pub alignment: u64,
    pub entry_size: u64,
}
#[derive(Debug)]
pub struct Elf<'a> {
    pub header: ElfHeader,
    pub program_headers: Vec<ProgramHeader>,
    pub sections: Vec<SectionHeader>,
    names: Option<&'a [u8]>,
    bytes: &'a [u8],
}
#[derive(Debug)]
pub struct ElfError(&'static str);
impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ElfError {}

fn table(
    reader: &Reader<'_>,
    offset: u64,
    count: u64,
    stride: u64,
    minimum: u64,
) -> Result<(), ElfError> {
    if count == 0 {
        return Ok(());
    }
    if offset == 0 || stride < minimum {
        return Err(ElfError("invalid ELF table offset or entry size"));
    }
    let len = count
        .checked_mul(stride)
        .ok_or(ElfError("ELF table size overflow"))?;
    reader
        .bytes(offset, len)
        .map_err(|_| ElfError("ELF table outside file"))?;
    Ok(())
}

impl<'a> Elf<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ElfError> {
        if bytes.len() < 16 || &bytes[..4] != b"\x7fELF" {
            return Err(ElfError("invalid ELF identification"));
        }
        let class = match bytes[4] {
            1 => Class::Elf32,
            2 => Class::Elf64,
            _ => return Err(ElfError("invalid ELF class")),
        };
        let endian = match bytes[5] {
            1 => Endian::Little,
            2 => Endian::Big,
            _ => return Err(ElfError("invalid ELF byte order")),
        };
        if bytes[6] != 1 {
            return Err(ElfError("unsupported ELF identification version"));
        }
        let r = Reader::new(bytes, endian);
        let (header_size, ph_min, sh_min, phoff, shoff, entry, sizes) = match class {
            Class::Elf32 => (
                52,
                32,
                40,
                r.u32(28).map(u64::from),
                r.u32(32).map(u64::from),
                r.u32(24).map(u64::from),
                40,
            ),
            Class::Elf64 => (64, 56, 64, r.u64(32), r.u64(40), r.u64(24), 52),
        };
        let read = |_| ElfError("truncated ELF header");
        r.bytes(0, header_size).map_err(read)?;
        if r.u32(20).map_err(read)? != 1 {
            return Err(ElfError("unsupported ELF version"));
        }
        let declared = u64::from(r.u16(sizes).map_err(read)?);
        if declared < header_size {
            return Err(ElfError("invalid ELF header size"));
        }
        r.bytes(0, declared).map_err(read)?;
        let phoff = phoff.map_err(read)?;
        let shoff = shoff.map_err(read)?;
        let phsize = u64::from(r.u16(sizes + 2).map_err(read)?);
        let mut phnum = u64::from(r.u16(sizes + 4).map_err(read)?);
        let shsize = u64::from(r.u16(sizes + 6).map_err(read)?);
        let mut shnum = u64::from(r.u16(sizes + 8).map_err(read)?);
        let mut shstr = u64::from(r.u16(sizes + 10).map_err(read)?);
        if (shnum == 0 && shoff != 0) || phnum == 0xffff || shstr == 0xffff {
            table(&r, shoff, 1, shsize, sh_min)?;
            if r.u32(shoff + 4).map_err(read)? != 0 {
                return Err(ElfError("invalid extended numbering section"));
            }
            let (size_off, link_off, info_off) = match class {
                Class::Elf32 => (20, 24, 28),
                Class::Elf64 => (32, 40, 44),
            };
            if shnum == 0 {
                shnum = match class {
                    Class::Elf32 => u64::from(r.u32(shoff + size_off).map_err(read)?),
                    Class::Elf64 => r.u64(shoff + size_off).map_err(read)?,
                };
            }
            if phnum == 0xffff {
                phnum = u64::from(r.u32(shoff + info_off).map_err(read)?);
            }
            if shstr == 0xffff {
                shstr = u64::from(r.u32(shoff + link_off).map_err(read)?);
            }
            if shnum == 0 {
                return Err(ElfError("invalid extended section count"));
            }
        }
        table(&r, phoff, phnum, phsize, ph_min)?;
        table(&r, shoff, shnum, shsize, sh_min)?;
        if shstr != 0 && shstr >= shnum {
            return Err(ElfError("invalid ELF section name table index"));
        }
        let mut program_headers = Vec::new();
        for i in 0..phnum {
            let p = phoff + i * phsize;
            let segment_type = r.u32(p).map_err(read)?;
            let (flags, offset, virtual_address, file_size, memory_size) = match class {
                Class::Elf32 => (
                    r.u32(p + 24).map_err(read)?,
                    u64::from(r.u32(p + 4).map_err(read)?),
                    u64::from(r.u32(p + 8).map_err(read)?),
                    u64::from(r.u32(p + 16).map_err(read)?),
                    u64::from(r.u32(p + 20).map_err(read)?),
                ),
                Class::Elf64 => (
                    r.u32(p + 4).map_err(read)?,
                    r.u64(p + 8).map_err(read)?,
                    r.u64(p + 16).map_err(read)?,
                    r.u64(p + 32).map_err(read)?,
                    r.u64(p + 40).map_err(read)?,
                ),
            };
            if file_size != 0 {
                r.bytes(offset, file_size)
                    .map_err(|_| ElfError("ELF segment outside file"))?;
            }
            program_headers.push(ProgramHeader {
                segment_type,
                flags,
                offset,
                virtual_address,
                file_size,
                memory_size,
            });
        }
        let mut sections = Vec::new();
        for i in 0..shnum {
            let p = shoff + i * shsize;
            let name_offset = r.u32(p).map_err(read)?;
            let section_type = r.u32(p + 4).map_err(read)?;
            let (flags, address, offset, size, link, info) = match class {
                Class::Elf32 => (
                    u64::from(r.u32(p + 8).map_err(read)?),
                    u64::from(r.u32(p + 12).map_err(read)?),
                    u64::from(r.u32(p + 16).map_err(read)?),
                    u64::from(r.u32(p + 20).map_err(read)?),
                    r.u32(p + 24).map_err(read)?,
                    r.u32(p + 28).map_err(read)?,
                ),
                Class::Elf64 => (
                    r.u64(p + 8).map_err(read)?,
                    r.u64(p + 16).map_err(read)?,
                    r.u64(p + 24).map_err(read)?,
                    r.u64(p + 32).map_err(read)?,
                    r.u32(p + 40).map_err(read)?,
                    r.u32(p + 44).map_err(read)?,
                ),
            };
            // SHT_NULL carries extended counts; SHT_NOBITS occupies no file bytes.
            if section_type != 0 && section_type != 8 && size != 0 {
                r.bytes(offset, size)
                    .map_err(|_| ElfError("ELF section outside file"))?;
            }
            let entry_size = match class {
                Class::Elf32 => u64::from(r.u32(p + 36).map_err(read)?),
                Class::Elf64 => r.u64(p + 56).map_err(read)?,
            };
            let alignment = match class {
                Class::Elf32 => u64::from(r.u32(p + 32).map_err(read)?),
                Class::Elf64 => r.u64(p + 48).map_err(read)?,
            };
            sections.push(SectionHeader {
                section_type,
                flags,
                address,
                offset,
                size,
                name_offset,
                link,
                info,
                alignment,
                entry_size,
            });
        }
        let names = if shstr == 0 {
            None
        } else {
            let s = &sections[shstr as usize];
            if s.section_type != 3 {
                return Err(ElfError("ELF section name table is not a string table"));
            }
            r.bytes(s.offset, s.size)
                .map_err(|_| ElfError("ELF section name table outside file"))?;
            let start = usize::try_from(s.offset)
                .map_err(|_| ElfError("ELF section name table outside file"))?;
            let size = usize::try_from(s.size)
                .map_err(|_| ElfError("ELF section name table outside file"))?;
            Some(&bytes[start..start + size])
        };
        Ok(Self {
            header: ElfHeader {
                class,
                endian,
                file_type: r.u16(16).map_err(read)?,
                machine: r.u16(18).map_err(read)?,
                entry: entry.map_err(read)?,
                flags: r
                    .u32(match class {
                        Class::Elf32 => 36,
                        Class::Elf64 => 48,
                    })
                    .map_err(read)?,
            },
            program_headers,
            sections,
            names,
            bytes,
        })
    }
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn section_name(&self, index: usize) -> Option<&[u8]> {
        let names = self.names?;
        let start = self.sections.get(index)?.name_offset as usize;
        let rest = names.get(start..)?;
        Some(&rest[..rest.iter().position(|&b| b == 0)?])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(b: &mut [u8], at: usize, value: u64, size: usize, be: bool) {
        let bytes = if be {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        let src = if be {
            &bytes[8 - size..]
        } else {
            &bytes[..size]
        };
        b[at..at + size].copy_from_slice(src);
    }
    fn sample(class64: bool, be: bool) -> Vec<u8> {
        let (hdr, ph, sh) = if class64 { (64, 56, 64) } else { (52, 32, 40) };
        let names = hdr + ph + sh * 3;
        let mut b = vec![0; names + 7];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = if class64 { 2 } else { 1 };
        b[5] = if be { 2 } else { 1 };
        b[6] = 1;
        put(&mut b, 16, 2, 2, be);
        put(&mut b, 18, 3, 2, be);
        put(&mut b, 20, 1, 4, be);
        let (word, phoff, shoff, sizes) = if class64 {
            (8, 32, 40, 52)
        } else {
            (4, 28, 32, 40)
        };
        put(&mut b, 24, 0x1234, word, be);
        put(&mut b, phoff, hdr as u64, word, be);
        put(&mut b, shoff, (hdr + ph) as u64, word, be);
        put(&mut b, sizes, hdr as u64, 2, be);
        put(&mut b, sizes + 2, ph as u64, 2, be);
        put(&mut b, sizes + 4, 1, 2, be);
        put(&mut b, sizes + 6, sh as u64, 2, be);
        put(&mut b, sizes + 8, 3, 2, be);
        put(&mut b, sizes + 10, 2, 2, be);
        put(&mut b, hdr, 1, 4, be);
        if class64 {
            put(&mut b, hdr + 4, 5, 4, be);
            put(&mut b, hdr + 16, 0x2000, 8, be);
        } else {
            put(&mut b, hdr + 24, 5, 4, be);
            put(&mut b, hdr + 8, 0x2000, 4, be);
        }
        let sec = hdr + ph + sh;
        put(&mut b, sec, 1, 4, be);
        put(&mut b, sec + 4, 8, 4, be);
        let strsec = sec + sh;
        put(&mut b, strsec + 4, 3, 4, be);
        let (off, size) = if class64 { (24, 32) } else { (16, 20) };
        put(&mut b, strsec + off, names as u64, word, be);
        put(&mut b, strsec + size, 7, word, be);
        b[names..].copy_from_slice(b"\0.text\0");
        b
    }
    #[test]
    fn parses_both_classes_and_byte_orders() {
        for c in [false, true] {
            for be in [false, true] {
                let b = sample(c, be);
                let elf = Elf::parse(&b).unwrap();
                assert_eq!(elf.header.entry, 0x1234);
                assert_eq!(elf.header.machine, 3);
                assert_eq!(elf.program_headers[0].virtual_address, 0x2000);
                assert_eq!(elf.program_headers[0].flags, 5);
                assert_eq!(elf.section_name(1), Some(&b".text"[..]));
                assert_eq!(elf.section_name(4), None);
            }
        }
    }
    #[test]
    fn extended_counts_and_invalid_ranges() {
        let mut b = sample(true, false);
        put(&mut b, 56, 0xffff, 2, false);
        put(&mut b, 60, 0, 2, false);
        put(&mut b, 62, 0xffff, 2, false);
        let zero = 64 + 56;
        put(&mut b, zero + 32, 3, 8, false);
        put(&mut b, zero + 40, 2, 4, false);
        put(&mut b, zero + 44, 1, 4, false);
        let elf = Elf::parse(&b).unwrap();
        assert_eq!(elf.sections.len(), 3);
        assert_eq!(elf.program_headers.len(), 1);
        assert_eq!(elf.section_name(1), Some(&b".text"[..]));
        for n in 0..64 {
            assert!(Elf::parse(&b[..n]).is_err());
        }
        put(&mut b, 40, u64::MAX, 8, false);
        assert!(Elf::parse(&b).is_err());
    }
}

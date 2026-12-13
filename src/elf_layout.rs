//! Synthetic, read-only placement of allocated sections in relocatable ELF files.
//!
//! Section-order placement and alignment follow Ghidra's `ElfProgramBuilder`
//! in `Ghidra/Features/Base/src/main/java/ghidra/app/util/opinion/`.
use crate::elf::{Class, Elf};
use std::fmt;

pub const ET_REL: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedSection<'a> {
    pub index: usize,
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub data: &'a [u8],
    pub flags: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutError(pub &'static str);
impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for LayoutError {}

/// Place nonempty allocated sections in section-table order starting at `base`.
/// Original section addresses remain available through `elf.sections`.
pub fn relocatable_sections<'a>(
    elf: &Elf<'a>,
    base: u64,
) -> Result<Vec<PlacedSection<'a>>, LayoutError> {
    place_sections(elf, base, Placement::Generic)
}

/// Place AVR code and data independently. Data begins at byte offset 0x100.
pub(crate) fn avr_relocatable_sections<'a>(
    elf: &Elf<'a>,
    base: u64,
    code_bits: u8,
) -> Result<Vec<PlacedSection<'a>>, LayoutError> {
    if !matches!(code_bits, 16 | 24) {
        return Err(LayoutError("invalid AVR code width"));
    }
    place_sections(elf, base, Placement::Avr(code_bits))
}

/// PIC30_ElfExtension maps code in words and halves padded RAM section sizes.
pub(crate) fn pic30_relocatable_sections<'a>(
    elf: &Elf<'a>,
    base: u64,
) -> Result<Vec<PlacedSection<'a>>, LayoutError> {
    place_sections(elf, base, Placement::Pic30)
}

/// Place MSP430 sections in the language's byte-addressed default space.
pub(crate) fn msp430_relocatable_sections<'a>(
    elf: &Elf<'a>,
    base: u64,
    bits: u8,
) -> Result<Vec<PlacedSection<'a>>, LayoutError> {
    if !matches!(bits, 16 | 32) {
        return Err(LayoutError("invalid MSP430 address width"));
    }
    place_sections(elf, base, Placement::Msp430(bits))
}

#[derive(Clone, Copy)]
enum Placement {
    Generic,
    Avr(u8),
    Pic30,
    Msp430(u8),
}

fn place_sections<'a>(
    elf: &Elf<'a>,
    base: u64,
    placement: Placement,
) -> Result<Vec<PlacedSection<'a>>, LayoutError> {
    if elf.header.file_type != ET_REL {
        return Err(LayoutError("ELF is not relocatable"));
    }
    let limit = match elf.header.class {
        Class::Elf32 => u32::MAX as u64,
        Class::Elf64 => u64::MAX,
    };
    let limit = match placement {
        Placement::Msp430(bits) => limit.min((1u64 << bits) - 1),
        _ => limit,
    };
    let pic30 = matches!(placement, Placement::Pic30);
    let code_bits = match placement {
        Placement::Avr(bits) => Some(bits),
        Placement::Pic30 => Some(24),
        _ => None,
    };
    if base > limit || code_bits.is_some_and(|bits| base >= (1u64 << (bits + 1))) {
        return Err(LayoutError("base exceeds address width"));
    }
    let mut next = [Some(base), Some(if pic30 { 0x1000 } else { 0x100 })];
    let mut result = Vec::new();
    for (index, section) in elf.sections.iter().enumerate() {
        if section.flags & 2 == 0 || section.size == 0 {
            continue;
        }
        if code_bits.is_some() && section.address != 0 {
            return Err(LayoutError(
                "fixed split-space section addresses are unsupported",
            ));
        }
        if section.flags & (0x400 | 0x800) != 0 {
            return Err(LayoutError(
                "TLS or compressed allocated section is unsupported",
            ));
        }
        if section.section_type == 0 {
            return Err(LayoutError("allocated null section is unsupported"));
        }
        let mut alignment = section.alignment.max(1);
        if !alignment.is_power_of_two() {
            return Err(LayoutError("invalid section alignment"));
        }
        let space = usize::from(code_bits.is_some() && section.flags & 4 == 0);
        if code_bits.is_some() && space == 0 {
            alignment = alignment
                .checked_mul(2)
                .ok_or(LayoutError("invalid section alignment"))?;
        }
        if pic30 && section.size % 2 != 0 {
            return Err(LayoutError("incomplete PIC30 word or padded byte"));
        }
        let size = if pic30 && space == 1 {
            section.size / 2
        } else {
            section.size
        };
        let cursor = next[space].ok_or(LayoutError("section address overflow"))?;
        let padding = cursor.wrapping_neg() & (alignment - 1);
        let address = cursor
            .checked_add(padding)
            .ok_or(LayoutError("section address overflow"))?;
        let last = address
            .checked_add(size - 1)
            .ok_or(LayoutError("section address overflow"))?;
        let space_limit = match code_bits {
            Some(bits) if space == 0 => (1u64 << (bits + 1)) - 1,
            Some(_) => 0xffff,
            None => limit,
        };
        if last > space_limit {
            return Err(LayoutError("section exceeds address width"));
        }
        next[space] = last.checked_add(1);
        let data = if section.section_type == 8 {
            &[][..]
        } else {
            let start =
                usize::try_from(section.offset).map_err(|_| LayoutError("section outside file"))?;
            let len =
                usize::try_from(section.size).map_err(|_| LayoutError("section outside file"))?;
            let end = start
                .checked_add(len)
                .ok_or(LayoutError("section outside file"))?;
            elf.bytes()
                .get(start..end)
                .ok_or(LayoutError("section outside file"))?
        };
        result.push(PlacedSection {
            index,
            address,
            size,
            file_offset: section.offset,
            data,
            flags: section.flags,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(class64: bool, be: bool) -> Vec<u8> {
        let (hdr, sh, word) = if class64 { (64, 64, 8) } else { (52, 40, 4) };
        let mut b = vec![0; hdr + sh * 4 + 3];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = if class64 { 2 } else { 1 };
        b[5] = if be { 2 } else { 1 };
        b[6] = 1;
        fn put(b: &mut [u8], p: usize, v: u64, n: usize, be: bool) {
            let x = if be { v.to_be_bytes() } else { v.to_le_bytes() };
            b[p..p + n].copy_from_slice(if be { &x[8 - n..] } else { &x[..n] });
        }
        put(&mut b, 16, 1, 2, be);
        put(&mut b, 20, 1, 4, be);
        let (shoff, sizes, flags, addr, off, size, align) = if class64 {
            (40, 52, 8, 16, 24, 32, 48)
        } else {
            (32, 40, 8, 12, 16, 20, 32)
        };
        put(&mut b, shoff, hdr as u64, word, be);
        put(&mut b, sizes, hdr as u64, 2, be);
        put(&mut b, sizes + 6, sh as u64, 2, be);
        put(&mut b, sizes + 8, 4, 2, be);
        let data = hdr + sh * 4;
        let a = hdr + sh;
        put(&mut b, a + 4, 1, 4, be);
        put(&mut b, a + flags, 6, word, be);
        put(&mut b, a + addr, 0x42, word, be);
        put(&mut b, a + off, data as u64, word, be);
        put(&mut b, a + size, 3, word, be);
        put(&mut b, a + align, 16, word, be);
        let a = hdr + sh * 2;
        put(&mut b, a + 4, 8, 4, be);
        put(&mut b, a + flags, 3, word, be);
        put(&mut b, a + size, 5, word, be);
        put(&mut b, a + align, 8, word, be);
        b[data..].copy_from_slice(&[1, 2, 3]);
        b
    }
    #[test]
    fn placement_and_endianness() {
        for class in [false, true] {
            for be in [false, true] {
                let b = object(class, be);
                let elf = Elf::parse(&b).unwrap();
                assert_eq!(elf.sections[1].alignment, 16);
                assert_eq!(elf.sections[1].address, 0x42);
                let p = relocatable_sections(&elf, 0x1001).unwrap();
                assert_eq!(p.len(), 2);
                assert_eq!(
                    (p[0].index, p[0].address, p[0].data),
                    (1, 0x1010, &b"\x01\x02\x03"[..])
                );
                assert_eq!((p[1].address, p[1].size, p[1].data), (0x1018, 5, &b""[..]));
            }
        }
    }
    #[test]
    fn avr_code_alignment_is_in_words() {
        let bytes = object(false, false);
        let mut elf = Elf::parse(&bytes).unwrap();
        elf.sections[1].address = 0;
        elf.sections[1].alignment = 4;
        elf.sections[2].flags = 6;
        elf.sections[2].alignment = 4;
        let placed = avr_relocatable_sections(&elf, 0x10000, 16).unwrap();
        assert_eq!(placed[0].address, 0x10000);
        assert_eq!(placed[1].address, 0x10008);
        assert!(avr_relocatable_sections(&elf, 0x20000, 16).is_err());
        assert!(avr_relocatable_sections(&elf, 0, 64).is_err());
    }

    #[test]
    fn rejects_bad_layouts_and_checks_width() {
        let b = object(false, false);
        let mut elf = Elf::parse(&b).unwrap();
        assert!(relocatable_sections(&elf, u32::MAX as u64).is_err());
        elf.sections[1].alignment = 3;
        assert!(relocatable_sections(&elf, 0).is_err());
        elf.sections[1].alignment = 1;
        elf.sections[1].flags |= 0x400;
        assert!(relocatable_sections(&elf, 0).is_err());
        elf.sections[1].flags = 0;
        elf.sections[2].flags = 0;
        assert!(relocatable_sections(&elf, 0).unwrap().is_empty());
        elf.header.file_type = 2;
        assert!(relocatable_sections(&elf, 0).is_err());
    }
}

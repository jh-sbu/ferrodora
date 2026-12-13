//! ELF REL and RELA metadata and static x86-64 fixups, following Ghidra’s `ElfRelocation`
//! and `ElfRelocationTable` in
//! `ref/ghidra/Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/elf/`.
//! MIPS64 relocation information has an architecture-specific layout and is
//! rejected instead of decoded using the generic ELF64 format.
use crate::binary::Reader;
use crate::elf::{Class, Elf};
use std::fmt;

#[derive(Debug, PartialEq, Eq)]
pub struct Relocation {
    /// Section index of the relocation table.
    pub table_index: usize,
    pub offset: u64,
    pub relocation_type: u32,
    pub symbol_index: u32,
    pub addend: Option<i64>,
}
#[derive(Debug)]
pub struct RelocationError(&'static str);
impl fmt::Display for RelocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for RelocationError {}

pub fn elf_relocations(elf: &Elf<'_>) -> Result<Vec<Relocation>, RelocationError> {
    let reader = Reader::new(elf.bytes(), elf.header.endian);
    let invalid = |_| RelocationError("relocation data outside file");
    let mut result = Vec::new();
    for (table_index, table) in elf.sections.iter().enumerate() {
        let rela = match table.section_type {
            4 => true,
            9 => false,
            _ => continue,
        };
        if elf.header.machine == 8 && elf.header.class == Class::Elf64 {
            return Err(RelocationError("MIPS64 relocation layout is unsupported"));
        }
        let min_size = match (elf.header.class, rela) {
            (Class::Elf32, false) => 8,
            (Class::Elf32, true) => 12,
            (Class::Elf64, false) => 16,
            (Class::Elf64, true) => 24,
        };
        if table.entry_size < min_size || table.size % table.entry_size != 0 {
            return Err(RelocationError("invalid relocation entry size"));
        }
        reader.bytes(table.offset, table.size).map_err(invalid)?;
        if table.info as usize >= elf.sections.len() {
            return Err(RelocationError("invalid relocation target section"));
        }
        let symbols = elf
            .sections
            .get(table.link as usize)
            .filter(|s| s.section_type == 2 || s.section_type == 11)
            .ok_or(RelocationError("invalid relocation symbol table link"))?;
        let symbol_min = match elf.header.class {
            Class::Elf32 => 16,
            Class::Elf64 => 24,
        };
        if symbols.entry_size < symbol_min || symbols.size % symbols.entry_size != 0 {
            return Err(RelocationError("invalid linked symbol table entry size"));
        }
        reader
            .bytes(symbols.offset, symbols.size)
            .map_err(invalid)?;
        let symbol_count = symbols.size / symbols.entry_size;
        for i in 0..table.size / table.entry_size {
            let p = table.offset + i * table.entry_size;
            let (offset, relocation_type, symbol_index, addend) = match elf.header.class {
                Class::Elf32 => {
                    let offset = u64::from(reader.u32(p).map_err(invalid)?);
                    let info = reader.u32(p + 4).map_err(invalid)?;
                    let addend = if rela {
                        Some(i64::from(reader.u32(p + 8).map_err(invalid)? as i32))
                    } else {
                        None
                    };
                    (offset, info & 0xff, info >> 8, addend)
                }
                Class::Elf64 => {
                    let offset = reader.u64(p).map_err(invalid)?;
                    let info = reader.u64(p + 8).map_err(invalid)?;
                    let addend = if rela {
                        Some(reader.u64(p + 16).map_err(invalid)? as i64)
                    } else {
                        None
                    };
                    (offset, info as u32, (info >> 32) as u32, addend)
                }
            };
            if u64::from(symbol_index) >= symbol_count {
                return Err(RelocationError(
                    "relocation symbol index outside symbol table",
                ));
            }
            result.push(Relocation {
                table_index,
                offset,
                relocation_type,
                symbol_index,
                addend,
            });
        }
    }
    Ok(result)
}

/// Expands SHT_RELR entries to their relocation offsets without modifying memory.
pub fn elf_relr_offsets(elf: &Elf<'_>) -> Result<Vec<(usize, u64)>, RelocationError> {
    let reader = Reader::new(elf.bytes(), elf.header.endian);
    let (width, max) = match elf.header.class {
        Class::Elf32 => (4u64, u64::from(u32::MAX)),
        Class::Elf64 => (8u64, u64::MAX),
    };
    let checked_address = |address: u128| {
        if address <= u128::from(max) {
            Ok(address as u64)
        } else {
            Err(RelocationError("RELR address overflow"))
        }
    };
    let mut result = Vec::new();
    for (table_index, table) in elf.sections.iter().enumerate() {
        if table.section_type != 19 {
            continue;
        }
        if table.entry_size != width || table.size % width != 0 {
            return Err(RelocationError("invalid RELR entry size"));
        }
        reader
            .bytes(table.offset, table.size)
            .map_err(|_| RelocationError("RELR table outside file"))?;
        let mut next = None;
        for i in 0..table.size / width {
            let offset = table.offset + i * width;
            let entry = match elf.header.class {
                Class::Elf32 => u64::from(
                    reader
                        .u32(offset)
                        .map_err(|_| RelocationError("RELR table outside file"))?,
                ),
                Class::Elf64 => reader
                    .u64(offset)
                    .map_err(|_| RelocationError("RELR table outside file"))?,
            };
            if entry & 1 == 0 {
                result.push((table_index, entry));
                next = Some(u128::from(entry) + u128::from(width));
            } else {
                let base = next.ok_or(RelocationError("RELR bitmap without base address"))?;
                let bits = width * 8 - 1;
                for bit in 0..bits {
                    if (entry >> (bit + 1)) & 1 != 0 {
                        let address = checked_address(base + u128::from(bit * width))?;
                        result.push((table_index, address));
                    }
                }
                next = Some(base + u128::from(bits * width));
            }
        }
    }
    Ok(result)
}

/// Resolve static x86-64 RELA references between mapped object sections.
/// The caller supplies the final placement. File symbols remain section-relative.
pub(crate) fn apply_x86_64(
    elf: &Elf<'_>,
    placed: &[crate::elf_layout::PlacedSection<'_>],
    patches: &mut std::collections::BTreeMap<u64, u8>,
) -> Result<(), RelocationError> {
    if elf.header.machine != 62
        || elf.header.class != Class::Elf64
        || elf.header.endian != crate::binary::Endian::Little
    {
        return Err(RelocationError("expected a little-endian x86-64 object"));
    }
    let mut bases = vec![None; elf.sections.len()];
    for section in placed {
        bases[section.index] = Some(section.address);
    }
    let symbols = crate::symbol::elf_symbols(elf)
        .map_err(|_| RelocationError("invalid relocation symbols"))?;
    let mut tables = vec![Vec::new(); elf.sections.len()];
    for symbol in &symbols {
        tables[symbol.table_index].push(symbol);
    }
    for entry in elf_relocations(elf)? {
        let table = &elf.sections[entry.table_index];
        let target = table.info as usize;
        if elf.sections[target].flags & 2 == 0 || entry.relocation_type == 0 {
            continue;
        }
        let width = match entry.relocation_type {
            1 | 24 => 8,          // R_X86_64_64, PC64
            2 | 4 | 10 | 11 => 4, // PC32, local PLT32, 32, 32S
            _ => return Err(RelocationError("unsupported x86-64 relocation")),
        };
        let base = bases[target].ok_or(RelocationError("unmapped relocation target section"))?;
        if entry
            .offset
            .checked_add(width)
            .is_none_or(|end| end > elf.sections[target].size)
        {
            return Err(RelocationError(
                "relocation crosses target section boundary",
            ));
        }
        let place = base + entry.offset;
        let symbol = &tables[table.link as usize][entry.symbol_index as usize];
        let address = match symbol.section_index {
            0 if entry.symbol_index == 0 || symbol.binding == 2 => 0,
            0xfff1 => symbol.value, // SHN_ABS
            index => bases
                .get(index as usize)
                .copied()
                .flatten()
                .and_then(|b| b.checked_add(symbol.value))
                .ok_or(RelocationError("unresolved relocation symbol"))?,
        };
        let addend = entry
            .addend
            .ok_or(RelocationError("expected x86-64 RELA addend"))?;
        let mut value = i128::from(address) + i128::from(addend);
        if matches!(entry.relocation_type, 2 | 4 | 24) {
            value -= i128::from(place);
        }
        if (entry.relocation_type == 10 && u32::try_from(value).is_err())
            || (matches!(entry.relocation_type, 2 | 4 | 11) && i32::try_from(value).is_err())
        {
            return Err(RelocationError("x86-64 relocation value out of range"));
        }
        patches.extend((0..width).map(|i| (place + i, value.to_le_bytes()[i as usize])));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(b: &mut [u8], at: usize, value: u64, n: usize, big: bool) {
        let x = if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        b[at..at + n].copy_from_slice(if big { &x[8 - n..] } else { &x[..n] });
    }
    fn fixture(is64: bool, big: bool, rela: bool) -> Vec<u8> {
        let (h, sh, word, sym) = if is64 {
            (64, 64, 8, 24)
        } else {
            (52, 40, 4, 16)
        };
        let reloc_size = word * if rela { 3 } else { 2 };
        let symbol_offset = h + 4 * sh;
        let reloc_offset = symbol_offset + sym * 2;
        let mut b = vec![0; reloc_offset + reloc_size];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = if is64 { 2 } else { 1 };
        b[5] = if big { 2 } else { 1 };
        b[6] = 1;
        put(&mut b, 20, 1, 4, big);
        let (shoff, sizes) = if is64 { (40, 52) } else { (32, 40) };
        put(&mut b, shoff, h as u64, word, big);
        put(&mut b, sizes, h as u64, 2, big);
        put(&mut b, sizes + 6, sh as u64, 2, big);
        put(&mut b, sizes + 8, 4, 2, big);
        let (off, size, link, info, ent) = if is64 {
            (24, 32, 40, 44, 56)
        } else {
            (16, 20, 24, 28, 36)
        };
        let s = h + sh;
        put(&mut b, s + 4, 2, 4, big);
        put(&mut b, s + off, symbol_offset as u64, word, big);
        put(&mut b, s + size, (sym * 2) as u64, word, big);
        put(&mut b, s + ent, sym as u64, word, big);
        let s = h + 2 * sh;
        put(&mut b, s + 4, if rela { 4 } else { 9 }, 4, big);
        put(&mut b, s + off, reloc_offset as u64, word, big);
        put(&mut b, s + size, reloc_size as u64, word, big);
        put(&mut b, s + link, 1, 4, big);
        put(&mut b, s + info, 3, 4, big);
        put(&mut b, s + ent, reloc_size as u64, word, big);
        put(&mut b, reloc_offset, 0x1234, word, big);
        put(
            &mut b,
            reloc_offset + word,
            if is64 { (1u64 << 32) | 7 } else { 0x107 },
            word,
            big,
        );
        if rela {
            put(&mut b, reloc_offset + 2 * word, u64::MAX - 1, word, big);
        }
        b
    }
    #[test]
    fn parses_rel_and_rela_in_all_layouts() {
        for is64 in [false, true] {
            for big in [false, true] {
                for rela in [false, true] {
                    let b = fixture(is64, big, rela);
                    let elf = Elf::parse(&b).unwrap();
                    let values = elf_relocations(&elf).unwrap();
                    assert_eq!(
                        values,
                        vec![Relocation {
                            table_index: 2,
                            offset: 0x1234,
                            relocation_type: 7,
                            symbol_index: 1,
                            addend: if rela { Some(-2) } else { None }
                        }]
                    );
                }
            }
        }
    }
    #[test]
    fn rejects_bad_links_and_indexes() {
        let mut b = fixture(true, false, true);
        put(&mut b, 64 + 2 * 64 + 40, 3, 4, false);
        assert!(elf_relocations(&Elf::parse(&b).unwrap()).is_err());
        let mut b = fixture(true, false, true);
        let offset = b.len() - 24;
        put(&mut b, offset + 8, 2u64 << 32, 8, false);
        assert!(elf_relocations(&Elf::parse(&b).unwrap()).is_err());
        let mut b = fixture(true, false, true);
        put(&mut b, 64 + 2 * 64 + 56, 0, 8, false);
        assert!(elf_relocations(&Elf::parse(&b).unwrap()).is_err());
    }
    #[test]
    fn expands_relr_in_all_layouts_and_rejects_invalid_entries() {
        for is64 in [false, true] {
            for big in [false, true] {
                let mut b = fixture(is64, big, true);
                let (h, sh, word, ent) = if is64 {
                    (64, 64, 8, 56)
                } else {
                    (52, 40, 4, 36)
                };
                let section = h + 2 * sh;
                put(&mut b, section + 4, 19, 4, big);
                put(&mut b, section + ent, word as u64, word, big);
                let start = b.len() - 3 * word;
                put(&mut b, start, 0x1000, word, big);
                put(&mut b, start + word, 0b1011, word, big);
                put(&mut b, start + 2 * word, 0x2000, word, big);
                let elf = Elf::parse(&b).unwrap();
                assert_eq!(
                    elf_relr_offsets(&elf).unwrap(),
                    vec![
                        (2, 0x1000),
                        (2, 0x1000 + word as u64),
                        (2, 0x1000 + 3 * word as u64),
                        (2, 0x2000)
                    ]
                );
                put(&mut b, start, 1, word, big);
                assert!(elf_relr_offsets(&Elf::parse(&b).unwrap()).is_err());
                put(&mut b, start, 0x1002, word, big);
                let offsets = elf_relr_offsets(&Elf::parse(&b).unwrap()).unwrap();
                assert_eq!(&offsets[..2], &[(2, 0x1002), (2, 0x1002 + word as u64)]);
                put(
                    &mut b,
                    start,
                    if is64 {
                        u64::MAX - 7
                    } else {
                        u32::MAX as u64 - 3
                    },
                    word,
                    big,
                );
                assert!(elf_relr_offsets(&Elf::parse(&b).unwrap()).is_err());
            }
        }
    }
}

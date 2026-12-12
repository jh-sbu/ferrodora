//! Read-only ELF symbol-table metadata, following Ghidra’s `ElfSymbol` and
//! `ElfSymbolTable` in
//! `ref/ghidra/Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/elf/`.
use crate::binary::Reader;
use crate::elf::{Class, Elf};
use std::fmt;

#[derive(Debug)]
pub struct Symbol<'a> {
    pub name: &'a [u8],
    pub value: u64,
    pub size: u64,
    pub binding: u8,
    pub symbol_type: u8,
    pub section_index: u32,
    /// Index of the section containing this symbol table.
    pub table_index: usize,
}
#[derive(Debug)]
pub struct SymbolError(&'static str);
impl fmt::Display for SymbolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for SymbolError {}

/// Reads symbols from SHT_SYMTAB and SHT_DYNSYM sections in section order.
pub fn elf_symbols<'a>(elf: &Elf<'a>) -> Result<Vec<Symbol<'a>>, SymbolError> {
    let bytes = elf.bytes();
    let r = Reader::new(bytes, elf.header.endian);
    let invalid = |_| SymbolError("symbol data outside file");
    let mut result = Vec::new();
    for (table_index, table) in elf.sections.iter().enumerate() {
        if table.section_type != 2 && table.section_type != 11 {
            continue;
        }
        let minimum = match elf.header.class {
            Class::Elf32 => 16,
            Class::Elf64 => 24,
        };
        if table.entry_size < minimum || table.size % table.entry_size != 0 {
            return Err(SymbolError("invalid symbol table entry size"));
        }
        r.bytes(table.offset, table.size).map_err(invalid)?;
        let strings = elf
            .sections
            .get(table.link as usize)
            .filter(|s| s.section_type == 3)
            .ok_or(SymbolError("invalid symbol string table link"))?;
        r.bytes(strings.offset, strings.size).map_err(invalid)?;
        let str_start = usize::try_from(strings.offset)
            .map_err(|_| SymbolError("invalid string table offset"))?;
        let str_size =
            usize::try_from(strings.size).map_err(|_| SymbolError("invalid string table size"))?;
        let names = &bytes[str_start..str_start + str_size];
        let count = table.size / table.entry_size;
        let mut xindex = None;
        for section in &elf.sections {
            if section.section_type == 18 && section.link as usize == table_index {
                if xindex.is_some()
                    || section.entry_size != 4
                    || section.size
                        != count
                            .checked_mul(4)
                            .ok_or(SymbolError("extended index table overflow"))?
                {
                    return Err(SymbolError("invalid extended symbol index table"));
                }
                r.bytes(section.offset, section.size).map_err(invalid)?;
                xindex = Some(section);
            }
        }
        for index in 0..count {
            let p = table.offset + index * table.entry_size;
            let name_offset = r.u32(p).map_err(invalid)? as usize;
            let (info, mut section_index, value, size) = match elf.header.class {
                Class::Elf32 => (
                    r.u8(p + 12).map_err(invalid)?,
                    u32::from(r.u16(p + 14).map_err(invalid)?),
                    u64::from(r.u32(p + 4).map_err(invalid)?),
                    u64::from(r.u32(p + 8).map_err(invalid)?),
                ),
                Class::Elf64 => (
                    r.u8(p + 4).map_err(invalid)?,
                    u32::from(r.u16(p + 6).map_err(invalid)?),
                    r.u64(p + 8).map_err(invalid)?,
                    r.u64(p + 16).map_err(invalid)?,
                ),
            };
            let extended = section_index == 0xffff;
            if extended {
                let section = xindex.ok_or(SymbolError("missing extended symbol index table"))?;
                section_index = r.u32(section.offset + index * 4).map_err(invalid)?;
            }
            if (extended || section_index < 0xff00)
                && section_index != 0
                && section_index as u64 >= elf.sections.len() as u64
            {
                return Err(SymbolError("symbol section index outside section table"));
            }
            let tail = names
                .get(name_offset..)
                .ok_or(SymbolError("symbol name outside string table"))?;
            let end = tail
                .iter()
                .position(|&c| c == 0)
                .ok_or(SymbolError("unterminated symbol name"))?;
            result.push(Symbol {
                name: &tail[..end],
                value,
                size,
                binding: info >> 4,
                symbol_type: info & 15,
                section_index,
                table_index,
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(b: &mut [u8], at: usize, v: u64, n: usize, big: bool) {
        let x = if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        };
        b[at..at + n].copy_from_slice(if big { &x[8 - n..] } else { &x[..n] });
    }
    fn sample(is64: bool, big: bool) -> Vec<u8> {
        let (h, sh, sym, word) = if is64 {
            (64, 64, 24, 8)
        } else {
            (52, 40, 16, 4)
        };
        let strings = h + 4 * sh;
        let syms = strings + 5;
        let mut b = vec![0; syms + sym];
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
        let (off, size, link, ent) = if is64 {
            (24, 32, 40, 56)
        } else {
            (16, 20, 24, 36)
        };
        let s = h + sh;
        put(&mut b, s + 4, 3, 4, big);
        put(&mut b, s + off, strings as u64, word, big);
        put(&mut b, s + size, 5, word, big);
        let s = h + 2 * sh;
        put(&mut b, s + 4, 2, 4, big);
        put(&mut b, s + off, syms as u64, word, big);
        put(&mut b, s + size, sym as u64, word, big);
        put(&mut b, s + link, 1, 4, big);
        put(&mut b, s + ent, sym as u64, word, big);
        b[strings..strings + 5].copy_from_slice(b"\0foo\0");
        put(&mut b, syms, 1, 4, big);
        if is64 {
            b[syms + 4] = 0x12;
            put(&mut b, syms + 6, 3, 2, big);
            put(&mut b, syms + 8, 0x1234, 8, big);
            put(&mut b, syms + 16, 8, 8, big);
        } else {
            b[syms + 12] = 0x12;
            put(&mut b, syms + 14, 3, 2, big);
            put(&mut b, syms + 4, 0x1234, 4, big);
            put(&mut b, syms + 8, 8, 4, big);
        }
        b
    }
    #[test]
    fn symbols_in_all_layouts() {
        for is64 in [false, true] {
            for big in [false, true] {
                let b = sample(is64, big);
                let elf = Elf::parse(&b).unwrap();
                let symbols = elf_symbols(&elf).unwrap();
                assert_eq!(symbols.len(), 1);
                let s = &symbols[0];
                assert_eq!(s.name, b"foo");
                assert_eq!(
                    (
                        s.binding,
                        s.symbol_type,
                        s.value,
                        s.size,
                        s.section_index,
                        s.table_index
                    ),
                    (1, 2, 0x1234, 8, 3, 2)
                );
            }
        }
    }
    #[test]
    fn rejects_invalid_symbol_data() {
        let mut b = sample(true, false);
        let syms = b.len() - 24;
        put(&mut b, syms, 4, 4, false);
        b[syms - 1] = b'x';
        assert!(elf_symbols(&Elf::parse(&b).unwrap()).is_err());
        let mut b = sample(true, false);
        put(&mut b, 64 + 2 * 64 + 56, 0, 8, false);
        assert!(elf_symbols(&Elf::parse(&b).unwrap()).is_err());
        let mut b = sample(true, false);
        put(&mut b, syms + 6, 0xffff, 2, false);
        assert!(elf_symbols(&Elf::parse(&b).unwrap()).is_err());
    }
}

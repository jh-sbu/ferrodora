//! Read-only program memory, based on Ghidra's `BinaryLoader`, `ElfProgramBuilder`,
//! and `MemoryBlock` in the upstream mirror.

use crate::address::AddressRange;
use crate::address_space::{Address, AddressSpace};
use crate::binary::{Endian, Reader};
use crate::elf::{Elf, ElfError};
use crate::elf_layout::{
    ET_REL, LayoutError, avr_relocatable_sections, msp430_relocatable_sections,
    pic30_relocatable_sections, relocatable_sections,
};
use crate::macho::{MachError, MachO};
use crate::macho_universal::{Universal, is_universal};
use crate::pe::{DirectoryError, Pe, PeError, PeWidth};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

const PT_LOAD: u32 = 1;
/// Starting address for allocated sections in a relocatable ELF object.
pub const DEFAULT_RELOCATABLE_BASE: u64 = 0x1_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl fmt::Display for Permissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (enabled, flag) in [(self.read, "r"), (self.write, "w"), (self.execute, "x")] {
            f.write_str(if enabled { flag } else { "-" })?;
        }
        Ok(())
    }
}

impl Permissions {
    fn from_flags(flags: u32, read: u32, write: u32, execute: u32) -> Self {
        Self {
            read: flags & read != 0,
            write: flags & write != 0,
            execute: flags & execute != 0,
        }
    }
}

#[derive(Debug)]
pub struct MemoryBlock<'a> {
    pub name: String,
    pub range: AddressRange,
    pub permissions: Permissions,
    pub file_offset: u64,
    data: Cow<'a, [u8]>,
}

impl MemoryBlock<'_> {
    pub fn file_size(&self) -> usize {
        self.data.len()
    }
}

/// A block in a non-default address space. Length and contents are measured in bytes.
#[derive(Debug)]
pub struct TypedMemoryBlock<'a> {
    pub name: String,
    pub start: Address,
    pub byte_len: u64,
    pub permissions: Permissions,
    pub file_offset: u64,
    data: Cow<'a, [u8]>,
    byte_start: u128,
}

impl TypedMemoryBlock<'_> {
    pub fn file_size(&self) -> usize {
        self.data.len()
    }
}

#[derive(Debug)]
pub struct Memory<'a> {
    blocks: Vec<MemoryBlock<'a>>,
    spaces: Vec<AddressSpace>,
    typed_blocks: Vec<TypedMemoryBlock<'a>>,
    // Sparse patches also cover targets in zero-filled tails.
    fixups: BTreeMap<u64, u8>,
}

impl Default for Memory<'_> {
    fn default() -> Self {
        Self {
            blocks: Vec::new(),
            spaces: vec![AddressSpace::new(0, 64, 1).unwrap()],
            typed_blocks: Vec::new(),
            fixups: BTreeMap::new(),
        }
    }
}

impl<'a> Memory<'a> {
    /// Creates memory with a custom descriptor for the default space (ID 0).
    /// Its byte ranges must fit the flat 64-bit representation used by `blocks`.
    pub fn with_default_space(space: AddressSpace) -> Result<Self, MemoryError> {
        if space.id() != 0 {
            return Err(MemoryError::InvalidDefaultSpace);
        }
        if (space.max_word_offset() as u128 + 1) * space.unit_bytes() as u128 > (1u128 << 64) {
            return Err(MemoryError::AddressOverflow);
        }
        Ok(Self {
            blocks: Vec::new(),
            spaces: vec![space],
            typed_blocks: Vec::new(),
            fixups: BTreeMap::new(),
        })
    }

    pub fn blocks(&self) -> &[MemoryBlock<'a>] {
        &self.blocks
    }

    /// Returns the registered descriptor for a space ID.
    pub fn space(&self, id: u32) -> Option<AddressSpace> {
        self.spaces.iter().copied().find(|space| space.id() == id)
    }

    /// Registers a space; IDs, including the default ID 0, must be unique.
    pub fn register_space(&mut self, space: AddressSpace) -> Result<(), MemoryError> {
        if self.space(space.id()).is_some() {
            return Err(MemoryError::DuplicateSpace(space.id()));
        }
        self.spaces.push(space);
        Ok(())
    }

    /// Iterates over non-default blocks in space ID and byte-address order.
    pub fn typed_blocks(&self) -> &[TypedMemoryBlock<'a>] {
        &self.typed_blocks
    }

    /// Maps a nonempty byte range, with zeroes after `data` up to `byte_len`.
    /// Overlaps are retained and reported when read, just like imported blocks.
    pub fn map(
        &mut self,
        start: Address,
        byte_len: u64,
        data: &'a [u8],
        name: impl Into<String>,
        permissions: Permissions,
        file_offset: u64,
    ) -> Result<(), MemoryError> {
        self.map_data(
            start,
            byte_len,
            Cow::Borrowed(data),
            name.into(),
            permissions,
            file_offset,
        )
    }

    fn map_data(
        &mut self,
        start: Address,
        byte_len: u64,
        data: Cow<'a, [u8]>,
        name: String,
        permissions: Permissions,
        file_offset: u64,
    ) -> Result<(), MemoryError> {
        let space = self
            .space(start.space_id())
            .ok_or(MemoryError::UnknownSpace(start.space_id()))?;
        let byte_start = checked_span(space, start, byte_len as u128)?;
        if byte_len == 0 {
            return Err(MemoryError::EmptyMapping);
        }
        if data.len() as u128 > byte_len as u128 {
            return Err(MemoryError::DataExceedsMapping);
        }
        if start.space_id() == 0 {
            let range = AddressRange::from_start_len(byte_start as u64, byte_len)
                .ok_or(MemoryError::AddressOverflow)?;
            self.blocks.push(MemoryBlock {
                name,
                range,
                permissions,
                file_offset,
                data,
            });
            self.blocks.sort_by_key(|block| block.range.start());
        } else {
            self.typed_blocks.push(TypedMemoryBlock {
                name,
                start,
                byte_len,
                permissions,
                file_offset,
                data,
                byte_start,
            });
            self.typed_blocks
                .sort_by_key(|block| (block.start.space_id(), block.byte_start));
        }
        Ok(())
    }

    /// Reads bytes beginning at a word address in the specified space.
    pub fn read_address(&self, address: Address, len: usize) -> Result<Vec<u8>, MemoryError> {
        let space = self
            .space(address.space_id())
            .ok_or(MemoryError::UnknownSpace(address.space_id()))?;
        let start = checked_span(space, address, len as u128)?;
        self.read_bytes(space, start, len)
    }

    /// Reads bytes at a byte offset within a space, including unaligned offsets.
    pub fn read_in_space(&self, id: u32, offset: u64, len: usize) -> Result<Vec<u8>, MemoryError> {
        let space = self.space(id).ok_or(MemoryError::UnknownSpace(id))?;
        self.read_bytes(space, offset as u128, len)
    }

    /// Reads across adjacent default-space blocks, zero-filling unbacked tails.
    pub fn read(&self, address: u64, len: usize) -> Result<Vec<u8>, MemoryError> {
        self.read_in_space(0, address, len)
    }

    fn read_bytes(
        &self,
        space: AddressSpace,
        start: u128,
        len: usize,
    ) -> Result<Vec<u8>, MemoryError> {
        let capacity = (space.max_word_offset() as u128 + 1) * space.unit_bytes() as u128;
        if start >= capacity || len as u128 > capacity - start {
            return Err(MemoryError::AddressOverflow);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = start + len as u128 - 1;
        let blocks: Box<dyn Iterator<Item = (u128, u128, &[u8])> + '_> = if space.id() == 0 {
            Box::new(self.blocks.iter().map(|b| {
                (
                    b.range.start() as u128,
                    b.range.end() as u128,
                    b.data.as_ref(),
                )
            }))
        } else {
            Box::new(
                self.typed_blocks
                    .iter()
                    .filter(move |b| b.start.space_id() == space.id())
                    .map(|b| {
                        (
                            b.byte_start,
                            b.byte_start + b.byte_len as u128 - 1,
                            b.data.as_ref(),
                        )
                    }),
            )
        };
        let mut bytes = Vec::new();
        for (block_start, block_end, data) in blocks {
            let overlap_start = start.max(block_start);
            let overlap_end = end.min(block_end);
            if overlap_start > overlap_end {
                continue;
            }
            let at = (overlap_start - start) as usize;
            if at < bytes.len() {
                return Err(if space.id() == 0 {
                    MemoryError::Overlap(overlap_start as u64)
                } else {
                    MemoryError::OverlapByte(space.id(), overlap_start)
                });
            }
            if at > bytes.len() {
                return Err(if space.id() == 0 {
                    MemoryError::Unmapped((start + bytes.len() as u128) as u64)
                } else {
                    MemoryError::UnmappedByte(space.id(), start + bytes.len() as u128)
                });
            }
            let count = (overlap_end - overlap_start + 1) as usize;
            let file_start = (overlap_start - block_start).min(data.len() as u128) as usize;
            let backed = count.min(data.len() - file_start);
            bytes.try_reserve(count).map_err(MemoryError::Allocation)?;
            bytes.extend_from_slice(&data[file_start..file_start + backed]);
            bytes.resize(at + count, 0);
        }
        if bytes.len() != len {
            return Err(if space.id() == 0 {
                MemoryError::Unmapped((start + bytes.len() as u128) as u64)
            } else {
                MemoryError::UnmappedByte(space.id(), start + bytes.len() as u128)
            });
        }
        if space.id() == 0 && !self.fixups.is_empty() {
            for (&addr, &byte) in self.fixups.range(start as u64..=end as u64) {
                bytes[(addr - start as u64) as usize] = byte;
            }
        }
        Ok(bytes)
    }

    fn apply_pe_relocations(
        &mut self,
        pe: &Pe,
        bytes: &[u8],
        base: u64,
    ) -> Result<(), ImportError> {
        let delta = base.wrapping_sub(pe.image_base);
        let blocks = pe
            .base_relocations(bytes)
            .map_err(ImportError::PeRelocations)?
            .ok_or(ImportError::Pe(PeError::Invalid(
                "missing base relocations",
            )))?;
        for entry in blocks.into_iter().flat_map(|b| b.entries) {
            let width = match entry.type_nibble {
                0 => continue, // ABSOLUTE padding
                1 | 2 | 4 => 2,
                3 => 4,
                10 if pe.width == PeWidth::Pe32Plus => 8,
                _ => {
                    return Err(ImportError::Pe(PeError::Invalid(
                        "unsupported base relocation type",
                    )));
                }
            };
            let addr = base
                .checked_add(u64::from(entry.target_rva))
                .ok_or(ImportError::Pe(PeError::Invalid(
                    "base relocation address overflow",
                )))?;
            let mut buf = [0; 8];
            buf[..width]
                .copy_from_slice(&self.read(addr, width).map_err(ImportError::FixupTarget)?);
            let value = u64::from_le_bytes(buf);
            // Truncate after adding the signed base difference modulo the field width.
            let result = match entry.type_nibble {
                1 => value.wrapping_add(delta >> 16),
                4 => {
                    let low = entry.highadj_adjustment.expect("parsed HIGHADJ companion");
                    (value << 16)
                        .wrapping_add_signed(i64::from(low))
                        .wrapping_add(delta)
                        .wrapping_add(0x8000)
                        >> 16
                }
                _ => value.wrapping_add(delta),
            };
            self.fixups
                .extend((0..width).map(|i| (addr + i as u64, result.to_le_bytes()[i])));
        }
        Ok(())
    }
}

fn checked_span(space: AddressSpace, address: Address, len: u128) -> Result<u128, MemoryError> {
    if address.space_id() != space.id() || address.word_offset() > space.max_word_offset() {
        return Err(MemoryError::AddressOverflow);
    }
    let start = address.word_offset() as u128 * space.unit_bytes() as u128;
    let capacity = (space.max_word_offset() as u128 + 1) * space.unit_bytes() as u128;
    if len > capacity - start {
        return Err(MemoryError::AddressOverflow);
    }
    Ok(start)
}

#[derive(Debug)]
pub enum MemoryError {
    AddressOverflow,
    InvalidDefaultSpace,
    UnknownSpace(u32),
    DuplicateSpace(u32),
    EmptyMapping,
    DataExceedsMapping,
    UnmappedByte(u32, u128),
    OverlapByte(u32, u128),
    Unmapped(u64),
    Overlap(u64),
    Allocation(std::collections::TryReserveError),
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddressOverflow => f.write_str("range exceeds the address space"),
            Self::InvalidDefaultSpace => f.write_str("default address space must have ID 0"),
            Self::UnknownSpace(id) => write!(f, "unknown address space {id}"),
            Self::DuplicateSpace(id) => write!(f, "duplicate address space {id}"),
            Self::EmptyMapping => f.write_str("mapping is empty"),
            Self::DataExceedsMapping => f.write_str("data exceeds mapping length"),
            Self::UnmappedByte(id, at) => write!(f, "unmapped byte offset {at:#x} in space {id}"),
            Self::OverlapByte(id, at) => write!(
                f,
                "overlapping mappings at byte offset {at:#x} in space {id}"
            ),
            Self::Unmapped(at) => write!(f, "unmapped address {at:#x}"),
            Self::Overlap(at) => write!(f, "overlapping mappings at {at:#x}"),
            Self::Allocation(err) => write!(f, "cannot allocate read buffer: {err}"),
        }
    }
}

impl std::error::Error for MemoryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Allocation(err) => Some(err),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum Format<'a> {
    Elf(Elf<'a>),
    Pe(Pe),
    MachO(MachO),
    Raw,
}

#[derive(Debug)]
pub struct Program<'a> {
    pub format: Format<'a>,
    pub memory: Memory<'a>,
}

fn is_msp430(elf: &Elf<'_>) -> bool {
    elf.header.machine == 105
        && elf.header.class == crate::elf::Class::Elf32
        && elf.header.endian == Endian::Little
}

impl<'a> Program<'a> {
    /// Detects and imports a recognized executable format.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, ImportError> {
        if bytes.starts_with(b"\x7fELF") {
            return Self::from_elf(bytes);
        }
        if bytes.starts_with(b"MZ") {
            return Self::from_pe(bytes);
        }
        if is_universal(bytes) {
            return Err(ImportError::UniversalRequiresSlice);
        }
        match bytes.get(..4) {
            Some([0xce | 0xcf, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xce | 0xcf]) => {
                Self::from_macho(bytes)
            }
            _ => Err(ImportError::UnknownFormat),
        }
    }

    /// Imports ELF metadata and maps PT_LOAD segments or allocated object sections.
    pub fn from_elf(bytes: &'a [u8]) -> Result<Self, ImportError> {
        let elf = Elf::parse(bytes).map_err(ImportError::Elf)?;
        if elf.header.file_type == ET_REL {
            let base = if is_msp430(&elf) {
                0x1000
            } else {
                DEFAULT_RELOCATABLE_BASE
            };
            return Self::from_relocatable_elf(elf, base, false);
        }
        let mut memory = Memory::default();
        // Segment payload is uninterpreted bytes. Endianness matters only for metadata.
        let reader = Reader::new(bytes, Endian::Little);
        for (index, segment) in elf.program_headers.iter().enumerate() {
            if segment.segment_type != PT_LOAD {
                continue;
            }
            if segment.file_size > segment.memory_size {
                return Err(ImportError::Segment {
                    index,
                    reason: "file size exceeds memory size",
                });
            }
            if segment.memory_size == 0 {
                continue;
            }
            let range = AddressRange::from_start_len(segment.virtual_address, segment.memory_size)
                .ok_or(ImportError::Segment {
                    index,
                    reason: "mapping exceeds the 64-bit address space",
                })?;
            let data = mapped_bytes(&reader, segment.offset, segment.file_size)?;
            memory.blocks.push(MemoryBlock {
                name: format!("PT_LOAD[{index}]"),
                range,
                permissions: Permissions::from_flags(segment.flags, 4, 2, 1),
                file_offset: segment.offset,
                data: data.into(),
            });
        }
        memory.blocks.sort_by_key(|block| block.range.start());
        Ok(Self {
            format: Format::Elf(elf),
            memory,
        })
    }

    /// Imports a relocatable ELF object at an explicit synthetic base address.
    pub fn from_elf_at(bytes: &'a [u8], base: u64) -> Result<Self, ImportError> {
        let elf = Elf::parse(bytes).map_err(ImportError::Elf)?;
        Self::from_relocatable_elf(elf, base, false)
    }

    /// Apply static x86-64 RELA fixups after placing allocated ELF sections.
    pub fn from_elf_relocated(bytes: &'a [u8], base: u64) -> Result<Self, ImportError> {
        Self::from_relocatable_elf(Elf::parse(bytes).map_err(ImportError::Elf)?, base, true)
    }

    fn from_relocatable_elf(elf: Elf<'a>, base: u64, apply: bool) -> Result<Self, ImportError> {
        let le32 =
            elf.header.class == crate::elf::Class::Elf32 && elf.header.endian == Endian::Little;
        let avr = le32 && elf.header.machine == 83;
        let pic30 = le32 && elf.header.machine == 118;
        let msp430 = is_msp430(&elf);
        // The language opinion compares the entire ELF flags value to 0x2d.
        let msp_bits = if elf.header.flags == 45 { 32 } else { 16 };
        let bits = match (pic30, elf.header.flags & 0x7f) {
            (true, _) | (false, 6 | 107) => 24,
            _ => 16,
        };
        let placed = if avr {
            avr_relocatable_sections(&elf, base, bits)
        } else if pic30 {
            pic30_relocatable_sections(&elf, base)
        } else if msp430 {
            msp430_relocatable_sections(&elf, base, msp_bits)
        } else {
            relocatable_sections(&elf, base)
        }
        .map_err(ImportError::ElfLayout)?;
        let mut memory = if avr || pic30 {
            let mut memory =
                Memory::with_default_space(AddressSpace::new(0, bits, 2).unwrap()).unwrap();
            memory
                .register_space(AddressSpace::new(1, 16, 1).unwrap())
                .unwrap();
            memory
        } else if msp430 {
            Memory::with_default_space(AddressSpace::new(0, msp_bits, 1).unwrap()).unwrap()
        } else {
            Memory::default()
        };
        if apply {
            crate::elf_relocation::apply_x86_64(&elf, &placed, &mut memory.fixups)
                .map_err(ImportError::ElfRelocations)?;
        }
        for section in placed {
            let index = section.index;
            let name = match elf.section_name(index) {
                Some(bytes) if !bytes.is_empty() => escaped_name(bytes),
                _ => format!("section[{index}]"),
            };
            if avr || pic30 {
                let id = if section.flags & 4 != 0 { 0 } else { 1 };
                let space = memory.space(id).unwrap();
                let address = space
                    .from_byte_offset(section.address)
                    .ok_or(ImportError::MappingOverflow("ELF section", index))?;
                let data = if pic30 && id == 1 && !section.data.is_empty() {
                    if section.data.iter().skip(1).step_by(2).any(|&pad| pad != 0) {
                        return Err(ImportError::ElfLayout(LayoutError(
                            "invalid PIC30 data padding",
                        )));
                    }
                    Cow::Owned(section.data.iter().step_by(2).copied().collect())
                } else {
                    Cow::Borrowed(section.data)
                };
                memory
                    .map_data(
                        address,
                        section.size,
                        data,
                        name,
                        Permissions {
                            read: true,
                            write: section.flags & 1 != 0,
                            execute: section.flags & 4 != 0,
                        },
                        section.file_offset,
                    )
                    .map_err(|_| ImportError::MappingOverflow("ELF section", index))?;
                continue;
            }
            let range = AddressRange::from_start_len(section.address, section.size)
                .ok_or(ImportError::MappingOverflow("ELF section", index))?;
            memory.blocks.push(MemoryBlock {
                name,
                range,
                permissions: Permissions {
                    read: true,
                    write: section.flags & 1 != 0,
                    execute: section.flags & 4 != 0,
                },
                file_offset: section.file_offset,
                data: section.data.into(),
            });
        }
        memory.blocks.sort_by_key(|block| block.range.start());
        Ok(Self {
            format: Format::Elf(elf),
            memory,
        })
    }

    /// Imports PE metadata and maps headers and sections at the preferred image base.
    pub fn from_pe(bytes: &'a [u8]) -> Result<Self, ImportError> {
        Self::map_pe(bytes, None)
    }

    /// Map at a chosen base, applying PE base relocations in directory order.
    /// The parsed PE and the header bytes retain the original preferred base.
    pub fn from_pe_at(bytes: &'a [u8], base: u64) -> Result<Self, ImportError> {
        Self::map_pe(bytes, Some(base))
    }

    fn map_pe(bytes: &'a [u8], requested: Option<u64>) -> Result<Self, ImportError> {
        let pe = Pe::parse_recovering(bytes).map_err(ImportError::Pe)?;
        let base = requested.unwrap_or(pe.image_base);
        let reader = Reader::new(bytes, Endian::Little);
        let mut memory = Memory::default();
        let size = pe.effective_header_size();
        if size != 0 {
            let range =
                AddressRange::from_start_len(base, size).ok_or(ImportError::PeHeaderOverflow)?;
            memory.blocks.push(MemoryBlock {
                name: "headers".into(),
                range,
                permissions: Permissions {
                    read: true,
                    write: false,
                    execute: false,
                },
                file_offset: 0,
                data: mapped_bytes(&reader, 0, size)?.into(),
            });
        }
        for (index, section) in pe.sections.iter().enumerate() {
            let layout = pe
                .effective_section_layout(section)
                .ok_or(ImportError::MappingOverflow("PE section", index))?;
            let len = u64::from(layout.virtual_size);
            if len == 0 {
                continue;
            }
            let range = base
                .checked_add(u64::from(layout.virtual_address))
                .and_then(|start| AddressRange::from_start_len(start, len))
                .ok_or(ImportError::MappingOverflow("PE section", index))?;
            let file_offset = u64::from(layout.raw_offset);
            let data = mapped_bytes(&reader, file_offset, u64::from(layout.raw_size))?;
            memory.blocks.push(MemoryBlock {
                name: escaped_name(&section.name),
                range,
                permissions: Permissions::from_flags(
                    section.characteristics,
                    0x4000_0000,
                    0x8000_0000,
                    0x2000_0000,
                ),
                file_offset,
                data: data.into(),
            });
        }
        memory.blocks.sort_by_key(|block| block.range.start());
        if base != pe.image_base {
            if pe.width == PeWidth::Pe32
                && memory
                    .blocks
                    .iter()
                    .any(|b| b.range.end() > u32::MAX as u64)
            {
                return Err(ImportError::Pe(PeError::Invalid(
                    "rebased image exceeds PE32 address space",
                )));
            }
            if pe.relocations_stripped {
                return Err(ImportError::Pe(PeError::Invalid(
                    "base relocations stripped",
                )));
            }
            memory.apply_pe_relocations(&pe, bytes, base)?;
        }
        Ok(Self {
            format: Format::Pe(pe),
            memory,
        })
    }

    /// Imports a thin Mach-O image and maps its segments, excluding the page-zero guard.
    pub fn from_macho(bytes: &'a [u8]) -> Result<Self, ImportError> {
        let image = MachO::parse(bytes).map_err(ImportError::MachO)?;
        let reader = Reader::new(bytes, image.endian);
        let mut memory = Memory::default();
        for (index, segment) in image.segments.iter().enumerate() {
            if segment.file_size > segment.virtual_size {
                return Err(ImportError::MachSegmentSize(index));
            }
            if segment.virtual_size == 0 {
                continue;
            }
            let name = escaped_name(&segment.name);
            if name == "__PAGEZERO" && segment.file_size == 0 && segment.init_protection == 0 {
                continue;
            }
            let range = AddressRange::from_start_len(segment.virtual_address, segment.virtual_size)
                .ok_or(ImportError::MappingOverflow("Mach-O segment", index))?;
            let data = mapped_bytes(&reader, segment.file_offset, segment.file_size)?;
            memory.blocks.push(MemoryBlock {
                name,
                range,
                permissions: Permissions::from_flags(segment.init_protection, 1, 2, 4),
                file_offset: segment.file_offset,
                data: data.into(),
            });
        }
        memory.blocks.sort_by_key(|block| block.range.start());
        Ok(Self {
            format: Format::MachO(image),
            memory,
        })
    }

    /// Imports a selected universal Mach-O slice. File offsets are slice-relative.
    pub fn from_macho_slice(container: &Universal<'a>, index: usize) -> Result<Self, ImportError> {
        let bytes = container
            .slice(index)
            .ok_or(ImportError::MachSlice(index))?;
        let program = Self::from_macho(bytes)?;
        if let Format::MachO(image) = &program.format
            && image.cpu_type != container.arches[index].cpu_type
        {
            return Err(ImportError::MachSliceCpu(index));
        }
        Ok(program)
    }

    /// Maps a raw byte slice at the supplied base address.
    pub fn from_raw(bytes: &'a [u8], base: u64) -> Result<Self, ImportError> {
        let mut memory = Memory::default();
        if !bytes.is_empty() {
            memory.blocks.push(MemoryBlock {
                name: "raw".into(),
                range: AddressRange::from_start_len(base, bytes.len() as u64)
                    .ok_or(ImportError::RawAddressOverflow)?,
                permissions: Permissions {
                    read: true,
                    write: false,
                    execute: false,
                },
                file_offset: 0,
                data: bytes.into(),
            });
        }
        Ok(Self {
            format: Format::Raw,
            memory,
        })
    }
}

fn mapped_bytes<'a>(reader: &Reader<'a>, offset: u64, size: u64) -> Result<&'a [u8], ImportError> {
    if size == 0 {
        Ok(&[])
    } else {
        reader.bytes(offset, size).map_err(ImportError::Read)
    }
}

fn escaped_name(bytes: &[u8]) -> String {
    bytes
        .iter()
        .copied()
        .take_while(|&byte| byte != 0)
        .flat_map(std::ascii::escape_default)
        .map(char::from)
        .collect()
}

#[derive(Debug)]
pub enum ImportError {
    Elf(ElfError),
    ElfLayout(LayoutError),
    ElfRelocations(crate::elf_relocation::RelocationError),
    Pe(PeError),
    PeRelocations(DirectoryError),
    FixupTarget(MemoryError),
    MachO(MachError),
    Read(crate::binary::ReadError),
    Segment { index: usize, reason: &'static str },
    MappingOverflow(&'static str, usize),
    MachSegmentSize(usize),
    MachSlice(usize),
    MachSliceCpu(usize),
    UniversalRequiresSlice,
    PeHeaderOverflow,
    RawAddressOverflow,
    UnknownFormat,
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(err) => err.fmt(f),
            Self::ElfLayout(err) => err.fmt(f),
            Self::ElfRelocations(err) => err.fmt(f),
            Self::Pe(err) => err.fmt(f),
            Self::PeRelocations(err) => write!(f, "PE base relocations: {err}"),
            Self::FixupTarget(err) => write!(f, "relocation target: {err}"),
            Self::MachO(err) => write!(f, "invalid Mach-O: {err}"),
            Self::Read(err) => err.fmt(f),
            Self::Segment { index, reason } => write!(f, "PT_LOAD[{index}]: {reason}"),
            Self::MappingOverflow(kind, index) => {
                write!(f, "{kind} {index} exceeds the 64-bit address space")
            }
            Self::MachSegmentSize(index) => {
                write!(
                    f,
                    "Mach-O segment {index} has more file data than virtual space"
                )
            }
            Self::PeHeaderOverflow => f.write_str("PE headers exceed the 64-bit address space"),
            Self::MachSlice(index) => {
                write!(f, "universal Mach-O slice index {index} is out of range")
            }
            Self::MachSliceCpu(index) => {
                write!(
                    f,
                    "universal Mach-O slice {index} CPU type differs from its index entry"
                )
            }
            Self::UniversalRequiresSlice => {
                f.write_str("select a slice from the universal Mach-O container")
            }
            Self::RawAddressOverflow => f.write_str("raw mapping exceeds the 64-bit address space"),
            Self::UnknownFormat => f.write_str(
                "unrecognized format (expected ELF, PE, or thin Mach-O; use --raw for raw bytes)",
            ),
        }
    }
}

impl std::error::Error for ImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Elf(err) => Some(err),
            Self::ElfLayout(err) => Some(err),
            Self::ElfRelocations(err) => Some(err),
            Self::Pe(err) => Some(err),
            Self::PeRelocations(err) => Some(err),
            Self::FixupTarget(err) => Some(err),
            Self::MachO(err) => Some(err),
            Self::Read(err) => Some(err),
            _ => None,
        }
    }
}

//! Read-only program memory, based on Ghidra's `BinaryLoader`, `ElfProgramBuilder`,
//! and `MemoryBlock` in the upstream mirror.

use crate::address::AddressRange;
use crate::binary::{Endian, Reader};
use crate::elf::{Elf, ElfError};
use crate::elf_layout::{ET_REL, LayoutError, relocatable_sections};
use crate::macho::{MachError, MachO};
use crate::macho_universal::{Universal, is_universal};
use crate::pe::{Pe, PeError};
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
    data: &'a [u8],
}

impl MemoryBlock<'_> {
    pub fn file_size(&self) -> usize {
        self.data.len()
    }
}

#[derive(Debug, Default)]
pub struct Memory<'a> {
    blocks: Vec<MemoryBlock<'a>>,
}

impl<'a> Memory<'a> {
    pub fn blocks(&self) -> &[MemoryBlock<'a>] {
        &self.blocks
    }

    /// Reads across adjacent blocks and returns zeroes for a segment's unbacked tail.
    /// A gap or overlapping mapping makes the request fail.
    pub fn read(&self, address: u64, len: usize) -> Result<Vec<u8>, MemoryError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let requested = AddressRange::from_start_len(address, len as u64)
            .ok_or(MemoryError::AddressOverflow)?;
        let mut bytes = Vec::new();
        for block in &self.blocks {
            let start = requested.start().max(block.range.start());
            let end = requested.end().min(block.range.end());
            if start > end {
                continue;
            }
            let at = (start - address) as usize;
            if at < bytes.len() {
                return Err(MemoryError::Overlap(start));
            }
            if at > bytes.len() {
                return Err(MemoryError::Unmapped(address + bytes.len() as u64));
            }
            let count = (end - start + 1) as usize;
            let file_size = block.data.len() as u64;
            let file_start = (start - block.range.start()).min(file_size) as usize;
            let backed = count.min(block.data.len() - file_start);
            bytes.try_reserve(count).map_err(MemoryError::Allocation)?;
            bytes.extend_from_slice(&block.data[file_start..file_start + backed]);
            bytes.resize(at + count, 0);
        }
        if bytes.len() != len {
            return Err(MemoryError::Unmapped(address + bytes.len() as u64));
        }
        Ok(bytes)
    }
}

#[derive(Debug)]
pub enum MemoryError {
    AddressOverflow,
    Unmapped(u64),
    Overlap(u64),
    Allocation(std::collections::TryReserveError),
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddressOverflow => f.write_str("read exceeds the 64-bit address space"),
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
            return Self::from_relocatable_elf(elf, DEFAULT_RELOCATABLE_BASE);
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
                data,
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
        Self::from_relocatable_elf(elf, base)
    }

    fn from_relocatable_elf(elf: Elf<'a>, base: u64) -> Result<Self, ImportError> {
        let placed = relocatable_sections(&elf, base).map_err(ImportError::ElfLayout)?;
        let mut memory = Memory::default();
        for section in placed {
            let index = section.index;
            let name = match elf.section_name(index) {
                Some(bytes) if !bytes.is_empty() => escaped_name(bytes),
                _ => format!("section[{index}]"),
            };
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
                data: section.data,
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
        let pe = Pe::parse(bytes).map_err(ImportError::Pe)?;
        let reader = Reader::new(bytes, Endian::Little);
        let mut memory = Memory::default();
        if pe.header_size != 0 {
            let size = u64::from(pe.header_size);
            let range = AddressRange::from_start_len(pe.image_base, size)
                .ok_or(ImportError::PeHeaderOverflow)?;
            memory.blocks.push(MemoryBlock {
                name: "headers".into(),
                range,
                permissions: Permissions {
                    read: true,
                    write: false,
                    execute: false,
                },
                file_offset: 0,
                data: mapped_bytes(&reader, 0, size)?,
            });
        }
        for (index, section) in pe.sections.iter().enumerate() {
            let len = u64::from(section.virtual_size.max(section.raw_size));
            if len == 0 {
                continue;
            }
            let range = pe
                .image_base
                .checked_add(u64::from(section.virtual_address))
                .and_then(|start| AddressRange::from_start_len(start, len))
                .ok_or(ImportError::MappingOverflow("PE section", index))?;
            let file_offset = u64::from(section.raw_offset);
            let data = mapped_bytes(&reader, file_offset, u64::from(section.raw_size))?;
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
                data,
            });
        }
        memory.blocks.sort_by_key(|block| block.range.start());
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
                data,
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
                data: bytes,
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
    Pe(PeError),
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
            Self::Pe(err) => err.fmt(f),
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
            Self::Pe(err) => Some(err),
            Self::MachO(err) => Some(err),
            Self::Read(err) => Some(err),
            _ => None,
        }
    }
}

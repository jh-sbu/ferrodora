//! PE header and section metadata, guided by the mirrored Ghidra PE parser in
//! `ref/ghidra/Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/pe/`.

use crate::binary::{Endian, ReadError, Reader};
use std::{error::Error, fmt};

mod bound_imports;
mod certificates;
mod clr;
mod debug;
mod exceptions;
mod load_config;
mod resources;
mod tls;
pub use bound_imports::{PeBoundForwarder, PeBoundImport};
pub use certificates::PeCertificate;
pub use clr::{ClrDirectory, ClrStream, PeClr};
pub use debug::PeDebugEntry;
pub use exceptions::PeExceptionEntry;
pub use load_config::{PeDynamicRelocation, PeLoadConfig, PeLoadTable, PeLoadTables};
pub use resources::{PeResource, PeResourceData, PeResourceDirectory, PeResourceName};
pub use tls::PeTls;

/// Optional-header address width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeWidth {
    Pe32,
    Pe32Plus,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Pe {
    pub machine: u16,
    pub relocations_stripped: bool,
    pub width: PeWidth,
    pub image_base: u64,
    pub entry_rva: u32,
    pub header_size: u32,
    pub file_alignment: u32,
    pub section_alignment: u32,
    pub directories: Vec<DataDirectory>,
    pub sections: Vec<PeSection>,
    /// Adjustments made when parsing incomplete or inconsistent input.
    pub warnings: Vec<String>,
    structural_header_size: u64,
    file_len: u64,
}

/// Effective section layout used for the loader's memory image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeSectionLayout {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
}

fn align_up(value: u32, alignment: u32) -> Option<u32> {
    if alignment == 0 {
        return Some(value);
    }
    let remainder = value % alignment;
    if remainder == 0 {
        Some(value)
    } else {
        value.checked_add(alignment - remainder)
    }
}

/// An optional-header data directory. Its address is an RVA except for the
/// certificate table (index 4), whose address is a file offset.
#[derive(Debug, Eq, PartialEq)]
pub struct DataDirectory {
    pub index: usize,
    pub address: u32,
    pub size: u32,
}

impl DataDirectory {
    pub fn is_file_offset(&self) -> bool {
        self.index == 4
    }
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

/// Failure to resolve or decode an optional directory. These errors do not
/// prevent the PE headers from being inspected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirectoryError {
    Unbacked,
    Malformed(&'static str),
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unbacked => write!(f, "directory is not backed by an unambiguous file range"),
            Self::Malformed(message) => write!(f, "malformed directory: {message}"),
        }
    }
}
impl Error for DirectoryError {}

/// A logical base relocation entry. HIGHADJ (type 4) consumes the next raw
/// word as a signed adjustment, rather than treating it as another entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaseRelocation {
    pub type_nibble: u8,
    pub target_rva: u32,
    pub highadj_adjustment: Option<i16>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaseRelocationBlock {
    pub page_rva: u32,
    pub entries: Vec<BaseRelocation>,
}

/// An export address table slot. Zero RVAs are holes and are retained.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeExport<'a> {
    pub ordinal: u32,
    pub rva: u32,
    /// All names referring to this slot, in name table order; empty for ordinal-only exports.
    pub names: Vec<&'a [u8]>,
    /// Raw forwarder string when the RVA points inside the export directory.
    pub forwarder: Option<&'a [u8]>,
}

/// Export directory metadata and its address table slots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeExports<'a> {
    pub dll_name: &'a [u8],
    pub ordinal_base: u32,
    pub entries: Vec<PeExport<'a>>,
}

/// A library named by a regular import descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeImportLibrary<'a> {
    pub name: &'a [u8],
    pub entries: Vec<PeImport<'a>>,
}

/// A delay-load descriptor, with address fields normalized to RVAs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeDelayImportLibrary<'a> {
    pub name: &'a [u8],
    pub timestamp: u32,
    pub attributes: u32,
    pub module_handle_rva: Option<u32>,
    pub iat_rva: u32,
    pub lookup_rva: u32,
    pub bound_iat_rva: Option<u32>,
    pub unload_iat_rva: Option<u32>,
    pub entries: Vec<PeImport<'a>>,
}

/// An import and the RVA of its corresponding IAT slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeImport<'a> {
    pub iat_rva: u32,
    pub target: PeImportTarget<'a>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeImportTarget<'a> {
    Name { hint: u16, name: &'a [u8] },
    Ordinal(u16),
}

impl Pe {
    /// Decodes regular imports from directory 1. Names are raw file bytes;
    /// IAT RVAs identify slots and are not resolved or read independently.
    /// `bytes` must be the file used to parse this PE.
    pub fn imports<'a>(
        &self,
        bytes: &'a [u8],
    ) -> Result<Option<Vec<PeImportLibrary<'a>>>, DirectoryError> {
        let Some(data) = self.directory_bytes(bytes, 1)? else {
            return Ok(None);
        };
        let string = |rva| {
            if rva == 0 {
                return Err(DirectoryError::Malformed("zero import string RVA"));
            }
            self.rva_string(bytes, rva, None, "unterminated import string")
        };
        let mut libraries = Vec::new();
        for descriptor in data.as_chunks::<20>().0 {
            if descriptor.iter().all(|&b| b == 0) {
                return Ok(Some(libraries));
            }
            let word = |p| u32::from_le_bytes(descriptor[p..p + 4].try_into().unwrap());
            let lookup = word(0);
            let name = string(word(12))?;
            let iat = word(16);
            if iat == 0 {
                return Err(DirectoryError::Malformed("zero import address table RVA"));
            }
            let lookup = if lookup == 0 { iat } else { lookup };
            let entries = self.import_thunks(bytes, lookup, iat, false)?;
            libraries.push(PeImportLibrary { name, entries });
        }
        Err(DirectoryError::Malformed("unterminated import descriptors"))
    }
    fn import_thunks<'a>(
        &self,
        bytes: &'a [u8],
        lookup: u32,
        iat: u32,
        va_mode: bool,
    ) -> Result<Vec<PeImport<'a>>, DirectoryError> {
        let string = |rva| {
            if rva == 0 {
                return Err(DirectoryError::Malformed("zero import string RVA"));
            }
            self.rva_string(bytes, rva, None, "unterminated import string")
        };
        let width = match self.width {
            PeWidth::Pe32 => 4u32,
            PeWidth::Pe32Plus => 8,
        };
        let ordinal_flag = if width == 4 { 1u64 << 31 } else { 1u64 << 63 };
        let mut entries = Vec::new();
        let mut offset = 0u32;
        loop {
            let len = offset
                .checked_add(width)
                .ok_or(DirectoryError::Malformed("import table size overflow"))?;
            // Resolve the entire prefix so a terminator in an adjoining mapping
            // cannot make a truncated table appear valid.
            let table = self.rva_bytes(bytes, lookup, len)?;
            let slot = &table[offset as usize..len as usize];
            let value = if width == 4 {
                u64::from(u32::from_le_bytes(slot.try_into().unwrap()))
            } else {
                u64::from_le_bytes(slot.try_into().unwrap())
            };
            if value == 0 {
                break;
            }
            let iat_rva = iat
                .checked_add(offset)
                .ok_or(DirectoryError::Malformed("import IAT RVA overflow"))?;
            iat_rva
                .checked_add(width - 1)
                .ok_or(DirectoryError::Malformed("import IAT RVA overflow"))?;
            let target = if value & ordinal_flag != 0 {
                if value & !(ordinal_flag | 0xffff) != 0 {
                    return Err(DirectoryError::Malformed("invalid import ordinal"));
                }
                PeImportTarget::Ordinal(value as u16)
            } else {
                let value = if va_mode {
                    value
                        .checked_sub(self.image_base)
                        .ok_or(DirectoryError::Malformed(
                            "delay import VA below image base",
                        ))?
                } else {
                    value
                };
                if va_mode && value == 0 {
                    return Err(DirectoryError::Malformed("zero delay import name RVA"));
                }
                if value > 0x7fff_ffff {
                    return Err(DirectoryError::Malformed("import name RVA overflow"));
                }
                let rva = value as u32;
                let hint = self.rva_bytes(bytes, rva, 2)?;
                let name_rva = rva
                    .checked_add(2)
                    .ok_or(DirectoryError::Malformed("import name RVA overflow"))?;
                let name = string(name_rva)?;
                let record_len = u32::try_from(name.len())
                    .ok()
                    .and_then(|n| n.checked_add(3))
                    .ok_or(DirectoryError::Malformed("import name size overflow"))?;
                self.rva_bytes(bytes, rva, record_len)?;
                PeImportTarget::Name {
                    hint: u16::from_le_bytes(hint.try_into().unwrap()),
                    name,
                }
            };
            entries.push(PeImport { iat_rva, target });
            offset = len;
        }
        Ok(entries)
    }

    /// Decodes the bounded delay-import descriptor array in directory 13.
    /// Lookup tables provide names; IAT RVAs are reported without reading their
    /// contents. `bytes` must be the file used to parse this PE.
    pub fn delay_imports<'a>(
        &self,
        bytes: &'a [u8],
    ) -> Result<Option<Vec<PeDelayImportLibrary<'a>>>, DirectoryError> {
        let Some(data) = self.directory_bytes(bytes, 13)? else {
            return Ok(None);
        };
        let mut libraries = Vec::new();
        for descriptor in data.as_chunks::<32>().0 {
            if descriptor.iter().all(|&b| b == 0) {
                return Ok(Some(libraries));
            }
            let word = |p| u32::from_le_bytes(descriptor[p..p + 4].try_into().unwrap());
            let attributes = word(0);
            let va_mode = attributes & 1 == 0;
            let normalize = |value: u32| -> Result<Option<u32>, DirectoryError> {
                if value == 0 {
                    return Ok(None);
                }
                let rva = if va_mode {
                    let base = u32::try_from(self.image_base).map_err(|_| {
                        DirectoryError::Malformed("delay import VA below image base")
                    })?;
                    value.checked_sub(base).ok_or(DirectoryError::Malformed(
                        "delay import VA below image base",
                    ))?
                } else {
                    value
                };
                if rva == 0 {
                    return Err(DirectoryError::Malformed("zero delay import RVA"));
                }
                Ok(Some(rva))
            };
            let name_rva =
                normalize(word(4))?.ok_or(DirectoryError::Malformed("zero delay import name"))?;
            let module_handle_rva = normalize(word(8))?;
            let iat_rva =
                normalize(word(12))?.ok_or(DirectoryError::Malformed("zero delay import IAT"))?;
            let lookup_rva = normalize(word(16))?
                .ok_or(DirectoryError::Malformed("zero delay import lookup table"))?;
            let bound_iat_rva = normalize(word(20))?;
            let unload_iat_rva = normalize(word(24))?;
            let name = self.rva_string(bytes, name_rva, None, "unterminated import string")?;
            let entries = self.import_thunks(bytes, lookup_rva, iat_rva, va_mode)?;
            libraries.push(PeDelayImportLibrary {
                name,
                timestamp: word(28),
                attributes,
                module_handle_rva,
                iat_rva,
                lookup_rva,
                bound_iat_rva,
                unload_iat_rva,
                entries,
            });
        }
        Err(DirectoryError::Malformed(
            "unterminated delay import descriptors",
        ))
    }

    fn rva_bytes<'a>(
        &self,
        bytes: &'a [u8],
        rva: u32,
        len: u32,
    ) -> Result<&'a [u8], DirectoryError> {
        let offset = self
            .rva_to_file_offset(rva, len)
            .ok_or(DirectoryError::Unbacked)?;
        let start = usize::try_from(offset).map_err(|_| DirectoryError::Unbacked)?;
        let end = start
            .checked_add(len as usize)
            .ok_or(DirectoryError::Unbacked)?;
        bytes.get(start..end).ok_or(DirectoryError::Unbacked)
    }

    fn rva_string<'a>(
        &self,
        bytes: &'a [u8],
        rva: u32,
        limit: Option<u32>,
        unterminated_message: &'static str,
    ) -> Result<&'a [u8], DirectoryError> {
        let offset = self
            .rva_to_file_offset(rva, 1)
            .ok_or(DirectoryError::Unbacked)?;
        let start = usize::try_from(offset).map_err(|_| DirectoryError::Unbacked)?;
        let remaining = bytes.get(start..).ok_or(DirectoryError::Unbacked)?;
        let max = limit
            .map_or(remaining.len(), |n| remaining.len().min(n as usize))
            .min((u64::from(u32::MAX) + 1 - u64::from(rva)).min(u64::from(u32::MAX)) as usize);
        if max == 0 {
            return Err(DirectoryError::Unbacked);
        }
        // Once a range crosses a backing or overlap boundary, every longer
        // range also fails, so its maximum valid length can be found by search.
        let (mut low, mut high) = (1usize, max);
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            if self.rva_to_file_offset(rva, mid as u32) == Some(offset) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        let max = low;
        let len = remaining[..max]
            .iter()
            .position(|&c| c == 0)
            .ok_or(DirectoryError::Malformed(unterminated_message))?;
        Ok(&remaining[..len])
    }

    /// Decodes directory 0 using file-backed RVA ranges. Names and forwarders are
    /// raw bytes, and holes (zero RVAs) remain in the address table. Forwarders
    /// are not resolved. `bytes` must be the file used to parse this PE.
    pub fn exports<'a>(&self, bytes: &'a [u8]) -> Result<Option<PeExports<'a>>, DirectoryError> {
        let Some(data) = self.directory_bytes(bytes, 0)? else {
            return Ok(None);
        };
        if data.len() < 40 {
            return Err(DirectoryError::Malformed("truncated export directory"));
        }
        let word = |p: usize| u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
        let mut strings = std::collections::HashMap::new();
        let mut string = |rva, limit| {
            if rva == 0 {
                return Err(DirectoryError::Malformed("zero export string RVA"));
            }
            if let Some(value) = strings.get(&(rva, limit)) {
                return Ok(*value);
            }
            let value = self.rva_string(bytes, rva, limit, "unterminated export string")?;
            strings.insert((rva, limit), value);
            Ok(value)
        };
        let dll_name = string(word(12), None)?;
        let base = word(16);
        let count = word(20);
        let name_count = word(24);
        let table = |rva, count: u32, width: u32| -> Result<&'a [u8], DirectoryError> {
            if count == 0 {
                return Ok(&[]);
            }
            if rva == 0 {
                return Err(DirectoryError::Malformed("zero export table RVA"));
            }
            let len = count
                .checked_mul(width)
                .ok_or(DirectoryError::Malformed("export table size overflow"))?;
            self.rva_bytes(bytes, rva, len)
        };
        let addresses = table(word(28), count, 4)?;
        let names = table(word(32), name_count, 4)?;
        let ordinals = table(word(36), name_count, 2)?;
        let directory = &self.directories[0];
        let directory_end = u64::from(directory.address) + u64::from(directory.size);
        let mut entries = Vec::new();
        for (i, raw) in addresses.as_chunks::<4>().0.iter().enumerate() {
            let ordinal = base
                .checked_add(i as u32)
                .ok_or(DirectoryError::Malformed("export ordinal overflow"))?;
            let rva = u32::from_le_bytes(*raw);
            let forwarder = if rva != 0
                && u64::from(rva) >= u64::from(directory.address)
                && u64::from(rva) < directory_end
            {
                Some(string(rva, Some((directory_end - u64::from(rva)) as u32))?)
            } else {
                None
            };
            entries.push(PeExport {
                ordinal,
                rva,
                names: Vec::new(),
                forwarder,
            });
        }
        for (raw_name, raw_ordinal) in names
            .as_chunks::<4>()
            .0
            .iter()
            .zip(ordinals.as_chunks::<2>().0.iter())
        {
            let index = usize::from(u16::from_le_bytes(*raw_ordinal));
            let entry = entries.get_mut(index).ok_or(DirectoryError::Malformed(
                "export name ordinal out of range",
            ))?;
            let rva = u32::from_le_bytes(*raw_name);
            entry.names.push(string(rva, None)?);
        }
        Ok(Some(PeExports {
            dll_name,
            ordinal_base: base,
            entries,
        }))
    }
    /// Returns the directory bytes, `None` for an absent directory, or an
    /// error when its declared range is invalid or cannot be mapped. `bytes`
    /// must be the same file used to parse this metadata.
    pub fn directory_bytes<'a>(
        &self,
        bytes: &'a [u8],
        index: usize,
    ) -> Result<Option<&'a [u8]>, DirectoryError> {
        let Some(directory) = self.directories.get(index) else {
            return Ok(None);
        };
        if directory.address == 0 && directory.size == 0 {
            return Ok(None);
        }
        if directory.address == 0 || directory.size == 0 {
            return Err(DirectoryError::Malformed(
                "address and size must both be nonzero",
            ));
        }
        let offset = if directory.is_file_offset() {
            u64::from(directory.address)
        } else {
            self.rva_to_file_offset(directory.address, directory.size)
                .ok_or(DirectoryError::Unbacked)?
        };
        let end = offset
            .checked_add(u64::from(directory.size))
            .ok_or(DirectoryError::Unbacked)?;
        let start = usize::try_from(offset).map_err(|_| DirectoryError::Unbacked)?;
        let end = usize::try_from(end).map_err(|_| DirectoryError::Unbacked)?;
        bytes
            .get(start..end)
            .map(Some)
            .ok_or(DirectoryError::Unbacked)
    }

    /// Decodes the base relocation table (directory 5), retaining unknown
    /// relocation types for inspection without applying any fixups.
    pub fn base_relocations(
        &self,
        bytes: &[u8],
    ) -> Result<Option<Vec<BaseRelocationBlock>>, DirectoryError> {
        let Some(data) = self.directory_bytes(bytes, 5)? else {
            return Ok(None);
        };
        let mut blocks = Vec::new();
        let mut pos = 0usize;
        while pos < data.len() {
            let header =
                data.get(pos..)
                    .and_then(|b| b.get(..8))
                    .ok_or(DirectoryError::Malformed(
                        "truncated relocation block header",
                    ))?;
            let page_rva = u32::from_le_bytes(header[..4].try_into().unwrap());
            let size = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
            if size < 8 || !size.is_multiple_of(2) {
                return Err(DirectoryError::Malformed("invalid relocation block size"));
            }
            let end = pos
                .checked_add(size)
                .ok_or(DirectoryError::Malformed("relocation block size overflow"))?;
            let block = data
                .get(pos..end)
                .ok_or(DirectoryError::Malformed("truncated relocation block"))?;
            let mut entries = Vec::new();
            let mut cursor = 8;
            while cursor < size {
                let word = u16::from_le_bytes([block[cursor], block[cursor + 1]]);
                cursor += 2;
                let type_nibble = (word >> 12) as u8;
                let target_rva = page_rva
                    .checked_add(u32::from(word & 0xfff))
                    .ok_or(DirectoryError::Malformed("relocation target RVA overflow"))?;
                let highadj_adjustment = if type_nibble == 4 {
                    if cursor == size {
                        return Err(DirectoryError::Malformed("missing HIGHADJ companion"));
                    }
                    let adjustment = i16::from_le_bytes([block[cursor], block[cursor + 1]]);
                    cursor += 2;
                    Some(adjustment)
                } else {
                    None
                };
                entries.push(BaseRelocation {
                    type_nibble,
                    target_rva,
                    highadj_adjustment,
                });
            }
            blocks.push(BaseRelocationBlock { page_rva, entries });
            pos = end;
        }
        Ok(Some(blocks))
    }
    /// Strictly validate declared header and raw section ranges.
    pub fn parse(bytes: &[u8]) -> Result<Self, PeError> {
        Self::parse_headers(bytes, false)
    }

    /// Keep complete section headers even when trailing entries, padding or raw tails
    /// are missing. Directory payloads still require actual file bytes.
    pub fn parse_recovering(bytes: &[u8]) -> Result<Self, PeError> {
        Self::parse_headers(bytes, true)
    }

    fn parse_headers(bytes: &[u8], recover: bool) -> Result<Self, PeError> {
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
        let section_alignment = opt.u32(32)?;
        let file_alignment = opt.u32(36)?;
        let count_offset = match width {
            PeWidth::Pe32 => 92,
            PeWidth::Pe32Plus => 108,
        };
        let directory_count = if optional_size <= count_offset {
            0
        } else {
            u64::from(opt.u32(count_offset)?)
        };
        let directory_offset = count_offset + 4;
        let mut warnings = Vec::new();
        let capacity = optional_size.saturating_sub(directory_offset) / 8;
        let directory_count = if recover {
            // OptionalHeader caps the count at IMAGE_NUMBEROF_DIRECTORY_ENTRIES.
            // Never consume section headers as additional directories.
            let count = directory_count.min(16).min(capacity);
            if count != directory_count {
                warnings.push(format!(
                    "limited {directory_count} data directories to {count}"
                ));
            }
            count
        } else if directory_count > capacity {
            return Err(PeError::Invalid("data directories exceed optional header"));
        } else {
            directory_count
        };
        let mut directories = Vec::with_capacity(directory_count as usize);
        for index in 0..directory_count {
            let pos = directory_offset + index * 8;
            directories.push(DataDirectory {
                index: index as usize,
                address: opt.u32(pos)?,
                size: opt.u32(pos + 4)?,
            });
        }
        if !recover {
            r.bytes(0, u64::from(header_size))?;
        } else if u64::from(header_size) > bytes.len() as u64 {
            warnings.push("clipped headers at end of file".into());
        }
        let section_table = optional + optional_size;
        if !recover {
            r.bytes(section_table, count * 40)?;
        }
        let mut table_limit = bytes.len() as u64;
        let available_headers = (table_limit - section_table) / 40;
        let mut sections = Vec::with_capacity(count.min(available_headers) as usize);
        for i in 0..count {
            let pos = section_table + i * 40;
            if recover && pos + 40 > table_limit {
                if i == 0 {
                    return Err(PeError::Invalid("missing first section header"));
                }
                warnings.push(format!("retained {i} of {count} section headers"));
                break;
            }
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
            if !recover && section.raw_size != 0 {
                if section.raw_offset == 0 {
                    return Err(PeError::Invalid("nonempty section has no raw data offset"));
                }
                r.bytes(u64::from(section.raw_offset), u64::from(section.raw_size))?;
            }
            if recover && section.raw_size != 0 {
                if section.raw_offset == 0 {
                    warnings.push(format!("section {i} has no raw pointer, using zeroes"));
                } else if u64::from(section.raw_offset) > bytes.len() as u64 {
                    // When EOF interrupts the table, even a normal raw pointer
                    // points beyond EOF. Keep the layout with no file backing.
                    if available_headers >= count {
                        return Err(PeError::Invalid("section starts beyond end of file"));
                    }
                    warnings.push(format!(
                        "section {i} data missing after truncated table, using zeroes"
                    ));
                } else if section.raw_size > i32::MAX as u32 {
                    warnings.push(format!(
                        "section {i} has negative raw size, using virtual size"
                    ));
                } else if u64::from(section.raw_offset) + u64::from(section.raw_size)
                    > bytes.len() as u64
                {
                    warnings.push(format!("clipped section {i} at end of file"));
                }
            }
            // Never decode a later header from an earlier section's payload.
            if recover && section.raw_size != 0 && section.raw_offset != 0 {
                table_limit = table_limit.min(u64::from(section.raw_offset));
            }
            sections.push(section);
        }
        Ok(Self {
            machine,
            relocations_stripped: r.u16(coff + 18)? & 1 != 0,
            width,
            image_base,
            entry_rva,
            header_size,
            file_alignment,
            section_alignment,
            directories,
            warnings,
            structural_header_size: optional
                + optional_size.max(match width {
                    PeWidth::Pe32 => 224,
                    PeWidth::Pe32Plus => 240,
                })
                + sections.len() as u64 * 40,
            sections,
            file_len: bytes.len() as u64,
        })
    }

    /// Header mapping length, including the structural minimum and file alignment.
    pub fn effective_header_size(&self) -> u64 {
        let size = self.structural_header_size.max(u64::from(self.header_size));
        let alignment = u64::from(self.file_alignment);
        let aligned = if alignment == 0 || size % alignment == 0 {
            size
        } else {
            size + alignment - size % alignment
        };
        aligned.min(self.file_len)
    }

    /// Computes aligned section placement and its file-backed prefix.
    pub fn effective_section_layout(&self, section: &PeSection) -> Option<PeSectionLayout> {
        let virtual_address = align_up(section.virtual_address, self.section_alignment)?;
        // SectionHeader substitutes VirtualSize for a negative signed raw size.
        let aligned_raw = if section.raw_size > i32::MAX as u32 {
            section.virtual_size
        } else {
            align_up(section.raw_size, self.file_alignment)?
        };
        let virtual_size = if section.virtual_size == 0 {
            aligned_raw
        } else {
            align_up(section.virtual_size, self.section_alignment)?
        };
        if u64::from(virtual_address) + u64::from(virtual_size) > u64::from(u32::MAX) + 1 {
            return None;
        }
        let available = self.file_len.saturating_sub(u64::from(section.raw_offset));
        let raw_size = if section.raw_offset == 0 {
            0
        } else {
            u64::from(aligned_raw.min(virtual_size)).min(available) as u32
        };
        Some(PeSectionLayout {
            virtual_address,
            virtual_size,
            raw_offset: section.raw_offset,
            raw_size,
        })
    }

    /// Maps a nonempty RVA range wholly contained in the headers or a section's
    /// raw data. Overlapping virtual regions and ranges crossing regions are
    /// rejected. Certificate directory addresses are already file offsets.
    pub fn rva_to_file_offset(&self, rva: u32, len: u32) -> Option<u64> {
        if len == 0 {
            return None;
        }
        let start = u64::from(rva);
        let end = start.checked_add(u64::from(len))?;
        if end > u64::from(u32::MAX) + 1 {
            return None;
        }
        let mut result = None;
        let mut overlaps = 0;
        if start < self.effective_header_size() {
            overlaps += 1;
            if end <= u64::from(self.header_size).min(self.file_len) {
                result = Some(start);
            }
        }
        for section in &self.sections {
            let layout = self.effective_section_layout(section)?;
            let base = u64::from(layout.virtual_address);
            let virtual_end = base + u64::from(layout.virtual_size);
            if virtual_end > base && start < virtual_end && end > base {
                overlaps += 1;
                if start >= base && end <= base + u64::from(layout.raw_size.min(section.raw_size)) {
                    result = Some(u64::from(layout.raw_offset) + start - base);
                }
            }
        }
        if overlaps == 1 { result } else { None }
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

    #[test]
    fn parses_directories_for_both_widths_and_checks_bounds() {
        for plus in [false, true] {
            let mut b = fixture(plus);
            b.copy_within(0x108..0x130, 0x148);
            b[0x108..0x148].fill(0);
            put16(&mut b, 0x94, 0xb0);
            put32(&mut b, 0xb8, 0x1000);
            put32(&mut b, 0xbc, 0x200);
            let count = if plus { 0x104 } else { 0xf4 };
            put32(&mut b, count, 5);
            put32(&mut b, count + 4, 0x1010);
            put32(&mut b, count + 8, 7);
            put32(&mut b, count + 4 + 4 * 8, 0x210);
            put32(&mut b, count + 8 + 4 * 8, 8);
            let pe = Pe::parse(&b).unwrap();
            assert_eq!((pe.section_alignment, pe.file_alignment), (0x1000, 0x200));
            assert_eq!(
                (pe.directories[0].address, pe.directories[0].size),
                (0x1010, 7)
            );
            assert!(!pe.directories[0].is_file_offset());
            assert!(pe.directories[4].is_file_offset());
            assert_eq!(
                (pe.directories[4].address, pe.directories[4].size),
                (0x210, 8)
            );
            put32(&mut b, count, 100);
            assert!(Pe::parse(&b).is_err());
        }
        // A short PE32+ optional header can omit NumberOfRvaAndSizes.
        let mut b = fixture(true);
        b.copy_within(0x108..0x130, 0x104);
        put16(&mut b, 0x94, 0x6c);
        assert!(Pe::parse(&b).unwrap().directories.is_empty());
    }

    #[test]
    fn maps_only_unambiguous_file_backed_ranges() {
        let mut b = fixture(false);
        put32(&mut b, 0xd4, 0x200);
        let mut pe = Pe::parse(&b).unwrap();
        assert_eq!(pe.rva_to_file_offset(0x20, 4), Some(0x20));
        assert_eq!(pe.rva_to_file_offset(0x1005, 4), Some(0x205));
        assert_eq!(pe.rva_to_file_offset(0x101f, 2), None);
        assert_eq!(pe.rva_to_file_offset(0x1000, 0), None);
        assert_eq!(pe.rva_to_file_offset(u32::MAX, 2), None);
        pe.sections[0].virtual_size = 0x40;
        assert_eq!(pe.rva_to_file_offset(0x1020, 1), None);
        pe.sections.push(PeSection {
            name: [0; 8],
            virtual_address: 0x1008,
            virtual_size: 8,
            raw_offset: 0x200,
            raw_size: 8,
            characteristics: 0,
        });
        assert_eq!(pe.rva_to_file_offset(0x1004, 8), None);
    }
}

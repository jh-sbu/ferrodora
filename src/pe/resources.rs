use super::{DirectoryError, Endian, Pe, Reader};
use DirectoryError::Malformed;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeResourceName {
    Id(u32),
    Name(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeResource {
    Directory(PeResourceDirectory),
    Data(PeResourceData),
}

/// Named entries precede numeric IDs, both in file order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeResourceDirectory {
    pub characteristics: u32,
    pub timestamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub entries: Vec<(PeResourceName, PeResource)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeResourceData {
    pub rva: u32,
    pub size: u32,
    pub code_page: u32,
    pub reserved: u32,
}

impl PeResourceData {
    /// Payloads use image RVAs, unlike the root-relative metadata offsets.
    pub fn payload<'a>(&self, pe: &Pe, bytes: &'a [u8]) -> Result<&'a [u8], DirectoryError> {
        if self.size == 0 {
            return Ok(&[]);
        }
        if self.rva == 0 {
            return Err(DirectoryError::Unbacked);
        }
        pe.rva_bytes(bytes, self.rva, self.size)
    }
}

impl Pe {
    /// Decode directory 2 without requiring the leaf payloads to be mapped.
    pub fn resources(&self, bytes: &[u8]) -> Result<Option<PeResourceDirectory>, DirectoryError> {
        let Some(data) = self.directory_bytes(bytes, 2)? else {
            return Ok(None);
        };
        ResourceReader {
            reader: Reader::new(data, Endian::Little),
            ancestors: Vec::new(),
            budget: data.len().saturating_mul(4),
        }
        .directory(0)
        .map(Some)
    }
}

struct ResourceReader<'a> {
    reader: Reader<'a>,
    ancestors: Vec<u64>,
    budget: usize,
}

impl ResourceReader<'_> {
    // Bound expansion when many entries reference the same names or subtrees.
    fn charge(&mut self, size: usize) -> Result<(), DirectoryError> {
        self.budget = self
            .budget
            .checked_sub(size)
            .ok_or(Malformed("excessive resource expansion"))?;
        Ok(())
    }

    fn directory(&mut self, base: u64) -> Result<PeResourceDirectory, DirectoryError> {
        if self.ancestors.contains(&base) {
            return Err(Malformed("cyclic resource directory"));
        }
        if self.ancestors.len() >= 32 {
            return Err(Malformed("resource directory too deep"));
        }
        self.ancestors.push(base);
        let r = self.reader;
        let truncated = |_| Malformed("truncated resource directory");
        let named = u64::from(r.u16(base + 12).map_err(truncated)?);
        let count = named + u64::from(r.u16(base + 14).map_err(truncated)?);
        r.bytes(base + 16, count * 8).map_err(truncated)?;
        self.charge(16 + count as usize * 8)?;
        let mut entries = Vec::new();
        const FLAG: u32 = 1 << 31;
        for i in 0..count {
            let pos = base + 16 + i * 8;
            let key = r.u32(pos).map_err(truncated)?;
            let target = r.u32(pos + 4).map_err(truncated)?;
            if (key & FLAG != 0) != (i < named) {
                return Err(Malformed("inconsistent resource name count"));
            }
            let name = if i < named {
                let offset = u64::from(key & !FLAG);
                let len = u64::from(r.u16(offset).map_err(truncated)?);
                let raw = r.bytes(offset + 2, len * 2).map_err(truncated)?;
                self.charge(2 + raw.len())?;
                let units = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .copied()
                    .map(u16::from_le_bytes);
                let text = char::decode_utf16(units)
                    .collect::<Result<String, _>>()
                    .map_err(|_| Malformed("invalid UTF-16 resource name"))?;
                PeResourceName::Name(text)
            } else {
                PeResourceName::Id(key)
            };
            let offset = u64::from(target & !FLAG);
            let child = if target & FLAG != 0 {
                PeResource::Directory(self.directory(offset)?)
            } else {
                PeResource::Data(PeResourceData {
                    rva: r.u32(offset).map_err(truncated)?,
                    size: r.u32(offset + 4).map_err(truncated)?,
                    code_page: r.u32(offset + 8).map_err(truncated)?,
                    reserved: r.u32(offset + 12).map_err(truncated)?,
                })
            };
            entries.push((name, child));
        }
        self.ancestors.pop();
        Ok(PeResourceDirectory {
            characteristics: r.u32(base).map_err(truncated)?,
            timestamp: r.u32(base + 4).map_err(truncated)?,
            major_version: r.u16(base + 8).map_err(truncated)?,
            minor_version: r.u16(base + 10).map_err(truncated)?,
            entries,
        })
    }
}

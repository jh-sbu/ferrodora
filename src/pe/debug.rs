use super::{DirectoryError, Endian, Pe, Reader};

/// An IMAGE_DEBUG_DIRECTORY record. Debug payloads may live outside the image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeDebugEntry {
    pub characteristics: u32,
    pub timestamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub debug_type: u32,
    pub size: u32,
    pub rva: u32,
    pub file_offset: u32,
}

impl PeDebugEntry {
    /// Read the on-disk payload independently of the optional mapped RVA.
    pub fn payload<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], DirectoryError> {
        if self.size == 0 {
            return Ok(&[]);
        }
        if self.file_offset == 0 {
            return Err(DirectoryError::Unbacked);
        }
        bytes
            .get(self.file_offset as usize..)
            .and_then(|tail| tail.get(..self.size as usize))
            .ok_or(DirectoryError::Unbacked)
    }
}

impl Pe {
    /// Decode directory 6 in file order without requiring the payloads to be present.
    pub fn debug_entries(&self, bytes: &[u8]) -> Result<Option<Vec<PeDebugEntry>>, DirectoryError> {
        let Some(data) = self.directory_bytes(bytes, 6)? else {
            return Ok(None);
        };
        let (records, remainder) = data.as_chunks::<28>();
        if !remainder.is_empty() {
            return Err(DirectoryError::Malformed("partial debug directory entry"));
        }
        let mut entries = Vec::new();
        for record in records {
            let r = Reader::new(record, Endian::Little);
            let truncated = |_| DirectoryError::Malformed("truncated debug directory entry");
            entries.push(PeDebugEntry {
                characteristics: r.u32(0).map_err(truncated)?,
                timestamp: r.u32(4).map_err(truncated)?,
                major_version: r.u16(8).map_err(truncated)?,
                minor_version: r.u16(10).map_err(truncated)?,
                debug_type: r.u32(12).map_err(truncated)?,
                size: r.u32(16).map_err(truncated)?,
                rva: r.u32(20).map_err(truncated)?,
                file_offset: r.u32(24).map_err(truncated)?,
            });
        }
        Ok(Some(entries))
    }
}

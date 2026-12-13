use super::{DirectoryError, Pe};

/// WIN_CERTIFICATE record. Payload excludes the header and alignment padding.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PeCertificate<'a> {
    pub file_offset: u64,
    pub length: u32,
    pub revision: u16,
    pub certificate_type: u16,
    pub payload: &'a [u8],
}

impl Pe {
    /// Inspect the file-only security directory without validating signatures.
    pub fn certificates<'a>(
        &self,
        bytes: &'a [u8],
    ) -> Result<Vec<PeCertificate<'a>>, DirectoryError> {
        let mut entries = Vec::new();
        let Some(mut data) = self.directory_bytes(bytes, 4)? else {
            return Ok(entries);
        };
        let mut offset = u64::from(self.directories[4].address);
        while !data.is_empty() {
            let header = data
                .first_chunk::<8>()
                .ok_or(DirectoryError::Malformed("truncated certificate header"))?;
            let length = u32::from_le_bytes(header[..4].try_into().unwrap());
            let payload = data
                .get(8..length as usize)
                .ok_or(DirectoryError::Malformed("invalid certificate length"))?;
            entries.push(PeCertificate {
                file_offset: offset,
                length,
                revision: u16::from_le_bytes([header[4], header[5]]),
                certificate_type: u16::from_le_bytes([header[6], header[7]]),
                payload,
            });
            // Ghidra also accepts a last record without its trailing padding.
            let stride = u64::from(length).next_multiple_of(8).min(data.len() as u64);
            offset += stride;
            data = &data[stride as usize..];
        }
        Ok(entries)
    }
}

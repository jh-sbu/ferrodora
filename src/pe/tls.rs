use super::{DirectoryError, Endian, Pe, PeWidth, Reader};

/// PE thread-local storage metadata. Addresses are preferred virtual addresses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeTls {
    pub raw_start_va: u64,
    pub raw_end_va: u64,
    pub index_va: u64,
    pub callbacks_va: u64,
    pub zero_fill_size: u32,
    pub characteristics: u32,
    /// In table order, excluding the null terminator.
    pub callbacks: Vec<u64>,
}

impl Pe {
    /// Decode directory 9 and its callback table from the original file.
    /// Template, index and callback targets are reported without dereferencing them.
    pub fn tls(&self, bytes: &[u8]) -> Result<Option<PeTls>, DirectoryError> {
        let Some(data) = self.directory_bytes(bytes, 9)? else {
            return Ok(None);
        };
        let width = match self.width {
            PeWidth::Pe32 => 4,
            PeWidth::Pe32Plus => 8,
        };
        let pointer = |reader: &Reader<'_>, offset| match self.width {
            PeWidth::Pe32 => reader.u32(offset).map(u64::from),
            PeWidth::Pe32Plus => reader.u64(offset),
        };
        let reader = Reader::new(data, Endian::Little);
        let truncated = |_| DirectoryError::Malformed("truncated TLS directory");
        let mut tls = PeTls {
            raw_start_va: pointer(&reader, 0).map_err(truncated)?,
            raw_end_va: pointer(&reader, width).map_err(truncated)?,
            index_va: pointer(&reader, 2 * width).map_err(truncated)?,
            callbacks_va: pointer(&reader, 3 * width).map_err(truncated)?,
            zero_fill_size: reader.u32(4 * width).map_err(truncated)?,
            characteristics: reader.u32(4 * width + 4).map_err(truncated)?,
            callbacks: Vec::new(),
        };
        if tls.callbacks_va != 0 {
            let mut rva = tls
                .callbacks_va
                .checked_sub(self.image_base)
                .and_then(|value| u32::try_from(value).ok())
                .ok_or(DirectoryError::Malformed("invalid TLS callback table VA"))?;
            loop {
                let slot = self.rva_bytes(bytes, rva, width as u32)?;
                let va = pointer(&Reader::new(slot, Endian::Little), 0)
                    .map_err(|_| DirectoryError::Unbacked)?;
                if va == 0 {
                    break;
                }
                tls.callbacks.push(va);
                rva = rva
                    .checked_add(width as u32)
                    .ok_or(DirectoryError::Malformed("TLS callback table RVA overflow"))?;
            }
        }
        Ok(Some(tls))
    }
}

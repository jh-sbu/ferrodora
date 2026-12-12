use super::{DirectoryError, Pe};

/// A module in the bound import directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeBoundImport<'a> {
    pub name: &'a [u8],
    pub timestamp: u32,
    pub forwarders: Vec<PeBoundForwarder<'a>>,
}

/// A module referenced by a bound import's forwarder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeBoundForwarder<'a> {
    pub name: &'a [u8],
    pub timestamp: u32,
}

fn name(data: &[u8], offset: u16) -> Result<&[u8], DirectoryError> {
    if offset == 0 {
        return Err(DirectoryError::Malformed("zero bound import name offset"));
    }
    let bytes = data
        .get(usize::from(offset)..)
        .ok_or(DirectoryError::Malformed(
            "bound import name offset outside directory",
        ))?;
    let end = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or(DirectoryError::Malformed("unterminated bound import name"))?;
    Ok(&bytes[..end])
}
fn word(record: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([record[offset], record[offset + 1]])
}
fn timestamp(record: &[u8]) -> u32 {
    u32::from_le_bytes([record[0], record[1], record[2], record[3]])
}
impl Pe {
    /// Decodes directory 11. Names are raw NUL-terminated bytes relative to
    /// the start of the directory. `bytes` must be the file used to parse this PE.
    pub fn bound_imports<'a>(
        &self,
        bytes: &'a [u8],
    ) -> Result<Option<Vec<PeBoundImport<'a>>>, DirectoryError> {
        let Some(data) = self.directory_bytes(bytes, 11)? else {
            return Ok(None);
        };
        let mut imports = Vec::new();
        let mut offset = 0;
        loop {
            let record = data
                .get(offset..offset + 8)
                .ok_or(DirectoryError::Malformed(
                    "unterminated bound import descriptors",
                ))?;
            if record.iter().all(|&b| b == 0) {
                return Ok(Some(imports));
            }
            let count = usize::from(word(record, 6));
            let forwarder_start = offset + 8;
            let forwarder_end = forwarder_start + count * 8;
            let records =
                data.get(forwarder_start..forwarder_end)
                    .ok_or(DirectoryError::Malformed(
                        "truncated bound import forwarders",
                    ))?;
            let mut forwarders = Vec::with_capacity(count);
            for forwarder in records.as_chunks::<8>().0 {
                forwarders.push(PeBoundForwarder {
                    name: name(data, word(forwarder, 4))?,
                    timestamp: timestamp(forwarder),
                });
            }
            imports.push(PeBoundImport {
                name: name(data, word(record, 4))?,
                timestamp: timestamp(record),
                forwarders,
            });
            offset = forwarder_end;
        }
    }
}

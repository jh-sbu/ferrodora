use super::{DirectoryError, Pe, PeWidth};

/// Runtime function record in the PE exception table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeExceptionEntry {
    X64 {
        begin_rva: u32,
        /// Exclusive end of the function.
        end_rva: u32,
        unwind_rva: u32,
    },
    Arm {
        /// Original address including the Thumb bit on ARM32.
        begin_rva: u32,
        /// Raw packed unwind data or an aligned .xdata RVA.
        unwind_data: u32,
    },
}

impl Pe {
    /// Decode directory 3 in table order. Unwind programs are not evaluated.
    pub fn exception_entries(
        &self,
        bytes: &[u8],
    ) -> Result<Option<Vec<PeExceptionEntry>>, DirectoryError> {
        let Some(data) = self.directory_bytes(bytes, 3)? else {
            return Ok(None);
        };
        let width = match (self.machine, self.width) {
            (0x8664, PeWidth::Pe32Plus) => 12,
            (0x1c0 | 0x1c2 | 0x1c4, PeWidth::Pe32) | (0xaa64, PeWidth::Pe32Plus) => 8,
            _ => {
                return Err(DirectoryError::Malformed(
                    "unsupported exception table architecture",
                ));
            }
        };
        let records = data.chunks_exact(width);
        if !records.remainder().is_empty() {
            return Err(DirectoryError::Malformed("partial runtime function entry"));
        }
        let mut entries = Vec::new();
        for record in records {
            let words = record.as_chunks::<4>().0;
            let begin_rva = u32::from_le_bytes(words[0]);
            let second = u32::from_le_bytes(words[1]);
            entries.push(if width == 12 {
                PeExceptionEntry::X64 {
                    begin_rva,
                    end_rva: second,
                    unwind_rva: u32::from_le_bytes(words[2]),
                }
            } else {
                PeExceptionEntry::Arm {
                    begin_rva,
                    unwind_data: second,
                }
            });
        }
        Ok(Some(entries))
    }
}

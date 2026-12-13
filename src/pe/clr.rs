use super::{DirectoryError, Endian, Pe, Reader};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClrDirectory {
    pub rva: u32,
    pub size: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ClrStream<'a> {
    pub name: &'a [u8],
    /// Relative to the metadata root, not the image base.
    pub offset: u32,
    pub data: &'a [u8],
}

impl ClrStream<'_> {
    /// Table IDs and row counts in valid-mask order, for #~ and #- streams.
    pub fn row_counts(&self) -> Result<Option<Vec<(u8, u32)>>, DirectoryError> {
        if !matches!(self.name, b"#~" | b"#-") {
            return Ok(None);
        }
        let r = Reader::new(self.data, Endian::Little);
        let truncated = |_| DirectoryError::Malformed("truncated CLR tables stream");
        r.bytes(0, 24).map_err(truncated)?;
        let mask = r.u64(8).map_err(truncated)?;
        let mut rows = Vec::new();
        for id in 0..64 {
            if mask & (1u64 << id) != 0 {
                let count = r.u32(24 + rows.len() as u64 * 4).map_err(truncated)?;
                rows.push((id, count));
            }
        }
        Ok(Some(rows))
    }
}

/// COR20 header and ECMA-335 metadata root.
#[derive(Debug, PartialEq, Eq)]
pub struct PeClr<'a> {
    pub size: u32,
    pub runtime: (u16, u16),
    pub flags: u32,
    /// Native RVA when COMIMAGE_FLAGS_NATIVE_ENTRYPOINT is set, otherwise a token.
    pub entry_point: u32,
    pub metadata: ClrDirectory,
    pub resources: ClrDirectory,
    pub strong_name_signature: ClrDirectory,
    pub code_manager_table: ClrDirectory,
    pub vtable_fixups: ClrDirectory,
    pub export_address_table_jumps: ClrDirectory,
    pub managed_native_header: ClrDirectory,
    pub metadata_version: (u16, u16),
    pub version: &'a [u8],
    pub metadata_flags: u16,
    pub streams: Vec<ClrStream<'a>>,
}

impl Pe {
    pub fn clr<'a>(&self, bytes: &'a [u8]) -> Result<Option<PeClr<'a>>, DirectoryError> {
        let Some(header) = self.directory_bytes(bytes, 14)? else {
            return Ok(None);
        };
        let h = Reader::new(header, Endian::Little);
        let invalid = |_| DirectoryError::Malformed("invalid COR20 header");
        let size = h.u32(0).map_err(invalid)?;
        if size < 72 || size as usize > header.len() {
            return Err(DirectoryError::Malformed("invalid COR20 size"));
        }
        let directory = |pos| -> Result<_, DirectoryError> {
            Ok(ClrDirectory {
                rva: h.u32(pos).map_err(invalid)?,
                size: h.u32(pos + 4).map_err(invalid)?,
            })
        };
        let metadata = directory(8)?;
        if metadata.rva == 0 {
            return Err(DirectoryError::Malformed("missing CLR metadata"));
        }
        let root = self.rva_bytes(bytes, metadata.rva, metadata.size)?;
        let r = Reader::new(root, Endian::Little);
        let short = |_| DirectoryError::Malformed("truncated CLR metadata");
        if !root.starts_with(b"BSJB") {
            return Err(DirectoryError::Malformed("invalid CLR metadata signature"));
        }
        let len = u64::from(r.u32(12).map_err(short)?);
        let padded = r.bytes(16, len).map_err(short)?;
        let end = padded
            .iter()
            .position(|&b| b == 0)
            .ok_or(DirectoryError::Malformed("unterminated CLR version"))?;
        let mut pos = 16 + len.next_multiple_of(4);
        let metadata_flags = r.u16(pos).map_err(short)?;
        let count = r.u16(pos + 2).map_err(short)?;
        pos += 4;
        let mut streams = Vec::new();
        for _ in 0..count {
            let offset = r.u32(pos).map_err(short)?;
            let size = r.u32(pos + 4).map_err(short)?;
            pos += 8;
            let tail = &root[pos as usize..];
            let n = tail
                .iter()
                .take(32)
                .position(|&b| b == 0)
                .ok_or(DirectoryError::Malformed("unterminated CLR stream name"))?;
            pos += (n as u64 + 1).next_multiple_of(4);
            r.bytes(0, pos).map_err(short)?;
            let data = r.bytes(offset.into(), size.into()).map_err(short)?;
            streams.push(ClrStream {
                name: &tail[..n],
                offset,
                data,
            });
        }
        if streams
            .iter()
            .any(|s| !s.data.is_empty() && u64::from(s.offset) < pos)
        {
            return Err(DirectoryError::Malformed(
                "CLR stream overlaps metadata headers",
            ));
        }
        Ok(Some(PeClr {
            size,
            runtime: (h.u16(4).map_err(invalid)?, h.u16(6).map_err(invalid)?),
            flags: h.u32(16).map_err(invalid)?,
            entry_point: h.u32(20).map_err(invalid)?,
            metadata,
            resources: directory(24)?,
            strong_name_signature: directory(32)?,
            code_manager_table: directory(40)?,
            vtable_fixups: directory(48)?,
            export_address_table_jumps: directory(56)?,
            managed_native_header: directory(64)?,
            metadata_version: (r.u16(4).map_err(short)?, r.u16(6).map_err(short)?),
            version: &padded[..end],
            metadata_flags,
            streams,
        }))
    }
}

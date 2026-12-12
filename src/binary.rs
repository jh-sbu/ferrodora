//! Checked, read-only access to borrowed binary data.
//!
//! The byte-provider and endian-aware reader model follows the mirrored Ghidra
//! `ByteArrayProvider` and `BinaryReader` in
//! `ref/ghidra/Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/`.

use std::error::Error;
use std::fmt;

/// Byte order used to decode multi-byte integers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Endian {
    Little,
    Big,
}

/// A requested byte range that is not contained in the input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadError {
    pub offset: u64,
    pub len: u64,
    pub available: usize,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cannot read {} bytes at offset {} from {} bytes",
            self.len, self.offset, self.available
        )
    }
}

impl Error for ReadError {}

/// An endian-aware reader borrowing its input without copying it.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    endian: Endian,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8], endian: Endian) -> Self {
        Self { bytes, endian }
    }

    /// Returns the requested borrowed range, including empty ranges at EOF.
    pub fn bytes(&self, offset: u64, len: u64) -> Result<&'a [u8], ReadError> {
        let error = || ReadError {
            offset,
            len,
            available: self.bytes.len(),
        };
        let end = offset.checked_add(len).ok_or_else(error)?;
        let start = usize::try_from(offset).map_err(|_| error())?;
        let end = usize::try_from(end).map_err(|_| error())?;
        self.bytes.get(start..end).ok_or_else(error)
    }

    pub fn u8(&self, offset: u64) -> Result<u8, ReadError> {
        Ok(self.bytes(offset, 1)?[0])
    }

    pub fn u16(&self, offset: u64) -> Result<u16, ReadError> {
        let b = self.bytes(offset, 2)?;
        let b = [b[0], b[1]];
        Ok(match self.endian {
            Endian::Little => u16::from_le_bytes(b),
            Endian::Big => u16::from_be_bytes(b),
        })
    }

    pub fn u32(&self, offset: u64) -> Result<u32, ReadError> {
        let b = self.bytes(offset, 4)?;
        let b = [b[0], b[1], b[2], b[3]];
        Ok(match self.endian {
            Endian::Little => u32::from_le_bytes(b),
            Endian::Big => u32::from_be_bytes(b),
        })
    }

    pub fn u64(&self, offset: u64) -> Result<u64, ReadError> {
        let b = self.bytes(offset, 8)?;
        let b = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
        Ok(match self.endian {
            Endian::Little => u64::from_le_bytes(b),
            Endian::Big => u64::from_be_bytes(b),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endian_and_exact_boundaries() {
        let data = [1, 2, 3, 4, 5, 6, 7, 8];
        let le = Reader::new(&data, Endian::Little);
        let be = Reader::new(&data, Endian::Big);
        assert_eq!(le.u8(7), Ok(8));
        assert_eq!(le.u16(6), Ok(0x0807));
        assert_eq!(be.u16(6), Ok(0x0708));
        assert_eq!(le.u32(4), Ok(0x08070605));
        assert_eq!(be.u32(4), Ok(0x05060708));
        assert_eq!(le.u64(0), Ok(0x0807060504030201));
        assert_eq!(be.u64(0), Ok(0x0102030405060708));
        assert!(le.u8(8).is_err());
        assert!(le.u16(7).is_err());
        assert!(le.u32(5).is_err());
        assert!(le.u64(1).is_err());
    }

    #[test]
    fn hostile_ranges_are_checked() {
        let data = [1, 2, 3];
        let reader = Reader::new(&data, Endian::Little);
        assert_eq!(reader.bytes(3, 0), Ok(&[][..]));
        assert!(reader.bytes(4, 0).is_err());
        assert!(reader.bytes(u64::MAX, 1).is_err());
        assert!(reader.bytes(1, u64::MAX).is_err());
        assert!(reader.bytes(u64::MAX, 0).is_err());
        assert!(reader.bytes(0, u64::MAX).is_err());
        assert_eq!(
            reader.bytes(2, 2).unwrap_err(),
            ReadError {
                offset: 2,
                len: 2,
                available: 3
            }
        );
    }
}

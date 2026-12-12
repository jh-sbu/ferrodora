//! Universal Mach-O container index parsing, based on Ghidra's `FatHeader` and
//! `FatArch` in `Ghidra/Features/Base/src/main/java/ghidra/app/util/bin/format/ubi/`.
//!
//! Architecture offsets are relative to the container; offsets inside a selected
//! Mach-O are relative to the slice returned by [`Universal::slice`].

use crate::binary::{Endian, Reader};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FatError {
    InvalidMagic,
    TruncatedHeader,
    TruncatedTable,
    InvalidAlignment { index: usize },
    SliceOutOfBounds { index: usize },
    OverlappingSlices,
}

impl fmt::Display for FatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "invalid universal Mach-O magic"),
            Self::TruncatedHeader => write!(f, "truncated universal Mach-O header"),
            Self::TruncatedTable => write!(f, "truncated universal Mach-O architecture table"),
            Self::InvalidAlignment { index } => {
                write!(f, "invalid alignment for architecture {index}")
            }
            Self::SliceOutOfBounds { index } => {
                write!(f, "architecture {index} extends outside the container")
            }
            Self::OverlappingSlices => write!(f, "universal Mach-O slices overlap"),
        }
    }
}
impl std::error::Error for FatError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatArch {
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub offset: u64,
    pub size: u64,
    /// Power-of-two alignment exponent.
    pub alignment: u32,
}

#[derive(Debug)]
pub struct Universal<'a> {
    pub arches: Vec<FatArch>,
    bytes: &'a [u8],
}

fn magic(bytes: &[u8]) -> Option<(Endian, bool)> {
    match bytes.get(..4)? {
        [0xca, 0xfe, 0xba, 0xbe] => Some((Endian::Big, false)),
        [0xbe, 0xba, 0xfe, 0xca] => Some((Endian::Little, false)),
        [0xca, 0xfe, 0xba, 0xbf] => Some((Endian::Big, true)),
        [0xbf, 0xba, 0xfe, 0xca] => Some((Endian::Little, true)),
        _ => None,
    }
}

pub fn is_universal(bytes: &[u8]) -> bool {
    magic(bytes).is_some()
}

impl<'a> Universal<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FatError> {
        if bytes.len() < 4 {
            return Err(FatError::TruncatedHeader);
        }
        let (endian, wide) = magic(bytes).ok_or(FatError::InvalidMagic)?;
        let reader = Reader::new(bytes, endian);
        let count = u64::from(reader.u32(4).map_err(|_| FatError::TruncatedHeader)?);
        let entry_size = if wide { 32 } else { 20 };
        let table_size = count * entry_size;
        reader
            .bytes(8, table_size)
            .map_err(|_| FatError::TruncatedTable)?;
        let table_end = 8 + table_size;
        let read32 = |p| reader.u32(p).map_err(|_| FatError::TruncatedTable);
        let read64 = |p| reader.u64(p).map_err(|_| FatError::TruncatedTable);
        let mut arches = Vec::with_capacity(count as usize);
        let mut ranges = Vec::with_capacity(count as usize);
        for index in 0..count {
            let p = 8 + index * entry_size;
            let index = index as usize;
            let (offset, size, alignment) = if wide {
                (read64(p + 8)?, read64(p + 16)?, read32(p + 24)?)
            } else {
                (
                    u64::from(read32(p + 8)?),
                    u64::from(read32(p + 12)?),
                    read32(p + 16)?,
                )
            };
            if alignment >= 64 || offset & ((1u64 << alignment) - 1) != 0 {
                return Err(FatError::InvalidAlignment { index });
            }
            let end = offset
                .checked_add(size)
                .filter(|&end| end <= bytes.len() as u64)
                .ok_or(FatError::SliceOutOfBounds { index })?;
            if size != 0 {
                if offset < table_end {
                    return Err(FatError::OverlappingSlices);
                }
                ranges.push((offset, end));
            }
            arches.push(FatArch {
                cpu_type: read32(p)?,
                cpu_subtype: read32(p + 4)?,
                offset,
                size,
                alignment,
            });
        }
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(FatError::OverlappingSlices);
        }
        Ok(Self { arches, bytes })
    }

    pub fn slice(&self, index: usize) -> Option<&'a [u8]> {
        let arch = self.arches.get(index)?;
        let start = usize::try_from(arch.offset).ok()?;
        let size = usize::try_from(arch.size).ok()?;
        self.bytes.get(start..start.checked_add(size)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(little: bool, wide: bool) -> Vec<u8> {
        let mut b = vec![0; 68];
        b[..4].copy_from_slice(match (little, wide) {
            (false, false) => &[0xca, 0xfe, 0xba, 0xbe],
            (true, false) => &[0xbe, 0xba, 0xfe, 0xca],
            (false, true) => &[0xca, 0xfe, 0xba, 0xbf],
            (true, true) => &[0xbf, 0xba, 0xfe, 0xca],
        });
        let put32 = |b: &mut [u8], p: usize, n: u32| {
            b[p..p + 4].copy_from_slice(&if little {
                n.to_le_bytes()
            } else {
                n.to_be_bytes()
            })
        };
        let put64 = |b: &mut [u8], p: usize, n: u64| {
            b[p..p + 8].copy_from_slice(&if little {
                n.to_le_bytes()
            } else {
                n.to_be_bytes()
            })
        };
        put32(&mut b, 4, 1);
        put32(&mut b, 8, 0x1000007);
        put32(&mut b, 12, 3);
        if wide {
            put64(&mut b, 16, 64);
            put64(&mut b, 24, 4);
            put32(&mut b, 32, 2);
        } else {
            put32(&mut b, 16, 64);
            put32(&mut b, 20, 4);
            put32(&mut b, 24, 2);
        }
        b[64..].copy_from_slice(b"test");
        b
    }

    #[test]
    fn reads_all_layouts_and_borrows_slice() {
        for little in [false, true] {
            for wide in [false, true] {
                let b = sample(little, wide);
                assert!(is_universal(&b));
                let u = Universal::parse(&b).unwrap();
                assert_eq!(
                    u.arches[0],
                    FatArch {
                        cpu_type: 0x1000007,
                        cpu_subtype: 3,
                        offset: 64,
                        size: 4,
                        alignment: 2
                    }
                );
                assert_eq!(u.slice(0), Some(&b"test"[..]));
                assert_eq!(u.slice(1), None);
                assert_eq!(u.slice(0).unwrap().as_ptr(), b[64..].as_ptr());
            }
        }
    }

    #[test]
    fn rejects_bad_ranges_alignment_and_tables() {
        let mut b = sample(false, false);
        b[4..8].copy_from_slice(&2u32.to_be_bytes());
        b[28..32].copy_from_slice(&1u32.to_be_bytes());
        b[36..40].copy_from_slice(&64u32.to_be_bytes());
        b[40..44].copy_from_slice(&4u32.to_be_bytes());
        assert_eq!(
            Universal::parse(&b).unwrap_err(),
            FatError::OverlappingSlices
        );
        let mut b = sample(false, false);
        b[24..28].copy_from_slice(&64u32.to_be_bytes());
        assert!(matches!(
            Universal::parse(&b),
            Err(FatError::InvalidAlignment { .. })
        ));
        let mut b = sample(false, true);
        b[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(matches!(
            Universal::parse(&b),
            Err(FatError::InvalidAlignment { .. }) | Err(FatError::SliceOutOfBounds { .. })
        ));
        let mut b = sample(false, false);
        b[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(Universal::parse(&b).unwrap_err(), FatError::TruncatedTable);
    }
}

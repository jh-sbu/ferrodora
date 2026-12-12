//! Typed word-addressed spaces, following Ghidra's `AddressSpace` and
//! `GenericAddressSpace` in
//! `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/address/`.
//!
//! Offset width is measured in bits of *word* offset. Each word represents
//! `unit_bytes` bytes. Space IDs must be unique among descriptors used
//! together. Equal IDs refer to the same logical space.

/// A validated address-space descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct AddressSpace {
    id: u32,
    offset_bits: u8,
    unit_bytes: u64,
}

/// An address identified by its space and word offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Address {
    space_id: u32,
    word_offset: u64,
}

impl AddressSpace {
    /// Creates a descriptor with 1–64 offset bits and a nonzero unit size.
    pub const fn new(id: u32, offset_bits: u8, unit_bytes: u64) -> Option<Self> {
        if offset_bits == 0 || offset_bits > 64 || unit_bytes == 0 {
            None
        } else {
            Some(Self {
                id,
                offset_bits,
                unit_bytes,
            })
        }
    }

    pub const fn id(self) -> u32 {
        self.id
    }
    pub const fn offset_bits(self) -> u8 {
        self.offset_bits
    }
    pub const fn unit_bytes(self) -> u64 {
        self.unit_bytes
    }
    pub const fn max_word_offset(self) -> u64 {
        u64::MAX >> (64 - self.offset_bits)
    }

    /// Constructs an address when the word offset fits this space.
    pub const fn address(self, word_offset: u64) -> Option<Address> {
        if word_offset > self.max_word_offset() {
            None
        } else {
            Some(Address {
                space_id: self.id,
                word_offset,
            })
        }
    }

    /// Converts a byte offset to an address, rejecting unaligned offsets.
    pub const fn from_byte_offset(self, byte_offset: u64) -> Option<Address> {
        let word_offset = byte_offset / self.unit_bytes;
        if word_offset * self.unit_bytes != byte_offset {
            return None;
        }
        self.address(word_offset)
    }

    /// Converts an address in this space to a byte offset, if it fits in u64.
    pub const fn byte_offset(self, address: Address) -> Option<u64> {
        if address.space_id != self.id || address.word_offset > self.max_word_offset() {
            return None;
        }
        address.word_offset.checked_mul(self.unit_bytes)
    }

    /// Adds a signed word displacement, checking space, width and arithmetic.
    pub const fn add_words(self, address: Address, displacement: i64) -> Option<Address> {
        if address.space_id != self.id || address.word_offset > self.max_word_offset() {
            return None;
        }
        match address.word_offset.checked_add_signed(displacement) {
            Some(offset) => self.address(offset),
            None => None,
        }
    }
}

impl Address {
    pub const fn space_id(self) -> u32 {
        self.space_id
    }
    pub const fn word_offset(self) -> u64 {
        self.word_offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_and_word_limits() {
        assert!(AddressSpace::new(0, 0, 1).is_none());
        assert!(AddressSpace::new(0, 65, 1).is_none());
        assert!(AddressSpace::new(0, 1, 0).is_none());
        let s = AddressSpace::new(7, 8, 2).unwrap();
        assert_eq!(
            (s.id(), s.offset_bits(), s.unit_bytes(), s.max_word_offset()),
            (7, 8, 2, 255)
        );
        assert!(s.address(256).is_none());
        let a = s.address(255).unwrap();
        assert_eq!((a.space_id(), a.word_offset()), (7, 255));
        assert!(s.add_words(a, 1).is_none());
        assert_eq!(s.add_words(a, -1).unwrap().word_offset(), 254);
        assert!(s.add_words(s.address(0).unwrap(), -1).is_none());
        assert_eq!(
            AddressSpace::new(1, 64, 1).unwrap().max_word_offset(),
            u64::MAX
        );
    }

    #[test]
    fn conversion_and_space_identity() {
        let s = AddressSpace::new(1, 64, 2).unwrap();
        let other = AddressSpace::new(2, 64, 2).unwrap();
        let a = s.from_byte_offset(20).unwrap();
        assert_eq!(a.word_offset(), 10);
        assert_eq!(s.byte_offset(a), Some(20));
        assert!(s.from_byte_offset(21).is_none());
        assert_ne!(a, other.address(10).unwrap());
        assert!(other.byte_offset(a).is_none());
        assert!(other.add_words(a, 0).is_none());
        assert!(s.byte_offset(s.address(u64::MAX).unwrap()).is_none());
        assert!(s.add_words(s.address(u64::MAX).unwrap(), 1).is_none());
        assert!(
            AddressSpace::new(1, 3, 2)
                .unwrap()
                .from_byte_offset(16)
                .is_none()
        );
    }
}

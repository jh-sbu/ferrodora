//! Inclusive ranges and normalized sets in a single, flat 64-bit address space.
//!
//! Based on Ghidra's `AddressRangeImpl` and `AddressSet` in
//! `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/address/`.

/// A nonempty, inclusive range of addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AddressRange {
    start: u64,
    end: u64,
}

impl AddressRange {
    /// Creates a range if its endpoints are ordered.
    pub const fn new(start: u64, end: u64) -> Option<Self> {
        if start <= end {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Creates a range of `len` addresses, rejecting empty or wrapping ranges.
    pub const fn from_start_len(start: u64, len: u64) -> Option<Self> {
        if len == 0 {
            return None;
        }
        match start.checked_add(len - 1) {
            Some(end) => Some(Self { start, end }),
            None => None,
        }
    }

    pub const fn start(&self) -> u64 {
        self.start
    }
    pub const fn end(&self) -> u64 {
        self.end
    }

    /// Returns the number of addresses, including for the entire address space.
    pub const fn address_count(&self) -> u128 {
        self.end as u128 - self.start as u128 + 1
    }

    pub const fn contains(&self, address: u64) -> bool {
        self.start <= address && address <= self.end
    }

    pub const fn intersects(&self, other: Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    pub fn intersection(&self, other: Self) -> Option<Self> {
        Self::new(self.start.max(other.start), self.end.min(other.end))
    }
}

/// A set represented by ordered, disjoint, non-adjacent inclusive ranges.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AddressSet {
    ranges: Vec<AddressRange>,
}

impl AddressSet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Iterates over ranges in ascending address order.
    pub fn ranges(&self) -> impl DoubleEndedIterator<Item = &AddressRange> + ExactSizeIterator {
        self.ranges.iter()
    }

    pub fn contains(&self, address: u64) -> bool {
        let index = self.ranges.partition_point(|range| range.start <= address);
        index > 0 && self.ranges[index - 1].contains(address)
    }

    /// Inserts a range, merging overlapping and adjacent ranges.
    pub fn insert(&mut self, mut range: AddressRange) {
        let first = self
            .ranges
            .partition_point(|r| r.end.saturating_add(1) < range.start);
        let mut last = first;
        while last < self.ranges.len() && self.ranges[last].start <= range.end.saturating_add(1) {
            range.start = range.start.min(self.ranges[last].start);
            range.end = range.end.max(self.ranges[last].end);
            last += 1;
        }
        self.ranges.splice(first..last, [range]);
    }

    /// Removes all addresses in the given range, splitting ranges when necessary.
    pub fn remove(&mut self, range: AddressRange) {
        let mut result = Vec::with_capacity(self.ranges.len());
        for existing in self.ranges.drain(..) {
            if !existing.intersects(range) {
                result.push(existing);
                continue;
            }
            if existing.start < range.start {
                result.push(AddressRange {
                    start: existing.start,
                    end: range.start - 1,
                });
            }
            if existing.end > range.end {
                result.push(AddressRange {
                    start: range.end + 1,
                    end: existing.end,
                });
            }
        }
        self.ranges = result;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(start: u64, end: u64) -> AddressRange {
        AddressRange::new(start, end).unwrap()
    }

    #[test]
    fn range_boundaries() {
        assert_eq!(AddressRange::new(2, 1), None);
        assert_eq!(AddressRange::from_start_len(0, 0), None);
        assert_eq!(
            AddressRange::from_start_len(u64::MAX, 1),
            Some(r(u64::MAX, u64::MAX))
        );
        assert_eq!(AddressRange::from_start_len(u64::MAX, 2), None);
        assert_eq!(r(0, u64::MAX).address_count(), 1u128 << 64);
        assert_eq!(r(1, 3).intersection(r(3, 5)), Some(r(3, 3)));
        assert_eq!(r(1, 2).intersection(r(3, 4)), None);
    }

    #[test]
    fn insertion_merges_and_removal_splits() {
        let mut set = AddressSet::new();
        for range in [
            r(10, 12),
            r(20, 22),
            r(13, 19),
            r(0, 0),
            r(u64::MAX, u64::MAX),
        ] {
            set.insert(range);
        }
        assert_eq!(
            set.ranges().copied().collect::<Vec<_>>(),
            vec![r(0, 0), r(10, 22), r(u64::MAX, u64::MAX)]
        );
        set.remove(r(12, 20));
        assert_eq!(
            set.ranges().copied().collect::<Vec<_>>(),
            vec![r(0, 0), r(10, 11), r(21, 22), r(u64::MAX, u64::MAX)]
        );
        assert!(set.contains(0));
        assert!(set.contains(11));
        assert!(!set.contains(12));
        assert!(set.contains(u64::MAX));
        set.remove(r(0, u64::MAX));
        assert!(set.is_empty());
    }

    #[test]
    fn endpoints_do_not_wrap() {
        let mut set = AddressSet::new();
        set.insert(r(0, u64::MAX));
        set.remove(r(0, 0));
        set.remove(r(u64::MAX, u64::MAX));
        assert_eq!(
            set.ranges().copied().collect::<Vec<_>>(),
            vec![r(1, u64::MAX - 1)]
        );
        set.insert(r(0, 0));
        set.insert(r(u64::MAX, u64::MAX));
        assert_eq!(
            set.ranges().copied().collect::<Vec<_>>(),
            vec![r(0, u64::MAX)]
        );
    }
}

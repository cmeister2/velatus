//! A Wu-Manber prefilter for large sets of long secrets.

/// Skip positions that cannot start a secret. Only Aho-Corasick decides matches.
pub(super) struct ShiftTable {
    /// Number of bytes taken from the start of each secret.
    width: usize,
    /// Minimum safe shift for each hash of a four-byte block.
    table: Vec<u8>,
    /// Bit set for every hash of the first four bytes of a secret.
    first: Vec<u64>,
}

impl ShiftTable {
    /// Map four bytes to a 16-bit index. Collisions can only reduce skips.
    fn index(bytes: &[u8]) -> usize {
        let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        (word.wrapping_mul(0x9e37_79b1) >> 16) as usize
    }

    /// Build a Wu-Manber shift table for secret sets that can benefit from it.
    pub(super) fn build(secrets: &[&str], min_len: usize) -> Option<Self> {
        // Aho-Corasick already tries its packed SIMD search for up to
        // 64 patterns. Short secrets leave little room to skip ahead.
        if min_len < 8 || secrets.len() <= 64 {
            return None;
        }
        // Leave small sets of starting bytes to the built-in prefilter.
        let mut seen = [false; 256];
        for secret in secrets {
            seen[usize::from(secret.as_bytes()[0])] = true;
        }
        if seen.iter().filter(|&&present| present).count() <= 3 {
            return None;
        }
        // A byte per shift bounds the table at 64 KiB. A longer secret
        // must still match its first 255 bytes, so a shorter window is safe.
        let width = u8::try_from(min_len).unwrap_or(u8::MAX);
        let mut table = vec![width - 3; 65_536];
        let mut first = vec![0u64; 1_024];
        let width = usize::from(width);
        for secret in secrets {
            let prefix = &secret.as_bytes()[..width];
            let h = Self::index(prefix);
            first[h / 64] |= 1 << (h % 64);
            for (distance, block) in (0u8..).zip(prefix.windows(4).rev()) {
                let slot = &mut table[Self::index(block)];
                *slot = (*slot).min(distance);
            }
        }
        Some(Self {
            width,
            table,
            first,
        })
    }

    /// Find a byte offset at or before the first possible match.
    pub(super) fn candidate(&self, text: &[u8]) -> Option<usize> {
        let mut end = self.width;
        let mut unit_shifts = 0;
        while end <= text.len() {
            // The last four bytes must line up with a block in some secret
            // prefix. If absent, advance until fewer than four bytes overlap.
            let shift = self.table[Self::index(&text[end - 4..end])];
            if shift == 0 {
                let start = end - self.width;
                let h = Self::index(&text[start..]);
                if self.first[h / 64] & (1 << (h % 64)) != 0 {
                    return Some(start);
                }
            }
            if shift <= 1 {
                // Repetitive input can defeat skipping. Hand the remaining
                // search to the matcher after eight consecutive unit steps.
                unit_shifts += 1;
                if unit_shifts == 8 {
                    return Some(end - self.width);
                }
                end += 1;
            } else {
                unit_shifts = 0;
                end += usize::from(shift);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::ShiftTable;

    /// Generate eight-byte patterns with sixteen distinct first bytes.
    fn secrets() -> Vec<String> {
        (0..128).map(|i| format!("{:x}{i:07x}", i % 16)).collect()
    }

    #[test]
    fn collisions_keep_the_shortest_shift() {
        // One block ends a secret. The other occurs four bytes before the end.
        assert_eq!(ShiftTable::index(b"0390"), ShiftTable::index(b"3003"));
        let secrets = secrets();
        let mut patterns: Vec<_> = secrets.iter().map(String::as_str).collect();
        patterns.extend(["word0390", "3003word"]);
        let table = ShiftTable::build(&patterns, 8).unwrap();
        assert_eq!(table.candidate(b"word0390"), Some(0));
    }

    #[test]
    fn skips_impossible_starts_before_a_match() {
        let secrets = secrets();
        let patterns: Vec<_> = secrets.iter().map(String::as_str).collect();
        let table = ShiftTable::build(&patterns, 8).unwrap();
        assert_eq!(table.candidate(b"short"), None);
        assert_eq!(table.candidate(&[b'-'; 128]), None);
        let message = format!("{}{}", "-".repeat(128), secrets[0]);
        assert_eq!(table.candidate(message.as_bytes()), Some(128));
    }
}

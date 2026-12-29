use anyhow::{Context, Result, ensure};

use super::{check_file_header, push_file_header, read_u32_le, read_u64_le, take};

const MAGIC: &[u8; 4] = b"TBLM";
const HASH_COUNT: u32 = 7;
const BITS_PER_TERM: u64 = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BloomFilter {
    num_bits: u64,
    bits: Vec<u8>,
}

impl BloomFilter {
    pub fn new(term_count: usize) -> Self {
        let target = (term_count as u64).saturating_mul(BITS_PER_TERM).max(64);
        let num_bits = target.div_ceil(64) * 64;
        Self {
            num_bits,
            bits: vec![0u8; (num_bits / 8) as usize],
        }
    }

    pub fn insert(&mut self, name_key: i64, value_key: i64) {
        let (h1, h2) = hash_pair(name_key, value_key);
        for index in 0..HASH_COUNT {
            let bit = h1.wrapping_add(u64::from(index).wrapping_mul(h2)) % self.num_bits;
            self.bits[(bit / 8) as usize] |= 1u8 << (bit % 8);
        }
    }

    pub fn might_contain(&self, name_key: i64, value_key: i64) -> bool {
        let (h1, h2) = hash_pair(name_key, value_key);
        for index in 0..HASH_COUNT {
            let bit = h1.wrapping_add(u64::from(index).wrapping_mul(h2)) % self.num_bits;
            if self.bits[(bit / 8) as usize] & (1u8 << (bit % 8)) == 0 {
                return false;
            }
        }
        true
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 4 + 8 + self.bits.len());
        push_file_header(&mut out, MAGIC);
        out.extend_from_slice(&HASH_COUNT.to_le_bytes());
        out.extend_from_slice(&self.num_bits.to_le_bytes());
        out.extend_from_slice(&self.bits);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let rest = check_file_header(bytes, MAGIC, "tag index bloom")?;
        let mut pos = 0usize;
        let hash_count = read_u32_le(rest, &mut pos)?;
        ensure!(
            hash_count == HASH_COUNT,
            "unsupported bloom hash count {hash_count}"
        );
        let num_bits = read_u64_le(rest, &mut pos)?;
        ensure!(
            num_bits > 0 && num_bits % 8 == 0,
            "invalid bloom bit count {num_bits}"
        );
        let byte_len = usize::try_from(num_bits / 8).context("bloom filter size overflow")?;
        let bits = take(rest, &mut pos, byte_len)?.to_vec();
        ensure!(pos == rest.len(), "trailing bytes in bloom filter");
        Ok(Self { num_bits, bits })
    }
}

fn mix64(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^ (value >> 31)
}

fn hash_pair(name_key: i64, value_key: i64) -> (u64, u64) {
    let mut first = mix64((name_key as u64) ^ 0x243F_6A88_85A3_08D3);
    first = mix64(first ^ (value_key as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut second = mix64((value_key as u64) ^ 0x1319_8A2E_0370_7344);
    second = mix64(second ^ (name_key as u64).wrapping_mul(0xC2B2_AE3D_27D4_EB4F));
    (first, second | 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_false_negatives_and_roundtrip() {
        let terms: Vec<(i64, i64)> = (0..300)
            .map(|index| {
                (
                    i64::from(index % 7) * 1_000_003,
                    i64::from(index) * 7919 - 50,
                )
            })
            .collect();
        let mut bloom = BloomFilter::new(terms.len());
        for &(name_key, value_key) in &terms {
            bloom.insert(name_key, value_key);
        }
        for &(name_key, value_key) in &terms {
            assert!(bloom.might_contain(name_key, value_key));
        }
        let encoded = bloom.to_bytes();
        let decoded = BloomFilter::from_bytes(&encoded).expect("valid bloom");
        assert_eq!(bloom, decoded);
        for &(name_key, value_key) in &terms {
            assert!(decoded.might_contain(name_key, value_key));
        }
    }

    #[test]
    fn prunes_absent_terms() {
        let mut bloom = BloomFilter::new(1_000);
        for index in 0..1_000i64 {
            bloom.insert(index, index * 31 + 7);
        }
        let mut false_positives = 0;
        for index in 0..1_000i64 {
            if bloom.might_contain(index + 10_000_000, index * 17 + 3) {
                false_positives += 1;
            }
        }
        assert!(
            false_positives < 100,
            "expected sparse bloom pruning, got {false_positives} false positives"
        );
    }

    #[test]
    fn rejects_bad_header_and_length() {
        let bloom = BloomFilter::new(10);
        let mut bytes = bloom.to_bytes();
        bytes[0] ^= 0xFF;
        assert!(BloomFilter::from_bytes(&bytes).is_err());

        let mut bytes = bloom.to_bytes();
        bytes.pop();
        assert!(BloomFilter::from_bytes(&bytes).is_err());

        let mut bytes = bloom.to_bytes();
        bytes.push(0);
        assert!(BloomFilter::from_bytes(&bytes).is_err());
    }
}

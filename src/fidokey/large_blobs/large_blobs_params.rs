use crate::crypto::digest;
use crate::str_buf::StrBuf;
use anyhow::{anyhow, Result};
use std::fmt;

/// Length of the truncated SHA-256 at the end of the serialized large-blob array.
const HASH_LEN: usize = 16;

#[derive(Debug, Default, Clone)]
pub struct LargeBlobData {
    pub large_blob_array: Vec<u8>,
    pub hash: Vec<u8>,
}

impl LargeBlobData {
    /// Split serialized data into the array and its trailing hash.
    pub(crate) fn from_serialized(data: &[u8]) -> Result<Self> {
        let split = data
            .len()
            .checked_sub(HASH_LEN)
            .ok_or_else(|| anyhow!("large blob data too short: {} bytes", data.len()))?;
        let (large_blob_array, hash) = data.split_at(split);
        Ok(Self {
            large_blob_array: large_blob_array.to_vec(),
            hash: hash.to_vec(),
        })
    }

    /// Whether `hash` equals LEFT(SHA-256(large_blob_array), 16).
    ///
    /// `false` means the stored data is corrupt, for example because an earlier write was
    /// interrupted. The spec tells platforms to treat it as the initial empty array.
    pub fn is_hash_valid(&self) -> bool {
        self.hash == truncated_hash(&self.large_blob_array)
    }
}

/// `large_blob_array` followed by its truncated hash.
pub(crate) fn serialize(large_blob_array: &[u8]) -> Vec<u8> {
    let mut data = large_blob_array.to_vec();
    data.extend_from_slice(&truncated_hash(large_blob_array));
    data
}

fn truncated_hash(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, data).as_ref()[..HASH_LEN].to_vec()
}

impl fmt::Display for LargeBlobData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut strbuf = StrBuf::new(33);
        strbuf.appenh("- large_blob_array", &self.large_blob_array);
        strbuf.appenh("- rpid_hash", &self.hash);
        write!(f, "{}", strbuf.build())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // h'80' || LEFT(SHA-256(h'80'), 16) -- the initial empty largeBlobArray
    const INITIAL: &str = "8076be8b528d0075f7aae98d6fa57a6d3c";

    #[test]
    fn test_from_serialized_splits_array_and_hash() {
        let data = LargeBlobData::from_serialized(&hex::decode(INITIAL).unwrap()).unwrap();
        assert_eq!(data.large_blob_array, vec![0x80]);
        assert_eq!(hex::encode(&data.hash), "76be8b528d0075f7aae98d6fa57a6d3c");
        assert!(data.is_hash_valid());
    }

    #[test]
    fn test_from_serialized_rejects_data_shorter_than_hash() {
        assert!(LargeBlobData::from_serialized(&[0x00]).is_err());
    }

    #[test]
    fn test_is_hash_valid_detects_corruption() {
        let mut bytes = hex::decode(INITIAL).unwrap();
        bytes[0] = 0x81;
        let data = LargeBlobData::from_serialized(&bytes).unwrap();
        assert!(!data.is_hash_valid());
    }

    #[test]
    fn test_serialize() {
        assert_eq!(hex::encode(serialize(&[0x80])), INITIAL);
    }
}

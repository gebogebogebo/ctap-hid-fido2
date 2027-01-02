pub(crate) mod large_blobs_command;
pub mod large_blobs_params;
pub(crate) mod large_blobs_response;
use super::FidoKeyHid;
use crate::ctaphid;
use anyhow::{anyhow, Result};
use large_blobs_params::LargeBlobData;

/// maxMsgSize to assume when the authenticator does not report one.
const DEFAULT_MAX_MSG_SIZE: usize = 1024;
/// Largest fragment to use, so that a request always fits in one CTAPHID message.
const MAX_FRAGMENT_LENGTH: usize = 4096;
/// Stop reading here if the authenticator reports no maxSerializedLargeBlobArray, so that a
/// faulty one cannot make us read forever.
const FALLBACK_READ_LIMIT: usize = 64 * 1024;

impl FidoKeyHid {
    /// Read the whole serialized large-blob array.
    ///
    /// It is read in fragments of up to maxMsgSize - 64 bytes. Use
    /// [`LargeBlobData::is_hash_valid`] to find out whether the data is intact.
    pub fn get_large_blob(&self) -> Result<LargeBlobData> {
        let info = self.get_info()?;
        let limit = match info.max_serialized_large_blob_array as usize {
            0 => FALLBACK_READ_LIMIT,
            n => n,
        };
        let data = read_fragments(
            max_fragment_length(info.max_msg_size),
            limit,
            |offset, count| {
                let payload = large_blobs_command::create_payload_get(offset, count)?;
                large_blobs_response::parse_cbor(
                    &ctaphid::ctaphid_cbor(self, &payload)?,
                    self.enable_log,
                )
            },
        )?;
        LargeBlobData::from_serialized(&data)
    }

    /// Replace the whole large-blob array with `write_datas`. The trailing hash is added here.
    ///
    /// It is written in fragments of up to maxMsgSize - 64 bytes. The authenticator commits
    /// the new array only when it has received the last fragment.
    pub fn write_large_blob(
        &self,
        pin: Option<&str>,
        write_datas: Vec<u8>,
    ) -> Result<LargeBlobData> {
        let data = large_blobs_params::serialize(&write_datas);
        let info = self.get_info()?;
        let capacity = info.max_serialized_large_blob_array as usize;
        if capacity > 0 && data.len() > capacity {
            return Err(anyhow!(
                "large blob data too long: {} bytes (max {})",
                data.len(),
                capacity
            ));
        }

        // get pintoken
        let pin_token = if let Some(pin) = pin {
            Some(self.get_pinuv_auth_token_with_permission(
                pin,
                super::pin::Permission::LargeBlobWrite,
            )?)
        } else {
            None
        };

        let mut offset = 0;
        for fragment in data.chunks(max_fragment_length(info.max_msg_size)) {
            let payload = large_blobs_command::create_payload_set(
                pin_token.as_ref(),
                offset as u32,
                data.len(),
                fragment,
                self.pin_protocol_version,
            )?;
            ctaphid::ctaphid_cbor(self, &payload)?;
            offset += fragment.len();
        }

        Ok(LargeBlobData::default())
    }
}

/// maxFragmentLength = maxMsgSize - 64
fn max_fragment_length(max_msg_size: i32) -> usize {
    let max_msg_size = match usize::try_from(max_msg_size) {
        Ok(n) if n > 64 => n,
        _ => DEFAULT_MAX_MSG_SIZE,
    };
    (max_msg_size - 64).min(MAX_FRAGMENT_LENGTH)
}

/// Read fragments until one is shorter than requested, which marks the end of the data.
fn read_fragments(
    fragment_length: usize,
    limit: usize,
    mut read: impl FnMut(u32, u32) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    loop {
        let fragment = read(data.len() as u32, fragment_length as u32)?;
        if fragment.len() > fragment_length {
            return Err(anyhow!("large blob fragment longer than requested"));
        }
        data.extend_from_slice(&fragment);
        if data.len() > limit {
            return Err(anyhow!("large blob data longer than {} bytes", limit));
        }
        if fragment.len() < fragment_length {
            return Ok(data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(stored: &[u8], fragment_length: usize) -> (Vec<u8>, usize) {
        let mut calls = 0;
        let data = read_fragments(fragment_length, 4096, |offset, count| {
            calls += 1;
            let start = offset as usize;
            let end = (start + count as usize).min(stored.len());
            Ok(stored[start..end].to_vec())
        })
        .unwrap();
        (data, calls)
    }

    #[test]
    fn test_read_fragments() {
        let stored: Vec<u8> = (0..3000).map(|n| n as u8).collect();
        assert_eq!(read_all(&stored[..17], 1136), (stored[..17].to_vec(), 1));
        assert_eq!(read_all(&stored, 1136), (stored.clone(), 3));
        // A length that is a multiple of the fragment needs one more, empty, read.
        assert_eq!(read_all(&stored, 1000), (stored.clone(), 4));
    }

    #[test]
    fn test_read_fragments_stops_on_faulty_authenticator() {
        assert!(read_fragments(100, 1024, |_, _| Ok(vec![0; 100])).is_err());
        assert!(read_fragments(100, 1024, |_, _| Ok(vec![0; 101])).is_err());
    }

    #[test]
    fn test_max_fragment_length() {
        assert_eq!(max_fragment_length(1536), 1472);
        assert_eq!(max_fragment_length(0), 960);
        assert_eq!(max_fragment_length(-1), 960);
        assert_eq!(max_fragment_length(7609), 4096);
    }
}

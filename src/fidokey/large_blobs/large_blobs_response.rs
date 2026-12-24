use crate::util_ciborium;
use anyhow::Result;

/// Returns the fragment in a `get` response. A `set` response has no body, so it gives an
/// empty fragment.
pub(crate) fn parse_cbor(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut fragment = Vec::new();
    if bytes.is_empty() {
        return Ok(fragment);
    }
    let maps = util_ciborium::cbor_bytes_to_map(bytes)?;
    for (key, val) in &maps {
        if util_ciborium::is_integer(key) {
            match util_ciborium::integer_to_i64(key)? {
                // config -> Byte String
                0x01 => fragment = util_ciborium::cbor_value_to_vec_u8(val)?,
                _ => println!("Unknown member: {}", util_ciborium::integer_to_i64(key)?),
            }
        }
    }

    Ok(fragment)
}

#[cfg(test)]
mod tests {
    use super::parse_cbor;

    #[test]
    fn test_parse_cbor_returns_fragment() {
        // {1: h'80' || LEFT(SHA-256(h'80'), 16)} -- the initial empty largeBlobArray
        let bytes = hex::decode("A101518076BE8B528D0075F7AAE98D6FA57A6D3C").unwrap();
        let fragment = parse_cbor(&bytes).unwrap();
        assert_eq!(hex::encode(fragment), "8076be8b528d0075f7aae98d6fa57a6d3c");
    }

    #[test]
    fn test_parse_cbor_accepts_empty_response() {
        assert!(parse_cbor(&[]).unwrap().is_empty());
    }
}

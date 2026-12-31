use crate::crypto::digest;
use crate::util_ciborium::ToValue;
use crate::{ctapdef, fidokey::common, pin_uv_auth_protocol, pintoken::PinToken};
use anyhow::Result;

/// Read `count` bytes of the serialized large-blob array, starting at `offset`.
#[deprecated(since = "3.8.0", note = "Internal API. It will be private in 4.0.0.")]
pub fn create_payload_get(offset: u32, count: u32) -> Result<Vec<u8>> {
    let map = vec![
        // 0x01: get
        (0x01.to_value(), count.to_value()),
        // 0x03: offset (required)
        (0x03.to_value(), offset.to_value()),
    ];
    common::to_payload(map, ctapdef::AUTHENTICATOR_LARGEBLOBS)
}

/// Write one fragment of the serialized large-blob array.
///
/// `total_length` is the length of the whole serialized array. It is sent with the first
/// fragment (offset 0) only, as the spec requires.
#[deprecated(since = "3.8.0", note = "Internal API. It will be private in 4.0.0.")]
pub fn create_payload_set(
    pin_token: Option<&PinToken>,
    offset: u32,
    total_length: usize,
    fragment: &[u8],
    pin_protocol_version: u8,
) -> Result<Vec<u8>> {
    let mut map = vec![
        // 0x02: set
        (0x02.to_value(), fragment.to_vec().to_value()),
        // 0x03: offset (required)
        (0x03.to_value(), offset.to_value()),
    ];

    if offset == 0 {
        // 0x04: length
        map.push((0x04.to_value(), (total_length as i64).to_value()));
    }

    // 0x05: pinUvAuthParam
    // 0x06: pinUvAuthProtocol
    if let Some(pin_token) = pin_token {
        // pinUvAuthParam
        //   authenticate(
        //     pinUvAuthToken,
        //     32×0xff
        //       || h'0c00'
        //       || uint32LittleEndian(offset)
        //       || SHA-256(contents of set byte string, i.e. not including an outer CBOR tag with major type two)
        //   )
        // https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html#largeBlobsRW
        let mut message = vec![0xff; 32];
        message.extend_from_slice(&[0x0c, 0x00]);
        message.extend_from_slice(&offset.to_le_bytes());
        message.extend_from_slice(digest::digest(&digest::SHA256, fragment).as_ref());

        let pin_uv_auth_param = pin_uv_auth_protocol::compute_pin_uv_auth_param(
            &pin_token.key,
            &message,
            pin_protocol_version,
        )?;

        map.push((0x05.to_value(), pin_uv_auth_param.to_value()));
        map.push((0x06.to_value(), pin_protocol_version.to_value()));
    }

    common::to_payload(map, ctapdef::AUTHENTICATOR_LARGEBLOBS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_payload_get() {
        // {1: 1136, 3: 1136}
        let payload = create_payload_get(1136, 1136).unwrap();
        assert_eq!(hex::encode(payload), "0ca20119047003190470");
    }

    #[test]
    fn test_create_payload_set_sends_length_only_with_first_fragment() {
        // {2: h'0102', 3: 0, 4: 20}
        let first = create_payload_set(None, 0, 20, &[1, 2], 1).unwrap();
        assert_eq!(hex::encode(first), "0ca30242010203000414");
        // {2: h'0304', 3: 2}
        let next = create_payload_set(None, 2, 20, &[3, 4], 1).unwrap();
        assert_eq!(hex::encode(next), "0ca2024203040302");
    }

    #[test]
    fn test_create_payload_set_authenticates_offset_and_fragment() {
        let token = PinToken::new(&[7; 32]);
        let fragment = [3u8, 4];
        let payload = create_payload_set(Some(&token), 0x0102, 600, &fragment, 1).unwrap();

        let mut message = vec![0xff; 32];
        message.extend_from_slice(&[0x0c, 0x00, 0x02, 0x01, 0x00, 0x00]);
        message.extend_from_slice(digest::digest(&digest::SHA256, &fragment).as_ref());
        let param =
            pin_uv_auth_protocol::compute_pin_uv_auth_param(&token.key, &message, 1).unwrap();

        // {2: h'0304', 3: 258, 5: h'..16 bytes..', 6: 1}
        let expected = format!("0ca402420304031901020550{}0601", hex::encode(param));
        assert_eq!(hex::encode(payload), expected);
    }
}

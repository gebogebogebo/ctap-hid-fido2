use super::make_credential_params::{Attestation, Extension};
use super::CredentialProtectionPolicy;
use crate::auth_data::{take, take_array, Flags};
use crate::public_key::PublicKey;
use crate::reply_log;
use crate::util_ciborium;
use anyhow::Result;
use ciborium::value::Value;
use std::io::Cursor;
use zeroize::Zeroizing;

fn parse_cbor_att_stmt(obj: &Value, att: &mut Attestation) -> Result<()> {
    if let Ok(map) = util_ciborium::extract_map_ref(obj) {
        for (key, val) in map {
            if util_ciborium::is_text(key) {
                let key_text = util_ciborium::cbor_value_to_str(key)?;
                match key_text.as_str() {
                    "alg" => att.attstmt_alg = util_ciborium::cbor_value_to_num(val)?,
                    "sig" => att.attstmt_sig = util_ciborium::cbor_value_to_vec_u8(val)?,
                    "x5c" => att.attstmt_x5c = util_ciborium::cbor_value_to_vec_bytes(val)?,
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn parse_cbor_authdata(
    authdata: &[u8],
    attestation: &mut Attestation,
    enable_log: bool,
) -> Result<()> {
    // copy
    attestation.auth_data = authdata.to_vec();

    let mut rest = authdata;

    // rpIdHash	(32)
    attestation.rpid_hash = take(&mut rest, 32)?.to_vec();

    // flags(1)
    let [flags] = take_array(&mut rest)?;
    attestation.flags = Flags::parse(flags)?;

    // signCount(4)
    attestation.sign_count = u32::from_be_bytes(take_array(&mut rest)?);

    // aaguid(16)
    attestation.aaguid = take(&mut rest, 16)?.to_vec();

    // credentialIdLength(2)
    let len = u16::from_be_bytes(take_array(&mut rest)?);

    // credentialId(credentialIdLength)
    attestation.credential_descriptor.id = take(&mut rest, len.into())?.to_vec();

    // rest is cbor objects
    // - [0] credentialPublicKey
    // - [1] extensions
    if attestation.flags.attested_credential_data_included {
        if let Ok(value) = ciborium::de::from_reader(Cursor::new(rest)) {
            attestation.credential_publickey = PublicKey::new(&value)?;
            // Serialize to get the number of bytes of the public key part and the rest of the data
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(&value, &mut bytes)?;
            // A key that is not in its shortest form can grow when serialized again.
            take(&mut rest, bytes.len())?;
        }
    }

    if attestation.flags.extension_data_included {
        let maps = util_ciborium::cbor_bytes_to_map(rest)?;
        for (key, val) in &maps {
            if util_ciborium::is_text(key) {
                let member = util_ciborium::cbor_value_to_str(key)?;
                if member == Extension::HmacSecret(None).to_string() {
                    let v = util_ciborium::cbor_value_to_bool(val)?;
                    attestation.extensions.push(Extension::HmacSecret(Some(v)));
                } else if member == Extension::CredProtect(None).to_string() {
                    let v: u32 = util_ciborium::cbor_value_to_num(val)?;
                    attestation.extensions.push(Extension::CredProtect(Some(
                        CredentialProtectionPolicy::from(v),
                    )));
                } else if member == Extension::MinPinLength((None, None)).to_string() {
                    let v: u8 = util_ciborium::cbor_value_to_num(val)?;
                    attestation
                        .extensions
                        .push(Extension::MinPinLength((None, Some(v))));
                } else if member == Extension::CredBlob((None, None)).to_string() {
                    let v = util_ciborium::cbor_value_to_bool(val)?;
                    attestation
                        .extensions
                        .push(Extension::CredBlob((None, Some(v))));
                } else {
                    reply_log::unknown_extension(enable_log, "makeCredential", &member);
                }
            }
        }
    };

    Ok(())
}

pub fn parse_cbor(bytes: &[u8], enable_log: bool) -> Result<Attestation> {
    // Wiped if a later field of the reply is refused.
    let mut attestation = Zeroizing::new(Attestation::default());
    let maps = util_ciborium::WipedMap::parse(bytes)?;
    for (key, val) in maps.iter() {
        if util_ciborium::is_integer(key) {
            match util_ciborium::integer_to_i64(key)? {
                0x01 => attestation.fmt = util_ciborium::cbor_value_to_str(val)?,
                0x02 => parse_cbor_authdata(
                    &util_ciborium::cbor_value_to_vec_u8(val)?,
                    &mut attestation,
                    enable_log,
                )?,
                0x03 => parse_cbor_att_stmt(val, &mut attestation)?,
                0x05 => {
                    let lbk = util_ciborium::cbor_value_to_vec_u8(val)?;
                    attestation
                        .extensions
                        .push(Extension::LargeBlobKey((None, Some(lbk))));
                }
                member => reply_log::unknown_member(enable_log, "makeCredential", member),
            }
        }
    }
    Ok(std::mem::take(&mut *attestation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util_ciborium::ToValue;

    fn parse(auth_data: &[u8]) -> Result<Attestation> {
        let mut reply = Vec::new();
        let map = vec![(2.to_value(), auth_data.to_vec().to_value())];
        ciborium::ser::into_writer(&map.to_value(), &mut reply)?;
        parse_cbor(&reply, false)
    }

    /// rpIdHash(32) flags(1) signCount(4) aaguid(16) credentialIdLength(2)
    fn header(flags: u8, credential_id_length: u16) -> Vec<u8> {
        let mut auth_data = vec![0x11; 32];
        auth_data.push(flags);
        auth_data.extend([0, 0, 1, 2]);
        auth_data.extend([0x22; 16]);
        auth_data.extend(credential_id_length.to_be_bytes());
        auth_data
    }

    /// An ES256 COSE key: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
    fn cose_key() -> Vec<(Value, Value)> {
        vec![
            (1.to_value(), 2.to_value()),
            (3.to_value(), (-7).to_value()),
            ((-1).to_value(), 1.to_value()),
            ((-2).to_value(), vec![0x33u8; 32].to_value()),
            ((-3).to_value(), vec![0x44u8; 32].to_value()),
        ]
    }

    #[test]
    fn test_short_auth_data_is_error() {
        let mut auth_data = header(0x01, 4);
        auth_data.extend([1, 2, 3, 4]);

        // Every cut, those inside the credential id included.
        for len in 0..auth_data.len() {
            assert!(parse(&auth_data[..len]).is_err(), "len={}", len);
        }

        let attestation = parse(&auth_data).unwrap();
        assert_eq!(attestation.rpid_hash, [0x11; 32]);
        assert_eq!(attestation.sign_count, 0x0102);
        assert_eq!(attestation.aaguid, [0x22; 16]);
        assert_eq!(attestation.credential_descriptor.id, [1, 2, 3, 4]);
    }

    #[test]
    fn test_credential_id_length_past_data_is_error() {
        for length in [5, 0xffff] {
            let mut auth_data = header(0x41, length);
            auth_data.extend([1, 2, 3, 4]);
            assert!(parse(&auth_data).is_err(), "length={}", length);
        }
    }

    #[test]
    fn test_public_key_and_extensions_are_parsed() {
        let mut auth_data = header(0xc1, 4);
        auth_data.extend([1, 2, 3, 4]);
        ciborium::ser::into_writer(&cose_key().to_value(), &mut auth_data).unwrap();
        let extensions = vec![("hmac-secret".to_value(), true.to_value())];
        ciborium::ser::into_writer(&extensions.to_value(), &mut auth_data).unwrap();

        let attestation = parse(&auth_data).unwrap();
        assert!(!attestation.credential_publickey.der.is_empty());
        assert!(matches!(
            attestation.extensions[..],
            [Extension::HmacSecret(Some(true))]
        ));
    }

    #[test]
    fn test_public_key_that_grows_when_serialized_is_error() {
        // An indefinite-length map takes 2 bytes besides its entries, a map of
        // 256 or more entries 3 bytes when serialized again.
        let mut auth_data = header(0x41, 0);
        auth_data.push(0xbf);
        let mut entries = cose_key();
        entries.extend((1000..1300).map(|key| (key.to_value(), 0.to_value())));
        for (key, value) in &entries {
            ciborium::ser::into_writer(key, &mut auth_data).unwrap();
            ciborium::ser::into_writer(value, &mut auth_data).unwrap();
        }
        auth_data.push(0xff);
        let error = parse(&auth_data).unwrap_err();
        assert_eq!(error.to_string(), "authData is too short");
    }
}

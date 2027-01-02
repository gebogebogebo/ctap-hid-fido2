use super::get_assertion_params;
use super::get_assertion_params::Extension;
use crate::auth_data::{take, take_array, Flags};
use crate::pin_uv_auth_protocol::PinUvAuthSharedSecret;
use crate::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use crate::reply_log;
use crate::util_ciborium;
use anyhow::Result;
use zeroize::Zeroizing;

fn parse_cbor_authdata(
    authdata: &[u8],
    ass: &mut get_assertion_params::Assertion,
    shared_secret: Option<&PinUvAuthSharedSecret>,
    enable_log: bool,
) -> Result<()> {
    // copy
    ass.auth_data = authdata.to_vec();

    let mut rest = authdata;

    // rpIdHash	(32)
    ass.rpid_hash = take(&mut rest, 32)?.to_vec();

    // flags(1)
    let [flags] = take_array(&mut rest)?;
    ass.flags = Flags::parse(flags)?;

    // signCount(4)
    ass.sign_count = u32::from_be_bytes(take_array(&mut rest)?);

    // Attested credential data included (AT)
    // https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data
    // For assertion signatures, the AT flag MUST NOT be set and the attestedCredentialData MUST NOT be included.
    if ass.flags.extension_data_included {
        let maps = util_ciborium::WipedMap::parse(rest)?;
        for (key, val) in maps.iter() {
            if util_ciborium::is_text(key) {
                let member = util_ciborium::cbor_value_to_str(key)?;
                if member == Extension::HmacSecret(None).to_string() {
                    let Some(shared_secret) = shared_secret else {
                        // hmac-secret was not requested, so the output cannot be decrypted.
                        continue;
                    };

                    // 12.5. HMAC Secret Extension (hmac-secret)
                    // https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html#sctn-hmac-secret-extension

                    // The hmac-secret is created in Authenticator as follows.
                    // > One salt case: "hmac-secret": encrypt(shared secret, output1)
                    let hmac_secret = util_ciborium::cbor_value_as_bytes(val)?;

                    // decrypt hmac_secret -> output1
                    let output1 = shared_secret.decrypt(hmac_secret)?;

                    if output1.len() == 32 {
                        let mut hmac_secret_0 = Zeroizing::new([0u8; 32]);
                        hmac_secret_0.copy_from_slice(&output1[0..32]);
                        ass.extensions
                            .push(Extension::HmacSecret(Some(*hmac_secret_0)));
                    } else if output1.len() == 64 {
                        let mut hmac_secret_0 = Zeroizing::new([0u8; 32]);
                        let mut hmac_secret_1 = Zeroizing::new([0u8; 32]);
                        hmac_secret_0.copy_from_slice(&output1[0..32]);
                        hmac_secret_1.copy_from_slice(&output1[32..64]);
                        ass.extensions.push(Extension::HmacSecret2(Some((
                            *hmac_secret_0,
                            *hmac_secret_1,
                        ))));
                    }

                    // The output1 is created in Authenticator as follows.
                    // >output1: HMAC-SHA-256(CredRandom, salt1)
                    // Can't access CredRandom since that is the secret the authenticator uses to derive credential specific private/public keys
                } else if member == Extension::CredBlob((None, None)).to_string() {
                    let cred_blob = util_ciborium::cbor_value_to_vec_u8(val)?;
                    ass.extensions
                        .push(Extension::CredBlob((None, Some(cred_blob))));
                } else {
                    reply_log::unknown_extension(enable_log, "getAssertion", &member);
                }
            }
        }
    };
    Ok(())
}

pub fn parse_cbor(
    bytes: &[u8],
    shared_secret: Option<&PinUvAuthSharedSecret>,
    enable_log: bool,
) -> Result<get_assertion_params::Assertion> {
    // Wiped if a later field of the reply is refused.
    let mut ass = Zeroizing::new(get_assertion_params::Assertion::default());
    let maps = util_ciborium::WipedMap::parse(bytes)?;
    for (key, val) in maps.iter() {
        if util_ciborium::is_integer(key) {
            match util_ciborium::integer_to_i64(key)? {
                0x01 => ass.credential_id = util_ciborium::cbor_get_bytes_from_map(val, "id")?,
                0x02 => {
                    if util_ciborium::is_bytes(val) {
                        let xs = util_ciborium::cbor_value_as_bytes(val)?;
                        parse_cbor_authdata(xs, &mut ass, shared_secret, enable_log)?;
                    }
                }
                0x03 => ass.signature = util_ciborium::cbor_value_to_vec_u8(val)?,
                0x04 => {
                    ass.user = PublicKeyCredentialUserEntity::default()
                        .get_id(val)?
                        .get_name(val)?
                        .get_display_name(val)?
                }
                0x05 => ass.number_of_credentials = util_ciborium::cbor_value_to_num(val)?,
                0x06 => ass.user_selected = util_ciborium::cbor_value_to_bool(val)?,
                0x07 => {
                    let lbk = util_ciborium::cbor_value_to_vec_u8(val)?;
                    ass.extensions
                        .push(Extension::LargeBlobKey((None, Some(lbk))));
                }
                member => reply_log::unknown_member(enable_log, "getAssertion", member),
            }
        }
    }
    Ok(std::mem::take(&mut *ass))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util_ciborium::ToValue;

    fn parse(auth_data: &[u8]) -> Result<get_assertion_params::Assertion> {
        let mut reply = Vec::new();
        let map = vec![(2.to_value(), auth_data.to_vec().to_value())];
        ciborium::ser::into_writer(&map.to_value(), &mut reply)?;
        parse_cbor(&reply, None, false)
    }

    #[test]
    fn test_short_auth_data_is_error() {
        // rpIdHash(32) flags(1) signCount(4)
        let mut auth_data = vec![0x11; 32];
        auth_data.extend([0x01, 0, 0, 1, 2]);

        for len in 0..auth_data.len() {
            assert!(parse(&auth_data[..len]).is_err(), "len={}", len);
        }

        let assertion = parse(&auth_data).unwrap();
        assert_eq!(assertion.rpid_hash, [0x11; 32]);
        assert!(assertion.flags.user_present_result);
        assert_eq!(assertion.sign_count, 0x0102);
    }
}

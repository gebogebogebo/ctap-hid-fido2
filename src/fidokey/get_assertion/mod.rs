pub(crate) mod get_assertion_command;
pub mod get_assertion_params;
pub(crate) mod get_assertion_response;
pub(crate) mod get_next_assertion_command;
use super::common::MAX_CREDENTIAL_COUNT;
use crate::{ctaphid, hmac_ext::HmacExt, pin_uv_auth_protocol::PinUvAuthSharedSecret, FidoKeyHid};
use anyhow::{anyhow, Result};
use get_assertion_params::{Assertion, Extension as Gext, GetAssertionArgs};
pub use get_assertion_params::{Extension, GetAssertionArgsBuilder};
use zeroize::{Zeroize, Zeroizing};

impl FidoKeyHid {
    /// Create a new assertion manually specifying the args using GetAssertionArgs
    ///
    /// Without a credential ID, there is an assertion for each matching discoverable
    /// credential. Some older authenticators send the `hmac-secret` output of the first one
    /// with all of them. Such an output is left out, as it is wrong: to get the right one,
    /// call this again with the ID of that credential alone.
    pub fn get_assertion_with_args(&self, args: &GetAssertionArgs) -> Result<Vec<Assertion>> {
        self.get_assertions(args, args.extensions.as_ref())
    }

    /// `extensions` is used instead of `args.extensions`, so that a caller that only
    /// borrows them does not have to copy the `hmac-secret` salts into `args`.
    fn get_assertions(
        &self,
        args: &GetAssertionArgs,
        extensions: Option<&Vec<Gext>>,
    ) -> Result<Vec<Assertion>> {
        let dummy_credentials;
        let credential_ids = if !args.credential_ids.is_empty() {
            &args.credential_ids
        } else {
            dummy_credentials = vec![];
            &dummy_credentials
        };

        let hmac_ext = create_hmacext(self, extensions)?;

        // create command
        let mut params = get_assertion_command::Params::new(
            &args.rpid,
            args.challenge.to_vec(),
            credential_ids.to_vec(),
        );
        params.option_up = args.up;
        params.option_uv = args.uv;

        // create pin auth
        if let Some(pin) = args.pin {
            params.pin_auth = self.create_pin_auth(pin, &params.client_data_hash)?;
        }

        // Get payload as Vec<u8>, not Result<Vec<u8>>
        let send_payload = get_assertion_command::create_payload(
            params,
            extensions,
            hmac_ext.as_ref(),
            self.pin_protocol_version,
        )?;

        // send & response
        let response_cbor = ctaphid::ctaphid_cbor(self, &send_payload)?;

        // The later assertions continue the same request, so their hmac-secret outputs
        // are encrypted with the same shared secret.
        let shared_secret = hmac_ext.as_ref().map(|ext| &ext.shared_secret);
        let ass =
            get_assertion_response::parse_cbor(&response_cbor, shared_secret, self.enable_log)?;

        let mut assertions = collect_assertions(ass, credential_ids.len(), || {
            get_next_assertion(self, shared_secret)
        })?;
        let removed = remove_repeated_hmac_secrets(&mut assertions);
        if self.enable_log && removed > 0 {
            println!(
                "- ignored {} hmac-secret output(s) repeated from another credential",
                removed
            );
        }
        Ok(assertions)
    }

    /// Authentication command(with PIN , non Resident Key)
    pub fn get_assertion(
        &self,
        rpid: &str,
        challenge: &[u8],
        credential_ids: &[Vec<u8>],
        pin: Option<&str>,
    ) -> Result<Assertion> {
        let mut builder = GetAssertionArgsBuilder::new(rpid, challenge);
        for credential_id in credential_ids {
            builder = builder.add_credential_id(credential_id);
        }
        if let Some(pin) = pin {
            builder = builder.pin(pin);
        }
        let args = builder.build();
        let mut assertions = Zeroizing::new(self.get_assertion_with_args(&args)?);
        Ok(assertions.swap_remove(0))
    }

    /// Authentication command(with PIN , non Resident Key , Extension)
    pub fn get_assertion_with_extensions(
        &self,
        rpid: &str,
        challenge: &[u8],
        credential_ids: &[Vec<u8>],
        pin: Option<&str>,
        extensions: Option<&Vec<Gext>>,
    ) -> Result<Assertion> {
        let mut builder = GetAssertionArgsBuilder::new(rpid, challenge);
        for credential_id in credential_ids {
            builder = builder.add_credential_id(credential_id);
        }
        if let Some(pin) = pin {
            builder = builder.pin(pin);
        }
        let args = builder.build();
        let mut assertions = Zeroizing::new(self.get_assertions(&args, extensions)?);
        Ok(assertions.swap_remove(0))
    }

    /// Authentication command(with PIN , Resident Key)
    pub fn get_assertions_rk(
        &self,
        rpid: &str,
        challenge: &[u8],
        pin: Option<&str>,
    ) -> Result<Vec<Assertion>> {
        let mut builder = GetAssertionArgsBuilder::new(rpid, challenge);
        if let Some(pin) = pin {
            builder = builder.pin(pin);
        }
        let args = builder.build();
        self.get_assertion_with_args(&args)
    }
}

/// `first` and the assertions that follow it, each asked for with `next`. All are
/// wiped if the count is refused or a later one fails.
pub(crate) fn collect_assertions(
    first: Assertion,
    allow_list: usize,
    mut next: impl FnMut() -> Result<Assertion>,
) -> Result<Vec<Assertion>> {
    let mut asss = Zeroizing::new(vec![first]);
    for _ in 0..remaining_assertions(asss[0].number_of_credentials, allow_list)? {
        asss.push(next()?);
    }
    Ok(std::mem::take(&mut *asss))
}

/// Removes, and wipes, each `hmac-secret` output that an earlier assertion of another
/// credential has too, and returns how many. Every credential has its own random secret,
/// so the authenticator sent the output of the wrong one. The Security Key by Yubico
/// (1050:0120) does this in its replies to authenticatorGetNextAssertion.
pub(crate) fn remove_repeated_hmac_secrets(assertions: &mut [Assertion]) -> usize {
    let mut removed = 0;
    for i in 1..assertions.len() {
        let (earlier, rest) = assertions.split_at_mut(i);
        let assertion = &mut rest[0];
        let repeated = assertion.extensions.iter().position(|extension| {
            earlier
                .iter()
                .filter(|other| other.credential_id != assertion.credential_id)
                .flat_map(|other| &other.extensions)
                .any(|other| is_same_hmac_secret(extension, other))
        });
        if let Some(index) = repeated {
            assertion.extensions[index].zeroize();
            assertion.extensions.remove(index);
            removed += 1;
        }
    }
    removed
}

fn is_same_hmac_secret(a: &Gext, b: &Gext) -> bool {
    match (a, b) {
        (Gext::HmacSecret(Some(a)), Gext::HmacSecret(Some(b))) => a == b,
        (Gext::HmacSecret2(Some(a)), Gext::HmacSecret2(Some(b))) => a == b,
        _ => false,
    }
}

/// How many assertions to ask for after the first. `number_of_credentials` comes
/// from the authenticator (0 when absent), so a negative count, or one above the
/// size of the allow list ([`MAX_CREDENTIAL_COUNT`] when it is empty), is refused
/// instead of looped over.
fn remaining_assertions(number_of_credentials: i32, allow_list: usize) -> Result<usize> {
    let limit = if allow_list == 0 {
        MAX_CREDENTIAL_COUNT
    } else {
        allow_list
    };
    match usize::try_from(number_of_credentials) {
        Ok(count) if count <= limit => Ok(count.saturating_sub(1)),
        _ => Err(anyhow!(
            "invalid numberOfCredentials: {}",
            number_of_credentials
        )),
    }
}

fn get_next_assertion(
    device: &FidoKeyHid,
    shared_secret: Option<&PinUvAuthSharedSecret>,
) -> Result<Assertion> {
    let send_payload = get_next_assertion_command::create_payload();
    let response_cbor = ctaphid::ctaphid_cbor(device, &send_payload)?;
    get_assertion_response::parse_cbor(&response_cbor, shared_secret, device.enable_log)
}

fn create_hmacext(device: &FidoKeyHid, extensions: Option<&Vec<Gext>>) -> Result<Option<HmacExt>> {
    if let Some(extensions) = extensions {
        for e in extensions {
            match e {
                Gext::HmacSecret(n) => {
                    let mut hmac_ext = HmacExt::default();
                    hmac_ext.create(device, &n.unwrap(), None)?;
                    return Ok(Some(hmac_ext));
                }
                Gext::HmacSecret2(n) => {
                    let mut hmac_ext = HmacExt::default();
                    let h = &n.unwrap();
                    hmac_ext.create(device, &h.0, Some(&h.1))?;
                    return Ok(Some(hmac_ext));
                }
                _ => continue,
            }
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{remaining_assertions, remove_repeated_hmac_secrets, Assertion, Extension};

    fn assertion(id: u8, extensions: Vec<Extension>) -> Assertion {
        Assertion {
            credential_id: vec![id],
            extensions,
            ..Default::default()
        }
    }

    #[test]
    fn test_remove_repeated_hmac_secrets() {
        let one = |byte| Extension::HmacSecret(Some([byte; 32]));
        let two = |a, b| Extension::HmacSecret2(Some(([a; 32], [b; 32])));
        let blob = || Extension::CredBlob((None, Some(vec![7])));

        // (outputs of the credentials 1, 2, ..., whether each is kept)
        for (outputs, kept) in [
            (vec![one(1)], vec![true]),
            (vec![one(1), one(2), one(3)], vec![true, true, true]),
            (vec![one(1), one(1), one(1)], vec![true, false, false]),
            (vec![one(1), one(2), one(2)], vec![true, true, false]),
            (vec![two(1, 2), two(1, 2)], vec![true, false]),
            // The same salt twice gives the same output twice, within one assertion.
            (vec![two(1, 1), two(2, 2)], vec![true, true]),
        ] {
            let mut assertions: Vec<_> = (1..)
                .zip(outputs)
                .map(|(id, output)| assertion(id, vec![blob(), output, blob()]))
                .collect();
            let removed = remove_repeated_hmac_secrets(&mut assertions);
            assert_eq!(removed, kept.iter().filter(|kept| !**kept).count());
            for (assertion, kept) in assertions.iter().zip(kept) {
                // The other extensions are not touched, even when they are equal.
                assert_eq!(assertion.extensions.len(), if kept { 3 } else { 2 });
                let blobs = assertion.extensions.iter();
                let blobs = blobs.filter(|it| matches!(it, Extension::CredBlob(_)));
                assert_eq!(blobs.count(), 2);
            }
        }

        // The same credential has the same output.
        let mut assertions = [assertion(1, vec![one(1)]), assertion(1, vec![one(1)])];
        assert_eq!(remove_repeated_hmac_secrets(&mut assertions), 0);
        assert_eq!(remove_repeated_hmac_secrets(&mut []), 0);
    }

    #[test]
    fn test_remaining_assertions() {
        // (numberOfCredentials, allow list size, assertions left to fetch)
        for (count, allow_list, left) in [
            (0, 1, 0),
            (1, 1, 0),
            (2, 2, 1),
            (0, 0, 0),
            (5, 0, 4),
            (1024, 0, 1023),
        ] {
            assert_eq!(remaining_assertions(count, allow_list).unwrap(), left);
        }
        for (count, allow_list) in [
            (2, 1),
            (i32::MAX, 1),
            (-1, 1),
            (-1, 0),
            (i32::MIN, 0),
            (1025, 0),
            (i32::MAX, 0),
        ] {
            assert!(remaining_assertions(count, allow_list).is_err());
        }
    }
}

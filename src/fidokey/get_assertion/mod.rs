pub(crate) mod get_assertion_command;
pub mod get_assertion_params;
pub(crate) mod get_assertion_response;
pub(crate) mod get_next_assertion_command;
use super::common::MAX_CREDENTIAL_COUNT;
use crate::{ctaphid, hmac_ext::HmacExt, FidoKeyHid};
use anyhow::{anyhow, Result};
use get_assertion_params::{Assertion, Extension as Gext, GetAssertionArgs};
pub use get_assertion_params::{Extension, GetAssertionArgsBuilder};
use zeroize::Zeroizing;

impl FidoKeyHid {
    /// Create a new assertion manually specifying the args using GetAssertionArgs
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

        let ass = get_assertion_response::parse_cbor(
            &response_cbor,
            hmac_ext.map(|ext| ext.shared_secret),
        )?;

        collect_assertions(ass, credential_ids.len(), || get_next_assertion(self))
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

    /// Authentication command(with PIN , non Resident Key , Extension)
    #[deprecated(
        since = "3.6.0",
        note = "renamed to `get_assertion_with_extensions` (typo fix)"
    )]
    pub fn get_assertion_with_extensios(
        &self,
        rpid: &str,
        challenge: &[u8],
        credential_ids: &[Vec<u8>],
        pin: Option<&str>,
        extensions: Option<&Vec<Gext>>,
    ) -> Result<Assertion> {
        self.get_assertion_with_extensions(rpid, challenge, credential_ids, pin, extensions)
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

fn get_next_assertion(device: &FidoKeyHid) -> Result<Assertion> {
    let send_payload = get_next_assertion_command::create_payload();
    let response_cbor = ctaphid::ctaphid_cbor(device, &send_payload)?;
    get_assertion_response::parse_cbor(&response_cbor, None)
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
    use super::remaining_assertions;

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

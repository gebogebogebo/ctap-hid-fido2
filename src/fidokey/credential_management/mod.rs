pub(crate) mod credential_management_command;
pub mod credential_management_params;
pub(crate) mod credential_management_response;
use super::{common::MAX_CREDENTIAL_COUNT, pin::Permission::CredentialManagement, FidoKeyHid};
use crate::{
    ctaphid, pintoken::PinToken, public_key_credential_descriptor::PublicKeyCredentialDescriptor,
    public_key_credential_user_entity::PublicKeyCredentialUserEntity, util,
};
use anyhow::{anyhow, Result};
use zeroize::Zeroizing;
use {
    credential_management_command::SubCommand,
    credential_management_params::{Credential, CredentialManagementData, CredentialsCount, Rp},
};

impl FidoKeyHid {
    /// CredentialManagement - getCredsMetadata (CTAP 2.1-PRE)
    pub fn credential_management_get_creds_metadata(
        &self,
        pin: Option<&str>,
    ) -> Result<CredentialsCount> {
        let meta = self.credential_management(pin, SubCommand::GetCredsMetadata)?;
        Ok(CredentialsCount::new(&meta))
    }

    /// CredentialManagement - enumerateRPsBegin & enumerateRPsNext (CTAP 2.1-PRE)
    pub fn credential_management_enumerate_rps(&self, pin: Option<&str>) -> Result<Vec<Rp>> {
        let mut datas: Vec<Rp> = Vec::new();
        let pin_token = self.resolve_credential_management_pin_token(pin)?;
        let data = self.credential_management_with_pin_token(
            pin_token.as_ref(),
            SubCommand::EnumerateRPsBegin,
        )?;

        let remaining = remaining_items("totalRPs", data.total_rps)?;
        if data.total_rps > 0 {
            datas.push(Rp::new(&data));
            for _ in 0..remaining {
                let data = self.credential_management_with_pin_token(
                    pin_token.as_ref(),
                    SubCommand::EnumerateRPsGetNextRp,
                )?;
                datas.push(Rp::new(&data));
            }
        }
        Ok(datas)
    }

    /// CredentialManagement - enumerateCredentialsBegin & enumerateCredentialsNext (CTAP 2.1-PRE)
    pub fn credential_management_enumerate_credentials(
        &self,
        pin: Option<&str>,
        rpid_hash: &[u8],
    ) -> Result<Vec<credential_management_params::Credential>> {
        let pin_token = self.resolve_credential_management_pin_token(pin)?;
        let data = self.credential_management_with_pin_token(
            pin_token.as_ref(),
            SubCommand::EnumerateCredentialsBegin(rpid_hash.to_vec()),
        )?;

        collect_credentials(data, || {
            self.credential_management_with_pin_token(
                pin_token.as_ref(),
                SubCommand::EnumerateCredentialsGetNextCredential(rpid_hash.to_vec()),
            )
        })
    }

    /// CredentialManagement - deleteCredential (CTAP 2.1-PRE)
    pub fn credential_management_delete_credential(
        &self,
        pin: Option<&str>,
        pkcd: PublicKeyCredentialDescriptor,
    ) -> Result<()> {
        self.credential_management(pin, SubCommand::DeleteCredential(pkcd))?;
        Ok(())
    }

    /// CredentialManagement - updateUserInformation (CTAP 2.1-PRE)
    pub fn credential_management_update_user_information(
        &self,
        pin: Option<&str>,
        pkcd: PublicKeyCredentialDescriptor,
        pkcue: PublicKeyCredentialUserEntity,
    ) -> Result<()> {
        self.credential_management(pin, SubCommand::UpdateUserInformation(pkcd, pkcue))?;
        Ok(())
    }

    fn credential_management(
        &self,
        pin: Option<&str>,
        sub_command: SubCommand,
    ) -> Result<CredentialManagementData> {
        let pin_token = self.resolve_credential_management_pin_token(pin)?;
        self.credential_management_with_pin_token(pin_token.as_ref(), sub_command)
    }

    /// Obtain pinUvAuthToken for CredentialManagement once. Used so stateful CM subcommands
    /// (enumerate RP / credential) are not interleaved with extra ClientPIN traffic.
    fn resolve_credential_management_pin_token(
        &self,
        pin: Option<&str>,
    ) -> Result<Option<PinToken>> {
        match pin {
            Some(pin) => {
                if self.use_pre_credential_management {
                    Ok(Some(self.get_pin_token(pin)?))
                } else {
                    Ok(Some(self.get_pinuv_auth_token_with_permission(
                        pin,
                        CredentialManagement,
                    )?))
                }
            }
            None => Ok(None),
        }
    }

    fn credential_management_with_pin_token(
        &self,
        pin_token: Option<&PinToken>,
        sub_command: SubCommand,
    ) -> Result<CredentialManagementData> {
        let send_payload = credential_management_command::create_payload(
            pin_token,
            sub_command,
            self.use_pre_credential_management,
            self.pin_protocol_version,
        )?;

        if self.enable_log {
            println!("send(cbor) = {}", util::to_hex_str(&send_payload));
        }

        let response_cbor = ctaphid::ctaphid_cbor(self, &send_payload)?;

        if self.enable_log {
            println!("response(cbor) = {}", util::to_hex_str(&response_cbor));
        }

        credential_management_response::parse_cbor(&response_cbor, self.enable_log)
    }
}

/// The credential in `first` and those that follow it, each asked for with `next`.
/// All are wiped if the count is refused or a later one fails.
pub(crate) fn collect_credentials(
    first: CredentialManagementData,
    mut next: impl FnMut() -> Result<CredentialManagementData>,
) -> Result<Vec<Credential>> {
    let remaining = remaining_items("totalCredentials", first.total_credentials)?;
    let mut credentials = Zeroizing::new(vec![Credential::new(&first)]);
    for _ in 0..remaining {
        credentials.push(Credential::new(&next()?));
    }
    Ok(std::mem::take(&mut *credentials))
}

/// How many items to ask for after the first. `total` comes from the authenticator
/// (0 when absent), so one above [`MAX_CREDENTIAL_COUNT`] is refused instead of
/// looped over.
fn remaining_items(name: &str, total: u32) -> Result<usize> {
    match usize::try_from(total) {
        Ok(count) if count <= MAX_CREDENTIAL_COUNT => Ok(count.saturating_sub(1)),
        _ => Err(anyhow!("invalid {}: {}", name, total)),
    }
}

#[cfg(test)]
mod tests {
    use super::remaining_items;

    #[test]
    fn test_remaining_items() {
        for (total, left) in [(0, 0), (1, 0), (2, 1), (1024, 1023)] {
            assert_eq!(remaining_items("totalRPs", total).unwrap(), left);
        }
        for total in [1025, u32::MAX] {
            assert!(remaining_items("totalRPs", total).is_err());
        }
    }
}

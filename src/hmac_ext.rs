use crate::ctaphid;
use crate::fidokey::pin::client_pin_command::{create_payload, SubCommand as PinCmd};
use crate::fidokey::pin::client_pin_response::parse_cbor_client_pin_get_keyagreement;
use crate::pin_uv_auth_protocol::PinUvAuthSharedSecret;
use crate::FidoKeyHid;
use anyhow::Result;
use zeroize::Zeroizing;

#[derive(Debug, Default, Clone)]
pub struct HmacExt {
    pub shared_secret: PinUvAuthSharedSecret,
    pub salt_enc: Vec<u8>,
    pub salt_auth: Vec<u8>,
    pub pin_protocol_version: u8,
}

impl HmacExt {
    pub fn create(
        &mut self,
        device: &FidoKeyHid,
        salt1: &[u8; 32],
        salt2: Option<&[u8; 32]>,
    ) -> Result<()> {
        let send_payload = create_payload(PinCmd::GetKeyAgreement, device.pin_protocol_version)?;
        let response_cbor = ctaphid::ctaphid_cbor(device, &send_payload)?;

        let key_agreement =
            parse_cbor_client_pin_get_keyagreement(&response_cbor, device.enable_log)?;

        let shared_secret =
            PinUvAuthSharedSecret::new(device.pin_protocol_version, &key_agreement)?;

        let salt = join_salts(salt1, salt2);

        // saltEnc
        //  Encryption of the one or two salts (called salt1 (32 bytes)
        //  and salt2 (32 bytes)) using the shared secret as follows
        // One salt case: encrypt(shared secret, salt1)
        // Two salt case: encrypt(shared secret, salt1 || salt2)
        //  encrypt(key, demPlaintext) → ciphertext
        //      Encrypts a plaintext to produce a ciphertext, which may be longer than the plaintext.
        //      The plaintext is restricted to being a multiple of the AES block size (16 bytes) in length.
        self.salt_enc = shared_secret.encrypt(&salt)?;
        //println!("{}", StrBuf::bufh("salt_enc", &self.salt_enc));

        // saltAuth: authenticate(shared secret, saltEnc)
        self.salt_auth = shared_secret.authenticate(&self.salt_enc)?;
        //println!("{}", StrBuf::bufh("salt_auth", &self.salt_auth));

        self.pin_protocol_version = device.pin_protocol_version;
        self.shared_secret = shared_secret;

        Ok(())
    }
}

/// salt1, or salt1 || salt2. The buffer never grows: a growing one would leave
/// salt1 behind in the block it moved out of.
pub(crate) fn join_salts(salt1: &[u8; 32], salt2: Option<&[u8; 32]>) -> Zeroizing<Vec<u8>> {
    let mut salt = Zeroizing::new(Vec::with_capacity(64));
    salt.extend_from_slice(salt1);
    if let Some(salt2) = salt2 {
        salt.extend_from_slice(salt2);
    }
    salt
}

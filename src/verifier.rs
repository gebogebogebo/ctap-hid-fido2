use crate::crypto::digest;
use crate::crypto::rand::SecureRandom;
use crate::crypto::signature;
use crate::fidokey::get_assertion::get_assertion_params;
use crate::fidokey::make_credential::make_credential_params;
use crate::public_key::{PublicKey, PublicKeyType};
use crate::util;
use x509_parser::prelude::*;

// Create Random Data
pub fn create_challenge() -> [u8; 32] {
    let rnd = crate::crypto::rand::SystemRandom::new();
    let mut tmp = [0; 32];
    rnd.fill(&mut tmp).unwrap();
    tmp
}

/// Attestation Verify Result
#[derive(Debug, Default)]
pub struct AttestationVerifyResult {
    pub is_success: bool,
    pub credential_id: Vec<u8>,
    pub credential_public_key: PublicKey,
}

/// Verify Attestation Object
///
/// `is_success` is `false` if the attestation has no certificate or the certificate cannot be
/// parsed.
pub fn verify_attestation(
    rpid: &str,
    challenge: &[u8],
    attestation: &make_credential_params::Attestation,
) -> AttestationVerifyResult {
    if !verify_rpid(rpid, &attestation.rpid_hash) {
        return AttestationVerifyResult::default();
    }

    // No certificate (e.g. self attestation) or a broken one: not verified.
    let Some(x5c) = attestation.attstmt_x5c.first() else {
        return AttestationVerifyResult::default();
    };
    let Ok((_rem, cert)) = X509Certificate::from_der(x5c) else {
        return AttestationVerifyResult::default();
    };
    let public_key_der = cert.tbs_certificate.subject_pki.subject_public_key;

    // The algorithm of the attestation key, not that of the credential.
    let key_type = match attestation.attstmt_alg {
        -35 => PublicKeyType::Ecdsa384,
        _ => PublicKeyType::Ecdsa256,
    };
    let public_key = PublicKey::with_der(public_key_der.as_ref(), key_type);

    // Verify the signature.
    let result = verify_sig(
        &public_key,
        challenge,
        &attestation.auth_data,
        &attestation.attstmt_sig,
    );

    AttestationVerifyResult {
        is_success: result,
        credential_id: attestation.credential_descriptor.id.to_vec(),
        credential_public_key: attestation.credential_publickey.clone(),
    }
}

/// Verify Assertion Object
pub fn verify_assertion(
    rpid: &str,
    publickey: &PublicKey,
    challenge: &[u8],
    assertion: &get_assertion_params::Assertion,
) -> bool {
    // Verify rpid
    if !verify_rpid(rpid, &assertion.rpid_hash) {
        return false;
    }

    // Verify the signature.
    verify_sig(
        publickey,
        challenge,
        &assertion.auth_data,
        &assertion.signature,
    )
}

fn verify_sig(public_key: &PublicKey, challenge: &[u8], auth_data: &[u8], sig: &[u8]) -> bool {
    // message = authData + SHA256(challenge)
    let message = {
        let mut base: Vec<u8> = vec![];
        base.append(&mut auth_data.to_vec());

        let cdh = digest::digest(&digest::SHA256, challenge);
        base.append(&mut cdh.as_ref().to_vec());
        base
    };

    let peer_public_key = match public_key.key_type {
        PublicKeyType::Ecdsa256 => signature::UnparsedPublicKey::new(
            &signature::ECDSA_P256_SHA256_ASN1,
            public_key.der.to_vec(),
        ),
        PublicKeyType::Ecdsa384 => signature::UnparsedPublicKey::new(
            &signature::ECDSA_P384_SHA384_ASN1,
            public_key.der.to_vec(),
        ),
        PublicKeyType::Ed25519 => {
            signature::UnparsedPublicKey::new(&signature::ED25519, public_key.der.to_vec())
        }
        _ => return false,
    };

    let result = peer_public_key.verify(&message, sig);

    // log
    //print_verify_info(public_key, &message, sig, &result);

    match result {
        Ok(()) => true,
        Err(crate::crypto::error::Unspecified) => false,
    }
}

fn verify_rpid(rpid: &str, rpid_hash: &[u8]) -> bool {
    // SHA-256(rpid) == attestation.RpIdHash
    let rpid_hash_comp = {
        let hash = digest::digest(&digest::SHA256, rpid.as_bytes());
        util::to_hex_str(hash.as_ref())
    };

    rpid_hash_comp == util::to_hex_str(rpid_hash)
}

#[allow(dead_code)]
fn print_verify_info(
    public_key: &PublicKey,
    message: &[u8],
    sig: &[u8],
    verify_result: &Result<(), crate::crypto::error::Unspecified>,
) {
    let public_key_der = &public_key.der;
    let public_key_pem = util::convert_to_publickey_pem(&public_key.key_type, public_key_der);

    println!("-----------------------------");
    println!("Verify");
    println!(
        "- public_key_der({:02})  = {:?}",
        public_key_der.len(),
        util::to_hex_str(public_key_der)
    );
    println!(
        "- public_key_pem({:02})  = {:?}",
        public_key_pem.len(),
        public_key_pem
    );
    println!(
        "- message({:02})  = {:?}",
        message.len(),
        util::to_hex_str(message)
    );
    println!("- sig({:02})  = {:?}", sig.len(), util::to_hex_str(sig));
    println!("- verify result = {:?}", verify_result);
    println!("-----------------------------");
}

#[cfg(test)]
mod tests {
    use super::*;

    const RPID: &str = "test.com";
    const CHALLENGE: &[u8] = b"this is challenge";

    // Made with OpenSSL: a self-signed P-384 certificate, and the ES384 signature of its key
    // over AUTH_DATA and SHA-256(CHALLENGE).
    const P384_CERT: &str = concat!(
        "308201af30820135a003020102021419b90f8a3663e1a7d213ed74f553d7143b",
        "f206e1300a06082a8648ce3d040303301e311c301a06035504030c1363746170",
        "2d6869642d6669646f3220746573743020170d3237303130313030353835375a",
        "180f32313236313230383030353835375a301e311c301a06035504030c136374",
        "61702d6869642d6669646f3220746573743076301006072a8648ce3d02010605",
        "2b81040022036200043b8d6f52a9b77fa57a7675e2f4ce38151261f381ad019f",
        "1fb2246f609abf2c71c23ce0b8219e8a73c3b93415bf3616c40b8ac6d6d61a14",
        "0cf955327e524a52816d11836fc0fe5477ddbd30d3b12ec6e8f8977e0bb58be0",
        "d90f786ce23b771395a3323030301d0603551d0e04160414635b76e5c9ff083f",
        "97dfc5e43e8ac2a0a01a9ab3300f0603551d130101ff040530030101ff300a06",
        "082a8648ce3d040303036800306502302f6084758ec19ac7612b474aba207e38",
        "e0ad5ff8e8ca66a486f0180ee6feafc723bf4ed01e8ab70e520e7053f13fc020",
        "02310088320ea9abc706efe1c06777979c5c40a0e744f78c5da243f98caf680b",
        "90a4f173098894d998a1925ec3e5d65402b5b7",
    );
    const P384_PUBLIC_KEY: &str = concat!(
        "043b8d6f52a9b77fa57a7675e2f4ce38151261f381ad019f1fb2246f609abf2c",
        "71c23ce0b8219e8a73c3b93415bf3616c40b8ac6d6d61a140cf955327e524a52",
        "816d11836fc0fe5477ddbd30d3b12ec6e8f8977e0bb58be0d90f786ce23b7713",
        "95",
    );
    const ES384_SIG: &str = concat!(
        "30640230144e966b58f2849c148c714b5a6062bde62b714fb0182ee42f83c9af",
        "6d88b4a59ae3905a6928b9d5b94c88bb2a3ec2e7023002d12bd57e68fc071c25",
        "1bffce822ade4da05bfc2c92f75ec090b288893468cf18430e9d069a2d524d82",
        "1bcc32eb81fe",
    );
    const AUTH_DATA: &str = concat!(
        "99ab715d84a3bc5e0e92aa50e67a5813637fd1744bd301ab08f87191ddb816e0",
        "4100000001",
    );

    fn assertion() -> get_assertion_params::Assertion {
        let auth_data = hex::decode(AUTH_DATA).unwrap();
        get_assertion_params::Assertion {
            rpid_hash: auth_data[..32].to_vec(),
            auth_data,
            signature: hex::decode(ES384_SIG).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn test_verify_es384_assertion() {
        let der = hex::decode(P384_PUBLIC_KEY).unwrap();
        let key = PublicKey::with_der(&der, PublicKeyType::Ecdsa384);
        assert!(verify_assertion(RPID, &key, CHALLENGE, &assertion()));
        assert!(!verify_assertion(RPID, &key, b"tampered", &assertion()));

        let key = PublicKey::with_der(&der, PublicKeyType::Ecdsa256);
        assert!(!verify_assertion(RPID, &key, CHALLENGE, &assertion()));
    }

    fn attestation(x5c: Vec<Vec<u8>>) -> make_credential_params::Attestation {
        let auth_data = hex::decode(AUTH_DATA).unwrap();
        make_credential_params::Attestation {
            rpid_hash: auth_data[..32].to_vec(),
            auth_data,
            attstmt_alg: -35,
            attstmt_sig: hex::decode(ES384_SIG).unwrap(),
            attstmt_x5c: x5c,
            ..Default::default()
        }
    }

    #[test]
    fn test_verify_attestation_without_certificate_fails() {
        assert!(!verify_attestation(RPID, CHALLENGE, &attestation(vec![])).is_success);
    }

    #[test]
    fn test_verify_attestation_with_broken_certificate_fails() {
        let cert = hex::decode(P384_CERT).unwrap();
        for len in 0..cert.len() {
            let attestation = attestation(vec![cert[..len].to_vec()]);
            assert!(
                !verify_attestation(RPID, CHALLENGE, &attestation).is_success,
                "len={}",
                len
            );
        }
    }

    #[test]
    fn test_verify_attestation_with_p384_certificate() {
        let attestation = attestation(vec![hex::decode(P384_CERT).unwrap()]);
        assert!(verify_attestation(RPID, CHALLENGE, &attestation).is_success);
        assert!(!verify_attestation(RPID, b"tampered", &attestation).is_success);
    }
}

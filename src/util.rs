use crate::crypto::digest;
use crate::public_key::PublicKeyType;
use crate::str_buf::StrBuf;
use base64::{engine::general_purpose, Engine as _};

pub fn to_hex_str(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut acc, n| {
        acc.push_str(&format!("{:02X}", n));
        acc
    })
}

pub fn to_str_hex(hexstr: &str) -> Vec<u8> {
    hex::decode(hexstr).unwrap_or_default()
}

#[deprecated(since = "3.8.0", note = "Internal API. It will be private in 4.0.0.")]
pub fn print_typename<T>(_: T) {
    println!("{}", std::any::type_name::<T>());
}

#[allow(dead_code)]
pub(crate) fn debugp(title: &str, bytes: &[u8]) {
    println!("{}", StrBuf::bufh(title, bytes));
}

pub(crate) fn create_clientdata_hash(challenge: Vec<u8>) -> Vec<u8> {
    // sha256
    let hasher = digest::digest(&digest::SHA256, &challenge);
    hasher.as_ref().to_vec()
}

/// Returns an empty string if there is no key, or if its type is not supported.
pub(crate) fn convert_to_publickey_pem(key_type: &PublicKeyType, public_key_der: &[u8]) -> String {
    if public_key_der.is_empty() {
        return "".to_string();
    }

    // 0. SubjectPublicKeyInfo up to the key itself
    let meta_header = match key_type {
        PublicKeyType::Ecdsa256 => "3059301306072a8648ce3d020106082a8648ce3d030107034200",
        PublicKeyType::Ecdsa384 => "3076301006072a8648ce3d020106052b81040022036200",
        PublicKeyType::Ed25519 => "302a300506032b6570032100",
        PublicKeyType::Unknown => return "".to_string(),
    };
    let mut tmp = hex::decode(meta_header).unwrap();
    tmp.extend_from_slice(public_key_der);

    // 1.encode Base64
    let base64_str = general_purpose::STANDARD.encode(tmp);

    // 2. /n every 64 characters, header and footer
    let mut pem = "-----BEGIN PUBLIC KEY-----\n".to_string();
    for (i, c) in base64_str.chars().enumerate() {
        if i > 0 && i % 64 == 0 {
            pem.push('\n');
        }
        pem.push(c);
    }
    pem + "\n-----END PUBLIC KEY-----"
}

use crate::encrypt::cose::CoseKey;
use crate::util;
use anyhow::Result;
use ciborium::value::Value;
use std::fmt;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicKeyType {
    #[default]
    Unknown = 0,
    Ecdsa256 = 1,
    Ed25519 = 2,
    Ecdsa384 = 3,
}

#[derive(Debug, Default, Clone)]
pub struct PublicKey {
    pub key_type: PublicKeyType,
    pub pem: String,
    pub der: Vec<u8>,
}
impl PublicKey {
    #[deprecated(since = "3.8.0", note = "Internal API. It will be private in 4.0.0.")]
    pub fn new(cbor: &Value) -> Result<Self> {
        let cose_key = CoseKey::new(cbor)?;

        let mut public_key = PublicKey::default();

        public_key.key_type = match (cose_key.key_type, cose_key.curve()) {
            (1, Some(6)) => PublicKeyType::Ed25519,
            (2, Some(1)) => PublicKeyType::Ecdsa256,
            (2, Some(2)) => PublicKeyType::Ecdsa384,
            _ => PublicKeyType::Unknown,
        };
        public_key.der = cose_key.to_public_key_der();
        public_key.pem = util::convert_to_publickey_pem(&public_key.key_type, &public_key.der);
        Ok(public_key)
    }

    pub fn with_der(der: &[u8], public_key_type: PublicKeyType) -> Self {
        PublicKey {
            key_type: public_key_type,
            der: der.to_vec(),
            ..Default::default()
        }
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "(der : {} , pem : {})",
            util::to_hex_str(&self.der),
            self.pem
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util_ciborium::ToValue;

    /// `y` is absent in an OKP key.
    fn cose_key(kty: i32, alg: i32, crv: i32, x: &str, y: Option<&str>) -> Value {
        let mut map = vec![
            (1.to_value(), kty.to_value()),
            (3.to_value(), alg.to_value()),
            ((-1).to_value(), crv.to_value()),
            ((-2).to_value(), hex::decode(x).unwrap().to_value()),
        ];
        if let Some(y) = y {
            map.push(((-3).to_value(), hex::decode(y).unwrap().to_value()));
        }
        map.to_value()
    }

    // The expected PEMs were written by OpenSSL.

    #[test]
    fn test_es256_key() {
        let x = "0ab5bfa777fc92f59d076910ab2ebdd689d4b575decbd77207d521f16255c612";
        let y = "432b9f009b9b3033a65887e4a9f90bb41360651737145aab57a18ef3d4a521b1";
        let key = PublicKey::new(&cose_key(2, -7, 1, x, Some(y))).unwrap();
        assert_eq!(key.key_type, PublicKeyType::Ecdsa256);
        assert_eq!(key.der.len(), 65);
        assert_eq!(
            key.pem,
            "-----BEGIN PUBLIC KEY-----\n\
             MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECrW/p3f8kvWdB2kQqy691onUtXXe\n\
             y9dyB9Uh8WJVxhJDK58Am5swM6ZYh+Sp+Qu0E2BlFzcUWqtXoY7z1KUhsQ==\n\
             -----END PUBLIC KEY-----"
        );
    }

    #[test]
    fn test_es384_key() {
        let x = concat!(
            "3b8d6f52a9b77fa57a7675e2f4ce38151261f381ad019f1fb2246f609abf2c71",
            "c23ce0b8219e8a73c3b93415bf3616c4",
        );
        let y = concat!(
            "0b8ac6d6d61a140cf955327e524a52816d11836fc0fe5477ddbd30d3b12ec6e8",
            "f8977e0bb58be0d90f786ce23b771395",
        );
        let key = PublicKey::new(&cose_key(2, -35, 2, x, Some(y))).unwrap();
        assert_eq!(key.key_type, PublicKeyType::Ecdsa384);
        assert_eq!(key.der.len(), 97);
        assert_eq!(
            key.pem,
            "-----BEGIN PUBLIC KEY-----\n\
             MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEO41vUqm3f6V6dnXi9M44FRJh84GtAZ8f\n\
             siRvYJq/LHHCPOC4IZ6Kc8O5NBW/NhbEC4rG1tYaFAz5VTJ+UkpSgW0Rg2/A/lR3\n\
             3b0w07Euxuj4l34LtYvg2Q94bOI7dxOV\n\
             -----END PUBLIC KEY-----"
        );
    }

    #[test]
    fn test_ed25519_key() {
        let x = "b152d596d86122d2db39edaba4ae3ef4d171a2def321787a4302f39189393699";
        let key = PublicKey::new(&cose_key(1, -8, 6, x, None)).unwrap();
        assert_eq!(key.key_type, PublicKeyType::Ed25519);
        assert_eq!(key.der.len(), 32);
        assert_eq!(
            key.pem,
            "-----BEGIN PUBLIC KEY-----\n\
             MCowBQYDK2VwAyEAsVLVlthhItLbOe2rpK4+9NFxot7zIXh6QwLzkYk5Npk=\n\
             -----END PUBLIC KEY-----"
        );
    }

    #[test]
    fn test_unsupported_curve_is_unknown() {
        // P-521
        let coordinate = "11".repeat(66);
        let key = PublicKey::new(&cose_key(2, -36, 3, &coordinate, Some(&coordinate))).unwrap();
        assert_eq!(key.key_type, PublicKeyType::Unknown);
        assert_eq!(key.pem, "");
    }
}

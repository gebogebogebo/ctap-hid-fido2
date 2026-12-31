use crate::util_ciborium;
use anyhow::Result;
use ciborium::value::Value;
use std::fmt;

#[derive(Debug, Default, Clone)]
pub struct PublicKeyCredentialRpEntity {
    pub id: String,
    pub name: String,
}
impl PublicKeyCredentialRpEntity {
    #[deprecated(since = "3.8.0", note = "Internal API. It will be private in 4.0.0.")]
    pub fn get_id(self: &mut PublicKeyCredentialRpEntity, cbor: &Value) -> Result<Self> {
        let mut ret = self.clone();
        ret.id = util_ciborium::cbor_get_string_from_map(cbor, "id")?;
        Ok(ret)
    }

    #[deprecated(since = "3.8.0", note = "Internal API. It will be private in 4.0.0.")]
    pub fn get_name(self: &mut PublicKeyCredentialRpEntity, cbor: &Value) -> Result<Self> {
        let mut ret = self.clone();
        ret.name = util_ciborium::cbor_get_string_from_map(cbor, "name")?;
        Ok(ret)
    }
}
impl fmt::Display for PublicKeyCredentialRpEntity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "(id : {} , name : {})", self.id, self.name)
    }
}

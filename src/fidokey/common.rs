use anyhow::Result;
use ciborium::value::Value;

/// The most credentials (or RPs) accepted in one enumeration. CTAP2 sets no limit;
/// this is well above what authenticators store, and keeps a bogus count from
/// causing billions of requests.
pub(crate) const MAX_CREDENTIAL_COUNT: usize = 1024;

/// Common payload creation function
///
/// # Arguments
///
/// * `map` - Vector of key-value pairs used as a CBOR map
/// * `command` - Command byte to prepend
///
/// # Returns
///
/// Byte sequence of serialized payload
#[deprecated(since = "3.8.0", note = "Internal API. It will be private in 4.0.0.")]
pub fn to_payload(map: Vec<(Value, Value)>, command: u8) -> Result<Vec<u8>> {
    let cbor = Value::Map(map);
    let mut payload = [command].to_vec();
    let mut serialized = Vec::new();
    ciborium::ser::into_writer(&cbor, &mut serialized)?;
    payload.append(&mut serialized);
    Ok(payload)
}

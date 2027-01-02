use crate::encrypt::cose::CoseKey;
use crate::reply_log;
use crate::util_ciborium;
use anyhow::{anyhow, Result};

#[derive(Default)]
pub struct Pin {
    pub retries: i32,
    pub uv_retries: i32,
}

pub fn parse_cbor_client_pin_get_pin_token(bytes: &[u8], enable_log: bool) -> Result<Vec<u8>> {
    let map = util_ciborium::cbor_bytes_to_map(bytes)?;
    reply_log::unknown_members(enable_log, "getPinToken", &map, 0x02);
    for (key, val) in &map {
        if !util_ciborium::is_integer(key) {
            continue;
        }
        if util_ciborium::integer_to_i64(key)? == 0x02 {
            return util_ciborium::cbor_value_to_vec_u8(val);
        }
    }
    Err(anyhow!("parse_cbor_client_pin_get_pin_token error"))
}

pub fn parse_cbor_client_pin_get_keyagreement(bytes: &[u8], enable_log: bool) -> Result<CoseKey> {
    let map = util_ciborium::cbor_bytes_to_map(bytes)?;
    reply_log::unknown_members(enable_log, "getKeyAgreement", &map, 0x01);

    for (key, val) in &map {
        if !util_ciborium::is_integer(key) {
            continue;
        }
        if util_ciborium::integer_to_i64(key)? == 0x01 {
            return CoseKey::new(val);
        }
    }

    Err(anyhow!("parse_cbor_client_pin_get_keyagreement error"))
}

/// `reply` names the reply in the log: getPinRetries and getUvRetries share this parser.
pub fn parse_cbor_client_pin_get_retries(
    bytes: &[u8],
    reply: &str,
    enable_log: bool,
) -> Result<Pin> {
    let map = util_ciborium::cbor_bytes_to_map(bytes)?;
    let mut pin = Pin::default();

    for (key, val) in &map {
        if !util_ciborium::is_integer(key) {
            continue;
        }

        match util_ciborium::integer_to_i64(key)? {
            0x03 => pin.retries = util_ciborium::cbor_value_to_num(val)?,
            0x05 => pin.uv_retries = util_ciborium::cbor_value_to_num(val)?,
            member => reply_log::unknown_member(enable_log, reply, member),
        }
    }

    Ok(pin)
}

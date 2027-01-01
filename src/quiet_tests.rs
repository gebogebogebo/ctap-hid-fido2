//! Parsing a reply with members or extensions this library does not know prints
//! nothing. A test cannot read its own output, so it runs itself again in a child
//! process and reads the output of that.

use crate::fidokey::bio::bio_enrollment_response;
use crate::fidokey::credential_management::credential_management_response;
use crate::fidokey::get_assertion::get_assertion_response;
use crate::fidokey::get_info::get_info_response;
use crate::fidokey::large_blobs::large_blobs_response;
use crate::fidokey::make_credential::make_credential_response;
use crate::fidokey::pin::client_pin_response;
use crate::util_ciborium::ToValue;
use ciborium::value::Value;
use std::process::Command;

const CHILD: &str = "CTAP_HID_FIDO2_QUIET_TEST_CHILD";

/// A member number that no reply uses.
const UNKNOWN: i32 = 0x7f;

fn cbor(members: Vec<(Value, Value)>) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&members.to_value(), &mut bytes).unwrap();
    bytes
}

/// authData of `header_len` zero bytes, but for the ED flag, and the extensions.
fn auth_data(header_len: usize, extensions: Vec<(Value, Value)>) -> Value {
    let mut auth_data = vec![0; header_len];
    auth_data[32] = 0x80;
    auth_data.extend(cbor(extensions));
    auth_data.to_value()
}

fn parse_replies() {
    let unknown = cbor(vec![(UNKNOWN.to_value(), true.to_value())]);
    get_info_response::parse_cbor(&unknown).unwrap();
    bio_enrollment_response::parse_cbor(&unknown).unwrap();
    credential_management_response::parse_cbor(&unknown).unwrap();
    large_blobs_response::parse_cbor(&unknown).unwrap();
    // The member asked for is missing.
    assert!(client_pin_response::parse_cbor_client_pin_get_pin_token(&unknown).is_err());
    assert!(client_pin_response::parse_cbor_client_pin_get_keyagreement(&unknown).is_err());

    // pinRetries and powerCycleState
    let retries = cbor(vec![
        (0x03.to_value(), 8.to_value()),
        (0x04.to_value(), false.to_value()),
    ]);
    let retries = client_pin_response::parse_cbor_client_pin_get_retries(&retries).unwrap();
    assert_eq!(retries.retries, 8);

    let extension = ("unknown".to_value(), true.to_value());
    let attestation = cbor(vec![
        (0x02.to_value(), auth_data(55, vec![extension.clone()])),
        (UNKNOWN.to_value(), true.to_value()),
    ]);
    let attestation = make_credential_response::parse_cbor(&attestation).unwrap();
    assert!(attestation.extensions.is_empty());

    // As in get_next_assertion(), there is no shared secret for the hmac-secret output.
    let hmac_secret = ("hmac-secret".to_value(), vec![0u8; 32].to_value());
    let assertion = cbor(vec![
        (0x02.to_value(), auth_data(37, vec![extension, hmac_secret])),
        (UNKNOWN.to_value(), true.to_value()),
    ]);
    let assertion = get_assertion_response::parse_cbor(&assertion, None).unwrap();
    assert!(assertion.extensions.is_empty());
}

#[test]
fn test_unknown_members_print_nothing() {
    if std::env::var_os(CHILD).is_some() {
        println!("begin");
        eprintln!("begin");
        parse_replies();
        println!("end");
        eprintln!("end");
        return;
    }

    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg("quiet_tests::test_unknown_members_print_nothing")
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(child.status.success(), "{:?}", child);
    for output in [child.stdout, child.stderr] {
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("begin\nend\n"), "{}", output);
    }
}

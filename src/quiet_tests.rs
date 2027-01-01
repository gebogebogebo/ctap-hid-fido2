//! Parsing a reply with members or extensions this library does not know prints
//! nothing, or with `enable_log` a line for each. A test cannot read its own output,
//! so it runs itself again in a child process and reads the output of that.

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

/// What [`parse_replies`] prints with `enable_log`.
const LOG: &str = r#"- unknown member in getInfo response: 0x7f
- unknown member in bioEnrollment response: 0x7f
- unknown member in credentialManagement response: 0x7f
- unknown member in largeBlobs response: 0x7f
- unknown member in getPinToken response: 0x7f
- unknown member in getKeyAgreement response: 0x7f
- unknown member in getPinToken response: 0xffffffffffffffff
- unknown member in getPinToken response: 0x7f
- unknown member in getPinRetries response: 0x04
- unknown extension in makeCredential response: "unknown\n"
- unknown member in makeCredential response: 0x7f
- unknown extension in getAssertion response: "unknown\n"
- unknown member in getAssertion response: 0x7f
- unknown member in getAssertion response: -1
"#;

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

fn parse_replies(enable_log: bool) {
    let unknown = cbor(vec![(UNKNOWN.to_value(), true.to_value())]);
    get_info_response::parse_cbor(&unknown, enable_log).unwrap();
    bio_enrollment_response::parse_cbor(&unknown, enable_log).unwrap();
    credential_management_response::parse_cbor(&unknown, enable_log).unwrap();
    large_blobs_response::parse_cbor(&unknown, enable_log).unwrap();
    // The member asked for is missing.
    assert!(
        client_pin_response::parse_cbor_client_pin_get_pin_token(&unknown, enable_log).is_err()
    );
    assert!(
        client_pin_response::parse_cbor_client_pin_get_keyagreement(&unknown, enable_log).is_err()
    );

    // The unknown members follow the one asked for. The first does not fit in an i64.
    let token = cbor(vec![
        (0x02.to_value(), vec![0u8; 32].to_value()),
        (Value::from(u64::MAX), true.to_value()),
        (UNKNOWN.to_value(), true.to_value()),
    ]);
    let token = client_pin_response::parse_cbor_client_pin_get_pin_token(&token, enable_log);
    assert_eq!(token.unwrap(), [0; 32]);

    // pinRetries and powerCycleState
    let retries = cbor(vec![
        (0x03.to_value(), 8.to_value()),
        (0x04.to_value(), false.to_value()),
    ]);
    let retries = client_pin_response::parse_cbor_client_pin_get_retries(
        &retries,
        "getPinRetries",
        enable_log,
    )
    .unwrap();
    assert_eq!(retries.retries, 8);

    let extension = ("unknown\n".to_value(), true.to_value());
    let attestation = cbor(vec![
        (0x02.to_value(), auth_data(55, vec![extension.clone()])),
        (UNKNOWN.to_value(), true.to_value()),
    ]);
    let attestation = make_credential_response::parse_cbor(&attestation, enable_log).unwrap();
    assert!(attestation.extensions.is_empty());

    // There is no shared secret for the hmac-secret output: it was not requested.
    let hmac_secret = ("hmac-secret".to_value(), vec![0u8; 32].to_value());
    let assertion = cbor(vec![
        (0x02.to_value(), auth_data(37, vec![extension, hmac_secret])),
        (UNKNOWN.to_value(), true.to_value()),
        ((-1).to_value(), true.to_value()),
    ]);
    let assertion = get_assertion_response::parse_cbor(&assertion, None, enable_log).unwrap();
    assert!(assertion.extensions.is_empty());
}

/// Runs `test` again in a child process, which parses the replies, and returns its
/// stdout and stderr. In the child itself, this does not return.
fn output_of(test: &str, enable_log: bool) -> [String; 2] {
    if std::env::var_os(CHILD).is_some() {
        println!("begin");
        eprintln!("begin");
        parse_replies(enable_log);
        println!("end");
        eprintln!("end");
        std::process::exit(0);
    }

    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg(format!("quiet_tests::{test}"))
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(child.status.success(), "{:?}", child);
    [child.stdout, child.stderr].map(|output| String::from_utf8(output).unwrap())
}

#[test]
fn test_unknown_members_print_nothing() {
    for output in output_of("test_unknown_members_print_nothing", false) {
        assert!(output.contains("begin\nend\n"), "{}", output);
    }
}

/// On stdout only, and without the values.
#[test]
fn test_unknown_members_are_logged() {
    let [stdout, stderr] = output_of("test_unknown_members_are_logged", true);
    assert!(stdout.contains(&format!("begin\n{LOG}end\n")), "{}", stdout);
    assert!(stderr.contains("begin\nend\n"), "{}", stderr);
}
